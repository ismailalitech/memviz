"""Small C tokenizer used only for what the binary cannot tell:
string literal positions, malloc/calloc/pvPortMalloc sizes, and declarations
that left no trace at all in the binary (so they can be reported as dropped)."""
from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN = re.compile(r"""
    (?P<ws>[ \t\r\f\v]+)
  | (?P<nl>\n)
  | (?P<lcom>//[^\n]*)
  | (?P<bcom>/\*.*?\*/)
  | (?P<str>(?:u8|u|U|L)?"(?:\\.|[^"\\\n])*")
  | (?P<chr>(?:u8|u|U|L)?'(?:\\.|[^'\\\n])*')
  | (?P<num>(?:0[xX][0-9a-fA-F']+|\d[\d']*\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)[uUlLfF]*)
  | (?P<id>[A-Za-z_]\w*)
  | (?P<punct>->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^!~<>=?:;,.(){}\[\]#])
  | (?P<other>.)
""", re.S | re.X)


@dataclass
class Tok:
    kind: str
    text: str
    line: int
    col: int
    depth: int = 0      # brace depth before this token


def tokenize(src: str) -> list[Tok]:
    # drop preprocessor lines (with continuations) but keep line numbers
    lines = src.split("\n")
    cleaned = []
    cont = False
    for ln in lines:
        if cont or ln.lstrip().startswith("#"):
            cont = ln.rstrip().endswith("\\")
            cleaned.append("")
        else:
            cleaned.append(ln)
    text = "\n".join(cleaned)
    out = []
    line, col0 = 1, 0
    depth = 0
    for m in _TOKEN.finditer(text):
        k = m.lastgroup
        s = m.group()
        if k == "nl":
            line += 1
            col0 = m.end()
            continue
        if k in ("ws", "lcom"):
            continue
        if k == "bcom":
            n = s.count("\n")
            if n:
                line += n
                col0 = m.start() + s.rfind("\n") + 1
            continue
        t = Tok(k, s, line, m.start() - col0, depth)
        if s == "{":
            depth += 1
        elif s == "}":
            depth = max(0, depth - 1)
        out.append(t)
    return out


_ESC = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, "'": 39, '"': 34, "?": 63}


def decode_string(tok: str) -> bytes:
    body = tok[tok.index('"') + 1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        i += 1
        c = body[i]
        if c in _ESC:
            out.append(_ESC[c])
            i += 1
        elif c == "x":
            j = i + 1
            while j < len(body) and body[j] in "0123456789abcdefABCDEF":
                j += 1
            out.append(int(body[i + 1:j], 16) & 0xFF)
            i = j
        elif c in "01234567":
            j = i
            while j < len(body) and j < i + 3 and body[j] in "01234567":
                j += 1
            out.append(int(body[i:j], 8) & 0xFF)
            i = j
        else:
            out += c.encode()
            i += 1
    return bytes(out)


@dataclass
class Literal:
    line: int
    text: str           # source text (joined)
    value: bytes        # decoded, without NUL
    array_init: bool    # initialises a char array: not a separate object
    scope: str | None   # enclosing function name (if any)
    order_hint: int     # token index


@dataclass
class HeapCall:
    line: int
    call: str
    args: str
    size: int | None
    scope: str | None


@dataclass
class SrcDecl:
    line: int
    name: str
    is_static: bool
    in_function: bool
    scope: str | None


def _func_scopes(toks):
    """Map token index -> enclosing function name (top-level { after ')' )."""
    scope = [None] * len(toks)
    cur = None
    for i, t in enumerate(toks):
        if t.text == "{" and t.depth == 0:
            # find function name: identifier before the matching '(' of the preceding ')'
            j = i - 1
            while j >= 0 and toks[j].kind == "id" and toks[j].text in ("const", "volatile"):
                j -= 1
            if j >= 0 and toks[j].text == ")":
                lvl = 0
                while j >= 0:
                    if toks[j].text == ")":
                        lvl += 1
                    elif toks[j].text == "(":
                        lvl -= 1
                        if lvl == 0:
                            break
                    j -= 1
                if j > 0 and toks[j - 1].kind == "id":
                    cur = toks[j - 1].text
        if t.depth == 1 and t.text == "}":
            scope[i] = cur
            cur = None
            continue
        scope[i] = cur if t.depth > 0 or t.text == "{" else None
    return scope


def _statement_start(toks, i):
    j = i
    while j > 0 and toks[j - 1].text not in (";", "{", "}"):
        j -= 1
    return j


def find_literals(toks) -> list[Literal]:
    scopes = _func_scopes(toks)
    out = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.kind != "str":
            i += 1
            continue
        j = i
        val = b""
        texts = []
        while j < len(toks) and toks[j].kind == "str":
            val += decode_string(toks[j].text)
            texts.append(toks[j].text)
            j += 1
        # array init?  '=' then only '{' ',' strings '}' between it and the literal
        k = i - 1
        while k >= 0 and toks[k].text in ("{", ",") or (k >= 0 and toks[k].kind == "str"):
            k -= 1
        array_init = False
        if k >= 0 and toks[k].text == "=":
            st = _statement_start(toks, k)
            decl = [x.text for x in toks[st:k]]
            # only the last declarator (after a top-level comma) matters
            if "," in decl:
                decl = decl[len(decl) - 1 - decl[::-1].index(","):]
            if "[" in decl and "*" not in decl:
                array_init = True
        prev = toks[i - 1].text if i > 0 else ""
        if prev == "asm" or prev == "__asm" or prev == "(" and i > 1 and toks[i - 2].text in (
                "asm", "__asm", "__asm__", "_Static_assert", "static_assert", "section", "__section__",
                "alias", "aligned", "deprecated", "warning", "error", "visibility", "target", "optimize"):
            i = j
            continue
        out.append(Literal(t.line, " ".join(texts), val, array_init, scopes[i], i))
        i = j
    return out


_BASE_SIZES = {"char": 1, "signed char": 1, "unsigned char": 1, "short": 2, "unsigned short": 2, "int": 4,
               "unsigned": 4, "unsigned int": 4, "long": 4, "unsigned long": 4, "long long": 8,
               "unsigned long long": 8, "float": 4, "double": 8, "long double": 8, "_Bool": 1, "bool": 1,
               "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2, "int32_t": 4, "uint32_t": 4,
               "int64_t": 8, "uint64_t": 8, "size_t": 4, "uintptr_t": 4, "intptr_t": 4, "void *": 4}

HEAP_FUNCS = ("malloc", "calloc", "pvPortMalloc")


def eval_size(tokens: list[Tok], typedefs: dict[str, int]) -> int | None:
    """Evaluate a constant integer expression with sizeof(type)."""
    parts = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.text == "sizeof":
            if i + 1 < len(tokens) and tokens[i + 1].text == "(":
                lvl, j = 0, i + 1
                while j < len(tokens):
                    if tokens[j].text == "(":
                        lvl += 1
                    elif tokens[j].text == ")":
                        lvl -= 1
                        if lvl == 0:
                            break
                    j += 1
                inner = " ".join(x.text for x in tokens[i + 2:j]).replace(" *", " *").strip()
                inner = re.sub(r"\b(const|volatile)\b", "", inner).strip()
                inner = re.sub(r"\s+", " ", inner)
                if inner.endswith("*"):
                    sz = 4
                else:
                    sz = _BASE_SIZES.get(inner, typedefs.get(inner))
                if sz is None:
                    return None
                parts.append(str(sz))
                i = j + 1
                continue
            return None
        if t.kind == "num":
            s = t.text.replace("'", "").rstrip("uUlL")
            try:
                parts.append(str(int(s, 0)))
            except ValueError:
                return None
        elif t.text in ("+", "-", "*", "/", "(", ")", "<<", ">>"):
            parts.append("//" if t.text == "/" else t.text)
        else:
            return None
        i += 1
    if not parts:
        return None
    try:
        v = eval(" ".join(parts), {"__builtins__": {}}, {})  # digits and operators only
        return int(v) if v >= 0 else None
    except Exception:
        return None


def find_heap_calls(toks, typedefs) -> list[HeapCall]:
    scopes = _func_scopes(toks)
    out = []
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text in HEAP_FUNCS and i + 1 < len(toks) and toks[i + 1].text == "(":
            if i > 0 and toks[i - 1].kind == "id" and toks[i - 1].text not in ("return",):
                continue   # a declaration/prototype like 'void *malloc(size_t)'
            lvl, j = 0, i + 1
            args = [[]]
            while j < len(toks):
                x = toks[j]
                if x.text == "(":
                    lvl += 1
                    if lvl == 1:
                        j += 1
                        continue
                elif x.text == ")":
                    lvl -= 1
                    if lvl == 0:
                        break
                if x.text == "," and lvl == 1:
                    args.append([])
                else:
                    args[-1].append(x)
                j += 1
            argtxt = ", ".join(" ".join(x.text for x in a) for a in args)
            if t.text == "calloc" and len(args) == 2:
                a, b = eval_size(args[0], typedefs), eval_size(args[1], typedefs)
                size = a * b if a is not None and b is not None else None
            elif len(args) == 1:
                size = eval_size(args[0], typedefs)
            else:
                size = None
            out.append(HeapCall(t.line, t.text, argtxt, size, scopes[i]))
    return out


_TYPE_WORDS = {"static", "extern", "const", "volatile", "register", "unsigned", "signed", "short", "long",
               "int", "char", "float", "double", "void", "_Bool", "bool", "struct", "union", "enum",
               "auto", "restrict", "inline", "__attribute__", "_Alignas", "_Thread_local"}


def find_source_decls(toks, typedef_names: set[str]) -> list[SrcDecl]:
    """Conservative declaration finder: statements that start with type words."""
    scopes = _func_scopes(toks)
    out = []
    i = 0
    n = len(toks)
    known = _TYPE_WORDS | set(typedef_names) | {k for k in _BASE_SIZES if " " not in k}
    # kind of the innermost brace for every token: aggregate bodies are not declarations
    agg = [False] * n
    stack = []
    for q, t in enumerate(toks):
        agg[q] = bool(stack and stack[-1])
        if t.text == "{":
            k = q - 1
            if k >= 0 and toks[k].kind == "id":
                k -= 1
            stack.append(k >= 0 and toks[k].text in ("struct", "union", "enum"))
        elif t.text == "}" and stack:
            stack.pop()
    while i < n:
        st = i
        # statement end
        j = i
        lvl = 0
        while j < n and not (toks[j].text in (";", "{", "}") and lvl == 0):
            if toks[j].text in ("(", "["):
                lvl += 1
            elif toks[j].text in (")", "]"):
                lvl -= 1
            if toks[j].text == "=" and lvl == 0:
                # skip initialiser up to ',' or ';' at this level (may contain braces)
                b = 0
                j += 1
                while j < n:
                    tx = toks[j].text
                    if tx in ("{", "(", "["):
                        b += 1
                    elif tx in ("}", ")", "]"):
                        if b == 0:
                            break
                        b -= 1
                    elif tx in (",", ";") and b == 0:
                        break
                    j += 1
                continue
            j += 1
        stmt = toks[st:j]
        if stmt and agg[st]:
            stmt = []
        if stmt and stmt[0].kind == "id" and stmt[0].text in known and stmt[0].text not in ("struct", "union", "enum") \
                or (len(stmt) > 2 and stmt[0].text in ("struct", "union", "enum") and stmt[2].text not in ("{",)):
            words = [t.text for t in stmt]
            is_static = "static" in words
            if "typedef" not in words and "extern" not in words:
                lv = 0
                k = 0
                while k < len(stmt):
                    t = stmt[k]
                    if t.text in ("(", "[", "{"):
                        lv += 1
                    elif t.text in (")", "]", "}"):
                        lv -= 1
                    elif t.text == "=" and lv == 0:
                        b = 0
                        k += 1
                        while k < len(stmt):
                            tx = stmt[k].text
                            if tx in ("{", "(", "["):
                                b += 1
                            elif tx in ("}", ")", "]"):
                                b -= 1
                            elif tx == "," and b == 0:
                                break
                            k += 1
                        continue
                    elif t.kind == "id" and lv == 0 and t.text not in known:
                        nxt = stmt[k + 1].text if k + 1 < len(stmt) else (toks[j].text if j < n else ";")
                        if nxt in ("=", ";", ",", "["):
                            out.append(SrcDecl(t.line, t.text, is_static, toks[st].depth > 0, scopes[st]))
                        elif nxt == "(":
                            break   # function declarator
                    k += 1
        i = j + 1
    return out
