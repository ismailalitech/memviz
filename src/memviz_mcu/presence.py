"""memviz presence: is a named function in this linked image, and if not, why not.  EXPERIMENTAL.

Static evidence only: the ELF symbol table, the GNU ld map (kept and discarded input
sections) and DWARF (subprogram DIEs and inlined subroutines). No CVE data, no fix detection,
no reachability.

States
  present       a defined function symbol, a kept input section, a DWARF function with code or an
                inlined instance exists (and belongs to the file, when one was asked for)
  absent        proven missing, with a reason: object_not_linked | section_gc_discarded | compiled_out
  inconclusive  not proven either way, with a reason: lto | stripped | no_debug | debug_unreadable |
                possible_inline | incomplete_evidence | file_unconfirmed

Rule: "absent" needs a positive proof of each of these, everything else stays inconclusive:
  - no symbol, no kept section, no DWARF function and no inlined instance has the name;
  - the map is complete and belongs to this ELF: every loaded section of the ELF is in it with the same address
    and size, its input sections cover all code, and its symbols are at the same addresses (map_problems);
  - every byte of linked code is covered by intact, full debug info from GNU C/C++ (coverage). There are two
    exceptions, both identified by content or full path and not by a name pattern alone: assembly units with their
    own debug info, and the C runtime archives inside the toolchain's folder;
  - the map shows that the object was not linked or that the section was discarded, or (with the source
    text) DWARF has no entry for a function that the file defines.
Objects are matched with source files by full path, by the compile units found at their addresses, and
only then by name. All statements are about this image build, never about vulnerability or reachability.
"""
from __future__ import annotations

import bisect
import os
import posixpath
import re
from dataclasses import dataclass, field

from . import debuginfo
from .elfread import Binary

PRESENT, ABSENT, INCONCLUSIVE = "present", "absent", "inconclusive"
ABSENT_REASONS = ("object_not_linked", "section_gc_discarded", "compiled_out")
INCONCLUSIVE_REASONS = ("lto", "stripped", "no_debug", "debug_unreadable", "possible_inline", "incomplete_evidence",
                        "file_unconfirmed")
SCOPE_NOTE = "for this image build; a different app or config can link the function"

_CLONE = re.compile(r"^(?P<n>.+?)\.(?:part|isra|constprop|cold|lto_priv|localalias|\d+)(?:\.\d+)*$")
_TEXTSEC = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\.(?P<n>.+)$")
_SRC_EXT = r"\.(?:c|cc|cpp|cxx|c\+\+|C|s|S|sx|asm)"
_OBJ_EXT = r"(?:\.(?:pic|pi|p))?\.(?:o|obj|lo|os|oo|rel|ao)"
_LTO_OBJ = re.compile(r"ltrans|\.lto[._]|lto-llvm|lto\.tmp|\.ld-temp\.o")
_DATA_SEC = re.compile(r"^\.(?:rodata|data|sdata|bss|ARM\.ex|init_array|fini_array|preinit_array|vectors|isr_vector|"
                       r"eh_frame|gcc_except_table|ctors|dtors|got|note)")
_NOT_IN_MAP = re.compile(r"^(?:$|\.symtab|\.strtab|\.shstrtab|\.gnu_debug|\.debug_|\.zdebug_)")
# C runtime archives: normally without debug info, and they hold no application code. The name is not enough,
# a project can have its own libm.a: the path must be inside a cross toolchain.
_RUNTIME_FILE = re.compile(r"(?:^|/)(?:lib(?:gcc|gcc_eh|c|c_nano|g|g_nano|m|m_nano|nosys|rdimon|rdimon_nano|stdc\+\+|"
                           r"stdc\+\+_nano|supc\+\+|supc\+\+_nano|picolibc|c_pico|c_picolibc)\.a\([^()]*\)|crt\w*\.o)$")
_TRIPLET = r"(?:arm|thumb|aarch64|riscv(?:32|64)?)[\w.]*-(?:[\w.]+-)*(?:eabi|eabihf|elf)"
_TOOLCHAIN = re.compile(r"^(?:/|[A-Za-z]:/).*(?:/lib(?:32|64)?/gcc(?:-cross)?/%s/\d[\w.]*/|/%s/(?:[^/]+/)*(?:lib|newlib)/)"
                        % (_TRIPLET, _TRIPLET))
_STUBS = "linker stubs"
_PAD = re.compile(rb"(?:\x00\x00|\x00\xbf|\xc0\x46|\xaf\xf3\x00\x80)*\x00?")        # zeros and Thumb NOPs
# one Thumb B, B.W or BX LR
_JUMP = re.compile(rb"[\x00-\xff][\xe0-\xe7]|[\x00-\xff][\xf0-\xf7][\x00-\xff][\x90-\x9f\xb0-\xbf]|\x70\x47")
_IDENT = re.compile(r"^[A-Za-z_$][\w$.]*$")


class PresenceError(Exception):
    """Usage or input error: no answer."""


class DamagedInput(PresenceError):
    """The ELF is not readable."""


def _name_matches(sym: str, fn: str) -> bool:
    if sym == fn:
        return True
    m = _CLONE.match(sym)
    while m:
        sym = m.group("n")
        if sym == fn:
            return True
        m = _CLONE.match(sym)
    return False


def _canon(n: str) -> str:
    """Mangled constructor and destructor variants (C1, C2, C4 ...) are one function."""
    return re.sub(r"([CD])[0-9](?=E|I|B)", r"\g<1>4", n) if n.startswith("_Z") else n


# ---------------------------------------------------------------- linker map

@dataclass
class In:
    """An input section line of the map."""
    out: str
    name: str
    addr: int
    size: int
    obj: str


_H = r"(0x[0-9a-fA-F]{1,16})"
_M_OUT = re.compile(rf"^(\S+)\s+{_H}\s+{_H}(?:\s+load address\s+{_H})?\s*$")
_M_IN = re.compile(rf"^ ([^\s*]\S*)\s+{_H}\s+{_H}\s+(\S.*)$")
_M_CONT = re.compile(rf"^\s+{_H}\s+{_H}(?:\s+(\S.*))?$")
_M_FILL = re.compile(rf"^ \*fill\*\s+{_H}\s+{_H}")
_M_SYM = re.compile(rf"^\s+{_H}\s+([A-Za-z_$][\w$.]*)$")
_M_ASSIGN = re.compile(rf"^\s+(?:{_H}|\[!provide\])\s+(?:[A-Z_]+\s*\()?\s*([A-Za-z_$.][\w$.]*)\s*[-+*/|&]?=")


class LinkMap:
    """Kept and discarded input sections of a GNU ld map, plus symbol lines."""

    def __init__(self, text: str):
        self.kept: list[In] = []
        self.discarded: list[In] = []
        self.outputs: dict[str, tuple[int, int]] = {}     # output section -> (address, size)
        self.fills: list[tuple[int, int]] = []            # padding and data statements: (address, size)
        self.symbols: dict[str, int] = {}                 # name -> address
        self.assigned: set[str] = set()                   # symbols set by the linker script
        self.loads: list[str] = []                        # files on LOAD lines
        self.complete = False                             # the OUTPUT(...) line was seen
        self.unparsed: list[str] = []
        self.lto = False
        self._parse(text)

    def _parse(self, text: str):
        region, out, pend = "pre", "", None
        for line in text.split("\n"):
            line = line.rstrip("\r\x00\ufffd \t")
            if line.startswith("Discarded input sections"):
                region = "disc"
                continue
            if line.startswith("Memory Configuration"):
                region = "mem"
                continue
            if line.startswith("Linker script and memory map"):
                region, pend = "kept", None
                continue
            if line.startswith("Cross Reference Table"):
                break
            if region not in ("disc", "kept") or not line:
                continue
            if pend:                                        # a long name stood alone on the line before
                kind, name = pend
                pend = None
                m = _M_CONT.match(line)
                if m and kind == "in" and m[3]:
                    self._add(region, out, name, m[1], m[2], m[3])
                    continue
                if m and kind == "out" and (not m[3] or m[3].startswith("load address")):
                    out = name
                    self.outputs[out] = (int(m[1], 16), int(m[2], 16))
                    continue
                if kind == "out":
                    out = name
            if line[0] != " ":
                m = _M_OUT.match(line)
                if m:
                    out = m[1]
                    self.outputs[out] = (int(m[2], 16), int(m[3], 16))
                elif line.startswith("LOAD "):
                    self.loads.append(line[5:].strip())
                elif line.startswith("OUTPUT("):
                    self.complete = True
                elif re.match(r"^\S+$", line):
                    pend = ("out", line)
                elif " 0x" in line:
                    self.unparsed.append(line)
                continue
            m = _M_IN.match(line)
            if m:
                self._add(region, out, m[1], m[2], m[3], m[4])
                continue
            m = _M_FILL.match(line)
            if m:
                self.fills.append((int(m[1], 16), int(m[2], 16)))
                continue
            if line[1] != " ":
                if re.match(r"^ [^\s*]\S*$", line):
                    pend = ("in", line[1:])
                elif " 0x" in line and line[1] != "*" and not line.startswith(" FILL mask "):
                    self.unparsed.append(line)
                continue
            m = _M_CONT.match(line)
            if m:                                           # BYTE, LONG ... statements
                if m[3] and re.match(r"(?:BYTE|SHORT|LONG|QUAD|SQUAD|ASCIZ?)\b", m[3]):
                    self.fills.append((int(m[1], 16), int(m[2], 16)))
                continue
            m = _M_SYM.match(line)
            if m:
                if region == "kept":
                    self.symbols[m[2]] = int(m[1], 16)
                continue
            m = _M_ASSIGN.match(line)
            if m:
                self.assigned.add(m[2])

    def _add(self, region, out, sec, addr, size, obj):
        if obj.startswith("load address "):               # an output section, not an input section
            return
        if _LTO_OBJ.search(obj):
            self.lto = True
        (self.discarded if region == "disc" else self.kept).append(In(out, sec, int(addr, 16), int(size, 16), obj.strip()))


def parse_map(path: str) -> LinkMap:
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if "Linker script and memory map" not in text:
        raise PresenceError("%s is not a GNU ld map (no 'Linker script and memory map'); "
                            "presence supports GNU ld maps only" % path)
    return LinkMap(text)


def _is_runtime(obj: str) -> bool:
    """A C runtime object inside a toolchain folder (.../lib/gcc/<triplet>/<version>/ or .../<triplet>/lib/)."""
    obj = obj.replace("\\", "/")
    return bool(_RUNTIME_FILE.search(obj) and _TOOLCHAIN.match(obj))


# ---------------------------------------------------------------- source files and objects

def _comps(p: str) -> list[str]:
    p = posixpath.normpath(p.replace("\\", "/"))
    return [c for c in p.split("/") if c not in ("", ".", "..")]


def path_rel(path: str, query: str) -> str:
    """Is `path` (from DWARF) the file that the user calls `query`? yes | no | maybe."""
    a, q = _comps(path)[::-1], _comps(query)[::-1]
    if not a or not q:
        return "maybe"
    if a[0] != q[0]:
        return "maybe" if a[0].lower() == q[0].lower() else "no"
    for i, (x, y) in enumerate(zip(a[1:], q[1:])):
        if x != y:
            return "maybe" if i or x.lower() == y.lower() else "no"
    return "yes"


def _stem(srcfile: str) -> str:
    return re.sub(_SRC_EXT + "$", "", os.path.basename(srcfile.replace("\\", "/")))


def _is_source(srcfile: str) -> bool:
    return re.search(_SRC_EXT + "$", srcfile) is not None


def _member(obj: str) -> str:
    if obj.endswith(")") and "(" in obj:
        obj = obj[obj.rfind("(") + 1:-1]
    return obj.replace("\\", "/")


def _obj_matches(obj: str, srcfile: str) -> bool:
    """Could this object be the build of srcfile, by its base name? Generous on purpose (lib_a-foo.o,
    foo.cpp.obj, foo.lo, foo.pic.o): a false match only costs an "absent", a missed one would invent it."""
    b = posixpath.basename(_member(obj))
    return re.search(r"(?:^|[^A-Za-z0-9])" + re.escape(_stem(srcfile)) + r"(?:[^A-Za-z0-9]|$)", b, re.I) is not None


def _obj_named_for(obj: str, srcfile: str) -> bool:
    """foo.o, foo.c.obj, lib_a-foo.o for foo.c; not foo_private.o."""
    b = posixpath.basename(_member(obj))
    core = re.sub(_SRC_EXT + "$", "", re.sub(_OBJ_EXT + "$", "", b, flags=re.I)).lower()
    stem = _stem(srcfile).lower()
    return core == stem or re.search(r"[^a-z0-9]" + re.escape(stem) + "$", core) is not None


def _dirs_agree(obj: str, srcfile: str) -> bool:
    """All folders given in srcfile are the last folders of the object path (a/util.c and build/a/util.o)."""
    want, have = _comps(srcfile)[:-1], _comps(_member(obj))[:-1]
    return bool(want) and have[-len(want):] == want


# ---------------------------------------------------------------- DWARF

@dataclass
class Die:
    """A DWARF entry with one of the wanted names."""
    kind: str               # code | inlined | inline_mark | no_address | similar | dropped | declaration
    addr: int | None
    file: str               # path of the declaration, "" when unknown
    unit: debuginfo.Unit
    name: str


class DwarfScan:
    """One DWARF pass for all functions."""

    def __init__(self, b: Binary, fns: set[str]):
        self.dw, self.problems = debuginfo.open_dwarf(b)
        self.wanted = {_canon(f): f for f in fns}
        self.hits: dict[str, list[Die]] = {f: [] for f in fns}
        self.units: list[debuginfo.Unit] = []
        self.code: list[tuple[int, int, int]] = []        # (start, end, unit index) of functions with full debug info
        self.weak: list[tuple[int, int, int]] = []        # the same for units with reduced or foreign debug info
        self.entry: dict[int, tuple] = {}                 # start address -> (unit, die)
        self.unresolved = 0
        self._chain: dict[int, tuple] = {}
        if self.dw is not None:
            try:
                for cu in self.dw.iter_CUs():
                    self._cu(cu)
            except Exception as e:                        # pyelftools raises many types on damaged DWARF
                self.problems.append("debug info cannot be read completely (%s)" % debuginfo.describe(e))
        self.code.sort()
        self.weak.sort()
        self.cus = len(self.units)
        self.lto = any(u.lto for u in self.units)
        self.split = any(u.split for u in self.units)

    def _names(self, die) -> tuple[frozenset, object, int]:
        """(names, DIE with the declaration, offset of the last DIE), through abstract_origin and specification."""
        if die.offset in self._chain:
            return self._chain[die.offset]
        names, decl, d = set(), None, die
        for _ in range(8):
            names |= debuginfo.die_names(d)                 # raises when .debug_str is damaged
            if decl is None and "DW_AT_decl_file" in d.attributes:
                decl = d
            ref = next((r for r in ("DW_AT_abstract_origin", "DW_AT_specification") if r in d.attributes), None)
            if ref is None:
                break
            try:
                d = d.get_DIE_from_attribute(ref)
            except Exception:
                break
        self._chain[die.offset] = r = (frozenset(names), decl, d.offset)
        return r

    def _want(self, names) -> dict[str, bool]:
        """Wanted functions that these names can mean: {function: certain?}."""
        out = {}
        for n in names:
            c = _canon(n)
            while True:
                if c in self.wanted:
                    out[self.wanted[c]] = True
                m = _CLONE.match(c)
                if not m:
                    break
                c = m.group("n")
        if not any(n.startswith("_Z") for n in names):      # no linkage name (static, anonymous namespace)
            for n in names:
                part = "%d%s" % (len(n), n)
                for f in self.hits:
                    if f.startswith("_Z") and part in f:
                        out.setdefault(f, False)
        return out

    def _cu(self, cu):
        u = debuginfo.Unit(self.dw, cu)
        self.units.append(u)
        idx, ranges, hits, dropped = len(self.units) - 1, [], [], set()
        if u.asm:
            ranges += debuginfo.code_ranges(self.dw, cu, u.top)[0]
        for die in cu.iter_DIEs():
            u.see(die)
            if die.tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
                continue
            names, decl, origin = self._names(die)
            found = self._want(names)
            if die.tag == "DW_TAG_inlined_subroutine":
                if not names:
                    self.unresolved += 1
                if found:
                    r, gone = debuginfo.code_ranges(self.dw, cu, die)
                    pc = die.attributes.get("DW_AT_entry_pc")
                    if not r and not gone and pc is not None and pc.form == "DW_FORM_addr":
                        gone = pc.value < 2
                    kind = "inlined" if r else "dropped" if gone else "inline_mark"     # dropped: inside a removed function
                    hits += [(f, kind if sure or kind == "dropped" else "similar", None, decl, origin)
                             for f, sure in found.items()]
                continue
            r, gone = debuginfo.code_ranges(self.dw, cu, die)
            ranges += r
            for lo, _ in r:
                self.entry.setdefault(lo, (u, die))
            at = die.attributes
            if r:
                kind = "code"
            elif gone:
                kind = "dropped"
                dropped.add(origin)
            elif "DW_AT_declaration" in at:
                kind = "declaration"
            elif "DW_AT_inline" in at and at["DW_AT_inline"].value in (1, 3):
                kind = "inline_mark"
            else:
                kind = "no_address"
            if not names and kind != "dropped":
                self.unresolved += 1
            hits += [(f, kind if sure or kind in ("dropped", "declaration") else "similar", r[0][0] if r else None,
                      decl, origin) for f, sure in found.items()]
        (self.code if u.asm or (u.gnu_c and not u.reduced) else self.weak).extend((lo, hi, idx) for lo, hi in ranges)
        for f, kind, addr, decl, origin in hits:
            if kind == "no_address" and origin in dropped:
                continue                                    # the abstract half of a function that was discarded
            self.hits[f].append(Die(kind, addr, self.decl_file(u, decl), u, f))

    def check_symbols(self, b: Binary):
        """The function names in DWARF must be those of the symbol table, else they prove nothing."""
        at: dict[int, set[str]] = {}
        for s in b.symbols:
            if s.type == "STT_FUNC" and s.name and isinstance(s.shndx, int):
                at.setdefault(s.value & ~1, set()).add(_canon(s.name))
        for addr, (_, die) in self.entry.items():
            names = self._names(die)[0]
            syms = at.get(addr)
            if syms and names and not any(_name_matches(s, _canon(n)) or s.startswith("_Z") and "%d%s" % (len(n), n) in s
                                          for s in syms for n in names):
                return "the function at 0x%x is %s in DWARF, but %s in the symbol table" % (addr, min(names), min(syms))
        return None

    def decl_file(self, u, decl) -> str:
        if decl is None:
            return ""
        try:
            du = u if decl.cu is u.cu else debuginfo.Unit(self.dw, decl.cu)
            return du.files.get(decl.attributes["DW_AT_decl_file"].value, "")
        except Exception:
            return ""

    def entry_at(self, addr: int) -> tuple[debuginfo.Unit | None, str]:
        """(unit, file) of the function that starts at addr."""
        if addr in self.entry:
            u, die = self.entry[addr]
            return u, self.decl_file(u, self._names(die)[1])
        for lst in (self.code, self.weak):
            i = bisect.bisect_right(lst, (addr, 1 << 65, 0)) - 1
            if i >= 0 and lst[i][0] <= addr < lst[i][1] and self.units[lst[i][2]].asm:
                return self.units[lst[i][2]], ""
        return None, ""

    def mentions(self, u, srcfile: str) -> bool:
        """The unit is, or includes, a file that can be srcfile. Raises when its file table is damaged."""
        return any(path_rel(f, srcfile) != "no" for f in [u.name, *u.files.values()] if f)


# ---------------------------------------------------------------- does the evidence cover the whole image?

def _gaps(lo: int, hi: int, spans: list[tuple]) -> list[tuple[int, int]]:
    """Parts of [lo, hi) outside the merged spans (start, end)."""
    out = []
    for i in range(max(0, bisect.bisect_right(spans, (lo, 1 << 65)) - 1), len(spans)):
        s = spans[i]
        if s[0] >= hi or lo >= hi:
            break
        if s[1] <= lo:
            continue
        if s[0] > lo:
            out.append((lo, s[0]))
        lo = max(lo, s[1])
    if lo < hi:
        out.append((lo, hi))
    return out


def _merge(spans) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for s in sorted((s[0], s[1]) for s in spans):
        if out and s[0] <= out[-1][1]:
            out[-1][1] = max(out[-1][1], s[1])
        else:
            out.append(list(s))
    return [tuple(s) for s in out]


@dataclass
class Layout:
    """The map laid over the ELF."""
    b: Binary
    lm: LinkMap
    problems: list[str] = field(default_factory=list)       # reasons not to believe the map
    inputs: list[In] = field(default_factory=list)          # kept input sections with content in memory
    uncovered: list[tuple[str, str]] = field(default_factory=list)     # (object, why) application code
    runtime: list[tuple[str, str]] = field(default_factory=list)       # the same for the C runtime
    units: dict[str, set[int]] = field(default_factory=dict)            # object -> indexes of DWARF units in it

    def __post_init__(self):
        self.alloc = [s for s in self.b.sections if s.alloc and s.size]
        names = {s.name for s in self.alloc}
        self.inputs = sorted((t for t in self.lm.kept if t.size and t.out in names), key=lambda t: t.addr)
        self.starts = [t.addr for t in self.inputs]
        self.marks: dict[int, list[tuple[int, bool]]] = {}   # section index -> [(address, starts code?)]
        for s in self.b.symbols:
            if isinstance(s.shndx, int) and re.match(r"^\$[atxd](?:\.|$)", s.name):
                self.marks.setdefault(s.shndx, []).append((s.value, s.name[1] != "d"))
        for v in self.marks.values():
            v.sort()
        self._check()

    def at(self, addr: int) -> In | None:
        i = bisect.bisect_right(self.starts, addr) - 1
        for t in reversed(self.inputs[max(0, i - 15):i + 1]):       # merged string sections can overlap others
            if t.addr <= addr < t.addr + t.size:
                return t
        return None

    def _check(self):
        b, lm, out = self.b, self.lm, self.problems
        if not lm.complete:
            out.append("the map is truncated (no OUTPUT line)")
        if lm.unparsed:
            out.append("%d map line(s) cannot be read, e.g. %.60r" % (len(lm.unparsed), lm.unparsed[0]))
        for s in self.alloc:
            if lm.outputs.get(s.name) != (s.addr, s.size):
                out.append("map does not belong to this ELF or is not complete (section %s differs)" % s.name)
                break
        missing = [s.name for s in b.sections if not s.alloc and not _NOT_IN_MAP.match(s.name)
                   and s.name not in lm.outputs]
        if missing:
            out.append("section %s of the ELF is not in the map" % missing[0])
        loaded = sorted((s.addr, s.addr + s.size, s.name) for s in self.alloc)
        for x, y in zip(loaded, loaded[1:]):
            if y[0] < x[1]:
                out.append("sections %s and %s share addresses (overlay)" % (x[2], y[2]))
                break
        spans = _merge([(t.addr, t.addr + t.size) for t in self.inputs] + [(a, a + n) for a, n in lm.fills if n])
        for s in self.alloc:
            if s.nobits:
                continue
            for lo, hi in self._code_spans(s, s.addr, s.addr + s.size):
                g = [x for x in _gaps(lo, hi, spans) if not self._is_pad(s, *x)]
                if g:
                    out.append("map has no input section for the code at 0x%x (%s)" % (g[0][0], s.name))
                    break
        self._check_symbols()

    def _check_symbols(self):
        b, lm, out = self.b, self.lm, self.problems
        addrs: dict[str, set[int]] = {}
        for s in b.symbols:
            if isinstance(s.shndx, int) or s.shndx == "SHN_ABS":
                addrs.setdefault(s.name, set()).add(s.value)
        if not addrs:
            return                                          # stripped: only the sections can be compared
        funcs = [n for n in lm.symbols if n in addrs and self.at(lm.symbols[n])]
        if not funcs and self.inputs:
            out.append("no symbol of the map is in the ELF: map and ELF cannot be matched")
        for n, a in lm.symbols.items():
            if n in lm.assigned or self.at(a) is None:
                continue
            if n not in addrs:
                out.append("symbol %s of the map is not in the ELF (another build, or symbols were removed)" % n)
                return
            if not any(v & ~1 == a & ~1 for v in addrs[n]):
                out.append("map does not belong to this ELF (%s is at another address)" % n)
                return
        for s in b.symbols:
            if (s.type == "STT_FUNC" and s.bind in ("STB_GLOBAL", "STB_WEAK") and isinstance(s.shndx, int)
                    and _IDENT.match(s.name) and not s.name.startswith("_Z")
                    and s.name not in lm.symbols and s.name not in lm.assigned):
                t = self.at(s.value & ~1)
                if t is None or t.obj != _STUBS:
                    out.append("function %s of the ELF is not in the map" % s.name)
                    return

    def _code_spans(self, sec, lo: int, hi: int, name: str = "") -> list[tuple[int, int]]:
        """Parts of [lo, hi) that hold instructions, by the mapping symbols of the ELF."""
        marks = self.marks.get(sec.index, [])
        i = bisect.bisect_left(marks, (lo, False))
        inside = []
        while i < len(marks) and marks[i][0] < hi:
            inside.append(marks[i])
            i += 1
        first = inside[0][0] if inside else hi
        out = []
        if first > lo and sec.flags & 0x4 and not _DATA_SEC.match(name):
            out.append((lo, first))                         # no mark: executable means code, unless it is a data section
        for j, (a, code) in enumerate(inside):
            end = inside[j + 1][0] if j + 1 < len(inside) else hi
            if code and end > a:
                out.append((a, end))
        return out

    def _is_pad(self, sec, lo: int, hi: int) -> bool:
        """Padding, or a lone jump or return: for a function that it merged with an equal one GCC emits `b other`
        (or `bx lr` when both are empty) and no DWARF address."""
        data = self.b._bytes[sec.offset + lo - sec.addr:sec.offset + hi - sec.addr]
        return len(data) == hi - lo and (_PAD.fullmatch(data) or _JUMP.fullmatch(data)) is not None

    def cover(self, ds: DwarfScan):
        """Compare the code of each object with the debug info."""
        good = _merge(ds.code)
        asm = _merge(c for c in ds.code if ds.units[c[2]].asm)
        weak = _merge(ds.weak)
        compiled = {t.obj for t in self.lm.kept + self.lm.discarded if t.name == ".comment"}
        for lst in (ds.code, ds.weak):
            for lo, _, idx in lst:
                t = self.at(lo)
                if t:
                    self.units.setdefault(t.obj, set()).add(idx)
        seen = set()
        for t in self.inputs:
            sec = self.b.section_for_addr(t.addr)
            if t.obj in seen or t.obj == _STUBS or sec is None or sec.nobits:
                continue
            why = None
            for lo, hi in self._code_spans(sec, t.addr, t.addr + t.size, t.name):
                bad = [g for g in _gaps(lo, hi, good) if not self._is_pad(sec, *g)]
                if bad:
                    why = "no debug info"
                    if not _gaps(*bad[0], weak):
                        u = next(ds.units[i] for a, z, i in ds.weak if a <= bad[0][0] < z)
                        why = ("reduced debug info (-g1 or split)" if u.gnu_c and u.reduced else
                               "debug info that can omit inlined functions (%.40s)" % (u.producer or "unknown compiler"))
                    break
                if asm and _gaps(lo, hi, asm) != [(lo, hi)] and (t.obj in compiled or not compiled):
                    why = "compiler output that was assembled later (debug info of the assembler only)"
                    break
            if why:
                seen.add(t.obj)
                (self.runtime if _is_runtime(t.obj) else self.uncovered).append((t.obj, why))


# ---------------------------------------------------------------- one function

class Query:
    """All evidence for one function, limited to the source file when one was given."""

    def __init__(self, b: Binary, ds: DwarfScan, lay: Layout | None, fn: str, srcfile: str | None):
        self.b, self.ds, self.lay, self.fn, self.file = b, ds, lay, fn, srcfile
        self.ok_map = lay is not None and not lay.problems
        self.blockers: list[str] = []
        self.unconfirmed: list[str] = []
        self.elsewhere: list[tuple[str, bool]] = []         # (text, same base name)
        self.owners, self.exact = self._owners()

    # -- which objects are the build of the file
    def _owners(self) -> tuple[set[str], set[str]]:
        """(objects that can hold code of the file, objects that are certainly the file's by path)."""
        if not self.file or self.lay is None or not _is_source(self.file):
            return set(), set()
        objs = {t.obj for t in self.lay.lm.kept + self.lay.lm.discarded}
        named = {o for o in objs if _obj_named_for(o, self.file)}
        exact = {o for o in named if _dirs_agree(o, self.file)}
        if len(exact) != 1:
            exact = set()
        owners = set(exact or named)
        for o, idx in self.lay.units.items():               # the compile units in an object say more than its name
            try:
                if any(self.ds.mentions(self.ds.units[i], self.file) for i in idx):
                    owners.add(o)
                elif o not in exact:
                    owners.discard(o)
            except Exception:
                owners.add(o)
        return owners, exact

    def _whose(self, addr: int | None, die: Die | None) -> str:
        """Does this piece of code belong to the file that was asked for? yes | no | same_name | maybe."""
        if not self.file:
            return "yes"
        t = self.lay.at(addr) if self.ok_map and addr is not None else None
        if t and t.obj in self.exact:
            return "yes"
        unit, decl = (die.unit, die.file) if die else self.ds.entry_at(addr) if addr is not None else (None, "")
        if unit is None:
            if t is None or not _is_source(self.file):
                return "maybe"
            if self.exact:
                return "no"
            if _obj_named_for(t.obj, self.file):
                return "yes" if len(self.owners) == 1 and not _comps(self.file)[:-1] else "maybe"
            return "maybe"
        rels = [path_rel(f, self.file) for f in (decl, unit.name) if f]
        if "yes" in rels:
            return "yes"
        if "maybe" in rels or not rels or not _is_source(self.file) or (decl and not _is_source(decl)):
            return "maybe"
        try:
            if self.ds.mentions(unit, self.file):
                return "maybe"
        except Exception:
            return "maybe"
        base = _comps(self.file)[-1:]
        return "same_name" if any(_comps(f)[-1:] == base for f in (decl, unit.name) if f) else "no"

    def _sort(self, hits: list[tuple[str, int | None, Die | None]]) -> str | None:
        """The text of the first hit for the file, or None; the others go to unconfirmed / elsewhere."""
        yes = None
        for text, addr, die in hits:
            w = self._whose(addr, die)
            if w == "yes":
                yes = yes or text
            elif w == "maybe":
                self.unconfirmed.append(text)
            else:
                self.elsewhere.append((text, w == "same_name"))
        return yes

    # -- the three sources
    def symtab(self):
        if ".symtab" not in self.b.by_name:
            return "no_symtab", "no .symtab section (stripped)"
        hits = []
        mangled = re.compile(r"^_Z.*(?<!\d)%d%s" % (len(self.fn), re.escape(self.fn)))
        for s in self.b.symbols:
            if s.shndx == "SHN_UNDEF" or s.type in ("STT_FILE", "STT_SECTION"):
                continue
            if _name_matches(_canon(s.name), _canon(self.fn)):
                if s.type in ("STT_FUNC", "STT_NOTYPE") and s.size > 0 and isinstance(s.shndx, int):
                    hits.append(("%s defined, size %d, bind %s" % (s.name, s.size, s.bind.replace("STB_", "")),
                                 s.value & ~1, None))
                elif not (self.file and self._whose(s.value & ~1, None) in ("no", "same_name")):
                    self.blockers.append("symbol %s is defined (size %d, %s)" % (s.name, s.size, s.type))
            elif mangled.match(s.name):
                self.blockers.append("C++ symbol %s may be this function; ask for the mangled name" % s.name)
        yes = self._sort(hits)
        return ("defined", yes) if yes else ("absent", "no defined symbol %s with size>0 in .symtab%s"
                                             % (self.fn, " for " + self.file if hits and self.file else ""))

    def dwarf(self):
        ds, fn = self.ds, self.fn
        if not self.b.has_dwarf:
            return "no_dwarf", "no .debug_info (built without -g or stripped)"
        if ds.cus == 0:
            return ("unreadable", ds.problems[0]) if ds.problems else ("no_dwarf", "no compile units in DWARF")
        hits = ds.hits[fn]
        inl = [d for d in hits if d.kind == "inlined"]
        yes = self._sort([("inlined", None, d) for d in inl])
        if yes:
            return "inlined", "%d DW_TAG_inlined_subroutine with abstract_origin %s" % (len(inl), fn)
        yes = self._sort([("function %s at 0x%x" % (d.name, d.addr), d.addr, d) for d in hits if d.kind == "code"])
        if yes:
            return "defined", yes
        for kind, why in (("inline_mark", "DWARF marks %s as inlined, its code may be folded into a caller"),
                          ("no_address", "DWARF has a definition of %s without an address (merged with another function?)"),
                          ("similar", "DWARF has a C++ function without a linkage name that may be %s")):
            for d in hits:
                if d.kind == kind and self._whose(d.addr, d) in ("yes", "maybe"):
                    self.blockers.append(why % fn)
                    break
        if ds.problems:
            return "unreadable", ds.problems[0]
        return "none", "%d compile units, no inlined instance of %s" % (ds.cus, fn + (" for " + self.file if hits and self.file else ""))

    def map(self):
        if self.lay is None:
            return "no_map", "no linker map supplied"
        fn, lay, lm = self.fn, self.lay, self.lay.lm
        if lay.problems:
            return "unusable", lay.problems[0]

        def named(t):
            m = _TEXTSEC.match(t.name)
            return bool(m) and _name_matches(_canon(m.group("n")), _canon(fn))
        hits = [("input section/symbol for %s kept (%s)" % (fn, t.obj), t.addr, None) for t in lay.inputs if named(t)]
        if fn in lm.symbols and fn not in lm.assigned:
            t = lay.at(lm.symbols[fn])
            if t:
                hits.append(("input section/symbol for %s kept (%s)" % (fn, t.obj), lm.symbols[fn], None))
        yes = self._sort(hits)
        if yes:
            return "kept", yes
        # a discarded clone (.text.fn.part.0) says nothing about fn itself, nor does the section of a
        # same-named function in another file
        pat = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\." + re.escape(fn) + "$")
        disc = [t for t in lm.discarded if pat.match(t.name)]
        source = bool(self.file) and _is_source(self.file)
        if source:
            disc = [t for t in disc if t.obj in self.owners]
        if disc:
            self._check_discard({t.obj for t in disc}, source)
            return "discarded", "section .text.%s listed under Discarded input sections (%s)" % (fn, disc[0].obj)
        if self.file and not source:
            return "no_section", "%s is not a compiled source file, object linkage cannot be checked" % self.file
        if not source:
            return "no_section", "no section for %s (no source file given, object linkage not checked)" % fn
        if not self.owners and not any(_obj_matches(t.obj, self.file) for t in lm.kept + lm.discarded):
            for f in lm.loads:
                if _obj_matches(f, self.file):
                    self.blockers.append("the map loads %s but shows no section of it" % f)
            if self.elsewhere:                  # the file may have been renamed (-ffile-prefix-map, #line, stdin, a hash name)
                self.blockers.append("a function named %s is linked from another file (%s): the object of %s can have "
                                     "another name there" % (fn, self.elsewhere[0][0], self.file))
            return "object_absent", "no object for %s is linked" % self.file
        return "no_section", "object for %s present but no section for %s" % (self.file, fn)

    def _check_discard(self, objs: set[str], source: bool):
        if any(_is_runtime(o) for o in objs):
            self.with_runtime = True
        if not source:
            return
        kept = {t.obj for t in self.lay.inputs}
        other = sorted((self.owners & kept) - objs)
        if other:
            self.blockers.append("%s can also hold code of %s and does not list the function as discarded"
                                 % (other[0], self.file))
        if any(same for _, same in self.elsewhere) and not objs <= self.exact:
            self.blockers.append("a function of this name is linked from another file with the same name")

    with_runtime = False
    names_differ = None                                     # set by _analyze
    asm_labels_hidden = None                                # set by _analyze

    # -- everything that forbids the word "absent"
    def finish_blockers(self):
        ds, fn = self.ds, self.fn
        out = list(self.lay.problems) if self.lay else []
        out += ds.problems + ([self.names_differ] if self.names_differ else [])
        if not _IDENT.match(fn):
            out.append("%s is not a linker symbol name; ask for the mangled name" % fn)
        if self.asm_labels_hidden and not (self.file and re.search(r"\.(?:c|cc|cpp|cxx|c\+\+|C)$", self.file)):
            out.append(self.asm_labels_hidden)
        if ds.split:
            out.append("split DWARF: inlined instances are in .dwo files that are not read")
        if ds.unresolved:
            out.append("%d functions or inlined instances in DWARF have no resolvable name" % ds.unresolved)
        for u in ds.units:
            try:
                u.files
            except Exception:
                out.append("the DWARF file table of %s cannot be read" % (u.name or "a unit"))
                break
        if self.lay:
            bad = list(self.lay.uncovered)
            if self.with_runtime or re.match(r"_(?!Z)|_ZNK?S[tabsiod]|_ZS[tabsiod]", fn):
                bad += self.lay.runtime                     # a function of the C library can be inlined in the C library
            if bad:
                out.append("%d linked object(s) with code but no complete debug info, e.g. %s: %s" % (len(bad), *bad[0]))
        self.blockers = list(dict.fromkeys(out + self.blockers))


def _source_proof(ds: DwarfScan, fn: str, srcfile: str, path: str | None) -> tuple[bool, str | None]:
    """(the source text defines fn, reason why that text is no proof)."""
    if not path or not os.path.isfile(path):
        return False, None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
    except OSError:
        return False, None
    m = re.search(r"(?m)^[A-Za-z_][\w \t\*]*[ \t\*]" + re.escape(fn) + r"[ \t]*\([^;{]*\)[ \t\n]*\{", src)
    if not m:
        return False, None
    if re.search(r"(?m)^[ \t]*#[ \t]*(?:line\b|\d)", src):
        return True, "%s has #line directives" % srcfile
    first, last = src.count("\n", 0, m.start()) + 1, src.count("\n", 0, m.end()) + 1
    lines = src.split("\n")
    units = [u for u in ds.units if u.name and path_rel(u.name, srcfile) == "yes"]
    if len(units) != 1:
        return True, "%d compile units for %s" % (len(units), srcfile)
    for u in ds.units:
        if not ds.mentions(u, srcfile):
            continue
        for die in u.cu.iter_DIEs():
            line = die.attributes.get("DW_AT_decl_line")
            if die.tag != "DW_TAG_subprogram" or line is None or "DW_AT_decl_file" not in die.attributes:
                continue
            f = ds.decl_file(u, die)
            if path_rel(f, srcfile) == "no":
                continue
            names = [n for n in ds._names(die)[0] if not n.startswith("_Z")]
            if first <= line.value <= last:                 # renamed by a macro
                return True, "DWARF has the function at %s:%d under the name %s" % (srcfile, line.value, ", ".join(names))
            near = "\n".join(lines[max(0, line.value - 2):line.value + 2])
            if names and not any(n.split(".")[0] in near for n in names):
                return True, "%s does not match the debug info (no %s near line %d)" % (srcfile, names[0], line.value)
    return True, None


# ---------------------------------------------------------------- verdict

def _present(p: dict) -> bool:
    return p["symtab"] == "defined" or p["map"] == "kept" or p["dwarf"] in ("inlined", "defined")


def _absent_reason(p: dict):
    """The absent reason code, or None when absence is not proven."""
    if _present(p):
        return None
    if p["symtab"] != "absent":
        return None                      # stripped: symbols unavailable
    if p["dwarf"] != "none":
        return None                      # need DWARF proof of no inlined instance
    if p["lto"] or p.get("blockers") or p.get("unconfirmed"):
        return None
    if p["map"] == "object_absent":
        return "object_not_linked"
    if p["map"] == "discarded":
        return "section_gc_discarded"
    if (p["map"] == "no_section" and p.get("cu_for_file") and p.get("die_present") is False
            and p.get("source_defines")):
        return "compiled_out"            # linked CU has no DIE for a function the source defines
    return None


def _inconclusive_reason(p: dict) -> str:
    if p.get("unconfirmed"):
        return "file_unconfirmed"
    if p["lto"]:
        return "lto"
    if p["stripped"]:
        return "stripped"
    if p["dwarf"] == "unreadable":
        return "debug_unreadable"
    if p["dwarf"] == "no_dwarf":
        return "no_debug"
    if p["map"] == "unusable" or p["map"] in ("object_absent", "discarded") and p.get("blockers"):
        return "incomplete_evidence"
    return "possible_inline"


def _evidence(p: dict) -> list[str]:
    ev = ["symtab: " + p["symtab_detail"]]
    if p["has_map"]:
        ev.append("map: " + p["map_detail"].replace("map: ", "", 1))
    ev.append("dwarf: " + p["dwarf_detail"])
    return ev + ["other file: " + x for x in p.get("elsewhere") or []]


def decide(p: dict) -> dict:
    fn = p["function"]
    r = {"function": fn, "file": p["file"], "evidence": _evidence(p)}
    if _present(p):
        r.update(status=PRESENT, reason="")
        return r
    reason = _absent_reason(p)
    if reason:
        r.update(status=ABSENT, reason=reason)
        r["evidence"].append("scope: " + SCOPE_NOTE)
        if not p["file"]:
            r["evidence"].append("scope: by name only; give NAME:FILE.c to notice a function that a macro renames in its file")
        return r
    r.update(status=INCONCLUSIVE, reason=_inconclusive_reason(p))
    r["evidence"] += ["found, but not confirmed for %s: %s" % (p["file"], x) for x in p.get("unconfirmed") or []]
    r["evidence"] += ["blocks absent: " + x for x in p.get("blockers") or []]
    return r


def analyze_all(elf: str, functions: list[tuple[str, str | None]], map_path: str | None = None,
                source_root: str | None = None) -> tuple[list[dict], list[str]]:
    """functions: [(name, source file or None)]. Returns (one result per function, damaged parts of the ELF)."""
    try:
        b = Binary(elf)
    except OSError as e:
        raise PresenceError("cannot read ELF %s: %s" % (elf, e)) from None
    except Exception as e:
        raise DamagedInput("cannot read ELF %s: %s" % (elf, debuginfo.describe(e))) from None
    lm = parse_map(map_path) if map_path else None
    try:
        return _analyze(b, functions, lm, source_root)
    except Exception as e:                                  # last line of defence: a damaged file gets no answer
        raise DamagedInput("cannot analyse ELF %s: %s" % (elf, debuginfo.describe(e))) from e


def _analyze(b, functions, lm, source_root):
    ds = DwarfScan(b, {fn for fn, _ in functions})
    ds.problems = debuginfo.section_damage(b) + ds.problems
    lay = Layout(b, lm) if lm else None
    if lay:
        lay.cover(ds)
    differ = ds.check_symbols(b)
    hidden = None
    if ".symtab" in b.by_name and any(ds.units[i].asm for _, _, i in ds.code) and not any(
            s.bind == "STB_LOCAL" and s.name and s.type not in ("STT_SECTION", "STT_FILE") for s in b.symbols):
        hidden = ("assembly code is linked and the symbol table has no local symbols (link flag -x or strip -x): a "
                  "label in assembly that is not a global function can be missing from it, the debug info of the "
                  "assembler has no entry for it")
    results = []
    for fn, sf in functions:
        q = Query(b, ds, lay, fn, sf)
        q.names_differ = differ
        q.asm_labels_hidden = hidden
        sym, sym_d = q.symtab()
        dw, dw_d = q.dwarf()
        mp, mp_d = q.map()
        q.finish_blockers()
        cu = bool(sf) and any(u.name and path_rel(u.name, sf) == "yes" for u in ds.units)
        defines = False
        if source_root and sf and mp == "no_section" and cu and not ds.hits[fn] and not q.blockers:
            defines, why = _source_proof(ds, fn, sf, sf if os.path.isabs(sf) else os.path.join(source_root, sf))
            if why:
                q.blockers.append(why)
        results.append(decide({
            "function": fn, "file": sf, "symtab": sym, "symtab_detail": sym_d, "dwarf": dw, "dwarf_detail": dw_d,
            "die_present": bool(ds.hits[fn]), "cu_for_file": cu, "map": mp, "map_detail": mp_d,
            "stripped": ".symtab" not in b.by_name, "lto": ds.lto or bool(lm and lm.lto), "has_map": lm is not None,
            "source_defines": defines, "blockers": q.blockers, "unconfirmed": list(dict.fromkeys(q.unconfirmed)),
            "elsewhere": list(dict.fromkeys(t for t, _ in q.elsewhere))}))
    return results, ds.problems


def analyze(elf: str, functions: list[tuple[str, str | None]], map_path: str | None = None,
            source_root: str | None = None) -> list[dict]:
    return analyze_all(elf, functions, map_path, source_root)[0]


def render_text(results: list[dict]) -> str:
    lines = []
    for r in results:
        head = "%s: %s" % (r["function"], r["status"])
        if r["reason"]:
            head += "(%s)" % r["reason"]
        lines.append(head)
        lines.extend("  " + e for e in r["evidence"])
    lines.append("Statements are about this image build only: not 'not vulnerable', not reachability.")
    return "\n".join(lines) + "\n"


def render_md(results: list[dict]) -> str:
    lines = ["| function | state | reason |", "|---|---|---|"]
    for r in results:
        lines.append("| `%s` | %s | %s |" % (r["function"], r["status"], r["reason"] or ""))
    lines.append("")
    for r in results:
        lines.append("- `%s`: %s" % (r["function"], "; ".join(r["evidence"])))
    lines.append("")
    lines.append("_About this image build only: not a vulnerability or reachability statement._")
    return "\n".join(lines) + "\n"
