"""memviz presence: is a named function in this linked image, and if not, why not.

Static evidence only: the ELF symbol table, the GNU ld map (kept and discarded input
sections) and DWARF (subprogram DIEs and inlined subroutines). Ported from the static
checks of fwvex. No CVE data, no fix detection, no reachability.

States
  present       a defined function symbol, a kept input section or an inlined instance exists
  absent        proven missing, with a reason: object_not_linked | section_gc_discarded | compiled_out
  inconclusive  not proven either way, with a reason: lto | stripped | no_debug | possible_inline

Rule: "absent" is only reported when the symbol is missing AND the map proves the object was
not linked or the section was discarded (or, with DWARF and the source text, the function has
no DIE at all in the compile unit that should hold it) AND DWARF shows no inlined instance.
Everything else stays inconclusive. A statically linked object whose function has no symbol
and no section is inconclusive(possible_inline): the compiler may have inlined or folded it.
All statements are about this image build, never about vulnerability or reachability.
"""
from __future__ import annotations

import os
import re

from .elfread import Binary

PRESENT, ABSENT, INCONCLUSIVE = "present", "absent", "inconclusive"
ABSENT_REASONS = ("object_not_linked", "section_gc_discarded", "compiled_out")
INCONCLUSIVE_REASONS = ("lto", "stripped", "no_debug", "possible_inline")
SCOPE_NOTE = "for this image build; a different app or config can link the function"

_CLONE = re.compile(r"^(?P<n>.+?)\.(?:part|isra|constprop|cold|lto_priv|localalias|\d+)(?:\.\d+)*$")
_TEXTSEC = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\.(?P<n>.+?)"
                      r"(?:\.(?:part|isra|constprop|cold)(?:\.\d+)*)?$")


class PresenceError(Exception):
    pass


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


# ---------------------------------------------------------------- linker map

class LinkMap:
    """Kept and discarded input sections of a GNU ld map, plus symbol lines."""

    def __init__(self, text: str):
        self.kept: list[tuple[str, int, str]] = []        # (input section, size, object)
        self.discarded: list[tuple[str, int, str]] = []
        self.symbols: set[str] = set()
        self.lto = False
        self._parse(text)

    def _parse(self, text: str):
        region = "pre"
        pending = None
        sec_re = re.compile(r"^\s?(\.\S+)\s*$")
        full = re.compile(r"^\s?(\.\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(\S.*)$")
        cont = re.compile(r"^\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(\S.*)$")
        sym = re.compile(r"^\s+0x[0-9a-fA-F]+\s+([A-Za-z_]\w*)\s*$")
        for line in text.splitlines():
            if line.startswith("Discarded input sections"):
                region = "disc"
                continue
            if line.startswith("Memory Configuration"):
                region = "mem"
                continue
            if line.startswith("Linker script and memory map"):
                region = "kept"
                continue
            if line.startswith("Cross Reference Table"):
                break
            if region not in ("disc", "kept"):
                continue
            m = full.match(line)
            if m:
                self._add(region, m.group(1), int(m.group(3), 16), m.group(4).strip())
                pending = None
                continue
            m = sec_re.match(line)
            if m:
                pending = m.group(1)
                continue
            m = cont.match(line)
            if m and pending:
                self._add(region, pending, int(m.group(2), 16), m.group(3).strip())
                pending = None
                continue
            pending = None
            m = sym.match(line)
            if m and region == "kept":
                self.symbols.add(m.group(1))

    def _add(self, region, sec, size, obj):
        obj = obj.split()[0] if obj else obj
        if "ltrans" in obj:
            self.lto = True
        (self.discarded if region == "disc" else self.kept).append((sec, size, obj))


def parse_map(path: str) -> LinkMap:
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if "Linker script and memory map" not in text:
        raise PresenceError("%s is not a GNU ld map (no 'Linker script and memory map'); "
                            "presence supports GNU ld maps only" % path)
    return LinkMap(text)


def _obj_matches(obj: str, srcfile: str) -> bool:
    stem = re.sub(r"\.(c|cc|cpp|S|s)$", "", os.path.basename(srcfile))
    b = os.path.basename(obj.rstrip(")"))
    if "(" in obj:
        b = os.path.basename(obj[obj.rfind("(") + 1:].rstrip(")"))
    return b in (stem + ".o", stem + ".c.o", stem + ".c.obj", stem + ".obj")


def map_state(lm: LinkMap | None, fn: str, srcfile: str | None):
    """(state, detail): kept | discarded | object_absent | no_section | no_map."""
    if lm is None:
        return "no_map", "no linker map supplied"

    def hits(lst):
        return [t for t in lst if (m := _TEXTSEC.match(t[0])) and m.group("n") == fn]
    kept = [t for t in hits(lm.kept) if t[1] > 0]
    if kept or fn in lm.symbols:
        return "kept", "map: input section/symbol for %s kept (%s)" % (fn, kept[0][2] if kept else "symbol line")
    if hits(lm.discarded):
        return "discarded", "map: section .text.%s listed under Discarded input sections" % fn
    if srcfile:
        obj_kept = any(_obj_matches(t[2], srcfile) and t[1] > 0 for t in lm.kept)
        obj_disc = any(_obj_matches(t[2], srcfile) for t in lm.discarded)
        if not obj_kept and not obj_disc:
            return "object_absent", "map: no object for %s is linked" % srcfile
        return "no_section", "map: object for %s present but no section for %s" % (srcfile, fn)
    return "no_section", "map: no section for %s (no source file given, object linkage not checked)" % fn


# ---------------------------------------------------------------- ELF symbols and DWARF

def symtab_state(b: Binary, fn: str):
    """('defined'|'absent'|'no_symtab', detail)."""
    if ".symtab" not in b.by_name:
        return "no_symtab", "no .symtab section (stripped)"
    for s in b.symbols:
        if (s.type in ("STT_FUNC", "STT_NOTYPE") and s.shndx != "SHN_UNDEF" and s.size > 0
                and _name_matches(s.name, fn)):
            return "defined", "%s defined, size %d, bind %s" % (s.name, s.size, s.bind.replace("STB_", ""))
    return "absent", "no defined symbol %s with size>0 in .symtab" % fn


def dwarf_scan(b: Binary, fns: set[str], srcfiles: dict[str, str | None]):
    """One DWARF pass for all functions. Returns {fn: dict(state, detail, die_present, cu_for_file)}.
    state: inlined | none | no_dwarf."""
    out = {}
    if not b.has_dwarf:
        for fn in fns:
            out[fn] = {"state": "no_dwarf", "detail": "no .debug_info (built without -g or stripped)",
                       "die_present": None, "cu_for_file": None}
        return out
    di = b.elf.get_dwarf_info()
    names: dict[int, str] = {}
    die_names: set[str] = set()
    inl_count = {fn: 0 for fn in fns}
    cu_names: list[str] = []
    cus = 0
    for cu in di.iter_CUs():
        cus += 1
        top = cu.get_top_DIE()
        nm = top.attributes.get("DW_AT_name")
        if nm:
            cu_names.append(nm.value.decode("utf-8", "replace") if isinstance(nm.value, bytes) else str(nm.value))
        inl = []
        for die in cu.iter_DIEs():
            if die.tag == "DW_TAG_subprogram":
                a = die.attributes.get("DW_AT_name")
                if a:
                    n = a.value.decode("utf-8", "replace") if isinstance(a.value, bytes) else str(a.value)
                    names[die.offset] = n
                    die_names.add(n)
            elif die.tag == "DW_TAG_inlined_subroutine" and "DW_AT_abstract_origin" in die.attributes:
                inl.append(die)
        for die in inl:
            try:
                o = die.get_DIE_from_attribute("DW_AT_abstract_origin")
            except Exception:
                continue
            a = o.attributes.get("DW_AT_name")
            if a:
                n = a.value.decode("utf-8", "replace") if isinstance(a.value, bytes) else str(a.value)
                die_names.add(n)
                if n in inl_count:
                    inl_count[n] += 1
    for fn in fns:
        sf = srcfiles.get(fn)
        cu_for_file = None
        if sf:
            sfn = sf.replace("\\", "/")
            cu_for_file = any(c.replace("\\", "/").endswith("/" + sfn) or c.replace("\\", "/") == sfn
                              for c in cu_names)
        if cus == 0:
            out[fn] = {"state": "no_dwarf", "detail": "no compile units in DWARF",
                       "die_present": None, "cu_for_file": None}
        elif inl_count[fn]:
            out[fn] = {"state": "inlined", "die_present": True, "cu_for_file": cu_for_file,
                       "detail": "%d DW_TAG_inlined_subroutine with abstract_origin %s" % (inl_count[fn], fn)}
        else:
            out[fn] = {"state": "none", "die_present": fn in die_names, "cu_for_file": cu_for_file,
                       "detail": "%d compile units, no inlined instance of %s" % (cus, fn)}
    return out


def _source_defines(path: str | None, fn: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return False
    return re.search(r"(?m)^[A-Za-z_][\w \t\*]*[ \t\*]" + re.escape(fn) + r"[ \t]*\([^;{]*\)[ \t\n]*\{", text) is not None


# ---------------------------------------------------------------- verdict

def _present(p: dict) -> bool:
    return p["symtab"] == "defined" or p["map"] == "kept" or p["dwarf"] == "inlined"


def _absent_reason(p: dict):
    """The absent reason code, or None when absence is not proven."""
    if _present(p):
        return None
    if p["symtab"] != "absent":
        return None                      # stripped: symbols unavailable
    if p["dwarf"] != "none":
        return None                      # need DWARF proof of no inlined instance
    if p["lto"]:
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
    if p["lto"]:
        return "lto"
    if p["stripped"]:
        return "stripped"
    if p["dwarf"] == "no_dwarf":
        return "no_debug"
    return "possible_inline"


def _evidence(p: dict) -> list[str]:
    ev = ["symtab: " + p["symtab_detail"]]
    if p["has_map"]:
        ev.append("map: " + p["map_detail"].replace("map: ", "", 1))
    ev.append("dwarf: " + p["dwarf_detail"])
    return ev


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
        return r
    r.update(status=INCONCLUSIVE, reason=_inconclusive_reason(p))
    return r


def analyze(elf: str, functions: list[tuple[str, str | None]], map_path: str | None = None,
            source_root: str | None = None) -> list[dict]:
    """functions: [(name, source file or None)]. Returns one result dict per function."""
    try:
        b = Binary(elf)
    except Exception as e:
        raise PresenceError("cannot read ELF %s: %s" % (elf, e))
    lm = parse_map(map_path) if map_path else None
    srcfiles = {fn: sf for fn, sf in functions}
    ds = dwarf_scan(b, {fn for fn, _ in functions}, srcfiles)
    stripped = ".symtab" not in b.by_name
    results = []
    for fn, sf in functions:
        sym, sym_d = symtab_state(b, fn)
        mp, mp_d = map_state(lm, fn, sf)
        d = ds[fn]
        spath = None
        if sf:
            spath = os.path.join(source_root, sf) if source_root and not os.path.isabs(sf) else sf
        p = {"function": fn, "file": sf, "symtab": sym, "symtab_detail": sym_d,
             "dwarf": d["state"], "dwarf_detail": d["detail"], "die_present": d["die_present"],
             "cu_for_file": d["cu_for_file"], "map": mp, "map_detail": mp_d, "stripped": stripped,
             "lto": bool(lm and lm.lto), "has_map": lm is not None,
             "source_defines": _source_defines(spath, fn)}
        results.append(decide(p))
    return results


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
