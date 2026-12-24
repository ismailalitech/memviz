"""memviz presence: is a named function in this linked image, and if not, why not.

Static evidence only: the ELF symbol table, the GNU ld map (kept and discarded input
sections) and DWARF (subprogram DIEs and inlined subroutines). Ported from the static
checks of fwvex. No CVE data, no fix detection, no reachability.

States
  present       a defined function symbol, a kept input section or an inlined instance exists
  absent        proven missing, with a reason: object_not_linked | section_gc_discarded | compiled_out
  inconclusive  not proven either way, with a reason: lto | stripped | no_debug | possible_inline |
                incomplete_evidence

Rule: "absent" is only reported when the symbol is missing AND the map proves the object was
not linked or the section was discarded (or, with DWARF and the source text, the function has
no DIE at all in the compile unit that should hold it) AND DWARF shows no inlined instance.
Everything else stays inconclusive. A statically linked object whose function has no symbol
and no section is inconclusive(possible_inline): the compiler may have inlined or folded it.
Facts that contradict or weaken the proof (linked code without debug info, split DWARF, a map
that does not belong to the ELF, a size-0 or mangled symbol of that name, ...) are collected as
blockers and turn a would-be "absent" into inconclusive(incomplete_evidence).
All statements are about this image build, never about vulnerability or reachability.
"""
from __future__ import annotations

import bisect
import os
import re

from .elfread import Binary

PRESENT, ABSENT, INCONCLUSIVE = "present", "absent", "inconclusive"
ABSENT_REASONS = ("object_not_linked", "section_gc_discarded", "compiled_out")
INCONCLUSIVE_REASONS = ("lto", "stripped", "no_debug", "possible_inline", "incomplete_evidence")
SCOPE_NOTE = "for this image build; a different app or config can link the function"

_CLONE = re.compile(r"^(?P<n>.+?)\.(?:part|isra|constprop|cold|lto_priv|localalias|\d+)(?:\.\d+)*$")
_TEXTSEC = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\.(?P<n>.+?)"
                      r"(?:\.(?:part|isra|constprop|cold)(?:\.\d+)*)?$")


_SRC_EXT = r"\.(?:c|cc|cpp|cxx|c\+\+|C|s|S|sx|asm)"
_ASM_OBJ = re.compile(r"\.(?:s|S|sx|asm)\.(?:o|obj)\)?$")
_LTO_OBJ = re.compile(r"ltrans|\.lto[._]|lto-llvm|lto\.tmp|\.ld-temp\.o")
_NON_ALLOC = re.compile(r"\.(?:debug|zdebug|comment|note\.|stab|gnu\.|ARM\.attributes|riscv\.attributes)")
# C runtime archives of the toolchain: normally without debug info, and they hold no application code
_RUNTIME = re.compile(r"(?:^|/)(?:lib(?:gcc|gcc_eh|c|c_nano|g|g_nano|m|nosys|rdimon|rdimon_nano|stdc\+\+|"
                      r"stdc\+\+_nano|supc\+\+|supc\+\+_nano|picolibc)\.a\(|crt\w*\.o$)")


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
        self.code: list[tuple[int, int, str]] = []        # kept input sections: (address, size, object)
        self.symbols: dict[str, int] = {}                 # name -> address
        self.lto = False
        self._parse(text)

    def _parse(self, text: str):
        region = "pre"
        pending = None
        sec_re = re.compile(r"^( [^\s*]\S*|\.\S+)\s*$")
        full = re.compile(r"^( [^\s*]\S*|\.\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(\S.*)$")
        cont = re.compile(r"^\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(\S.*)$")
        sym = re.compile(r"^\s+(0x[0-9a-fA-F]+)\s+([A-Za-z_]\w*)\s*$")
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
                self._add(region, m.group(1).strip(), int(m.group(2), 16), int(m.group(3), 16), m.group(4).strip())
                pending = None
                continue
            m = sec_re.match(line)
            if m:
                pending = m.group(1).strip()
                continue
            m = cont.match(line)
            if m and pending:
                self._add(region, pending, int(m.group(1), 16), int(m.group(2), 16), m.group(3).strip())
                pending = None
                continue
            pending = None
            m = sym.match(line)
            if m and region == "kept":
                self.symbols[m.group(2)] = int(m.group(1), 16)

    def _add(self, region, sec, addr, size, obj):
        if obj.startswith("load address "):               # an output section, not an input section
            return
        if _LTO_OBJ.search(obj):
            self.lto = True
        if region == "kept" and size and not _NON_ALLOC.match(sec):
            self.code.append((addr, size, obj))
        (self.discarded if region == "disc" else self.kept).append((sec, size, obj))


def parse_map(path: str) -> LinkMap:
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if "Linker script and memory map" not in text:
        raise PresenceError("%s is not a GNU ld map (no 'Linker script and memory map'); "
                            "presence supports GNU ld maps only" % path)
    return LinkMap(text)


def _stem(srcfile: str) -> str:
    return re.sub(_SRC_EXT + "$", "", os.path.basename(srcfile.replace("\\", "/")))


def _obj_matches(obj: str, srcfile: str) -> bool:
    """Could this object be the build of srcfile? Generous on purpose (lib_a-foo.o, foo.cpp.obj,
    foo.lo, foo.pic.o): a false match only costs an "absent", a missed one would invent it."""
    if obj.endswith(")") and "(" in obj:
        obj = obj[obj.rfind("(") + 1:-1]
    b = os.path.basename(obj.replace("\\", "/"))
    return re.search(r"(?:^|[^A-Za-z0-9])" + re.escape(_stem(srcfile)) + r"(?:[^A-Za-z0-9]|$)", b, re.I) is not None


def _is_source(srcfile: str) -> bool:
    return re.search(_SRC_EXT + "$", srcfile) is not None


def discarded_sections(lm: LinkMap, fn: str, srcfile: str | None):
    pat = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\." + re.escape(fn) + "$")
    return [t for t in lm.discarded if pat.match(t[0])
            and (not srcfile or not _is_source(srcfile) or _obj_matches(t[2], srcfile))]


def map_state(lm: LinkMap | None, fn: str, srcfile: str | None):
    """(state, detail): kept | discarded | object_absent | no_section | no_map."""
    if lm is None:
        return "no_map", "no linker map supplied"

    def hits(lst):
        return [t for t in lst if (m := _TEXTSEC.match(t[0])) and m.group("n") == fn]
    kept = [t for t in hits(lm.kept) if t[1] > 0]
    if kept or fn in lm.symbols:
        return "kept", "map: input section/symbol for %s kept (%s)" % (fn, kept[0][2] if kept else "symbol line")
    # a discarded clone (.text.fn.part.0) says nothing about fn itself, nor does the section of a
    # same-named function in another file
    disc = discarded_sections(lm, fn, srcfile)
    if disc:
        return "discarded", "map: section .text.%s listed under Discarded input sections (%s)" % (fn, disc[0][2])
    if srcfile and not _is_source(srcfile):
        return "no_section", "map: %s is not a compiled source file, object linkage cannot be checked" % srcfile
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


def _text(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def _die_name(die, depth=0) -> str | None:
    """DW_AT_name, followed through abstract_origin and specification (C++ members, clones)."""
    a = die.attributes.get("DW_AT_name")
    if a:
        return _text(a.value)
    for ref in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if ref in die.attributes and depth < 8:
            return _die_name(die.get_DIE_from_attribute(ref), depth + 1)
    return None


class DwarfScan:
    """One DWARF pass for all functions."""

    def __init__(self, b: Binary, fns: set[str]):
        self.cus = 0
        self.cu_names: list[str] = []
        self.any_die: set[str] = set()       # named by any subprogram DIE, declarations included
        self.defined: set[str] = set()       # named by a subprogram DIE that is not a declaration
        self.inline: set[str] = set()        # the compiler says it inlined it (DW_AT_inline 1 or 3)
        self.inlined = {fn: 0 for fn in fns}
        self.code: list[int] = []            # start addresses of code that has debug info
        self.lto = False
        self.split = False
        self.unresolved = 0
        if b.has_dwarf:
            for cu in b.elf.get_dwarf_info().iter_CUs():
                self._cu(cu)
        self.code.sort()

    def _low_pc(self, die):
        a = die.attributes.get("DW_AT_low_pc")
        if a and isinstance(a.value, int):
            self.code.append(a.value & ~1)

    def _cu(self, cu):
        self.cus += 1
        top = cu.get_top_DIE()
        at = top.attributes
        if "DW_AT_name" in at:
            self.cu_names.append(_text(at["DW_AT_name"].value).replace("\\", "/"))
        if "DW_AT_GNU_dwo_name" in at or "DW_AT_dwo_name" in at or top.tag == "DW_TAG_skeleton_unit":
            self.split = True
        if "DW_AT_producer" in at:
            pr = _text(at["DW_AT_producer"].value)
            if pr.startswith("GNU GIMPLE") or re.search(r"(?:^|\s)-flto(?:[=\s]|$)", pr):
                self.lto = True
            if pr.startswith("GNU AS"):
                self._low_pc(top)
        for die in cu.iter_DIEs():
            if die.tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
                continue
            try:
                n = _die_name(die)
            except Exception:
                n = None
            if die.tag == "DW_TAG_inlined_subroutine":
                if n is None:
                    self.unresolved += 1
                elif n in self.inlined:
                    self.inlined[n] += 1
                continue
            self._low_pc(die)
            if n is None:
                continue
            self.any_die.add(n)
            if "DW_AT_declaration" not in die.attributes:
                self.defined.add(n)
            i = die.attributes.get("DW_AT_inline")
            if i and i.value in (1, 3):
                self.inline.add(n)

    def covers(self, addr: int, size: int) -> bool:
        i = bisect.bisect_left(self.code, addr)
        return i < len(self.code) and self.code[i] < addr + size

    def state(self, b: Binary, fn: str):
        """(inlined | none | no_dwarf, detail)"""
        if not b.has_dwarf:
            return "no_dwarf", "no .debug_info (built without -g or stripped)"
        if self.cus == 0:
            return "no_dwarf", "no compile units in DWARF"
        if self.inlined[fn]:
            return "inlined", "%d DW_TAG_inlined_subroutine with abstract_origin %s" % (self.inlined[fn], fn)
        return "none", "%d compile units, no inlined instance of %s" % (self.cus, fn)

    def has_cu(self, srcfile: str) -> bool:
        sf = srcfile.replace("\\", "/")
        return any(c == sf or c.endswith("/" + sf) for c in self.cu_names)


def uncovered_objects(b: Binary, lm: LinkMap, ds: DwarfScan) -> list[str]:
    """Linked objects with code but without any debug info: an inlined copy could hide there."""
    execs = [(s.addr, s.addr + s.size) for s in b.sections if s.alloc and s.size and s.flags & 0x4]
    seen: dict[str, bool] = {}
    for addr, size, obj in lm.code:
        if any(lo <= addr < hi for lo, hi in execs):
            seen[obj] = seen.get(obj, False) or ds.covers(addr, size)
    return sorted(o for o, ok in seen.items() if not ok and not _RUNTIME.search(o) and not _ASM_OBJ.search(o))


def map_mismatch(b: Binary, lm: LinkMap) -> str | None:
    """A map of another build proves nothing about this ELF."""
    addrs: dict[str, set[int]] = {}
    for s in b.symbols:
        if s.type == "STT_FUNC" and isinstance(s.shndx, int):
            addrs.setdefault(s.name, set()).add(s.value & ~1)
    common = [n for n in lm.symbols if n in addrs]
    if not common:
        return "no function symbol of the map is in the ELF: map and ELF cannot be matched"
    bad = [n for n in common if lm.symbols[n] & ~1 not in addrs[n]]
    if bad:
        return "map does not belong to this ELF (%s is at another address)" % bad[0]
    return None


def blockers(b: Binary, fn: str, srcfile: str | None, mp: str, ds: DwarfScan, uncovered: list[str],
             mismatch: str | None, lm: LinkMap | None) -> list[str]:
    """Facts that forbid the word "absent" even when symbol, map and DWARF state agree on it."""
    out = [mismatch] if mismatch else []
    if ds.split:
        out.append("split DWARF: inlined instances are in .dwo files that are not read")
    if ds.unresolved:
        out.append("%d inlined instances in DWARF have no resolvable name" % ds.unresolved)
    if fn in ds.inline:
        out.append("DWARF marks %s as inlined, its code may be folded into a caller" % fn)
    mangled = re.compile(r"^_Z.*(?<!\d)%d%s" % (len(fn), re.escape(fn)))
    for s in b.symbols:
        if s.shndx == "SHN_UNDEF" or s.type in ("STT_FILE", "STT_SECTION"):
            continue
        if _name_matches(s.name, fn):
            out.append("symbol %s is defined (size %d, %s)" % (s.name, s.size, s.type))
            break
        if mangled.match(s.name):
            out.append("C++ symbol %s may be this function; ask for the mangled name" % s.name)
            break
    if mp == "object_absent":
        base = _stem(srcfile).lower()
        if any(_stem(c).lower() == base for c in ds.cu_names):
            out.append("DWARF has a compile unit for %s although the map shows no object" % srcfile)
        if fn in ds.defined:
            out.append("DWARF has a definition of %s in a linked compile unit" % fn)
    if mp == "discarded" and srcfile and _is_source(srcfile):
        # without LTO a function is inlined only inside its own object
        objs = {t[2] for t in discarded_sections(lm, fn, srcfile)}
        uncovered = [o for o in uncovered if o in objs]
    if uncovered:
        out.append("%d linked object(s) with code but no debug info, e.g. %s" % (len(uncovered), uncovered[0]))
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
    if p["lto"] or p.get("blockers"):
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
    if p["map"] in ("object_absent", "discarded") and p.get("blockers"):
        return "incomplete_evidence"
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
    r["evidence"] += ["blocks absent: " + x for x in p.get("blockers") or []]
    return r


def analyze(elf: str, functions: list[tuple[str, str | None]], map_path: str | None = None,
            source_root: str | None = None) -> list[dict]:
    """functions: [(name, source file or None)]. Returns one result dict per function."""
    try:
        b = Binary(elf)
    except Exception as e:
        raise PresenceError("cannot read ELF %s: %s" % (elf, e))
    lm = parse_map(map_path) if map_path else None
    ds = DwarfScan(b, {fn for fn, _ in functions})
    uncovered = uncovered_objects(b, lm, ds) if lm and ds.cus else []
    stripped = ".symtab" not in b.by_name
    mismatch = map_mismatch(b, lm) if lm and not stripped else None
    results = []
    for fn, sf in functions:
        sym, sym_d = symtab_state(b, fn)
        mp, mp_d = map_state(lm, fn, sf)
        dw, dw_d = ds.state(b, fn)
        spath = None
        if sf:
            spath = os.path.join(source_root, sf) if source_root and not os.path.isabs(sf) else sf
        p = {"function": fn, "file": sf, "symtab": sym, "symtab_detail": sym_d,
             "dwarf": dw, "dwarf_detail": dw_d, "die_present": fn in ds.any_die,
             "cu_for_file": bool(sf) and ds.has_cu(sf), "map": mp, "map_detail": mp_d, "stripped": stripped,
             "lto": ds.lto or bool(lm and lm.lto), "has_map": lm is not None,
             "source_defines": _source_defines(spath, fn),
             "blockers": blockers(b, fn, sf, mp, ds, uncovered, mismatch, lm)}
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
