"""memviz tz: static TrustZone-M boundary lint for a linked secure Armv8-M ELF.  EXPERIMENTAL.

Checks the secure gateway veneers and the secure / non-secure region map against rules in Arm's public
documents (see RULES). Nothing is read from a device. Missing input is `not_checked`, never `ok`, and no
result means "secure"."""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

from . import debuginfo, mapfile
from .elfread import Binary, _attr, _name, _type_die, type_name, type_size

SCOPE_NOTE = ("Static lint of this image only: no device was read, registers written at run time are not seen, "
              "and no result means the boundary is secure.")
ACLE = "https://arm-software.github.io/acle/cmse/cmse.html"
GUIDE = "https://documentation-service.arm.com/static/5f917b7ff86e16515cdc3ded"
TZM = "https://documentation-service.arm.com/static/5f873034f86e16515cdb6d3e"
RULES = {   # id: (title, rule source)
    "TZ-V1": ("veneer form", "Arm ACLE CMSE, Secure gateway veneers / Entry functions, " + ACLE),
    "TZ-V2": ("stray SG in NSC memory", "Arm ACLE CMSE, Inadvertent secure gateway, " + ACLE),
    "TZ-V3": ("gateway placement", "Arm ACLE CMSE, Secure gateway veneers, " + ACLE),
    "TZ-V4": ("veneer vector alignment and padding", "Arm 100720 section 1.3, " + GUIDE),
    "TZ-P1": ("pointer parameters of entry functions", "Arm 100720 sections 2.1 and 2.2.3, " + GUIDE),
    "TZ-R1": ("region overlap", "Arm 100690 sections 5.4 to 5.6 and overlap note, " + TZM),
    "TZ-R2": ("secure content in non-secure memory", "Arm ACLE CMSE, Non-secure memory access, " + ACLE),
    "TZ-R3": ("NSC region size", "Arm ACLE CMSE, Inadvertent secure gateway, " + ACLE),
    "TZ-R4": ("non-secure image", "Arm 100690 section 5, " + TZM),
    "TZ-R5": ("secure alias", "tool convention (device specific, --secure-alias-bit)"),
    "TZ-R6": ("MPC block alignment", "tool convention (device specific, --mpc-block)"),
}
STATES = ("ok", "review", "not_checked", "fail")            # rising priority; not_requested is outside the order
VERDICT = {"ok": "no_findings", "review": "review", "not_checked": "incomplete", "fail": "fail"}
V8M_ARCH = {16: "v8-M.baseline", 17: "v8-M.mainline", 21: "v8.1-M.mainline"}
SG = b"\x7f\xe9\x7f\xe9"
PREFIX = "__acle_se_"
MAX_LINES = 12
UNREAD = "; region data may be missing"
_POINTERS = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type",
             "DW_TAG_ptr_to_member_type")


class TzError(Exception):
    """Usage or input error."""


@dataclass
class Region:
    attr: str           # s | ns | nsc
    start: int
    end: int            # inclusive
    label: str
    source: str         # "--region" or "SAU table NAME"

    def __str__(self):
        return f"{self.attr} 0x{self.start:08x}..0x{self.end:08x} ({self.label})"


@dataclass
class Gateway:
    name: str
    addr: int | None            # address of the SG, None when the standard symbol is missing
    body: int | None            # __acle_se_ address, None for a hand-written gateway
    size: int = 8               # bytes that belong to the gateway in NSC memory


@dataclass
class Check:
    id: str
    state: str = "ok"
    evidence: list[str] = field(default_factory=list)

    def add(self, state: str, line: str):
        if STATES.index(state) > STATES.index(self.state):
            self.state = state
        self.evidence.append(f"{state}: {line}" if state != "ok" else line)


# ---------------------------------------------------------------- image access
class Image:
    def __init__(self, path: str):
        try:
            self.b = b = Binary(path)
        except Exception as e:                      # pyelftools raises several types on damaged files
            raise TzError(f"{path}: not a readable ELF ({e})") from None
        if b.is_rel:
            raise TzError(f"{path}: relocatable object, need the linked image")
        if b.elf["e_machine"] != "EM_ARM" or not b.elf.little_endian:
            raise TzError(f"{path}: not a little-endian Arm ELF")
        self.segments = [s.header for s in b.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.sections = [s for s in b.sections if s.alloc and s.size]
        if not self.sections:
            raise TzError(f"{path}: no allocated sections (section headers stripped?)")
        self.funcs = sorted({(s.value & ~1): s for s in b.symbols if s.type == "STT_FUNC" and s.name
                             and isinstance(s.shndx, int)}.items())
        self.starts = [a for a, _ in self.funcs]
        self.marks: dict[int, list[tuple[int, str]]] = {}       # mapping symbols $t $d per section
        for s in b.symbols:
            if s.type == "STT_NOTYPE" and s.name[:2] in ("$t", "$d") and isinstance(s.shndx, int):
                self.marks.setdefault(s.shndx, []).append((s.value, s.name[:2]))
        for v in self.marks.values():
            v.sort()

    def lma(self, sec) -> int | None:
        """Load address of a section with file content."""
        if sec.nobits:
            return None
        for p in self.segments:
            if p["p_offset"] <= sec.offset and sec.offset + sec.size <= p["p_offset"] + p["p_filesz"] \
                    and p["p_vaddr"] <= sec.addr < p["p_vaddr"] + p["p_memsz"]:
                return p["p_paddr"] + sec.addr - p["p_vaddr"]
        return None

    def spans(self):
        """(kind, name, start, end inclusive) of everything the image occupies, at run and at load address."""
        for s in self.sections:
            yield "section", s.name, s.addr, s.addr + s.size - 1
            lma = self.lma(s)
            if lma is not None and lma != s.addr:
                yield "load image of", s.name, lma, lma + s.size - 1

    def read(self, addr: int, n: int) -> bytes:
        for s in self.sections:
            if not s.nobits and s.addr <= addr and addr + n <= s.addr + s.size:
                return self.b._bytes[s.offset + addr - s.addr:s.offset + addr - s.addr + n]
        return b""

    def func_end(self, addr: int) -> int:
        i = bisect.bisect_right(self.starts, addr)
        sec = self.b.section_for_addr(addr)
        end = sec.addr + sec.size if sec else addr
        size = next((s.size for a, s in self.funcs[max(0, i - 1):i] if a == addr), 0)
        if size:
            return min(end, addr + size)
        return min(end, self.starts[i]) if i < len(self.starts) else end


def _cpu_arch(b: Binary) -> int | None:
    sec = b.elf.get_section_by_name(".ARM.attributes")
    try:
        for sub in sec.iter_subsections() if sec else ():
            for ss in sub.iter_subsubsections():
                for a in ss.iter_attributes():
                    if a.tag == "TAG_CPU_ARCH":
                        return int(a.value)
    except Exception:
        return None
    return None


def branch_target(code: bytes, addr: int, link: bool = False) -> int | None:
    """Target of a B.W (encoding T4), or BL with link=True, at addr."""
    if len(code) < 4:
        return None
    h1, h2 = int.from_bytes(code[:2], "little"), int.from_bytes(code[2:4], "little")
    if h1 & 0xF800 != 0xF000 or h2 & 0xD000 != (0xD000 if link else 0x9000):
        return None
    s = h1 >> 10 & 1
    i1, i2 = 1 - ((h2 >> 13 & 1) ^ s), 1 - ((h2 >> 11 & 1) ^ s)
    off = s << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3FF) << 12 | (h2 & 0x7FF) << 1
    if s:
        off -= 1 << 25
    return (addr + 4 + off) & 0xFFFFFFFF


# ---------------------------------------------------------------- gateways
def find_gateways(im: Image) -> list[Gateway]:
    out, seen = [], set()
    defined = [s for s in im.b.symbols if isinstance(s.shndx, int) and s.type in ("STT_FUNC", "STT_NOTYPE")]
    by_name: dict[str, list] = {}
    for s in defined:
        by_name.setdefault(s.name, []).append(s)
    for s in defined:
        if not s.name.startswith(PREFIX) or s.name in seen:
            continue
        seen.add(s.name)
        name, body = s.name[len(PREFIX):], s.value & ~1
        std = sorted(by_name.get(name, []), key=lambda x: x.bind == "STB_LOCAL")
        addr = std[0].value & ~1 if std else None
        # inline gateway (cmse_nonsecure_callable): the whole function lives in NSC memory
        size = max(8, im.func_end(addr) - addr) if addr is not None and body == addr + 4 else 8
        out.append(Gateway(name, addr, body, size))
    known = {g.addr for g in out} | {g.body for g in out}
    for a, s in im.funcs:                       # hand-written gateways: a function that starts with SG
        if a not in known and im.read(a, 4) == SG:
            out.append(Gateway(s.name, a, None, max(4, im.func_end(a) - a)))
    return sorted(out, key=lambda g: (g.addr is None, g.addr or 0))


def check_form(im: Image, gws: list[Gateway]) -> Check:
    c = Check("TZ-V1")
    if not gws:
        c.add("not_checked", "no entry function symbols" if im.b.symbols else "no symbol table (stripped image)")
        return c
    for g in gws:
        if g.addr is None:
            c.add("fail", f"{PREFIX}{g.name} at 0x{g.body:08x} has no standard symbol {g.name}, so no gateway")
            continue
        at = f"{g.name} at 0x{g.addr:08x}"
        if g.body is None:
            c.add("review", f"{at} starts with SG but has no {PREFIX}{g.name}: hand-written gateway?")
            continue
        if g.addr == g.body:
            c.add("fail", f"{at} is the function itself: no secure gateway veneer was created")
            continue
        code = im.read(g.addr, 8)
        if code[:4] != SG:
            c.add("fail", f"{at} does not start with SG (bytes {code[:4].hex(' ') or 'not in the image'})")
        elif g.body == g.addr + 4:
            c.add("ok", f"{at}: inline SG")
        else:
            t = branch_target(code[4:], g.addr + 4)
            if t is None:
                c.add("fail", f"{at}: SG is not followed by B.W (bytes {code[4:].hex(' ')})")
            elif t != g.body:
                c.add("fail", f"{at}: B.W goes to 0x{t:08x}, but {PREFIX}{g.name} is at 0x{g.body:08x}")
            else:
                c.add("ok", f"{at}: SG, B.W 0x{t:08x} ({PREFIX}{g.name})")
    return c


def _nsc_windows(im: Image, gws, regions):
    """Address windows of NSC memory: the given regions, else the sections that hold gateways."""
    nsc = [(r.start, r.end + 1, str(r)) for r in regions if r.attr == "nsc"]
    if nsc:
        return nsc, True
    secs = {}
    for g in gws:
        s = im.b.section_for_addr(g.addr) if g.addr is not None else None
        if s is not None:
            secs[s.index] = (s.addr, s.addr + s.size, f"section {s.name}")
    return list(secs.values()), False


def check_stray(im: Image, gws, regions) -> Check:
    c = Check("TZ-V2")
    wins, known = _nsc_windows(im, gws, regions)
    if not gws:
        c.add("not_checked", "no gateway symbols, so a wanted SG cannot be told from a stray one")
        return c
    wanted = {g.addr for g in gws}
    for g in gws:
        if g.body is None and any(lo <= g.addr < hi for lo, hi, _ in wins):
            c.add("review", f"function {g.name} at 0x{g.addr:08x} starts with SG in NSC memory but has no "
                            f"{PREFIX}{g.name}: a gateway that no entry function declares")
    for lo, hi, label in wins:
        n = 0
        # contiguous file-backed bytes, so that a pattern across two adjoining sections is seen too
        runs: list[list] = []
        for s in sorted(im.sections, key=lambda s: s.addr):
            a, z = max(lo, s.addr), min(hi, s.addr + s.size)
            if s.nobits or a >= z:
                continue
            data = im.b._bytes[s.offset + a - s.addr:s.offset + z - s.addr]
            if runs and runs[-1][0] + len(runs[-1][1]) == a:
                runs[-1][1] += data
            else:
                runs.append([a, data])
        for a, data in runs:
            n += len(data)
            for i in range(a & 1, len(data) - 3, 2):
                if data[i:i + 4] == SG and a + i not in wanted:
                    c.add("fail", f"SG pattern at 0x{a + i:08x} is not a gateway symbol ({label})")
        c.add("ok", f"scanned {n} image bytes in {label}")
    if not known:
        c.add("not_checked", "NSC region unknown (give --region nsc=...): only the gateway sections were scanned")
    return c


def check_placement(im: Image, gws, regions) -> Check:
    c = Check("TZ-V3")
    placed = [g for g in gws if g.addr is not None]
    wins, known = _nsc_windows(im, gws, regions)
    if not placed:
        c.add("not_checked", "no gateways found")
        return c
    for src in dict.fromkeys(r.source for r in regions if r.attr == "nsc"):
        nsc = [r for r in regions if r.attr == "nsc" and r.source == src]
        inside = 0
        for g in placed:
            if any(r.start <= g.addr and g.addr + g.size - 1 <= r.end for r in nsc):
                inside += 1
            else:
                c.add("fail", f"{g.name} at 0x{g.addr:08x} is outside the NSC regions of {src}")
        c.add("ok", f"{inside} of {len(placed)} gateways are inside the NSC regions of {src}")
    owned = [(g.addr, g.addr + g.size) for g in placed]
    for lo, hi, label in wins:
        for s in im.sections:
            a, z = max(lo, s.addr), min(hi, s.addr + s.size)
            if a >= z:
                continue
            if s.nobits:
                c.add("fail", f"{s.name} 0x{a:08x}..0x{z - 1:08x} (zero-initialised data) is in {label}")
                continue
            data = im.read(a, z - a)
            extra = [a + i for i, v in enumerate(data) if v and not any(x <= a + i < y for x, y in owned)]
            if extra:
                sym = next((x.name for q, x in reversed(im.funcs) if q <= extra[0]), "") if im.funcs else ""
                c.add("fail", f"{len(extra)} non-zero bytes that are not gateways in {label}: {s.name} from "
                              f"0x{extra[0]:08x}" + (f", near {sym}" if sym else ""))
    if not known:
        c.add("not_checked", "NSC region unknown: give --region nsc=START+SIZE or nsc=@NAME with --map")
    return c


def _vectors(gws):
    """Runs of gateways that follow each other: (start, end exclusive)."""
    runs: list[list[int]] = []
    for g in sorted((g for g in gws if g.addr is not None), key=lambda g: g.addr):
        if runs and g.addr <= (runs[-1][1] + 31 & ~31):
            runs[-1][1] = max(runs[-1][1], g.addr + g.size)
        else:
            runs.append([g.addr, g.addr + g.size])
    return runs


def check_vector(im: Image, gws) -> Check:
    c = Check("TZ-V4")
    runs = _vectors(gws)
    if not runs:
        c.add("not_checked", "no gateways found")
    for lo, hi in runs:
        end = hi + 31 & ~31
        if lo % 32:
            c.add("fail", f"veneer vector starts at 0x{lo:08x}, not on a 32-byte boundary")
        pad = im.read(hi, end - hi)
        if hi != end and len(pad) != end - hi:
            c.add("review", f"padding 0x{hi:08x}..0x{end - 1:08x} is not (fully) in the image, content unknown")
        elif any(pad):
            c.add("fail", f"padding 0x{hi:08x}..0x{end - 1:08x} is not zero")
        c.add("ok", f"vector 0x{lo:08x}..0x{hi - 1:08x}, padded end 0x{end:08x}")
    return c


# ---------------------------------------------------------------- DWARF: parameters and SAU table
def _strip(t):
    for _ in range(12):
        if t is None or t.tag not in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                                      "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            return t
        t = _type_die(t)
    return t


def _has_pointer(t, seen: dict | None = None) -> bool | None:
    """True, False, or None when the type is not (completely) described."""
    seen = {} if seen is None else seen
    t = _strip(t)
    if t is None:
        return None
    if t.offset not in seen:
        seen[t.offset] = None                       # a type that contains itself is damaged DWARF: stays None
        seen[t.offset] = _pointer_in(t, seen)
    return seen[t.offset]


def _pointer_in(t, seen) -> bool | None:
    if t.tag in _POINTERS:
        return True
    if t.tag in ("DW_TAG_base_type", "DW_TAG_enumeration_type"):
        return False
    if t.tag == "DW_TAG_array_type":
        return _has_pointer(_type_die(t), seen)
    if t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
        if "DW_AT_declaration" in t.attributes or "DW_AT_signature" in t.attributes:
            return None
        found = [_has_pointer(_type_die(m), seen) for m in debuginfo.children(t)
                 if m.tag in ("DW_TAG_member", "DW_TAG_inheritance") and "DW_AT_external" not in m.attributes]
        return True if True in found else None if None in found else False
    return None


def _sau_layout(var):
    """(struct size, rbar, rlar, nsc member or None, array size) when var is an array of SAU region structs."""
    arr = _strip(_type_die(var))
    if arr is None or arr.tag != "DW_TAG_array_type":
        return None
    st = _strip(_type_die(arr))
    if st is None or st.tag != "DW_TAG_structure_type":
        return None
    mem = {}
    for m in debuginfo.children(st):
        off = m.attributes.get("DW_AT_data_member_location")
        if m.tag == "DW_TAG_member" and off is not None and isinstance(off.value, int):
            mem[(_name(m) or "").lower()] = (off.value, type_size(_type_die(m)))
    if mem.get("rbar", (0, 0))[1] != 4 or mem.get("rlar", (0, 0))[1] != 4:
        return None
    return type_size(st), mem["rbar"][0], mem["rlar"][0], mem.get("nsc"), type_size(arr)


@dataclass
class Dwarf:
    """What the debug info says about the entry functions and the SAU table."""
    params: dict[str, list] = field(default_factory=dict)   # entry name -> [(param, type, pointer? or None)]
    why: dict[str, str] = field(default_factory=dict)       # entry name -> reason why its parameters are not known
    regions: list[Region] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    damage: list[str] = field(default_factory=list)


def _entry_params(unit, die, entry):
    """([(param, type, pointer?)], None) or (None, reason): only a unit with full debug info lists parameters."""
    if unit.reduced:
        return None, f"debug info of {unit.name or 'its unit'} is reduced (-g1 or split), parameters are not in it"
    lists, names, d = [], set(), die
    for _ in range(8):                              # an optimised copy can have fewer parameters than its origin
        lists.append([p for p in debuginfo.children(d)
                      if p.tag in ("DW_TAG_formal_parameter", "DW_TAG_unspecified_parameters")])
        names |= debuginfo.die_names(d)
        ref = next((r for r in ("DW_AT_abstract_origin", "DW_AT_specification") if r in d.attributes), None)
        if ref is None:
            break
        d = d.get_DIE_from_attribute(ref)
    if not any(n in (entry, PREFIX + entry) or f"{len(n)}{n}" in entry for n in names):
        return None, f"DWARF has another name for it ({', '.join(sorted(names)) or 'none'})"
    ps = [("...", "variable arguments", True) if p.tag == "DW_TAG_unspecified_parameters" else
          (_name(p) or "?", type_name(_type_die(p)), _has_pointer(_type_die(p))) for p in max(lists, key=len)]
    if not ps and not _attr(die, "DW_AT_prototyped") and "C++" not in unit.producer:
        return None, "defined without a prototype, so its parameters are not certain"
    return ps, None


def scan_dwarf(im: Image, gws) -> Dwarf:
    out = Dwarf()
    dw, out.damage = debuginfo.open_dwarf(im.b)
    if dw is None:
        out.notes += [d + UNREAD for d in out.damage]
        return out
    out.notes += out.damage
    at = {a: g.name for g in gws for a in (g.addr, g.body) if a is not None}
    done, reduced = set(), []
    try:
        with debuginfo.guarded():                   # a damaged file must end in not_checked, never in a hang
            for cu in dw.iter_CUs():
                unit, entries, sau = debuginfo.Unit(dw, cu), [], []
                unit.files                              # raises when the line table header is damaged
                for d in debuginfo.children(unit.top):
                    unit.see(d)
                    if d.tag == "DW_TAG_subprogram":
                        # by address, not by name: another file can have a static function with the same name
                        starts = [lo for lo, _ in debuginfo.code_ranges(dw, cu, d)[0]] if at else []
                        entries += [(at[lo], d) for lo in starts if lo in at]
                    elif d.tag == "DW_TAG_variable" and "DW_AT_location" in d.attributes:
                        lay = _sau_layout(d)
                        if lay:
                            sau.append((d, lay))
                for name, d in entries:
                    ps, why = _entry_params(unit, d, name)
                    if ps is None:
                        out.why.setdefault(name, why)
                    else:
                        out.params.setdefault(name, ps)
                for d, lay in sau:
                    _read_sau(im, d, lay, out.regions, out.notes, done)
                if unit.reduced and not unit.asm:
                    reduced.append(unit.name or "?")
    except Exception as e:                          # damaged or unknown DWARF: report, never guess
        out.damage.append(f"DWARF could not be read completely ({debuginfo.describe(e)})")
        out.notes.append(out.damage[-1] + UNREAD)
    if reduced:
        out.notes.append(f"{len(reduced)} unit(s) with reduced debug info (-g1 or split), e.g. {reduced[0]}: a SAU table "
                         f"there is not found{UNREAD}")
    return out


def _read_sau(im, die, lay, regions, notes, done):
    name = _name(die) or "?"
    loc = die.attributes["DW_AT_location"].value
    size, rbar, rlar, nsc, total = lay
    if not isinstance(loc, (list, bytes)) or len(loc) != 5 or loc[0] != 0x03 or not size:
        notes.append(f"SAU-like table {name}: location not understood{UNREAD}")
        return
    addr = int.from_bytes(bytes(loc[1:5]), "little")
    if addr in done:
        return
    done.add(addr)
    if not total:
        total = next((s.size for s in im.b.symbols_named(name) if s.value == addr), 0)
    data = im.read(addr, total)
    if not data:
        notes.append(f"SAU-like table {name} at 0x{addr:08x}: no initial content in the image{UNREAD}")
        return
    src = f"SAU table {name}"
    if any(r.source == src for r in regions):       # static tables with the same name in two files
        src += f" at 0x{addr:08x}"
    for i in range(total // size):
        e = data[i * size:(i + 1) * size]
        base, lim = (int.from_bytes(e[o:o + 4], "little") for o in (rbar, rlar))
        if not any(e):
            notes.append(f"{src}[{i}] is empty, skipped")
            continue
        if nsc:
            is_nsc = any(e[nsc[0]:nsc[0] + (nsc[1] or 1)])
        else:                                       # no separate flag: RLAR holds the register value
            is_nsc = bool(lim & 2)
            if not lim & 1:
                notes.append(f"{src}[{i}] has RLAR.ENABLE = 0, skipped")
                continue
        regions.append(Region("nsc" if is_nsc else "ns", base & ~31, lim | 31, f"{name}[{i}]", src))
    notes.append(f"{src} at 0x{addr:08x} read through DWARF; assumed to be written unchanged to the SAU")


def _reaches_check(im: Image, start: int):
    """Follow direct BL / B.W calls. Returns (evidence of a TT or cmse_check_ call or None, functions visited)."""
    names = {a: s.name for a, s in im.funcs}
    todo, seen = [start], set()
    while todo and len(seen) < 3000:
        f = todo.pop(0)
        if f in seen:
            continue
        seen.add(f)
        if names.get(f, "").startswith("cmse_check_"):
            return f"calls {names[f]}", len(seen)
        sec = im.b.section_for_addr(f)
        marks = im.marks.get(sec.index, []) if sec else []
        end, a = im.func_end(f), f
        code = im.read(f, end - f)
        while a + 2 <= f + len(code):
            i = bisect.bisect_right(marks, (a, "$z")) - 1
            if i >= 0 and marks[i][1] == "$d":      # literal pool
                a = marks[i + 1][0] if i + 1 < len(marks) else end
                continue
            h = int.from_bytes(code[a - f:a - f + 2], "little")
            if h >> 11 not in (0x1D, 0x1E, 0x1F):
                a += 2
                continue
            w = code[a - f:a - f + 4]
            h2 = int.from_bytes(w[2:4], "little")
            if h & 0xFFF0 == 0xE840 and h2 & 0xF03F == 0xF000:
                return f"TT instruction at 0x{a:08x} in {names.get(f, hex(f))}", len(seen)
            t = branch_target(w, a, True)
            if t is None:
                t = branch_target(w, a)
            if t is not None and t in names and t not in seen:
                todo.append(t)
            a += 4
    return None, len(seen)


def check_params(im: Image, gws, dwarf: Dwarf) -> Check:
    c = Check("TZ-P1")
    entries = [g for g in gws if g.body is not None or g.addr is not None]
    if not entries:
        c.add("not_checked", "no entry functions found")
    for d in dwarf.damage:
        c.add("not_checked", f"{d}: the parameter lists cannot be trusted")
    for g in entries:
        ps = dwarf.params.get(g.name)
        if ps is None:
            c.add("not_checked", f"{g.name}: {dwarf.why.get(g.name, 'no DWARF for its parameters')}")
            continue
        sig = f"{g.name}({', '.join(f'{t} {n}' for n, t, _ in ps) or 'void'})"
        ptrs = [n for n, _, p in ps if p]
        unknown = [n for n, _, p in ps if p is None]
        if unknown:
            c.add("not_checked", f"{sig}: the type of {', '.join(unknown)} is not described in the debug info")
        if not ptrs and not unknown:
            c.add("ok", f"{sig}: no pointer parameter" + (" (an integer can still carry an address)" if ps else ""))
        if not ptrs:
            continue
        hit, n = _reaches_check(im, g.body if g.body is not None else g.addr)
        c.add("review", f"{sig}: caller-controlled pointer {', '.join(ptrs)}; " + (
            f"an address check is reachable ({hit}), which does not prove that this pointer is checked" if hit else
            f"no TT or cmse_check_* found in {n} function(s) on the direct call path (SVC and indirect calls are "
            "not followed)"))
    return c


# ---------------------------------------------------------------- region map
def parse_region(spec: str, mem: dict[str, tuple[int, int]]) -> Region:
    m = re.fullmatch(r"(s|ns|nsc)=(?:@(.+)|(0[xX][0-9a-fA-F]+|\d+)\+(0[xX][0-9a-fA-F]+|\d+)([kKmM]?))", spec.strip())
    if not m:
        raise TzError(f"bad --region {spec!r}: use ATTR=START+SIZE or ATTR=@NAME, ATTR one of s, ns, nsc")
    if m[2]:
        if m[2] not in mem:
            raise TzError(f"--region {spec}: no memory region {m[2]!r} in the map"
                          + (f" (it has {', '.join(mem)})" if mem else " (give --map)"))
        start, size = mem[m[2]]
    else:
        start, size = int(m[3], 0), int(m[4], 0) * {"": 1, "k": 1024, "m": 1 << 20}[m[5].lower()]
    if size <= 0 or start + size > 1 << 32:
        raise TzError(f"--region {spec}: empty or beyond the 32-bit address space")
    return Region(m[1], start, start + size - 1, m[2] or "given", "--region")


def _hit(a0, a1, b0, b1):
    lo, hi = max(a0, b0), min(a1, b1)
    return (lo, hi) if lo <= hi else None


def _fold(lo, hi, bit):
    """Address range with the alias bit removed (only when the range stays inside one alias)."""
    if bit is None or lo >> bit != hi >> bit:
        return lo, hi
    return lo & ~(1 << bit), hi & ~(1 << bit)


def _clash(a, b, bit):
    """Overlap of two (lo, hi) ranges, directly or through the alias."""
    h = _hit(*a, *b)
    if h:
        return h, ""
    if bit is not None:
        h = _hit(*_fold(*a, bit), *_fold(*b, bit))
        if h:
            return h, " (same memory through the alias bit)"
    return None, ""


def check_overlap(regions, notes=()) -> Check:
    c = Check("TZ-R1")
    for n in notes:
        if n.endswith(UNREAD):
            c.add("not_checked", n)
    if len(regions) < 2:
        c.add("not_checked", "fewer than two regions known (no SAU table found in DWARF, no --region)")
    for r in regions:
        if r.end < r.start:
            c.add("fail", f"{r}: limit is below the base")
        elif r.start % 32 or (r.end + 1) % 32:
            c.add("review", f"{r}: not a multiple of 32 bytes, an SAU region cannot describe it")
    for i, a in enumerate(regions):
        for b in regions[i + 1:]:
            if a.source != b.source and (a.attr == b.attr or "--region" not in (a.source, b.source)):
                continue                            # two descriptions of the same map, or two SAU tables
            if {a.attr, b.attr} in ({"s", "nsc"}, {"s"}):
                continue                            # NSC memory is a kind of secure memory
            h = _hit(a.start, a.end, b.start, b.end)
            if h:
                c.add("fail", f"{a} and {b} overlap at 0x{h[0]:08x}..0x{h[1]:08x}")
    for r in regions:
        c.add("ok", f"{r}, {r.source}")
    return c


def check_secure_in_ns(im: Image, regions, bit) -> Check:
    c = Check("TZ-R2")
    ns = [r for r in regions if r.attr == "ns"]
    if not ns:
        c.add("not_checked", "no non-secure region known")
        return c
    n = 0
    for s in im.sections:
        if not s.nobits and im.lma(s) is None:
            c.add("not_checked", f"section {s.name} is in no load segment, its load address is unknown")
    for kind, name, lo, hi in im.spans():
        n += 1
        for r in ns:
            h, how = _clash((lo, hi), (r.start, r.end), bit)
            if h:
                c.add("fail", f"{kind} {name} 0x{lo:08x}..0x{hi:08x} is in {r}{how}")
    c.add("ok", f"compared {n} section and load ranges with {len(ns)} non-secure region(s)")
    return c


def check_nsc_size(im: Image, gws, regions) -> Check:
    c = Check("TZ-R3")
    nsc = [r for r in regions if r.attr == "nsc"]
    if not nsc:
        c.add("not_checked", "no NSC region known")
    for r in nsc:
        inside = [g for g in gws if g.addr is not None and r.start <= g.addr <= r.end]
        size = r.end - r.start + 1
        if not inside:
            c.add("review", f"{r}: {size} bytes and no gateway in it")
            continue
        lo = min(g.addr for g in inside) & ~31
        hi = max(g.addr + g.size for g in inside) + 31 & ~31
        extra = size - (min(hi, r.end + 1) - max(lo, r.start))
        if extra > 0:
            blank = size - sum(z - a + 1 for s in im.sections if not s.nobits
                               for a, z in [_hit(s.addr, s.addr + s.size - 1, r.start, r.end) or (0, -1)])
            c.add("review", f"{r}: {size} bytes, the gateways need {hi - lo}; {extra} more than needed, "
                            f"{blank} not in this image (unknown content can hold an SG)")
        else:
            c.add("ok", f"{r}: {size} bytes, all needed by {len(inside)} gateway(s)")
    return c


def check_ns_image(im: Image, ns: Image, regions, bit) -> Check:
    c = Check("TZ-R4")
    mine, theirs = list(im.spans()), list(ns.spans())
    for k, n, lo, hi in theirs:
        for k2, n2, lo2, hi2 in mine:
            h, how = _clash((lo, hi), (lo2, hi2), bit)
            if h:
                c.add("fail", f"non-secure {k} {n} and secure {k2} {n2} overlap at 0x{h[0]:08x}..0x{h[1]:08x}{how}")
        for r in regions:
            if r.attr != "ns" and _hit(lo, hi, r.start, r.end):
                c.add("fail", f"non-secure {k} {n} 0x{lo:08x}..0x{hi:08x} is in {r}")
        for src in dict.fromkeys(r.source for r in regions if r.attr == "ns"):
            if k == "section" and not any(r.start <= lo and hi <= r.end for r in regions
                                          if r.attr == "ns" and r.source == src):
                c.add("review", f"non-secure section {n} 0x{lo:08x}..0x{hi:08x} is not inside one non-secure "
                                f"region of {src}")
    c.add("ok", f"compared {len(theirs)} non-secure with {len(mine)} secure ranges")
    return c


def check_alias(im: Image, bit: int) -> Check:
    c = Check("TZ-R5")
    for s in im.sections:
        if not s.addr >> bit & 1:
            c.add("fail", f"section {s.name} at 0x{s.addr:08x} uses the non-secure alias (bit {bit} is 0)")
    c.add("ok", f"compared {len(im.sections)} sections with alias bit {bit}")
    return c


def check_mpc(regions, block: int) -> Check:
    c = Check("TZ-R6")
    ns = [r for r in regions if r.attr == "ns"]
    if not ns:
        c.add("not_checked", "no non-secure region known")
    for r in ns:
        bad = [f"0x{x:08x}" for x in (r.start, r.end + 1) if x % block]
        if bad:
            c.add("fail", f"{r}: boundary {', '.join(bad)} is not a multiple of {block} bytes")
        else:
            c.add("ok", f"{r}: boundaries are multiples of {block} bytes")
    return c


# ---------------------------------------------------------------- entry point
def analyze(elf: str, *args, **kwargs) -> dict:
    try:
        return _analyze(elf, *args, **kwargs)
    except (TzError, OSError):
        raise
    except Exception as e:                          # last line of defence: a damaged file gets no verdict
        raise TzError(f"{elf}: cannot be analysed ({debuginfo.describe(e)})") from e


def _analyze(elf: str, mapfile_path: str | None = None, regions: list[str] | None = None, ns_elf: str | None = None,
            alias_bit: int | None = None, mpc_block: int | None = None) -> dict:
    im = Image(elf)
    arch = _cpu_arch(im.b)
    if arch not in V8M_ARCH:
        raise TzError(f"{elf}: not an Armv8-M image (Tag_CPU_arch = {arch}); there is no TrustZone-M boundary in it")
    if alias_bit is not None and not 5 <= alias_bit <= 31:
        raise TzError("--secure-alias-bit must be 5 to 31")
    if mpc_block is not None and mpc_block <= 0:
        raise TzError("--mpc-block must be positive")
    mem = mapfile.parse_regions(mapfile_path) if mapfile_path else {}
    given = [parse_region(s, mem) for s in regions or []]
    gws = find_gateways(im)
    dwarf = scan_dwarf(im, gws)
    regs, notes = given + dwarf.regions, debuginfo.section_damage(im.b) + dwarf.notes
    checks = [check_form(im, gws), check_stray(im, gws, regs), check_placement(im, gws, regs), check_vector(im, gws),
              check_params(im, gws, dwarf), check_overlap(regs, notes), check_secure_in_ns(im, regs, alias_bit),
              check_nsc_size(im, gws, regs)]
    if ns_elf:
        checks.append(check_ns_image(im, Image(ns_elf), regs, alias_bit))
    if alias_bit is not None:
        checks.append(check_alias(im, alias_bit))
    if mpc_block is not None:
        checks.append(check_mpc(regs, mpc_block))
    ran = {c.id for c in checks}
    worst = max((c.state for c in checks), key=STATES.index)
    out = [{"id": c.id, "title": RULES[c.id][0], "state": c.state, "evidence": c.evidence, "rule": RULES[c.id][1]}
           for c in checks]
    out += [{"id": i, "title": t, "state": "not_requested", "evidence": [], "rule": r}
            for i, (t, r) in RULES.items() if i not in ran]
    return {"tool": "memviz tz", "status": "experimental", "elf": elf, "arch": V8M_ARCH[arch],
            "verdict": VERDICT[worst], "scope": SCOPE_NOTE, "notes": notes, "checks": out,
            "gateways": [{"name": g.name, "address": g.addr, "target": g.body} for g in gws],
            "regions": [{"attr": r.attr, "start": r.start, "end": r.end, "label": r.label, "source": r.source}
                        for r in regs]}


def _lines(c: dict) -> list[str]:
    """Problems first; long lists are cut (JSON has everything)."""
    order = ("fail:", "not_checked:", "review:")
    ev = sorted(c["evidence"], key=lambda e: next((i for i, p in enumerate(order) if e.startswith(p)), 3))
    more = len(ev) - MAX_LINES
    return ev[:MAX_LINES] + ([f"... {more} more lines, see --format json"] if more > 0 else [])


def render_text(res: dict) -> str:
    out = [f"{res['elf']} ({res['arch']}): {res['verdict']}, {len(res['gateways'])} gateway(s)"]
    for c in res["checks"]:
        out.append(f"{c['id']} {c['title']}: {c['state']}")
        out += ["    " + e for e in _lines(c)]
        if c["state"] in ("fail", "review"):
            out.append("    rule: " + c["rule"])
    out += ["note: " + n for n in res["notes"]]
    return "\n".join(out + [res["scope"]]) + "\n"


def render_md(res: dict) -> str:
    out = [f"## memviz tz: {res['verdict']}", "", f"`{res['elf']}` ({res['arch']}), {len(res['gateways'])} gateway(s)",
           "", "| check | what | state |", "|---|---|---|"]
    out += [f"| {c['id']} | {c['title']} | {c['state']} |" for c in res["checks"]]
    for c in res["checks"]:
        if c["evidence"]:
            out += ["", f"**{c['id']} {c['title']}** ({c['rule']})", ""] + ["- " + e.replace("|", "\\|") for e in _lines(c)]
    if res["notes"]:
        out += [""] + ["- note: " + n for n in res["notes"]]
    return "\n".join(out + ["", f"_{res['scope']}_"]) + "\n"
