"""Read sections, symbols, relocations and DWARF placements from an ARM ELF
(relocatable .o or linked image) with pyelftools.

Nothing here parses tool text output: everything comes from the ELF itself.
"""
from __future__ import annotations

import io
import os
import re
from dataclasses import dataclass, field

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.dwarf.locationlists import LocationParser, LocationEntry, LocationExpr

from . import guard

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHN_COMMON = 0xFFF2

# ---------------------------------------------------------------- sections

# Toolchain-specific output names that are classified by flags (raw name kept):
# armlink execution regions (ER_IROM1, RW_IRAM1, ...) and IAR placement names.
_BY_FLAGS = re.compile(r"^(ER_|RW_|RO_|ZI_|ARM_LIB_|P\d+$|\.iar\.init_table$)")


def classify_section(name: str, flags: int, nobits: bool) -> tuple[str, str]:
    """Return (block, region) for a section.  block is the logical memory block."""
    n = name
    if n == "COMMON" or n.startswith(".bss") or n.startswith(".sbss") or n.startswith(".tbss"):
        return ".bss", "RAM"
    if n.startswith(".text"):
        return ".text", "FLASH"
    if n.startswith(".rodata") or n.startswith(".srodata"):
        return ".rodata", "FLASH"
    if n.startswith(".data") and n != ".data_init" or n.startswith(".sdata"):
        return ".data", "RAM"
    if re.match(r"^\.?_?heap\b|^\.heap", n, re.I):
        return "heap", "RAM"
    if re.match(r"^\.?_?stack\b|^\.stack", n, re.I) and n != "._user_heap_stack":
        return "stack", "RAM"
    if _BY_FLAGS.match(n):
        if flags & SHF_EXECINSTR:
            return ".text", "FLASH"
        if flags & SHF_WRITE:
            return (".bss" if nobits else ".data"), "RAM"
        return ".rodata", "FLASH"
    region = "RAM" if (flags & SHF_WRITE or nobits) else "FLASH"
    return n, region


@dataclass
class Section:
    index: int
    name: str
    type: str
    flags: int
    addr: int
    size: int
    offset: int

    @property
    def alloc(self):
        return bool(self.flags & SHF_ALLOC)

    @property
    def nobits(self):
        return self.type == "SHT_NOBITS"


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    type: str
    bind: str
    shndx: int | str


@dataclass
class Placement:
    """One raw fact from DWARF (before source scanning)."""
    kind: str              # global static local_static function local param literal
    name: str
    line: int | None
    file: str | None
    scope: str | None = None
    type: str | None = None
    size: int | None = None
    volatile: bool = False
    loc: dict = field(default_factory=dict)   # Location dict (MODEL.md)
    detail: str = ""
    section: str = ""
    block: str = ""
    region: str = ""
    addr: int | None = None
    offset: int | None = None
    source: str = "dwarf"
    param_index: int | None = None
    arrives_in: str | None = None
    literal_bytes: bytes | None = None
    key: int | None = None
    is_float: bool = False
    cu: str | None = None  # source file of the compile unit (DW_AT_name), absolute when known


class Binary:
    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        with open(path, "rb") as f:
            self._bytes = f.read()
        self.elf = ELFFile(io.BytesIO(self._bytes))
        self.is_rel = self.elf["e_type"] == "ET_REL"
        self.sections: list[Section] = []
        for i, s in enumerate(self.elf.iter_sections()):
            self.sections.append(Section(i, s.name, s["sh_type"], s["sh_flags"], s["sh_addr"],
                                         s["sh_size"], s["sh_offset"]))
        self.by_name = {s.name: s for s in self.sections}
        self.symbols: list[Symbol] = []
        symtab = self.elf.get_section_by_name(".symtab")
        if isinstance(symtab, SymbolTableSection):
            for s in symtab.iter_symbols():
                self.symbols.append(Symbol(s.name, s["st_value"], s["st_size"], s["st_info"]["type"],
                                           s["st_info"]["bind"], s["st_shndx"]))
        # relocations, keyed by target section name
        self.relocs: dict[str, dict[int, tuple[int, int | None]]] = {}
        if self.is_rel:
            for s in self.elf.iter_sections():
                if isinstance(s, RelocationSection):
                    target = self.sections[s["sh_info"]].name
                    d = self.relocs.setdefault(target, {})
                    for r in s.iter_relocations():
                        d[r["r_offset"]] = (r["r_info_sym"], r["r_addend"] if r.is_RELA() else None)
        # named object/function symbols by place
        self.sym_at: dict[tuple, Symbol] = {}
        for s in self.symbols:
            if (s.type in ("STT_OBJECT", "STT_FUNC") or (s.type == "STT_NOTYPE" and s.size and not s.name.startswith("$"))) and s.name and isinstance(s.shndx, int):
                k = (s.shndx, s.value & ~1 if s.type == "STT_FUNC" else s.value) if self.is_rel \
                    else ("A", s.value & ~1 if s.type == "STT_FUNC" else s.value)
                if k not in self.sym_at or (s.size and not self.sym_at[k].size):
                    self.sym_at[k] = s
        self.has_dwarf = self.elf.has_dwarf_info()

    # ------------------------------------------------------------ helpers
    def section_data(self, name_or_idx) -> bytes:
        s = self.by_name.get(name_or_idx) if isinstance(name_or_idx, str) else self.sections[name_or_idx]
        if s is None or s.nobits:
            return b""
        return self._bytes[s.offset:s.offset + s.size]

    def section_for_addr(self, addr: int) -> Section | None:
        best = None
        for s in self.sections:
            if s.alloc and s.size and s.addr <= addr < s.addr + s.size:
                if best is None or (best.type == "SHT_NOBITS" and s.type != "SHT_NOBITS"):
                    best = s
        return best

    def section_name_of_shndx(self, shndx) -> str:
        if shndx == "SHN_COMMON" or shndx == SHN_COMMON:
            return "COMMON"
        if isinstance(shndx, int) and 0 < shndx < len(self.sections):
            return self.sections[shndx].name
        return ""

    def resolve_reloc(self, target: str, offset: int):
        """Relocation at `offset` in section `target`. Returns (shndx, offset_in_section, symbol|None)."""
        r = self.relocs.get(target, {}).get(offset)
        if r is None:
            return None
        symidx, addend = r
        sym = self.symbols[symidx]
        if addend is None:  # REL: addend in place
            data = self.section_data(target)
            addend = int.from_bytes(data[offset:offset + 4], "little")
        if sym.shndx in ("SHN_COMMON",) or sym.shndx == SHN_COMMON:
            return ("SHN_COMMON", 0, sym)
        off = (sym.value if sym.type != "STT_FUNC" else sym.value & ~1) + addend
        named = sym if (sym.type in ("STT_OBJECT", "STT_FUNC") or (sym.type == "STT_NOTYPE" and sym.size and not sym.name.startswith("$"))) and sym.name else None
        return (sym.shndx, off, named)

    def symbols_named(self, name):
        return [s for s in self.symbols if s.name == name]

    def arm_cpu_name(self) -> str | None:
        try:
            sec = self.elf.get_section_by_name(".ARM.attributes")
            if sec is None:
                return None
            for sub in sec.iter_subsections():
                for ss in sub.iter_subsubsections():
                    for a in ss.iter_attributes():
                        if a.tag == "TAG_CPU_NAME":
                            return str(a.value).lower()
        except Exception:
            return None
        return None


# ---------------------------------------------------------------- DWARF helpers

def _attr(die, name, follow=True):
    """Attribute value, following abstract_origin / specification."""
    seen = 0
    d = die
    while d is not None and seen < 8:
        if name in d.attributes:
            return d.attributes[name].value
        if not follow:
            return None
        nxt = None
        for link in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if link in d.attributes:
                try:
                    nxt = d.get_DIE_from_attribute(link)
                except Exception:
                    nxt = None
                break
        d = nxt
        seen += 1
    return None


def _origin(die):
    d = die
    for _ in range(8):
        for link in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if link in d.attributes:
                try:
                    d = d.get_DIE_from_attribute(link)
                    break
                except Exception:
                    return d
        else:
            return d
    return d


def _name(die):
    v = _attr(die, "DW_AT_name")
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else v


def _type_die(die):
    d = die
    for _ in range(8):
        if "DW_AT_type" in d.attributes:
            try:
                return d.get_DIE_from_attribute("DW_AT_type")
            except Exception:
                return None
        nxt = None
        for link in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if link in d.attributes:
                nxt = d.get_DIE_from_attribute(link)
                break
        if nxt is None:
            return None
        d = nxt
    return None


def type_size(t, addr_size=4, depth=0):
    if t is None or depth > 20:
        return None
    if "DW_AT_byte_size" in t.attributes and isinstance(t.attributes["DW_AT_byte_size"].value, int):
        return t.attributes["DW_AT_byte_size"].value
    tag = t.tag
    if tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type"):
        return addr_size
    if tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type",
               "DW_TAG_atomic_type"):
        return type_size(_type_die(t), addr_size, depth + 1)
    if tag == "DW_TAG_array_type":
        el = type_size(_type_die(t), addr_size, depth + 1)
        if el is None:
            return None
        n = 1
        for sub in guard.children(t):
            if sub.tag == "DW_TAG_subrange_type":
                a = sub.attributes
                if "DW_AT_count" in a and isinstance(a["DW_AT_count"].value, int):
                    n *= a["DW_AT_count"].value
                elif "DW_AT_upper_bound" in a and isinstance(a["DW_AT_upper_bound"].value, int):
                    n *= a["DW_AT_upper_bound"].value + 1 - (a["DW_AT_lower_bound"].value
                                                            if "DW_AT_lower_bound" in a else 0)
                else:
                    return None
        return el * n
    return None


def type_name(t, depth=0) -> str:
    if t is None:
        return "void"
    if depth > 12:
        return "..."
    tag = t.tag
    nm = _name(t)
    if tag in ("DW_TAG_base_type", "DW_TAG_typedef"):
        return nm or "?"
    if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
        kw = {"DW_TAG_structure_type": "struct", "DW_TAG_union_type": "union",
              "DW_TAG_enumeration_type": "enum"}[tag]
        return f"{kw} {nm}" if nm else f"{kw} {{...}}"
    if tag == "DW_TAG_const_type":
        inner = _type_die(t)
        if inner is not None and inner.tag == "DW_TAG_pointer_type":
            return type_name(inner, depth + 1) + " const"
        return "const " + type_name(inner, depth + 1)
    if tag == "DW_TAG_volatile_type":
        inner = _type_die(t)
        if inner is not None and inner.tag == "DW_TAG_pointer_type":
            return type_name(inner, depth + 1) + " volatile"
        return "volatile " + type_name(inner, depth + 1)
    if tag == "DW_TAG_pointer_type":
        inner = _type_die(t)
        if inner is not None and inner.tag == "DW_TAG_subroutine_type":
            return "function pointer"
        return type_name(inner, depth + 1) + " *"
    if tag == "DW_TAG_array_type":
        dims = ""
        for sub in guard.children(t):
            if sub.tag == "DW_TAG_subrange_type":
                a = sub.attributes
                if "DW_AT_count" in a and isinstance(a["DW_AT_count"].value, int):
                    dims += f"[{a['DW_AT_count'].value}]"
                elif "DW_AT_upper_bound" in a and isinstance(a["DW_AT_upper_bound"].value, int):
                    dims += f"[{a['DW_AT_upper_bound'].value + 1}]"
                else:
                    dims += "[]"
        return type_name(_type_die(t), depth + 1) + dims
    if tag == "DW_TAG_restrict_type":
        return type_name(_type_die(t), depth + 1) + " restrict"
    if tag == "DW_TAG_subroutine_type":
        return "function"
    return nm or "?"


def type_flags(t):
    """(volatile, is_float, is_aggregate)"""
    vol = flt = agg = False
    for _ in range(12):
        if t is None:
            break
        if t.tag == "DW_TAG_volatile_type":
            vol = True
        elif t.tag == "DW_TAG_base_type":
            flt = t.attributes.get("DW_AT_encoding") is not None and t.attributes["DW_AT_encoding"].value == 4
            break
        elif t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_array_type"):
            agg = True
            break
        elif t.tag == "DW_TAG_pointer_type":
            break
        t = _type_die(t)
    return vol, flt, agg


def _uleb_len(data: bytes, off: int) -> int:
    n = 0
    while True:
        b = data[off + n]
        n += 1
        if not b & 0x80:
            return n


def _reg_name(n: int) -> str:
    if 0 <= n <= 12:
        return f"r{n}"
    return {13: "sp", 14: "lr", 15: "pc"}.get(n) or (f"s{n - 64}" if 64 <= n <= 95 else
                                                    f"d{n - 256}" if 256 <= n <= 287 else f"reg{n}")


# ---------------------------------------------------------------- extraction

class DwarfReader:
    def __init__(self, binary: Binary):
        self.b = binary
        self.dwarf = binary.elf.get_dwarf_info(relocate_dwarf_sections=False)
        self.info_raw = binary.section_data(".debug_info")
        self.addr_raw = binary.section_data(".debug_addr")
        try:
            self.locparser = LocationParser(self.dwarf.location_lists())
        except Exception:
            self.locparser = LocationParser(None)
        self.out: list[Placement] = []
        self.typedefs: dict[str, int] = {}

    # file names of a CU's line program
    def _files(self, cu):
        top = cu.get_top_DIE()
        comp_dir = top.attributes.get("DW_AT_comp_dir")
        comp_dir = comp_dir.value.decode() if comp_dir else ""
        try:
            lp = self.dwarf.line_program_for_CU(cu)
        except Exception:
            lp = None
        names = {}
        if lp is None:
            return names, comp_dir
        ver = lp.header["version"]
        dirs = [d.decode() if isinstance(d, bytes) else getattr(d, "DW_LNCT_path", b"").decode()
                for d in lp.header["include_directory"]]
        for i, fe in enumerate(lp.header["file_entry"]):
            nm = fe.name.decode() if isinstance(fe.name, bytes) else str(fe.name)
            di = fe.dir_index
            if ver >= 5:
                d = dirs[di] if di < len(dirs) else ""
                idx = i
            else:
                d = comp_dir if di == 0 else (dirs[di - 1] if di - 1 < len(dirs) else "")
                idx = i + 1
            p = nm if os.path.isabs(nm) else os.path.join(d or comp_dir, nm)
            if not os.path.isabs(p):
                p = os.path.join(comp_dir, p)
            names[idx] = os.path.normpath(p)
        return names, comp_dir

    def run(self) -> list[Placement]:
        for cu in self.dwarf.iter_CUs():
            files, _ = self._files(cu)
            top = cu.get_top_DIE()
            self.cu = cu
            self.files = files
            self.addr_base = top.attributes["DW_AT_addr_base"].value if "DW_AT_addr_base" in top.attributes else 8
            self.exprp = DWARFExprParser(cu.structs)
            producer = top.attributes.get("DW_AT_producer")
            self.producer = producer.value.decode("utf-8", "replace") if producer else ""
            n0 = len(self.out)
            self._walk(top, scope=None, frame_base=None)
            cu_name = self._cu_name(top)
            for p in self.out[n0:]:
                p.cu = cu_name
        return self._dedupe(self.out)

    @staticmethod
    def _cu_name(top):
        nm = top.attributes.get("DW_AT_name")
        if nm is None:
            return None
        nm = nm.value.decode("utf-8", "replace") if isinstance(nm.value, bytes) else str(nm.value)
        cd = top.attributes.get("DW_AT_comp_dir")
        cd = cd.value.decode("utf-8", "replace") if cd is not None and isinstance(cd.value, bytes) else ""
        return os.path.normpath(nm if os.path.isabs(nm) or not cd else os.path.join(cd, nm))

    def _decl(self, die):
        line = _attr(die, "DW_AT_decl_line")
        fidx = _attr(die, "DW_AT_decl_file")
        f = self.files.get(fidx) if fidx is not None else None
        return line, f

    def _walk(self, die, scope, frame_base, func_die=None):
        for child in guard.children(die):
            tag = child.tag
            if tag == "DW_TAG_subprogram":
                self._subprogram(child)
            elif tag == "DW_TAG_variable":
                self._variable(child, scope, frame_base)
            elif tag == "DW_TAG_formal_parameter" and scope is not None:
                pass  # handled in _subprogram (needs order)
            elif tag == "DW_TAG_lexical_block":
                self._walk(child, scope, frame_base, func_die)
            elif tag == "DW_TAG_typedef":
                nm = _name(child)
                sz = type_size(child)
                if nm and sz:
                    self.typedefs[nm] = sz
            elif tag in ("DW_TAG_structure_type", "DW_TAG_union_type") and _name(child):
                sz = type_size(child)
                if sz:
                    kw = "struct" if tag == "DW_TAG_structure_type" else "union"
                    self.typedefs[f"{kw} {_name(child)}"] = sz

    def _subprogram(self, die):
        if _attr(die, "DW_AT_declaration", follow=False):
            return
        name = _name(die)
        line, f = self._decl(die)
        low = die.attributes.get("DW_AT_low_pc")
        p = Placement("function", name or "?", line, f, key=_origin(die).offset)
        rt = _type_die(die)
        p.type = "function"
        if low is not None:
            self._function_place(p, die, name)
        elif die.attributes.get("DW_AT_inline") is not None or _attr(die, "DW_AT_inline") is not None:
            p.loc = {"type": "optimised"}
            p.detail = "inlined everywhere, no out-of-line copy"
            p.block, p.region = "optimised", "NONE"
        else:
            p.loc = {"type": "optimised"}
            p.detail = "no code emitted"
            p.block, p.region = "optimised", "NONE"
        self.out.append(p)
        fb = None
        if "DW_AT_frame_base" in die.attributes:
            fba = die.attributes["DW_AT_frame_base"]
            if fba.form in ("DW_FORM_exprloc",) or fba.form.startswith("DW_FORM_block"):
                try:
                    ops = self.exprp.parse_expr(fba.value)
                    fb = self._opdesc(ops[0]) if ops else None
                except Exception:
                    fb = None
        # parameters (in order) for AAPCS
        ret_big = False
        if rt is not None:
            vol, flt, agg = type_flags(rt)
            rs = type_size(rt)
            ret_big = agg and rs is not None and rs > 4
        ncrn = 1 if ret_big else 0
        nsrn = 0
        idx = 0
        hard = "hard" in getattr(self, "float_abi", "")
        for c in guard.children(die):
            if c.tag != "DW_TAG_formal_parameter":
                continue
            t = _type_die(c)
            sz = type_size(t) or 4
            vol, flt, agg = type_flags(t)
            if hard and flt and not agg:
                arrives = f"s{nsrn}" if sz == 4 else f"d{(nsrn + 1) // 2}"
                nsrn += 1 if sz == 4 else 2
            else:
                words = (sz + 3) // 4
                if sz == 8 and not agg and ncrn % 2:
                    ncrn += 1
                if ncrn + words <= 4:
                    arrives = f"r{ncrn}" if words == 1 else f"r{ncrn}-r{ncrn + words - 1}"
                    ncrn += words
                elif ncrn < 4 and agg:
                    arrives = f"r{ncrn}-r3 + stack"
                    ncrn = 4
                else:
                    arrives = "stack"
                    ncrn = 4
            pp = self._variable(c, name, fb, kind="param")
            if pp is not None:
                pp.param_index = idx
                pp.arrives_in = arrives
            idx += 1
        self._walk(die, name, fb, die)

    def _function_place(self, p, die, name):
        b = self.b
        sym = None
        cands = [s for s in b.symbols if s.type == "STT_FUNC" and s.name == name]
        if b.is_rel:
            low = die.attributes["DW_AT_low_pc"]
            res = None
            if low.form == "DW_FORM_addr":
                res = b.resolve_reloc(".debug_info", low.offset)
            elif low.form.startswith("DW_FORM_addrx"):
                res = b.resolve_reloc(".debug_addr", self.addr_base + low.raw_value * 4)
            if res is not None:
                shndx, off, named = res
                sym = b.sym_at.get((shndx, off)) or named
                if sym is None and cands:
                    sym = cands[0]
                p.section = b.section_name_of_shndx(shndx)
                p.offset = off
            elif cands:
                sym = cands[0]
                p.section = b.section_name_of_shndx(sym.shndx)
                p.offset = sym.value & ~1
        else:
            addr = self._exec_addr(die.attributes["DW_AT_low_pc"])
            sym = b.sym_at.get(("A", addr))
            s = b.section_for_addr(addr)
            p.section = s.name if s else ""
            p.addr = addr
        p.symbol = sym.name if sym is not None else None
        if sym is not None:
            p.size = sym.size
            p.source = "dwarf+symtab"
        if p.size is None:
            hp = die.attributes.get("DW_AT_high_pc")
            if hp is not None and hp.form not in ("DW_FORM_addr",) and not hp.form.startswith("DW_FORM_addrx"):
                p.size = hp.value
        sec = b.by_name.get(p.section)
        p.block, p.region = classify_section(p.section, sec.flags if sec else SHF_EXECINSTR,
                                             bool(sec and sec.nobits))
        p.loc = {"type": "memory"}
        p.detail = (f"0x{p.addr:08x}" if p.addr is not None else f"{p.section} + 0x{(p.offset or 0):x}")

    def _exec_addr(self, attr):
        if attr.form.startswith("DW_FORM_addrx"):
            off = self.addr_base + attr.raw_value * 4
            return int.from_bytes(self.addr_raw[off:off + 4], "little")
        return attr.value

    def _opdesc(self, op):
        n = op.op_name
        if n.startswith("DW_OP_reg") and n != "DW_OP_regx":
            return _reg_name(int(n[9:]))
        if n == "DW_OP_regx":
            return _reg_name(op.args[0])
        if n == "DW_OP_call_frame_cfa":
            return "CFA"
        if n.startswith("DW_OP_breg"):
            return f"{_reg_name(int(n[10:]))}{op.args[0]:+d}"
        return n

    def _classify_expr(self, ops, frame_base):
        """Location dict for a non-static expression."""
        if not ops:
            return {"type": "optimised"}, "empty location"
        op = ops[0]
        n = op.op_name
        names = [o.op_name for o in ops]
        if "DW_OP_stack_value" in names or n == "DW_OP_implicit_value":
            cv = None
            if n.startswith("DW_OP_lit"):
                cv = int(n[9:])
            elif n.startswith("DW_OP_const") and op.args:
                cv = op.args[0]
            d = {"type": "optimised"}
            if cv is not None and len(ops) == 2:
                d["const_value"] = cv
            return d, "value computed, no storage (DW_OP_stack_value)"
        if n in ("DW_OP_entry_value", "DW_OP_GNU_entry_value"):
            return {"type": "optimised"}, "only the value it had on entry is known"
        if n == "DW_OP_fbreg":
            return ({"type": "stack", "base": "fbreg", "offset": op.args[0], "frame_base": frame_base or "?"},
                    f"DW_OP_fbreg {op.args[0]}" + (f" (frame base {frame_base})" if frame_base else ""))
        if n.startswith("DW_OP_breg") and n != "DW_OP_bregx":
            r = int(n[10:])
            base = "sp" if r == 13 else _reg_name(r)
            return ({"type": "stack", "base": base, "offset": op.args[0]},
                    f"DW_OP_breg{r} ({_reg_name(r)}) {op.args[0]:+d}")
        if n.startswith("DW_OP_reg") or n == "DW_OP_regx":
            r = op.args[0] if n == "DW_OP_regx" else int(n[9:])
            extra = " (in pieces)" if "DW_OP_piece" in names else ""
            return {"type": "register", "reg": _reg_name(r)}, f"DW_OP_{'regx ' if n == 'DW_OP_regx' else 'reg'}{r} ({_reg_name(r)}){extra}"
        if n.startswith("DW_OP_lit") or n.startswith("DW_OP_const"):
            return {"type": "optimised"}, "constant expression"
        return {"type": "optimised"}, f"unsupported expression {n}"

    def _static_place(self, p, die, attr, ops):
        """Resolve DW_OP_addr / DW_OP_addrx to a section (via relocations in .o)."""
        b = self.b
        op = ops[0]
        plus = sum(o.args[0] for o in ops[1:] if o.op_name == "DW_OP_plus_uconst")
        if b.is_rel:
            res = None
            if op.op_name == "DW_OP_addr":
                data = self.info_raw
                if attr.form == "DW_FORM_exprloc":
                    hl = _uleb_len(data, attr.offset)
                else:
                    hl = {"DW_FORM_block1": 1, "DW_FORM_block2": 2, "DW_FORM_block4": 4}.get(attr.form, 1)
                res = b.resolve_reloc(".debug_info", attr.offset + hl + 1)
            else:  # addrx
                res = b.resolve_reloc(".debug_addr", self.addr_base + op.args[0] * 4)
            if res is None:
                return False
            shndx, off, named = res
            off += plus
            p.section = b.section_name_of_shndx(shndx)
            p.offset = off
            sym = b.sym_at.get((shndx, off)) or named
            if sym is not None and sym.size:
                p.size = sym.size
                p.source = "dwarf+symtab"
            p.symbol = sym.name if sym is not None else None
            sec = b.sections[shndx] if isinstance(shndx, int) else None
        else:
            if op.op_name == "DW_OP_addr":
                addr = op.args[0]
            else:
                o = self.addr_base + op.args[0] * 4
                addr = int.from_bytes(self.addr_raw[o:o + 4], "little")
            addr += plus
            s = b.section_for_addr(addr)
            if s is None:
                return False
            sec = s
            p.section = s.name
            p.addr = addr
            p.offset = addr - s.addr
            sym = b.sym_at.get(("A", addr))
            if sym is not None and sym.size:
                p.size = sym.size
                p.source = "dwarf+symtab"
            p.symbol = sym.name if sym is not None else None
        p.block, p.region = classify_section(p.section, sec.flags if sec else SHF_WRITE,
                                             bool(sec is not None and sec.nobits) or p.section == "COMMON")
        p.loc = {"type": "memory"}
        p.detail = f"0x{p.addr:08x} in {p.section}" if p.addr is not None else f"{p.section} + 0x{p.offset:x}"
        return True

    def _name_fallback(self, p, scope):
        """Match by name (+ scope) when relocations could not be followed."""
        b = self.b
        cands = []
        for s in b.symbols:
            if s.type != "STT_OBJECT" or not s.name:
                continue
            if (s.name == p.name and p.kind != "local") or (scope and s.name == f"{scope}.{p.name}") or \
               re.fullmatch(re.escape(p.name) + r"\.\d+", s.name):
                cands.append(s)
        if scope:
            pref = [s for s in cands if s.name == f"{scope}.{p.name}"]
            cands = pref or cands
        if len(cands) != 1:
            return False
        s = cands[0]
        if b.is_rel:
            p.section = b.section_name_of_shndx(s.shndx)
            p.offset = s.value if s.shndx not in ("SHN_COMMON",) else 0
            sec = b.sections[s.shndx] if isinstance(s.shndx, int) else None
        else:
            sec = b.section_for_addr(s.value)
            p.section = sec.name if sec else ""
            p.addr = s.value
        p.size = s.size or p.size
        p.symbol = s.name
        p.source = "symtab (name match)"
        p.block, p.region = classify_section(p.section, sec.flags if sec else SHF_WRITE,
                                             bool(sec is not None and sec.nobits) or p.section == "COMMON")
        p.loc = {"type": "memory"}
        p.detail = f"symbol {s.name} in {p.section}"
        return True

    def _variable(self, die, scope, frame_base, kind=None):
        if _attr(die, "DW_AT_declaration", follow=False) and "DW_AT_location" not in die.attributes:
            return None
        if _attr(die, "DW_AT_artificial", follow=False):
            return None
        name = _name(die)
        line, f = self._decl(die)
        t = _type_die(die)
        vol, flt, agg = type_flags(t)
        external = bool(_attr(die, "DW_AT_external"))
        loc_attr = die.attributes.get("DW_AT_location")
        anonymous = name is None
        if kind is None:
            kind = "literal" if anonymous else ("global" if external and scope is None else
                                                "static" if scope is None else "local")
        p = Placement(kind, name or "", line, f, scope=scope, type=type_name(t),
                      size=type_size(t), volatile=vol, key=_origin(die).offset, is_float=flt)
        p.symbol = None
        ops = None
        loclist = False
        if loc_attr is not None:
            try:
                loc = self.locparser.parse_from_attribute(loc_attr, self.cu["version"], die)
            except Exception:
                loc = None
            if isinstance(loc, LocationExpr):
                ops = self.exprp.parse_expr(loc.loc_expr)
            elif isinstance(loc, list):
                loclist = True
                entries = [e for e in loc if isinstance(e, LocationEntry)]
                ops = self.exprp.parse_expr(entries[0].loc_expr) if entries else []
            elif loc_attr.form == "DW_FORM_exprloc":
                ops = self.exprp.parse_expr(loc_attr.value)
        if ops and ops[0].op_name in ("DW_OP_addr", "DW_OP_addrx", "DW_OP_GNU_addr_index") and not loclist:
            if kind == "local":
                p.kind = "local_static"
            if not self._static_place(p, die, loc_attr, ops) and not self._name_fallback(p, scope):
                p.loc = {"type": "optimised"}
                p.detail = "address could not be resolved"
                p.block, p.region = "optimised", "NONE"
            elif p.kind != "literal" and not p.symbol and (p.section or "").startswith(".rodata.str") and not anonymous:
                # compiler folded the variable into the string literal it pointed at: no storage of its own
                p.loc = {"type": "optimised"}
                p.detail = "folded into a string literal; the variable has no storage of its own"
                p.block, p.region = "optimised", "NONE"
                p.section = ""
            if anonymous:
                self._literal_bytes(p)
            self.out.append(p)
            return p
        if anonymous:
            return None
        if ops is None:
            cv = _attr(die, "DW_AT_const_value", follow=False)
            # statics without location: maybe kept under a symbol anyway (name match), else optimised
            if kind in ("global", "static", "local"):
                if self._name_fallback(p, scope):
                    self.out.append(p)
                    return p
            p.loc = {"type": "optimised"}
            if cv is not None and isinstance(cv, int):
                p.loc["const_value"] = cv
                p.detail = f"no location; DW_AT_const_value {cv}"
            else:
                p.detail = "no DW_AT_location"
            p.block, p.region = "optimised", "NONE"
            self.out.append(p)
            return p
        d, detail = self._classify_expr(ops, frame_base)
        if loclist:
            p.loc = {"type": "loclist", "first": d}
            p.detail = "location list, first range: " + detail
        else:
            p.loc = d
            p.detail = detail
        first = d
        if first["type"] == "stack":
            p.block, p.region = "stack", "RAM"
            p.offset = first["offset"]
        elif first["type"] == "register":
            p.block, p.region = "registers", "CPU"
        else:
            p.block, p.region = "optimised", "NONE"
            if loclist:
                p.loc = {"type": "loclist", "first": d}
        self.out.append(p)
        return p

    def _literal_bytes(self, p):
        b = self.b
        if not p.section or p.section == "COMMON":
            return
        data = b.section_data(p.section)
        off = p.offset or 0
        end = data.find(b"\0", off)
        if end >= 0:
            p.literal_bytes = data[off:end]
            p.size = end - off + 1

    def _dedupe(self, items):
        best = {}
        order = []
        rank = {"memory": 4, "register": 3, "stack": 3, "loclist": 3, "optimised": 1}
        for p in items:
            k = (p.key, p.kind if p.kind != "local_static" else "local")
            if k not in best:
                best[k] = p
                order.append(k)
            else:
                if rank.get(p.loc.get("type"), 0) > rank.get(best[k].loc.get("type"), 0):
                    p.param_index = p.param_index if p.param_index is not None else best[k].param_index
                    p.arrives_in = p.arrives_in or best[k].arrives_in
                    best[k] = p
        return [best[k] for k in order]


def read_placements(binary: Binary, float_abi: str = "") -> tuple[list[Placement], dict, str]:
    r = DwarfReader(binary)
    r.float_abi = float_abi
    with guard.guarded():
        out = r.run()
    return out, r.typedefs, getattr(r, "producer", "")
