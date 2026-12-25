"""How much can the debug info of a linked image be trusted?

Shared by `presence` and `tz`. Both turn "DWARF says nothing about X" into a statement, and that is only allowed
when the DWARF is intact and complete: a section can be damaged, compressed in a way that pyelftools cannot
read, reduced (-g1, -gline-tables-only) or split into .dwo files."""
from __future__ import annotations

import posixpath
import re

from elftools.dwarf.descriptions import describe_form_class

from .elfread import Binary
from .guard import Budget, DwarfBudgetError, children, guarded  # noqa: F401  (re-exported)

# sections that are a chain of units, each with a length field: (accepted versions or None)
_CHAINS = {".debug_info": (2, 3, 4, 5), ".debug_line": (2, 3, 4, 5), ".debug_aranges": (2,), ".debug_frame": None,
           ".debug_rnglists": (5,), ".debug_loclists": (5,), ".debug_types": (4,)}
# DIEs that -g1 / -gline-tables-only units do not have
_TYPE_TAGS = {"DW_TAG_base_type", "DW_TAG_formal_parameter", "DW_TAG_pointer_type", "DW_TAG_structure_type",
              "DW_TAG_typedef", "DW_TAG_union_type", "DW_TAG_enumeration_type", "DW_TAG_subroutine_type"}


def describe(e: Exception) -> str:
    return f"{type(e).__name__}: {e}" if str(e) else type(e).__name__


def section_damage(b: Binary) -> list[str]:
    """Sections whose content is not in the file, and symbols without a usable name table."""
    out = []
    for s in b.sections:
        if s.index and s.size and s.type not in ("SHT_NOBITS", "SHT_NULL") and s.offset + s.size > len(b._bytes):
            out.append(f"section {s.name} reaches beyond the end of the file")
    if any("\ufffd" in s.name for s in b.symbols):
        out.append("symbol names are not valid text")
    return out


def open_dwarf(b: Binary):
    """(DWARFInfo or None, [problems]). Never raises."""
    if not b.has_dwarf:
        return None, []
    bad = [f"section {s.name} has no content (NOBITS)" for s in b.sections
           if s.name.startswith(".debug_") and s.nobits and s.size]
    try:
        dw = b.elf.get_dwarf_info()
    except Exception as e:                          # zstd, damaged compression header, ...
        return None, bad + [f"debug info cannot be read ({describe(e)})"]
    if dw.debug_info_sec is None:
        return None, bad + ["debug info cannot be read (no .debug_info content)"]
    for name, versions in _CHAINS.items():
        sec = getattr(dw, name[1:] + "_sec", None)
        if sec is not None and not _chain_ok(sec.stream.getvalue(), versions):
            bad.append(f"section {name} is damaged")
    return dw, bad


def _chain_ok(data: bytes, versions) -> bool:
    pos, n = 0, len(data)
    while pos + 4 <= n:
        length, head = int.from_bytes(data[pos:pos + 4], "little"), 4
        if length == 0xFFFFFFFF:
            length, head = int.from_bytes(data[pos + 4:pos + 12], "little"), 12
        elif length >= 0xFFFFFFF0:
            return False
        if length == 0:                             # terminator or padding
            pos += head
            continue
        if pos + head + length > n:
            return False
        if versions and int.from_bytes(data[pos + head:pos + head + 2], "little") not in versions:
            return False
        pos += head + length
    return not any(data[pos:])


def text(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def _string(die, attr: str) -> str:
    """String attribute, "" when it is not there. Raises when it is not text (damaged .debug_str)."""
    if attr not in die.attributes:
        return ""
    v = die.attributes[attr].value
    if not isinstance(v, bytes) or not v or re.search(rb"[\x00-\x1f\x7f]", v) or "\ufffd" in text(v):
        raise ValueError(f"{attr} of the entry at 0x{die.offset:x} is not readable")
    return text(v)


def die_names(die) -> set[str]:
    return {_string(die, a) for a in ("DW_AT_name", "DW_AT_linkage_name", "DW_AT_MIPS_linkage_name")
            if a in die.attributes}


def _join(base: str, p: str) -> str:
    p = p.replace("\\", "/")
    if not p:
        return ""
    if not (p.startswith("/") or re.match(r"[A-Za-z]:/", p)):
        p = posixpath.join(base.replace("\\", "/"), p)
    return posixpath.normpath(p)


class Unit:
    """What a compile unit says about itself."""

    def __init__(self, dw, cu):
        self.dw, self.cu = dw, cu
        self.top = top = cu.get_top_DIE()
        at = top.attributes
        self.comp_dir = _string(top, "DW_AT_comp_dir")
        self.name = _join(self.comp_dir, _string(top, "DW_AT_name"))
        self.producer = _string(top, "DW_AT_producer")
        lang = at["DW_AT_language"].value if "DW_AT_language" in at else None
        self.asm = self.producer.startswith("GNU AS") or lang == 0x8001
        self.lto = self.producer.startswith("GNU GIMPLE") or bool(re.search(r"(?:^|\s)-flto(?:[=\s]|$)", self.producer))
        self.split = ("DW_AT_GNU_dwo_name" in at or "DW_AT_dwo_name" in at or top.tag == "DW_TAG_skeleton_unit")
        self.gnu_c = self.producer.startswith("GNU C")
        self.has_types = False                      # set by see()
        self._files = None

    def see(self, die):
        """Call for each DIE: finds out whether the unit has type information."""
        if not self.has_types and (die.tag in _TYPE_TAGS or "DW_AT_prototyped" in die.attributes
                                   or "DW_AT_type" in die.attributes):
            self.has_types = True

    @property
    def reduced(self) -> bool:
        """Function names only (-g1, -gline-tables-only) or the real content in a .dwo file."""
        return self.split or (not self.asm and (not self.has_types
                                                or re.search(r"(?:^|\s)-g(?:gdb)?1(?:\s|$)", self.producer) is not None))

    @property
    def files(self) -> dict[int, str]:
        """File table of the line program: index -> path. Raises when the table is damaged."""
        if self._files is None:
            lp = self.dw.line_program_for_CU(self.cu)
            self._files = {}
            if lp is not None:
                v5 = lp.header["version"] >= 5
                dirs = [text(d) if isinstance(d, bytes) else text(d.DW_LNCT_path)
                        for d in lp.header["include_directory"]]
                if not v5:
                    dirs.insert(0, self.comp_dir)
                for i, fe in enumerate(lp.header["file_entry"]):
                    d = _join(self.comp_dir, dirs[fe.dir_index]) if fe.dir_index < len(dirs) else self.comp_dir
                    self._files[i if v5 else i + 1] = _join(d, text(fe.name))
        return self._files


def code_ranges(dw, cu, die) -> tuple[list[tuple[int, int]], bool]:
    """([(start, end)], dropped). A range that starts at 0 or 1 is the linker's mark for a removed section: it is not
    code of this image (address 0 holds the vector table or nothing), and `dropped` is True."""
    at = die.attributes
    found = []
    if "DW_AT_ranges" in at:
        rl = dw.range_lists()
        top = cu.get_top_DIE().attributes
        base = top["DW_AT_low_pc"].value if "DW_AT_low_pc" in top else 0
        gone = base < 2 and "DW_AT_high_pc" in top      # a unit with one code section, and that one was removed
        for e in rl.get_range_list_at_offset(at["DW_AT_ranges"].value, cu=cu) if rl else ():
            if hasattr(e, "base_address"):
                base, gone = e.base_address, e.base_address < 2
            else:
                off = 0 if getattr(e, "is_absolute", False) else base
                if e.begin_offset != e.end_offset and not (gone and not getattr(e, "is_absolute", False)):
                    found.append((e.begin_offset + off, e.end_offset + off))
                else:
                    found.append((0, 0))
    elif "DW_AT_low_pc" in at:
        lo = at["DW_AT_low_pc"].value
        hi = at.get("DW_AT_high_pc")
        end = lo + 1 if hi is None else hi.value if describe_form_class(hi.form) == "address" else lo + hi.value
        found.append((lo, end))
    good = [(lo & ~1, hi) for lo, hi in found if lo > 1 and hi > lo]
    return good, bool(found) and not good
