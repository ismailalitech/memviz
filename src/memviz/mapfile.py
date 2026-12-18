"""Linker map files: which object file contributed how many bytes.

Three formats are read (best effort, text only):

* GNU ld      - input-section lines of "Linker script and memory map"
* armlink     - the "Image component sizes" table (Arm Compiler 5/6, Keil MDK)
* IAR ilink   - "MODULE SUMMARY"

`parse(path)` returns a MapInfo: object -> {class -> bytes} with the classes
text, rodata, data, bss (plus "other" when a GNU section name is not recognised),
and the memory region table {name: (origin, length)}.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import regions as _regions

CLASSES = ("text", "rodata", "data", "bss")
MERGED_STRINGS = "(merged strings)"
MERGED_CONSTANTS = "(merged constants)"


@dataclass
class InputSection:
    """One input-section line of a GNU ld map."""
    out: str        # output section it was placed in (".text")
    name: str       # input section name (".text.main")
    addr: int
    size: int       # bytes it occupies in the image (0 when folded into an earlier section, see parse_gnu)
    obj: str        # object path as the map prints it, "lib.a(member.o)" for archives
    shared: str | None = None   # MERGED_STRINGS / MERGED_CONSTANTS: holds the merged bytes of several objects

    @property
    def owner(self) -> str:
        """Who the bytes are counted for: the object, or the shared row for merged sections."""
        return self.shared or self.obj


@dataclass
class MapInfo:
    kind: str = "unknown"                                   # gnu | armlink | iar | unknown
    objects: dict[str, dict[str, int]] = field(default_factory=dict)
    regions: dict[str, tuple[int, int]] = field(default_factory=dict)
    inputs: list[InputSection] = field(default_factory=list)   # GNU ld only


def _add(objects: dict, obj: str, cls: str, n: int):
    if n:
        row = objects.setdefault(obj, {c: 0 for c in CLASSES})
        row[cls] = row.get(cls, 0) + n


def detect(text: str) -> str:
    if "Image component sizes" in text:
        return "armlink"
    if re.search(r"^\*\*\* MODULE SUMMARY", text, re.M):
        return "iar"
    if "Linker script and memory map" in text or "Memory Configuration" in text:
        return "gnu"
    return "unknown"


def parse(path: str) -> MapInfo:
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    return parse_text(text)


def parse_text(text: str) -> MapInfo:
    kind = detect(text)
    if kind == "gnu":
        return parse_gnu(text)
    if kind == "armlink":
        return parse_armlink(text)
    if kind == "iar":
        return parse_iar(text)
    return MapInfo()


# ---------------------------------------------------------------- GNU ld

_HEX = r"0x[0-9a-fA-F]+"
_G_OUT = re.compile(rf"^(\S+)\s+({_HEX})\s+({_HEX})(?:\s+load address\s+{_HEX})?\s*$")
_G_IN = re.compile(rf"^ (\S+)\s+({_HEX})\s+({_HEX})\s+(\S.*?)\s*$")
_G_NAME = re.compile(r"^( ?)(\S+)\s*$")
_G_FILL = re.compile(rf"^ \*fill\*\s+({_HEX})\s+({_HEX})")
_G_CONT = re.compile(rf"^\s+({_HEX})\s+({_HEX})(?:\s+(\S.*?))?\s*$")

# output sections that never reach the target memory
_G_NOT_LOADED = re.compile(r"^(\.debug|\.zdebug|\.comment|\.ARM\.attributes|\.riscv\.attributes|\.stab|\.symtab|"
                           r"\.strtab|\.shstrtab|\.line|\.gnu\.warning|\.gnu\.attributes|\.note\.GNU-stack|/DISCARD/)")


def gnu_class(out: str, name: str = "") -> str | None:
    """Class of a GNU output section by name (no ELF flags here). None = not loaded."""
    if _G_NOT_LOADED.match(out):
        return None
    for n in (out, name):
        if not n:
            continue
        if n == "COMMON" or re.match(r"\.(s?bss|tbss|noinit|heap|stack|_user_heap_stack)\b", n):
            return "bss"
        if re.match(r"\.(text|init|fini|glue_7t?|vfp11_veneer|v4_bx|iplt|plt)\b", n) and \
           not re.match(r"\.(init|fini)_array", n):
            return "text"
        if re.match(r"\.(s?rodata|ARM\.exidx|ARM\.extab|isr_vector|vectors|eh_frame|gcc_except_table)\b", n):
            return "rodata"
        if re.match(r"\.(s?data|tdata|init_array|fini_array|preinit_array|jcr|got|igot|ctors|dtors|ramfunc)\b", n):
            return "data"
    return "other"


def gnu_regions(text: str) -> dict[str, tuple[int, int]]:
    """The "Memory Configuration" table, same rule as regions.parse_map."""
    out, in_mem = {}, False
    for ln in text.splitlines():
        if ln.startswith("Memory Configuration"):
            in_mem = True
            continue
        if in_mem:
            if ln.startswith("Linker script and memory map"):
                break
            f = ln.split()
            if len(f) >= 3 and f[1].lower().startswith("0x") and f[0] != "*default*":
                out[f[0]] = (int(f[1], 16), int(f[2], 16))
    return out


_G_MERGE = re.compile(r"\.(str\d+\.\d+|cst\d+)$")


def _fold_merged(entries: list, end: int | None):
    """ld merges identical strings and constants of all objects (SEC_MERGE sections such as
    .rodata.str1.1 or .rodata.cst8) into the first such section. The map then prints that
    first section with the merged size and the others with their old size at an address
    where other sections follow. Those others occupy nothing: size 0. When several objects
    were merged the bytes belong to no single object and go to a shared row."""
    heads: dict[str, InputSection] = {}
    for k, (addr, size, sec) in enumerate(entries):
        if sec is None or not size:
            continue
        nxt = entries[k + 1][0] if k + 1 < len(entries) else end
        m = _G_MERGE.search(sec.name)
        key = m.group(1) if m else sec.name
        if nxt is not None and addr + size > nxt:
            sec.size = 0
            head = heads.get(key)
            if head is not None:
                head.shared = MERGED_CONSTANTS if key.startswith("cst") else MERGED_STRINGS
        else:
            heads.setdefault(key, sec)


def parse_gnu(text: str) -> MapInfo:
    """Input-section lines of "Linker script and memory map":
        " .text.foo  0xADDR  0xSIZE path/obj.o"
    and the two-line form where a long section name stands alone on its line."""
    info = MapInfo(kind="gnu", regions=gnu_regions(text))
    lines = text.splitlines()
    start = 0
    for i, ln in enumerate(lines):
        if ln.startswith("Linker script and memory map"):
            start = i + 1
            break
    cur_out = None          # current output section
    pend = None             # ("out" | "in", name) when a name stood alone on its line
    groups: list[list] = []     # per output section: [end address | None, [(addr, size, InputSection | None)]]

    def start_out(name, addr=None, size=None):
        nonlocal cur_out
        cur_out = name
        groups.append([addr + size if addr is not None else None, []])

    def add_in(name, addr, size, obj):
        sec = InputSection(cur_out, name, addr, size, obj)
        info.inputs.append(sec)
        groups[-1][1].append((addr, size, sec))

    for ln in lines[start:]:
        if ln.startswith("Cross Reference Table"):
            break
        if not ln.strip():
            pend = None
            continue
        if pend is not None:
            kind, nm = pend
            pend = None
            m = _G_CONT.match(ln)
            if m:
                addr, size, rest = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
                if kind == "out" and (rest is None or rest.startswith("load address")):
                    start_out(nm, addr, size)
                    continue
                if kind == "in" and rest and cur_out:
                    add_in(nm, addr, size, rest)
                    continue
            elif kind == "out":
                start_out(nm)       # output section that is empty (no address printed)
        if ln[0] != " ":
            m = _G_OUT.match(ln)
            if m:
                start_out(m.group(1), int(m.group(2), 16), int(m.group(3), 16))
                continue
            m = _G_NAME.match(ln)
            if m and "(" not in m.group(2):
                pend = ("out", m.group(2))
            cur_out = None
            continue
        m = _G_IN.match(ln)
        if m:
            nm = m.group(1)
            if cur_out and not nm.startswith("*") and "(" not in nm:
                add_in(nm, int(m.group(2), 16), int(m.group(3), 16), m.group(4))
            continue
        m = _G_FILL.match(ln)
        if m and cur_out:
            groups[-1][1].append((int(m.group(1), 16), int(m.group(2), 16), None))
            continue
        m = _G_NAME.match(ln)
        if m and m.group(1) and not m.group(2).startswith("*") and "(" not in m.group(2):
            pend = ("in", m.group(2))
    for end, entries in groups:
        _fold_merged(entries, end)
    for s in info.inputs:
        cls = gnu_class(s.out, s.name)
        if cls is not None:
            _add(info.objects, s.owner, cls, s.size)
    return info


# ---------------------------------------------------------------- armlink

_A_ROW = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S.*?)\s*$")
_A_REGION = re.compile(rf"Execution Region (\S+) \((?:Exec base|Base): ({_HEX}),.*?Max: ({_HEX})", re.I)


def parse_armlink(text: str) -> MapInfo:
    """"Image component sizes": Code -> text, RO Data -> rodata, RW Data -> data, ZI Data -> bss.
    Object and library-member tables are read. The per-library table repeats the members
    and is skipped."""
    info = MapInfo(kind="armlink")
    for m in _A_REGION.finditer(text):
        base, mx = int(m.group(2), 16), int(m.group(3), 16)
        if mx and mx < 0xFFFFFFFF:
            info.regions.setdefault(m.group(1), (base, mx))
    at = text.find("Image component sizes")
    in_table = False
    for ln in text[at:].splitlines():
        s = ln.strip()
        if s.startswith("Code (inc. data)"):
            in_table = s.endswith("Object Name") or s.endswith("Library Member Name")
            continue
        if not in_table:
            continue
        if s.startswith("---"):
            in_table = False
            continue
        m = _A_ROW.match(ln)
        if m:
            code, _inc, ro, rw, zi, _dbg, name = m.groups()
            for cls, v in (("text", code), ("rodata", ro), ("data", rw), ("bss", zi)):
                _add(info.objects, name, cls, int(v))
    return info


# ---------------------------------------------------------------- IAR ilink

_I_PLACE = re.compile(r'"(\w+)":\s+place in \[from (0x[0-9a-fA-F\']+) to (0x[0-9a-fA-F\']+)\]')
_I_COLS = {"ro code": "text", "rw code": "data", "ro data": "rodata", "rw data": "data"}


def _iar_int(s: str) -> int:
    s = s.replace(" ", "").replace("'", "").replace("\u00a0", "")
    return int(s) if s.isdigit() else 0


def parse_iar(text: str) -> MapInfo:
    """"MODULE SUMMARY": ro code -> text, ro data -> rodata, rw data (and rw code) -> data.
    IAR does not split rw data into initialised and zero-initialised bytes here, so
    bss stays 0. Cells are read by column position (blank = 0, "1 024" = 1024).
    "(abs)" columns (objects at fixed addresses) are not counted."""
    info = MapInfo(kind="iar")
    for m in _I_PLACE.finditer(text):
        lo, hi = (int(x.replace("'", ""), 16) for x in (m.group(2), m.group(3)))
        if hi >= lo:
            info.regions.setdefault(m.group(1), (lo, hi - lo + 1))
    lines = text.splitlines()
    i = next((k for k, ln in enumerate(lines) if ln.startswith("*** MODULE SUMMARY")), None)
    if i is None:
        return info
    cols = None             # [[class | None, start, end)] of the number columns
    group = None            # "lib.a" while inside an archive group
    for k in range(i + 1, len(lines)):
        ln = lines[k]
        s = ln.strip()
        if ln.startswith("*** ") and s.strip("* "):
            break           # next chapter (ENTRY LIST ...)
        if cols is None:
            if s.startswith("Module") and re.search(r"r[ow] (code|data)", ln):
                cols = [[_I_COLS[m.group(0)], m.start(), m.end()] for m in re.finditer(r"r[ow] (?:code|data)", ln)]
                nxt = lines[k + 1] if k + 1 < len(lines) else ""
                for m in re.finditer(r"\(abs\)", nxt):
                    for c in cols:
                        if m.start() < c[2] and m.end() > c[1]:
                            c[0] = None
            continue
        if not s or set(s) <= set("- ") or "(abs)" in s:
            continue
        if s.startswith("Grand Total"):
            break
        if s.startswith("Total:"):
            continue
        m = re.fullmatch(r"(.+?):\s*\[\d+\]", s)
        if m or (s.endswith(":") and not ln.startswith(" ")):
            g = (m.group(1) if m else s[:-1]).replace("\\", "/").rsplit("/", 1)[-1]
            group = g if re.search(r"\.(a|lib)$", g, re.I) else None
            continue
        if not ln.startswith(" "):
            continue
        lead = len(ln) - len(ln.lstrip())
        if s.startswith(("Gaps", "Linker created")):
            name = "Gaps" if s.startswith("Gaps") else "Linker created"
            obj = f"({name.lower()})"
        else:
            name = s.split()[0]
            obj = f"{group}({name})" if group else name
        prev = lead + len(name)
        for cls, _start, end in cols:
            cell = ln[prev:end]
            prev = max(prev, end)
            if cls:
                _add(info.objects, obj, cls, _iar_int(cell))
    return info


def parse_regions(path: str) -> dict[str, tuple[int, int]]:
    """Region table of any supported map (GNU ld goes through regions.parse_map)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if detect(text) in ("gnu", "unknown"):
        return _regions.parse_map(path)
    return parse_text(text).regions
