"""FLASH/RAM regions from a GNU linker script (MEMORY block) or a GNU ld map file
("Memory Configuration" table), plus usage numbers computed from an ELF."""
from __future__ import annotations

import re

from .elfread import SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE

DEFAULT_FLASH = 0x08000000
DEFAULT_RAM = 0x20000000


def _num(s: str) -> int:
    s = s.strip()
    m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)\s*([KkMm]?)", s)
    if not m:
        # simple expressions like 512K - 16K or 0x08000000 + 0x8000
        parts = re.findall(r"[+-]|0[xX][0-9a-fA-F]+[KkMm]?|\d+[KkMm]?", s)
        total, sign = 0, 1
        for p in parts:
            if p in "+-":
                sign = 1 if p == "+" else -1
            else:
                total += sign * _num(p)
        return total
    v = int(m.group(1), 0)
    mult = {"": 1, "k": 1024, "m": 1024 * 1024}[m.group(2).lower()]
    return v * mult


def parse_ld(path: str) -> dict[str, tuple[int, int]]:
    text = open(path, encoding="utf-8", errors="replace").read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    m = re.search(r"\bMEMORY\s*\{(.*?)\}", text, re.S)
    out = {}
    if not m:
        return out
    for e in re.finditer(r"(\w+)\s*(?:\([^)]*\))?\s*:\s*(?:ORIGIN|org|o)\s*=\s*([^,]+?)\s*,\s*"
                         r"(?:LENGTH|len|l)\s*=\s*([^\n;]+)", m.group(1), re.I):
        out[e.group(1)] = (_num(e.group(2)), _num(e.group(3)))
    return out


def parse_map(path: str) -> dict[str, tuple[int, int]]:
    out = {}
    in_mem = False
    for ln in open(path, encoding="utf-8", errors="replace"):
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


def pick(mem: dict[str, tuple[int, int]], probe_addr: int | None, kind: str):
    """Pick the region holding probe_addr, else by name."""
    if probe_addr is not None:
        for n, (o, l) in mem.items():
            if o <= probe_addr < o + l:
                return n, o, l
    keys = ("FLASH", "ROM", "IROM") if kind == "FLASH" else ("RAM", "SRAM", "IRAM")
    for k in keys:
        for n, (o, l) in mem.items():
            if k in n.upper():
                return n, o, l
    return None


def berkeley_usage(binary) -> dict[str, int]:
    """text/data/bss exactly as `size` (Berkeley) counts them."""
    text = data = bss = 0
    for s in binary.sections:
        if not s.flags & SHF_ALLOC or not s.size:
            continue
        if s.nobits:
            bss += s.size
        elif s.flags & SHF_WRITE:
            data += s.size
        else:
            text += s.size
    return {"text": text, "data": data, "bss": bss}


def build_regions(binary=None, ld: str | None = None, mapfile: str | None = None,
                  mem: dict[str, tuple[int, int]] | None = None):
    """Return the MODEL.md `regions` list (FLASH first, then RAM).
    `mem` is an already parsed region table of a map file (see mapfile.py)."""
    mem, src = (dict(mem), "map") if mem else ({}, "default")
    if not mem and mapfile:
        mem, src = parse_map(mapfile), "map"
    if not mem and ld:
        mem, src = parse_ld(ld), "ld"
    probe_flash = probe_ram = None
    if binary is not None and not binary.is_rel:
        for s in binary.sections:
            if s.alloc and s.size and s.flags & SHF_EXECINSTR and probe_flash is None:
                probe_flash = s.addr
            if s.alloc and s.size and s.flags & SHF_WRITE and probe_ram is None:
                probe_ram = s.addr
    regions = []
    for kind, probe, dflt in (("FLASH", probe_flash, DEFAULT_FLASH), ("RAM", probe_ram, DEFAULT_RAM)):
        p = pick(mem, probe, kind) if mem else None
        if p:
            regions.append({"name": kind, "origin": p[1], "size": p[2], "used": None, "source": src,
                            "ld_name": p[0]})
        else:
            origin = dflt
            if probe is not None:
                origin = probe
            regions.append({"name": kind, "origin": origin, "size": None, "used": None,
                            "source": "elf" if probe is not None else "default"})
    if binary is not None and not binary.is_rel:
        u = berkeley_usage(binary)
        regions[0]["used"] = u["text"] + u["data"]
        regions[1]["used"] = u["data"] + u["bss"]
    return regions
