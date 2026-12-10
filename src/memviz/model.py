"""Build the JSON model (docs/MODEL.md) from analysed binaries + the source file."""
from __future__ import annotations

import os

from . import csource
from .elfread import Binary, Placement, read_placements, classify_section, SHF_WRITE, SHF_EXECINSTR
from .regions import build_regions

SCHEMA = 1


def _same_file(a: str | None, b: str) -> bool:
    if not a:
        return False
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return os.path.basename(a) == os.path.basename(b)


def _fmt_size(n):
    return f"{n} B"


def why(d: dict) -> str:
    k, blk, loc = d["kind"], d["block"], d["location"]
    t = loc["type"]
    vol = " volatile only stops the compiler from caching it; it does not change the section." \
        if d.get("volatile") else ""
    if k == "heap":
        return "Allocated by %s at run time; the size is read from the source, so it is inferred." % loc["call"]
    if k == "literal":
        if d["faded"]:
            return "No separate copy of this string is left in the binary."
        how = "found by content" if d["inferred"] else "listed in DWARF"
        return f"String literal: an anonymous read-only array in {d['section']} ({how})."
    if k == "function":
        if d["faded"]:
            return "No code of its own: " + d["location_detail"] + "."
        return "Function code lives in Flash (" + d["section"] + ")."
    if t == "optimised":
        if "const_value" in loc:
            return f"Optimised away: every use was replaced by the constant {loc['const_value']}."
        if d.get("source") == "source-scan":
            return "Declared in the source, but the compiler emitted no symbol and no debug entry for it."
        return "Optimised away: the compiler kept no storage for it."
    if k == "param":
        base = f"Arrives in {d.get('arrives_in', '?')} (AAPCS)"
        if t == "register":
            return base + f" and stays in {loc['reg']}."
        if t == "stack":
            return base + "; the function stores it in its stack frame."
        return base + "; it moves between registers and the stack."
    if t == "loclist":
        return "Lives in registers or on the stack, and the place changes during the function."
    if t == "register":
        return f"The compiler keeps it in {loc['reg']}: no memory address at all."
    if t == "stack":
        return "Automatic variable: lives in the function's stack frame while the function runs."
    # static storage
    pre = "Function-local static: lives for the whole program, like a global. " if k == "local_static" else ""
    if blk == ".data":
        return pre + "Starts with a non-zero value: needs RAM, plus a Flash copy of the start value." + vol
    if blk == ".bss":
        return pre + "No initial value (or zero): RAM cleared at reset, costs no Flash." + vol
    if blk == ".rodata":
        return pre + "Read-only (const): stays in Flash, costs no RAM." + vol
    if blk == ".text":
        return pre + "Placed with the code in Flash." + vol
    return pre + f"Put in the custom section {d['section']} (section attribute or linker script)." + vol


def _label(d: dict) -> str:
    k = d["kind"]
    if k == "heap":
        return (f"{d['size']} B" if d["size"] is not None else "? B") + " (runtime)"
    if k == "literal":
        s = d["name"]
        return s if len(s) <= 14 else s[:12] + "\u2026\""
    nm = d["name"] + ("()" if k == "function" else "")
    if k == "param" and d.get("arrives_in"):
        nm += f" ({d['arrives_in']})"
    if k != "function" and d.get("size") is not None and d["size"] >= 16:
        nm += f" {d['size']} B"
    return nm


def _quote(b: bytes) -> str:
    s = b.decode("utf-8", "replace")
    s = s.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace('"', '\\"')
    return f'"{s}"'


def _placement_dict(p: Placement) -> dict:
    d = {"line": p.line, "name": p.name, "kind": p.kind, "type": p.type, "block": p.block,
         "section": p.section if p.block not in ("stack", "registers", "optimised") else "",
         "region": p.region, "size": p.size, "location": p.loc, "location_detail": p.detail,
         "inferred": False, "faded": p.block == "optimised", "volatile": p.volatile, "source": p.source}
    if p.scope:
        d["scope"] = p.scope
    if getattr(p, "symbol", None) and p.block != "optimised":
        d["symbol"] = p.symbol
    if p.addr is not None and p.block not in ("stack", "registers", "optimised"):
        d["addr"] = p.addr
    if p.offset is not None and p.block != "optimised" and p.block != "registers":
        d["offset"] = p.offset
    if p.loc.get("type") == "loclist":
        d["badge"] = "loclist"
    if p.kind == "param":
        d["arrives_in"] = p.arrives_in or "?"
    return d


def _rodata_ranges(b: Binary):
    """(section name, data, excluded byte set) for read-only data sections."""
    out = []
    for s in b.sections:
        if not s.alloc or s.nobits or s.flags & (SHF_WRITE | SHF_EXECINSTR) or not s.size:
            continue
        blk, reg = classify_section(s.name, s.flags, False)
        if blk != ".rodata":
            continue
        data = b.section_data(s.index)
        excl = []
        for sym in b.symbols:
            if sym.type == "STT_OBJECT" and sym.size and sym.name and not sym.name.startswith(".L") \
                    and not sym.name.startswith("__const.") and not sym.name.startswith(".str"):
                if b.is_rel and sym.shndx == s.index:
                    excl.append((sym.value, sym.value + sym.size))
                elif not b.is_rel and s.addr <= sym.value < s.addr + s.size:
                    excl.append((sym.value - s.addr, sym.value - s.addr + sym.size))
        out.append((s, data, excl))
    # prefer string-merge sections
    out.sort(key=lambda x: (0 if ".str" in x[0].name else 1))
    return out


def _find_literal(b: Binary, value: bytes):
    needle = value + b"\0"
    for s, data, excl in _rodata_ranges(b):
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            if not any(a <= i < e or a < i + len(needle) <= e for a, e in excl):
                return s, i
            start = i + 1
    return None


def build_model(binaries: list[Binary], source: str, *, compiler: str, cc: str, cpu: str, opt: str,
                mode: str, ld: str | None = None, mapfile: str | None = None, float_abi: str = "",
                warnings: list[str] | None = None, elf_path: str | None = None) -> dict:
    src_text = open(source, encoding="utf-8", errors="replace").read()
    lines = src_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    placements: list[Placement] = []
    typedefs: dict[str, int] = {}
    main_bin = None
    for b in binaries:
        ps, td, _ = read_placements(b, float_abi)
        typedefs.update(td)
        mine = [p for p in ps if _same_file(p.file, source)]
        if mine and main_bin is None:
            main_bin = b
        placements += mine
    if main_bin is None:
        main_bin = binaries[0]

    toks = csource.tokenize(src_text)
    decls: list[dict] = []
    dwarf_lits = [p for p in placements if p.kind == "literal"]
    used_dw = set()
    src_decls = csource.find_source_decls(toks, set(typedefs))
    static_lines = {(d.line, d.name) for d in src_decls if d.is_static}

    for p in placements:
        if p.kind == "literal":
            continue
        d = _placement_dict(p)
        if d["kind"] == "local" and (p.line, p.name) in static_lines:
            d["kind"] = "local_static"
        decls.append(d)

    # string literals
    for lit in csource.find_literals(toks):
        if lit.array_init:
            continue
        match = None
        for i, p in enumerate(dwarf_lits):
            if i not in used_dw and p.line == lit.line and p.literal_bytes == lit.value:
                match = p
                used_dw.add(i)
                break
        name = _quote(lit.value)
        base = {"line": lit.line, "name": name, "kind": "literal", "type": f"char[{len(lit.value) + 1}]",
                "size": len(lit.value) + 1, "volatile": False}
        if lit.scope:
            base["scope"] = lit.scope
        if match is not None:
            d = _placement_dict(match)
            d.update(name=name, kind="literal", type=base["type"])
            if lit.scope:
                d["scope"] = lit.scope
            d["source"] = "dwarf"
            decls.append(d)
            continue
        found = _find_literal(main_bin, lit.value)
        if found:
            s, off = found
            blk, reg = classify_section(s.name, s.flags, False)
            d = dict(base, block=blk, section=s.name, region=reg, location={"type": "memory"},
                     inferred=True, faded=False, source="content-match", offset=off,
                     location_detail=f"found in {s.name} (matched by content)")
            if not main_bin.is_rel:
                d["addr"] = s.addr + off
            decls.append(d)
        else:
            decls.append(dict(base, block="optimised", section="", region="NONE",
                              location={"type": "optimised"}, inferred=True, faded=True,
                              source="content-match",
                              location_detail="bytes not found as a separate object in read-only data"))

    # heap
    for h in csource.find_heap_calls(toks, typedefs):
        d = {"line": h.line, "name": f"{h.call}({h.args})", "kind": "heap", "block": "heap", "section": "",
             "region": "RAM", "size": h.size, "inferred": True, "faded": False, "volatile": False,
             "location": {"type": "heap", "call": h.call, "size_expr": h.args},
             "location_detail": f"{h.call}({h.args}) at run time", "source": "source-scan"}
        if h.scope:
            d["scope"] = h.scope
        decls.append(d)

    # declarations that left no trace in the binary
    have = {(d["line"], d["name"]) for d in decls} | {d["name"] for d in decls if d["kind"] != "literal"}
    for sd in src_decls:
        if (sd.line, sd.name) in have or sd.name in have:
            continue
        kind = ("local_static" if sd.is_static else "local") if sd.in_function else ("static" if sd.is_static
                                                                                    else "global")
        d = {"line": sd.line, "name": sd.name, "kind": kind, "block": "optimised", "section": "",
             "region": "NONE", "size": None, "inferred": True, "faded": True, "volatile": False,
             "location": {"type": "optimised"}, "source": "source-scan",
             "location_detail": "no symbol and no DWARF entry (not emitted)"}
        if sd.scope:
            d["scope"] = sd.scope
        decls.append(d)

    prio = {"function": 0, "param": 1, "global": 2, "static": 2, "local_static": 2, "local": 2,
            "literal": 3, "heap": 4}
    decls = [d for d in decls if d.get("line")]
    decls.sort(key=lambda d: (d["line"], prio[d["kind"]],
                              d.get("_pi", 0)))
    # params by index: stable sort above keeps DWARF order, which is parameter order
    per_line: dict[int, int] = {}
    for i, d in enumerate(decls):
        d["id"] = f"d{i}"
        d["order"] = per_line.get(d["line"], 0)
        per_line[d["line"]] = d["order"] + 1
        d["label"] = _label(d)
        d["why"] = why(d)

    # sections
    sections = []
    for b in binaries:
        for s in b.sections:
            if not s.alloc or not s.size:
                continue
            blk, reg = classify_section(s.name, s.flags, s.nobits)
            e = {"name": s.name, "block": blk, "region": reg, "size": s.size,
                 "type": "NOBITS" if s.nobits else "PROGBITS"}
            if b.is_rel:
                e["file"] = os.path.basename(b.path)
            else:
                e["addr"] = s.addr
            sections.append(e)
    regions = build_regions(main_bin if mode == "elf" else None, ld=ld, mapfile=mapfile)
    load_copy = _load_copy(binaries, mode)
    if mode == "elf":
        for e in sections:
            lma = _lma(binaries[0], e)
            if lma is not None and lma != e["addr"] and e["type"] == "PROGBITS":
                e["lma"] = lma
    model = {"schema": SCHEMA, "file": os.path.basename(source), "path": os.path.abspath(source),
             "lines": lines, "mode": mode, "compiler": compiler, "cc": cc, "cpu": cpu, "opt": opt,
             "decls": decls, "sections": sections, "regions": regions, "load_copy": load_copy,
             "compare": None, "verify": None, "warnings": list(warnings or [])}
    if elf_path:
        model["elf"] = os.path.abspath(elf_path)
    return model


def _lma(b: Binary, e):
    for seg in b.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        if seg["p_vaddr"] <= e["addr"] < seg["p_vaddr"] + max(seg["p_memsz"], 1):
            return seg["p_paddr"] + (e["addr"] - seg["p_vaddr"])
    return None


def _load_copy(binaries, mode):
    if mode == "elf":
        b = binaries[0]
        data = [s for s in b.sections if s.alloc and not s.nobits and s.flags & SHF_WRITE and s.size]
        if not data:
            return None
        first = min(data, key=lambda s: s.addr)
        lma = _lma(b, {"addr": first.addr})
        return {"size": sum(s.size for s in data), "vma": first.addr, "lma": lma, "explanatory": False}
    size = sum(s.size for b in binaries for s in b.sections
               if s.alloc and not s.nobits and s.flags & SHF_WRITE and s.size)
    return {"size": size, "explanatory": True} if size else None
