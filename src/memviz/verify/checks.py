"""Plan and run the on-target checks of `memviz verify` against the JSON model."""
from __future__ import annotations

import os
import struct

from .. import csource
from ..elfread import Binary
from .probes import Probe


def _hex(b: bytes) -> str:
    return b.hex()


# ------------------------------------------------------------------ ELF helpers

def elf_bytes(b: Binary, addr: int, n: int) -> bytes | None:
    """Initial bytes of [addr, addr+n) as stored in the ELF (VMA view)."""
    for s in b.sections:
        if s.alloc and not s.nobits and s.addr <= addr and addr + n <= s.addr + s.size:
            d = b.section_data(s.index)
            return d[addr - s.addr:addr - s.addr + n]
    return None


def symbol(b: Binary, name: str) -> int | None:
    for s in b.symbols:
        if s.name == name:
            return s.value
    return None


def line_rows(b: Binary, source: str):
    """(address, line, prologue_end) rows of the line table that belong to `source`."""
    rows = []
    dw = b.elf.get_dwarf_info(relocate_dwarf_sections=False)
    real = os.path.realpath(source)
    for cu in dw.iter_CUs():
        lp = dw.line_program_for_CU(cu)
        if lp is None:
            continue
        ver = lp.header["version"]
        files = lp.header["file_entry"]
        dirs = lp.header["include_directory"]
        comp = cu.get_top_DIE().attributes.get("DW_AT_comp_dir")
        comp = comp.value.decode() if comp else ""

        def fname(i):
            fe = files[i if ver >= 5 else i - 1]
            n = fe.name.decode()
            di = fe.dir_index
            d = (dirs[di] if ver >= 5 else (comp if di == 0 else dirs[di - 1])) if di < len(dirs) + 1 else comp
            d = d.decode() if isinstance(d, bytes) else d
            p = n if os.path.isabs(n) else os.path.join(d or comp, n)
            return os.path.realpath(p if os.path.isabs(p) else os.path.join(comp, p))

        cache = {}
        for e in lp.get_entries():
            st = e.state
            if st is None or st.end_sequence:
                continue
            f = cache.get(st.file)
            if f is None:
                try:
                    f = cache[st.file] = fname(st.file)
                except Exception:
                    f = cache[st.file] = ""
            if f == real:
                rows.append((st.address, st.line, bool(getattr(st, "prologue_end", False))))
    return rows


def function_points(rows, lo: int, hi: int):
    """(prologue_end_addr, closing_line_addr) inside [lo, hi)."""
    r = sorted((a, l, p) for a, l, p in rows if lo <= a < hi and l)
    if not r:
        return None, None
    pe = next((a for a, l, p in r if p), None)
    if pe is None:
        pe = next((a for a, l, p in r if a > lo), None)
    last_line = max(l for a, l, p in r)
    close = min(a for a, l, p in r if l == last_line)
    return pe, close


# ------------------------------------------------------------------ expected local values

def initialisers(src_text: str) -> dict[tuple[int, str], tuple[str, object]]:
    """(line, name) -> ('int', value) | ('chars', bytes) | ('ptr_literal', bytes) | ('heap', None)."""
    toks = csource.tokenize(src_text)
    out = {}
    for k in range(1, len(toks) - 1):
        if toks[k].text != "=":
            continue
        i = k - 1
        decl_is_array = False
        while i >= 0 and toks[i].text == "]":
            decl_is_array = True
            lvl = 0
            while i >= 0:
                if toks[i].text == "]":
                    lvl += 1
                elif toks[i].text == "[":
                    lvl -= 1
                    if lvl == 0:
                        break
                i -= 1
            i -= 1
        if i < 0 or toks[i].kind != "id":
            continue
        t = toks[i]
        j = k + 1
        init = []
        lvl = 0
        while j < len(toks) and not (toks[j].text in (";", ",") and lvl == 0):
            if toks[j].text in ("(", "{", "["):
                lvl += 1
            elif toks[j].text in (")", "}", "]"):
                lvl -= 1
            init.append(toks[j])
            j += 1
        if len(init) == 1 and init[0].kind == "num":
            try:
                out[(t.line, t.text)] = ("int", int(init[0].text.rstrip("uUlL"), 0))
            except ValueError:
                pass
        elif len(init) == 2 and init[0].text == "-" and init[1].kind == "num":
            try:
                out[(t.line, t.text)] = ("int", -int(init[1].text.rstrip("uUlL"), 0))
            except ValueError:
                pass
        elif init and all(x.kind == "str" for x in init):
            val = b"".join(csource.decode_string(x.text) for x in init)
            out[(t.line, t.text)] = ("chars" if decl_is_array else "ptr_literal", val)
        elif init and init[0].kind == "id" and init[0].text in csource.HEAP_FUNCS:
            out[(t.line, t.text)] = ("heap", None)
        elif len(init) >= 3 and init[0].text == "(" and any(x.text in csource.HEAP_FUNCS for x in init):
            out[(t.line, t.text)] = ("heap", None)
    return out


# ------------------------------------------------------------------ plan

def plan(model: dict, b: Binary) -> dict:
    """Static checks (read at main entry) and per-function checks."""
    static, funcs, skipped = [], {}, []
    for d in model["decls"]:
        if d["location"]["type"] != "memory" or d.get("addr") is None or not d.get("size"):
            continue
        a, n = d["addr"], d["size"]
        if d["block"] == ".data":
            exp = elf_bytes(b, a, n)
            static.append({"decl": d["name"], "kind": "data_init", "addr": a, "size": n, "expected": exp})
        elif d["block"] == ".bss":
            static.append({"decl": d["name"], "kind": "bss_zero", "addr": a, "size": n, "expected": bytes(n)})
        elif d["block"] == ".rodata":
            exp = elf_bytes(b, a, n)
            static.append({"decl": d["name"], "kind": "literal_bytes" if d["kind"] == "literal" else "rodata_bytes",
                           "addr": a, "size": n, "expected": exp})
        elif d["block"] not in (".text",):
            skipped.append({"decl": d["name"], "reason": f"{d['block']} has no defined value at main()"})
    src = open(model["path"], encoding="utf-8", errors="replace").read()
    inits = initialisers(src)
    rows = line_rows(b, model["path"])
    fn = {d["name"]: d for d in model["decls"] if d["kind"] == "function" and d.get("addr") is not None}
    heap_lo, heap_hi = symbol(b, "_heap_start"), symbol(b, "_heap_end")
    for d in model["decls"]:
        if d["kind"] not in ("param", "local"):
            continue
        f = fn.get(d.get("scope"))
        if f is None:
            continue
        loc = d["location"]
        if loc["type"] == "loclist":
            loc = loc["first"]
        if loc["type"] not in ("stack", "register"):
            skipped.append({"decl": d["name"], "reason": f"{d['location']['type']}: nothing to read"})
            continue
        pe, close = function_points(rows, f["addr"], f["addr"] + (f.get("size") or 2))
        e = funcs.setdefault(f["name"], {"entry": f["addr"], "prologue_end": pe, "close": close,
                                         "params": [], "locals": []})
        if d["kind"] == "param":
            if d.get("arrives_in", "").startswith("r") and "-" not in d["arrives_in"] and pe is not None:
                e["params"].append({"decl": d["name"], "loc": loc, "size": min(d.get("size") or 4, 4),
                                    "reg": d["arrives_in"]})
            continue
        init = inits.get((d["line"], d["name"]))
        if init is None:
            skipped.append({"decl": d["name"], "reason": "initial value not a constant in the source"})
            continue
        if loc["type"] != "stack":
            skipped.append({"decl": d["name"], "reason": "kept in a register; value not checked at -O2"})
            continue
        if close is None:
            skipped.append({"decl": d["name"], "reason": "no line-table row for the end of the function"})
            continue
        e["locals"].append({"decl": d["name"], "loc": loc, "size": d.get("size") or 4, "init": init})
    return {"static": static, "funcs": funcs, "skipped": skipped, "heap": (heap_lo, heap_hi)}


# ------------------------------------------------------------------ run

def _base(loc, probe: Probe, entry_sp: int | None):
    base = loc.get("base")
    if base == "fbreg":
        fb = loc.get("frame_base", "?")
        if fb == "CFA":
            if entry_sp is None:
                raise ValueError("CFA needs the entry SP")
            return entry_sp
        reg = fb.rstrip("+-0123456789")
        off = int(fb[len(reg):] or 0)
        return probe.reg(reg) + off
    return probe.reg(base)


def run(p: dict, probe: Probe, model: dict, timeout: float = 3.0) -> dict:
    checks = []
    skipped = list(p["skipped"])
    main = next((d for d in model["decls"] if d["kind"] == "function" and d["name"] == "main"
                 and d.get("addr") is not None), None)
    # 1) static storage at main() entry: startup has copied .data and cleared .bss
    probe.reset_halt()
    if main is not None:
        probe.set_bp(main["addr"])
        hit = probe.run_until_halt(timeout)
        probe.clear_bp(main["addr"])
        if hit is None:
            skipped += [{"decl": c["decl"], "reason": "main() not reached"} for c in p["static"]]
        else:
            for c in p["static"]:
                got = probe.read(c["addr"], c["size"])
                checks.append({"decl": c["decl"], "kind": c["kind"], "expected": _hex(c["expected"] or b""),
                               "read": _hex(got), "addr": c["addr"], "ok": c["expected"] == got})
    heap_lo, heap_hi = p["heap"]
    # 2) per function: entry registers, prologue end (params), end of body (locals)
    for name, f in p["funcs"].items():
        if not f["params"] and not f["locals"]:
            continue
        probe.reset_halt()
        probe.set_bp(f["entry"])
        hit = probe.run_until_halt(timeout)
        probe.clear_bp(f["entry"])
        if hit is None:
            skipped += [{"decl": x["decl"], "reason": f"{name}() never called"} for x in f["params"] + f["locals"]]
            continue
        entry_regs = {f"r{i}": probe.reg(f"r{i}") for i in range(4)}
        entry_sp = probe.reg("sp")
        if f["params"]:
            probe.set_bp(f["prologue_end"])
            hit = probe.run_until_halt(timeout)
            probe.clear_bp(f["prologue_end"])
            for x in f["params"]:
                exp = entry_regs[x["reg"]].to_bytes(4, "little")[:x["size"]]
                if hit is None:
                    skipped.append({"decl": x["decl"], "reason": "prologue end not reached"})
                    continue
                if x["loc"]["type"] == "register":
                    got = (probe.reg(x["loc"]["reg"]) & 0xFFFFFFFF).to_bytes(4, "little")[:x["size"]]
                    where = None
                else:
                    where = _base(x["loc"], probe, entry_sp) + x["loc"]["offset"]
                    got = probe.read(where, x["size"])
                checks.append({"decl": x["decl"], "kind": "param_register", "expected": _hex(exp), "read": _hex(got),
                               "addr": where, "ok": exp == got, "note": f"arrived in {x['reg']}"})
        if f["locals"]:
            probe.set_bp(f["close"])
            hit = probe.run_until_halt(timeout)
            probe.clear_bp(f["close"])
            for x in f["locals"]:
                if hit is None:
                    skipped.append({"decl": x["decl"], "reason": "end of function not reached"})
                    continue
                addr = _base(x["loc"], probe, entry_sp) + x["loc"]["offset"]
                raw = probe.read(addr, x["size"])
                kind, val = x["init"]
                if kind == "int":
                    exp = (val & ((1 << (8 * x["size"])) - 1)).to_bytes(x["size"], "little")
                    checks.append({"decl": x["decl"], "kind": "stack_local", "expected": _hex(exp),
                                   "read": _hex(raw), "addr": addr, "ok": raw == exp})
                elif kind == "chars":
                    exp = (val + b"\0" * x["size"])[:x["size"]]
                    checks.append({"decl": x["decl"], "kind": "stack_local", "expected": _hex(exp),
                                   "read": _hex(raw), "addr": addr, "ok": raw == exp})
                elif kind == "ptr_literal":
                    ptr = int.from_bytes(raw[:4], "little")
                    exp = val + b"\0"
                    try:
                        got = probe.read(ptr, len(exp))
                    except Exception:
                        got = b""
                    flash_lo = model["regions"][0]["origin"]
                    flash_sz = model["regions"][0]["size"] or 1 << 32
                    in_flash = flash_lo <= ptr < flash_lo + flash_sz
                    checks.append({"decl": x["decl"], "kind": "stack_local", "expected": _hex(exp),
                                   "read": _hex(got), "addr": addr, "ok": got == exp and in_flash,
                                   "note": f"pointer 0x{ptr:08x} -> literal in Flash"})
                elif kind == "heap":
                    ptr = int.from_bytes(raw[:4], "little")
                    size = next((d["size"] for d in model["decls"] if d["kind"] == "heap"
                                 and d.get("scope") == name and d["size"]), 1)
                    ok = heap_lo is not None and heap_lo <= ptr and ptr + size <= heap_hi
                    checks.append({"decl": x["decl"], "kind": "heap_range",
                                   "expected": f"{heap_lo or 0:08x}-{heap_hi or 0:08x}",
                                   "read": f"{ptr:08x}", "addr": addr, "ok": ok})
    return {"checks": checks, "skipped": skipped}


def report_text(v: dict) -> str:
    lines = [f"memviz verify: {v['board']} via {v['probe']}",
             f"result: {'PASSED' if v['passed'] else 'FAILED'} "
             f"({sum(c['ok'] for c in v['checks'])}/{len(v['checks'])} checks)", ""]
    lines.append(f"{'':4}{'declaration':22}{'check':15}{'address':12}{'expected':26}read")
    for c in v["checks"]:
        a = f"0x{c['addr']:08x}" if c.get("addr") is not None else "register"
        e, r = c["expected"], c["read"]
        lines.append(f"{'ok' if c['ok'] else 'FAIL':4}{c['decl'][:21]:22}{c['kind']:15}{a:12}"
                     f"{(e[:24] + '..') if len(e) > 26 else e:26}{r[:40]}")
    if v.get("skipped"):
        lines.append("")
        for s in v["skipped"]:
            lines.append(f"skip {s['decl']}: {s['reason']}")
    return "\n".join(lines)
