"""Every fixture x every installed compiler x Cortex-M0/M4/M33 x -O0/-O2/-Os.
Placements are asserted against `objdump -t` and against the SPEC table.
Compilers that are not installed (arm-none-eabi-gcc today) are SKIPPED and
activate automatically once installed."""
import os

import pytest

from helpers import objdump_syms, section_bytes
from memviz_mcu import toolchains
from memviz_mcu.analyze import analyze_compile

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
FIXTURES = ["example.c", "placements.c", "structs.c", "big300.c"]
CPUS = ["cortex-m0", "cortex-m4", "cortex-m33"]
OPTS = ["O0", "O2", "Os"]
TCS = toolchains.available()


def _params():
    for cc in toolchains.KINDS:
        tc = TCS[cc]
        missing = not isinstance(tc, toolchains.Toolchain)
        for cpu in CPUS:
            for opt in OPTS:
                for fx in FIXTURES:
                    yield pytest.param(cc, cpu, opt, fx, id=f"{cc}|{cpu}|{opt}|{fx}",
                                       marks=pytest.mark.skipif(missing, reason=f"{cc}: {tc}" if missing else ""))


def by(model, name, kind=None):
    c = [d for d in model["decls"] if d["name"] == name and (kind is None or d["kind"] == kind)]
    assert c, f"{name} missing from model"
    return c[0]


def loc(d):
    return d["location"]["type"]


def check_generic(model, obj):
    syms = objdump_syms(obj)
    claimed = set()
    for d in model["decls"]:
        if d["kind"] in ("heap",):
            assert d["inferred"], d
            continue
        if d["kind"] == "literal":
            if loc(d) == "memory":
                data = section_bytes(obj, d["section"])
                text = d["name"][1:-1].encode().decode("unicode_escape").encode("latin-1")
                assert data[d["offset"]:d["offset"] + len(text) + 1] == text + b"\0", d
                assert d["block"] == ".rodata"
            continue
        if loc(d) == "memory":
            sym = d.get("symbol")
            assert sym, f"memory placement without symbol: {d}"
            assert sym in syms, f"{sym} not in objdump"
            sec, size, flags, _ = syms[sym]
            exp_sec = "*COM*" if d["section"] == "COMMON" else d["section"]
            assert sec == exp_sec, (d["name"], sec, d["section"])
            if d["kind"] != "function":
                assert size == d["size"], (d["name"], size, d["size"])
            claimed.add(sym)
        elif d["faded"] and d["kind"] in ("global", "static", "local_static"):
            # 'optimised away' must be true: no object symbol under any of its names
            names = {d["name"], f"{d.get('scope')}.{d['name']}"}
            hits = [n for n in syms if n in names or n.rsplit(".", 1)[0] == d["name"] and n.rsplit(".", 1)[-1].isdigit()]
            hits = [n for n in hits if "O" in syms[n][2]]
            assert not hits, f"{d['name']} reported optimised but objdump has {hits}"
    # nothing missing: every named object/function defined in the .o is in the model
    for name, (sec, size, flags, _) in syms.items():
        if sec in ("*UND*", "*ABS*") or name.startswith((".L", "__const.", "$")) or name == sec:
            continue
        if ("O" in flags or "F" in flags) and "d" not in flags:
            assert name in claimed, f"objdump has {name} ({sec}) but the model does not place it"


def check_table(model, fx, cc, opt):
    O0 = opt == "O0"
    reg_like = ("register", "loclist", "optimised")
    if fx in ("example.c", "placements.c"):
        exp = {"global_init": ".data", "global_uninit": ".bss", "global_zero": ".bss", "rx_buffer": ".bss",
               "global_const": ".rodata", "message": ".rodata", "ptr1": ".data", "ptr2": ".rodata", "ptr3": ".bss"}
        for n, blk in exp.items():
            assert by(model, n)["block"] == blk, (n, by(model, n))
        assert by(model, "rx_buffer")["size"] == 256 and by(model, "rx_buffer")["label"] == "rx_buffer 256 B"
        assert by(model, "message")["size"] == 6
        for lit, ptr in (('"Embedded"', "ptr1"), ('"ARM"', "ptr2")):
            l = by(model, lit, "literal")
            assert l["block"] == ".rodata" and l["line"] == by(model, ptr)["line"]
            assert l["order"] > by(model, ptr)["order"]
        si = by(model, "static_init")
        if fx == "placements.c" or cc == "gcc" and O0:
            assert si["block"] == ".data"
        else:
            assert si["block"] in (".data", "optimised")
            if si["block"] == "optimised":
                assert si["faded"]
        calls, seed = by(model, "calls"), by(model, "seed")
        assert calls["kind"] == seed["kind"] == "local_static"
        if O0 or fx == "placements.c":
            assert calls["block"] == ".bss" and seed["block"] == ".data"
        else:
            assert calls["block"] in (".bss", "optimised") and seed["block"] in (".data", "optimised")
        local = by(model, "local")
        if O0:
            assert loc(local) == "stack" and local["location"]["base"] in ("fbreg", "sp", "r7")
        elif fx == "example.c":
            assert loc(local) in reg_like
        # char buf[] = "Hello": never a separate literal on that line
        bl = by(model, "buf")["line"]
        assert not [d for d in model["decls"] if d["line"] == bl and d["kind"] == "literal"]
        p = by(model, "p")
        plit = [d for d in model["decls"] if d["line"] == p["line"] and d["kind"] == "literal"]
        assert len(plit) == 1
        if O0:
            assert loc(p) == "stack" and plit[0]["block"] == ".rodata"
        if fx == "placements.c":
            assert plit[0]["block"] == ".rodata"
        dyn = by(model, "dyn")
        heap = [d for d in model["decls"] if d["kind"] == "heap"]
        assert len(heap) == 1 and heap[0]["size"] == 40 and heap[0]["inferred"] and heap[0]["line"] == dyn["line"]
        assert heap[0]["label"] == "40 B (runtime)"
        if O0:
            assert loc(dyn) == "stack"
        a, b = by(model, "a", "param"), by(model, "b", "param")
        assert (a["arrives_in"], b["arrives_in"]) == ("r0", "r1")
        if not O0:
            assert loc(a) in reg_like + ("stack",)
        assert by(model, "add", "function")["block"] == ".text"
    if fx == "placements.c":
        t = by(model, "tick_count")
        assert t["block"] == ".bss" and t["volatile"]
        nb = by(model, "boot_magic")
        assert nb["block"] == ".noinit" and nb["section"] == ".noinit" and nb["region"] == "RAM"
        lsc = by(model, "local_static_const")
        assert lsc["block"] in (".rodata", "optimised")
    if fx == "structs.c":
        for n, blk in (("last_packet", ".bss"), ("defaults", ".data"), ("factory", ".rodata")):
            d = by(model, n)
            assert d["block"] == blk and d["size"] == 20 and d["label"] == f"{n} 20 B", d
    if fx == "big300.c":
        assert len([d for d in model["decls"] if d["kind"] == "function"]) >= 24
        assert all(1 <= d["line"] <= 300 for d in model["decls"])


@pytest.mark.parametrize("cc,cpu,opt,fx", list(_params()))
def test_matrix(cc, cpu, opt, fx, tmp_path):
    tc = TCS[cc]
    model = analyze_compile([os.path.join(FIX, fx)], tc, cpu, opt, [], str(tmp_path))
    obj = os.path.join(tmp_path, f"{cc}-{cpu}-{opt}", fx.replace(".c", ".o"))
    assert model["cc"] == cc and model["cpu"] == cpu and model["opt"] == opt
    check_generic(model, obj)
    check_table(model, fx, cc, opt)
