"""ELF mode: 3 .c files + startup + linker script + map, linked with arm-none-eabi-ld."""
import json
import os
import subprocess

import pytest

from helpers import objdump_syms, size_berkeley
from memviz_mcu import toolchains
from memviz_mcu.analyze import analyze_elf
from memviz_mcu.cli import main as cli_main

PROJ = os.path.join(os.path.dirname(__file__), "fixtures", "elfproj")
TCS = toolchains.available()
STUBS = os.path.join(os.path.dirname(toolchains.__file__), "stubs")


def build(tmp, cc, opt):
    tc = TCS[cc]
    objs = []
    for f in ("main.c", "uart.c", "buffers.c", "startup.c"):
        o = os.path.join(tmp, f.replace(".c", ".o"))
        flags = toolchains.base_flags(tc, "cortex-m4", opt) + ["-I", PROJ]
        if cc == "clang":
            flags += ["-isystem", STUBS]
        if cc == "gcc":
            flags += ["-fno-builtin"]
        subprocess.run([tc.exe] + flags + [os.path.join(PROJ, f), "-o", o], check=True)
        objs.append(o)
    elf, mp = os.path.join(tmp, "app.elf"), os.path.join(tmp, "app.map")
    subprocess.run(["arm-none-eabi-ld", "-T", os.path.join(PROJ, "link.ld"), "-Map", mp, "-o", elf] + objs,
                   check=True)
    return elf, mp


PARAMS = [pytest.param(cc, opt, id=f"{cc}-{opt}",
                       marks=pytest.mark.skipif(not isinstance(TCS[cc], toolchains.Toolchain),
                                                reason=f"{cc}: {TCS[cc]}"))
          for cc in ("gcc", "clang") for opt in ("O0", "O2")]


@pytest.mark.parametrize("cc,opt", PARAMS)
def test_elf_usage_matches_size(cc, opt, tmp_path):
    elf, mp = build(str(tmp_path), cc, opt)
    m = analyze_elf(elf, os.path.join(PROJ, "main.c"), PROJ, mapfile=mp)
    text, data, bss = size_berkeley(elf)
    flash, ram = m["regions"]
    assert (flash["name"], ram["name"]) == ("FLASH", "RAM")
    assert flash["used"] == text + data
    assert ram["used"] == data + bss
    assert (flash["origin"], flash["size"], ram["origin"], ram["size"]) == (0x08000000, 64 * 1024, 0x20000000, 20 * 1024)
    assert flash["source"] == "map"
    # same numbers from the linker script instead of the map
    m2 = analyze_elf(elf, os.path.join(PROJ, "main.c"), PROJ, ld=os.path.join(PROJ, "link.ld"))
    assert [r["size"] for r in m2["regions"]] == [64 * 1024, 20 * 1024]
    # .data load copy from the program headers
    lc = m["load_copy"]
    syms = objdump_syms(elf)
    assert not lc["explanatory"] and lc["vma"] == 0x20000000
    assert lc["lma"] == syms["_sidata"][3] if "_sidata" in syms else lc["lma"] >= 0x08000000


@pytest.mark.parametrize("cc,opt", PARAMS)
def test_elf_addresses_match_symbols(cc, opt, tmp_path):
    elf, mp = build(str(tmp_path), cc, opt)
    m = analyze_elf(elf, os.path.join(PROJ, "main.c"), PROJ, mapfile=mp)
    syms = objdump_syms(elf)
    assert m["mode"] == "elf" and m["file"] == "main.c" and m["cc"] == cc
    found = {d["name"]: d for d in m["decls"]}
    for n, blk in (("global_init", ".data"), ("global_zero", ".bss"), ("banner", ".rodata"),
                   ("greeting", ".data"), ("reset_count", ".noinit"), ("main", ".text")):
        d = found[n]
        assert d["block"] == blk
        sec, size, flags, addr = syms[n]
        assert d["addr"] == addr & ~1 and d["section"] == sec
    lit = found['"Hi there"']
    assert lit["block"] == ".rodata" and 0x08000000 <= lit["addr"] < 0x08010000
    heap = [d for d in m["decls"] if d["kind"] == "heap"]
    assert heap and heap[0]["size"] == 64
    # source auto-picked from main() when no file is given
    m3 = analyze_elf(elf, None, PROJ)
    assert m3["file"] == "main.c"


def test_elf_cli_json(tmp_path):
    if not isinstance(TCS["clang"], toolchains.Toolchain):
        pytest.skip("clang missing")
    elf, mp = build(str(tmp_path), "clang", "O0")
    out = tmp_path / "m.json"
    assert cli_main(["main.c", "--elf", elf, "--src-root", PROJ, "--map", mp, "--json", str(out)]) == 0
    m = json.loads(out.read_text())
    assert m["regions"][0]["used"] == sum(size_berkeley(elf)[:2])
