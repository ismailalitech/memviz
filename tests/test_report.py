"""memviz report: placements.c linked with arm-none-eabi-gcc, numbers checked against arm-none-eabi-size."""
import csv
import io
import json
import os
import re

import pytest

from helpers import FIXTURES, build_placements, size_berkeley
from memviz_mcu import reportfmt, sizes, toolchains
from memviz_mcu.cli import main

pytestmark = pytest.mark.skipif(not isinstance(toolchains.available()["gcc"], toolchains.Toolchain),
                                reason="arm-none-eabi-gcc missing")
LD = os.path.join(FIXTURES, "elfproj", "link.ld")
MAPS = os.path.join(FIXTURES, "maps")
FLASH_SIZE, RAM_SIZE = 64 * 1024, 20 * 1024


@pytest.fixture(scope="module")
def fw(tmp_path_factory):
    return build_placements(str(tmp_path_factory.mktemp("fw")))


def test_regions_equal_arm_none_eabi_size(fw):
    elf, mp = fw
    text, data, bss = size_berkeley(elf)
    for kw in ({"mapfile": mp}, {"ld": LD}):
        rep = sizes.analyze(elf, **kw)
        flash, ram = rep["regions"]
        assert rep["totals"] == {"text": text, "data": data, "bss": bss}
        assert (flash["name"], flash["origin"], flash["size"], flash["used"]) == ("FLASH", 0x08000000, FLASH_SIZE, text + data)
        assert (ram["name"], ram["origin"], ram["size"], ram["used"]) == ("RAM", 0x20000000, RAM_SIZE, data + bss)
        assert flash["remaining"] == FLASH_SIZE - text - data and ram["remaining"] == RAM_SIZE - data - bss
        assert flash["percent"] == round(100 * (text + data) / FLASH_SIZE, 1)
        assert flash["source"] == ("map" if "mapfile" in kw else "ld")
    # no map and no linker script: bytes only
    rep = sizes.analyze(elf)
    assert [r["used"] for r in rep["regions"]] == [text + data, data + bss]
    assert [r["size"] for r in rep["regions"]] == [None, None] and rep["regions"][0]["percent"] is None
    assert reportfmt.headline(rep) == f"Flash {text + data:,} B, RAM {data + bss:,} B"


def test_sections_symbols_and_files_from_map(fw):
    elf, mp = fw
    text, data, bss = size_berkeley(elf)
    rep = sizes.analyze(elf, mapfile=mp)
    by_class = {c: sum(s["size"] for s in rep["sections"] if s["class"] == c) for c in sizes.CLASSES}
    assert by_class["text"] + by_class["rodata"] == text and by_class["data"] == data and by_class["bss"] == bss
    sec = {s["name"]: s for s in rep["sections"]}
    assert sec[".bss"]["class"] == "bss" and sec[".data"]["addr"] == 0x20000000 and sec[".text"]["class"] == "text"
    sym = {s["name"]: s for s in rep["symbols"]}
    assert (sym["rx_buffer"]["size"], sym["rx_buffer"]["section"], sym["rx_buffer"]["file"]) == (256, ".bss", "placements.o")
    assert sym["malloc"]["file"] == "startup.o" and sym["sink"]["file"] == "sink.o" and sym["main"]["class"] == "text"
    assert rep["symbols"][0]["name"] == "rx_buffer"            # largest first
    assert [s["size"] for s in rep["symbols"]] == sorted((s["size"] for s in rep["symbols"]), reverse=True)
    # per-file table: GNU map input sections, every byte accounted for
    assert rep["attribution"] == "gnu-map"
    files = {f["file"]: f for f in rep["files"]}
    assert {"placements.o", "startup.o", "sink.o"} <= set(files)
    assert files["placements.o"]["bss"] >= 256 and files["placements.o"]["data"] == data
    assert files["sink.o"]["text"] > 0 and files["sink.o"]["total"] == files["sink.o"]["text"]
    for c in sizes.CLASSES:
        assert sum(f[c] for f in rep["files"]) == by_class[c]
    assert files[sizes.UNATTRIBUTED]["bss"] >= 0x800           # heap and stack reserved by the linker script


def test_files_from_dwarf_without_map(fw):
    elf, _ = fw
    rep = sizes.analyze(elf, ld=LD)
    assert rep["attribution"] == "dwarf"
    sym = {s["name"]: s for s in rep["symbols"]}
    assert sym["rx_buffer"]["file"] == "placements.c" and sym["Reset_Handler"]["file"] == "startup.c"
    files = {f["file"]: f for f in rep["files"]}
    assert files["placements.c"]["bss"] >= 256 and files["sink.c"]["text"] == sym["sink"]["size"]
    for c in sizes.CLASSES:
        assert sum(f[c] for f in rep["files"]) == sum(s["size"] for s in rep["sections"] if s["class"] == c)


def test_files_from_armlink_and_iar_maps(fw):
    elf, _ = fw
    rep = sizes.analyze(elf, mapfile=os.path.join(MAPS, "armlink.map"))
    assert rep["attribution"] == "armlink-map"
    assert {f["file"]: f for f in rep["files"]}["main.o"]["text"] == 308
    assert [(r["ld_name"], r["size"]) for r in rep["regions"]] == [("ER_IROM1", 0x100000), ("RW_IRAM1", 0x20000)]
    assert {s["name"]: s for s in rep["symbols"]}["rx_buffer"]["file"] == "placements.c"   # symbols: DWARF
    rep = sizes.analyze(elf, mapfile=os.path.join(MAPS, "iar.map"))
    assert rep["attribution"] == "iar-map" and rep["regions"][0]["size"] == 0x100000
    assert {f["file"]: f for f in rep["files"]}["uart.o"]["data"] == 1024


def test_budget_exit_codes(fw, capsys):
    elf, mp = fw
    text, data, bss = size_berkeley(elf)
    base = ["report", "--elf", elf, "--map", mp]
    assert main(base + ["--budget", "flash=90%", "--budget", "ram=80%", "--budget", ".bss=16K"]) == 0
    assert "Budgets: all 3 within limits." in capsys.readouterr().out
    # exactly at the limit passes, one byte less fails
    assert main(base + ["--budget", f"flash={text + data}", "--budget", f"RAM={data + bss}"]) == 0
    assert main(base + ["--budget", f"flash={text + data - 1}"]) == 2
    capsys.readouterr()
    # fail on a percentage
    assert main(base + ["--budget", "flash=90%", "--budget", "ram=1%"]) == 2
    cap = capsys.readouterr()
    assert "Budget exceeded: ram uses" in cap.out and "limit 1% (204 B)" in cap.out
    assert "Budget exceeded: ram" in cap.err and "flash" not in cap.err
    # fail on bytes: a section and a region
    assert main(base + ["--budget", ".bss=100"]) == 2
    assert "Budget exceeded: .bss uses 280 B, limit 100 B, over by 180 B." in capsys.readouterr().out
    assert main(base + ["--budget", "flash=0x100"]) == 2
    assert main(["report", elf, "--ld", LD, "--budget", "FLASH=1K", "--budget", "ram=1M"]) == 0
    capsys.readouterr()


def test_usage_errors_exit_1(fw, capsys, tmp_path):
    elf, mp = fw
    for extra in (["--budget", ".nosuchsection=1K"], ["--budget", "flash"], ["--budget", "flash=lots"],
                  ["--budget", "flash=-5%"], ["--budget", ".bss=50%"]):
        assert main(["report", "--elf", elf, "--map", mp] + extra) == 1, extra
        assert "memviz report: error:" in capsys.readouterr().err
    assert main(["report", "--elf", elf, "--budget", "flash=90%"]) == 1      # percentage without a region size
    assert "needs a region of known size" in capsys.readouterr().err
    assert main(["report", "--elf", str(tmp_path / "missing.elf")]) == 1
    notelf = tmp_path / "not.elf"
    notelf.write_text("hello")
    assert main(["report", "--elf", str(notelf)]) == 1
    assert main(["report", "--elf", elf, "--map", str(tmp_path / "missing.map")]) == 1
    capsys.readouterr()
    for argv in (["report"], ["report", "--elf", elf, "--format", "xml"], ["report", "--elf", elf, "--top", "-1"]):
        with pytest.raises(SystemExit) as e:
            main(argv)
        assert e.value.code == 1
    capsys.readouterr()


def test_markdown_for_pull_requests(fw, capsys):
    elf, mp = fw
    text, data, bss = size_berkeley(elf)
    assert main(["report", "--elf", elf, "--map", mp, "--format", "md", "--top", "5", "--budget", "flash=90%"]) == 0
    md = capsys.readouterr().out
    lines = md.splitlines()
    flash, ram = text + data, data + bss
    assert lines[0] == (f"**Flash {100 * flash / FLASH_SIZE:.1f}% ({flash:,} / 65,536 B), "
                        f"RAM {100 * ram / RAM_SIZE:.1f}% ({ram:,} / 20,480 B)**")
    assert re.fullmatch(r"\*\*Flash \d+\.\d% \([\d,]+ / [\d,]+ B\), RAM \d+\.\d% \([\d,]+ / [\d,]+ B\)\*\*", lines[0])
    assert "| Region | Origin | Size | Used | Used % | Remaining |" in lines
    assert "| Budget | Limit | Used | Result |" in lines and "| Section | Address | Size | Class |" in lines
    # symbol and file tables are folded, with the blank line GitHub needs after <summary>
    assert md.count("<details>") == 2 and md.count("</details>") == 2
    i = lines.index("<summary>Top 5 symbols by size (of %d)</summary>" % sizes.analyze(elf)["symbol_count"])
    assert lines[i - 1] == "<details>" and lines[i + 1] == "" and lines[i + 2] == "| Symbol | Section | Size | File |"
    assert lines[i + 4] == "| `rx_buffer` | `.bss` | 256 | placements.o |"
    assert sum(1 for ln in lines if ln.startswith("| `")) == 5
    j = lines.index("<summary>Size per file (from the GNU ld map)</summary>")
    assert lines[j + 2] == "| File | text | rodata | data | bss | Total |" and lines[j + 3].startswith("|:---|---:")
    assert lines.index("| FLASH | 0x08000000 | 65,536 | %s | %.1f%% | %s |" % (
        f"{flash:,}", 100 * flash / FLASH_SIZE, f"{FLASH_SIZE - flash:,}")) < i


def test_csv_json_text_and_output_file(fw, capsys, tmp_path):
    elf, mp = fw
    text, data, bss = size_berkeley(elf)
    assert main(["report", "--elf", elf, "--map", mp, "--format", "csv", "--top", "3"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == ",".join(reportfmt.CSV_COLUMNS)
    assert out.splitlines()[0].startswith("kind,name,address,size,used,percent,remaining,class,section,file,")
    rows = list(csv.DictReader(io.StringIO(out)))
    kinds = [r["kind"] for r in rows]
    assert kinds.count("region") == 2 and kinds.count("symbol") == 3 and "section" in kinds and "file" in kinds
    assert (rows[0]["name"], int(rows[0]["used"]), int(rows[0]["size"])) == ("FLASH", text + data, FLASH_SIZE)
    f = [r for r in rows if r["kind"] == "file" and r["name"] == "placements.o"][0]
    assert int(f["size"]) == sum(int(f[c]) for c in sizes.CLASSES)

    dst = tmp_path / "r.json"
    assert main(["report", "--elf", elf, "--map", mp, "--format", "json", "--top", "4", "-o", str(dst),
                 "--budget", "ram=80%"]) == 0
    assert f"wrote {dst}" in capsys.readouterr().out
    doc = json.loads(dst.read_text())
    assert doc["schema"] == 1 and doc["kind"] == "report" and doc["ok"] is True
    assert len(doc["symbols"]) == 4 and doc["symbol_count"] > 4
    assert set(doc["symbols"][0]) == {"name", "addr", "size", "section", "class", "file"}
    assert set(doc["regions"][0]) == {"name", "ld_name", "origin", "size", "used", "percent", "remaining", "source"}
    assert set(doc["files"][0]) == {"file", "text", "rodata", "data", "bss", "total"}
    assert doc["budgets"] == [{"name": "ram", "kind": "region", "target": "RAM", "limit": "80%",
                               "limit_bytes": RAM_SIZE * 80 // 100, "used": data + bss, "ok": True, "over": 0}]

    assert main(["report", "--elf", elf, "--ld", LD, "--top", "0"]) == 0        # text is the default, 0 = all symbols
    out = capsys.readouterr().out
    assert out.startswith(f"memviz report: {elf}\nFlash ") and "Size per file (from DWARF)" in out
    assert f"text {text:,}, data {data:,}, bss {bss:,} B" in out and "local_static_const" in out


def test_value_parsing():
    assert [sizes.parse_size(s) for s in ("4096", "0x1000", "4K", "4k", "4KB", "4KiB", "1M", "1.5K", "0")] == \
        [4096, 4096, 4096, 4096, 4096, 4096, 1 << 20, 1536, 0]
    assert sizes.parse_limit("flash=87.5%", "--budget") == ("flash", "percent", 87.5)
    assert sizes.parse_limit(".bss = 16K", "--budget") == (".bss", "bytes", 16384)
    for bad in ("12 parsecs", "", "K", "-4"):
        with pytest.raises(sizes.UsageError):
            sizes.parse_size(bad)


def test_short_names():
    n = sizes.short_names(["/w/proj/build/src/main.o", "/w/proj/build/drv/uart.o",
                           "/opt/gcc/lib/libc.a(lib_a-memcpy.o)", "C:\\proj\\Obj\\x.a(y.o)", "linker stubs"])
    assert n["/w/proj/build/src/main.o"] == "src/main.o" and n["/w/proj/build/drv/uart.o"] == "drv/uart.o"
    assert n["/opt/gcc/lib/libc.a(lib_a-memcpy.o)"] == "libc.a(lib_a-memcpy.o)"
    assert n["C:\\proj\\Obj\\x.a(y.o)"] == "x.a(y.o)" and n["linker stubs"] == "linker stubs"
    assert sizes.short_names(["/a/b/only.c"]) == {"/a/b/only.c": "only.c"}


def test_nested_symbols_are_counted_once():
    """libgcc style: __aeabi_dsub starts 4 bytes before __adddf3 and both end at the same address."""
    syms = [{"name": "__adddf3", "addr": 0x104, "size": 630}, {"name": "__aeabi_dsub", "addr": 0x100, "size": 634},
            {"name": "next", "addr": 0x37A, "size": 10}, {"name": "inner", "addr": 0x37C, "size": 4}]
    assert [(s["name"], n) for s, n in sizes.own_bytes(syms)] == \
        [("__aeabi_dsub", 634), ("__adddf3", 0), ("next", 10), ("inner", 0)]
