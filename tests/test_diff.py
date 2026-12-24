"""memviz diff: placements.c against a variant with a larger array and one new table."""
import json
import os
import re

import pytest

from helpers import FIXTURES, GROWN_FLASH, GROWN_RAM, build_placements, size_berkeley
from memviz_mcu import sizes, toolchains
from memviz_mcu.cli import main

pytestmark = pytest.mark.skipif(not isinstance(toolchains.available()["gcc"], toolchains.Toolchain),
                                reason="arm-none-eabi-gcc missing")
LD = os.path.join(FIXTURES, "elfproj", "link.ld")


@pytest.fixture(scope="module")
def builds(tmp_path_factory):
    root = tmp_path_factory.mktemp("diff")
    old = build_placements(str(root / "old"))
    new = build_placements(str(root / "new"), grown=True)
    return old, new


def _diff(builds, maps=True):
    (oe, om), (ne, nm) = builds
    a = sizes.analyze(oe, mapfile=om if maps else None, ld=None if maps else LD)
    b = sizes.analyze(ne, mapfile=nm if maps else None, ld=None if maps else LD)
    return sizes.diff(a, b)


def test_deltas_equal_arm_none_eabi_size(builds):
    (oe, _), (ne, _) = builds
    t0, d0, b0 = size_berkeley(oe)
    t1, d1, b1 = size_berkeley(ne)
    d = _diff(builds)
    flash, ram = d["regions"]
    assert (flash["old"], flash["new"], flash["delta"]) == (t0 + d0, t1 + d1, GROWN_FLASH)
    assert (ram["old"], ram["new"], ram["delta"]) == (d0 + b0, d1 + b1, GROWN_RAM)
    assert flash["size"] == 64 * 1024 and ram["percent_new"] == round(100 * (d1 + b1) / (20 * 1024), 1)
    assert d["totals"]["bss"] == {"old": b0, "new": b1, "delta": GROWN_RAM}
    sec = {s["name"]: s for s in d["sections"]}
    assert sec[".bss"]["delta"] == GROWN_RAM and sec[".rodata"]["delta"] == GROWN_FLASH
    assert sec[".text"]["delta"] == 0 and sec[".data"]["delta"] == 0


def test_grown_and_added_symbols(builds):
    d = _diff(builds)
    assert d["symbol_changes"] == {"added": 1, "removed": 0, "grown": 1, "shrunk": 0}
    first, second = d["symbols"]                               # sorted by absolute delta
    assert first == {"name": "rx_buffer", "section": ".bss", "file": "placements.o", "old": 256,
                     "new": 256 + GROWN_RAM, "delta": GROWN_RAM, "status": "grown"}
    assert second == {"name": "extra_table", "section": ".rodata", "file": "placements.o", "old": 0,
                      "new": GROWN_FLASH, "delta": GROWN_FLASH, "status": "added"}
    assert d["files"] == [{"file": "placements.o", "old": d["files"][0]["old"],
                           "new": d["files"][0]["old"] + GROWN_RAM + GROWN_FLASH, "delta": GROWN_RAM + GROWN_FLASH,
                           "text": 0, "rodata": GROWN_FLASH, "data": 0, "bss": GROWN_RAM}]
    # the other way round: shrunk and removed
    (oe, om), (ne, nm) = builds
    r = sizes.diff(sizes.analyze(ne, mapfile=nm), sizes.analyze(oe, mapfile=om))
    assert [(s["name"], s["status"], s["delta"]) for s in r["symbols"]] == \
        [("rx_buffer", "shrunk", -GROWN_RAM), ("extra_table", "removed", -GROWN_FLASH)]


def test_attribution_from_dwarf_matches_between_build_folders(builds):
    d = _diff(builds, maps=False)
    assert d["attribution"] == "dwarf"
    assert [(s["name"], s["file"], s["delta"]) for s in d["symbols"]] == \
        [("rx_buffer", "placements.c", GROWN_RAM), ("extra_table", "placements.c", GROWN_FLASH)]
    assert [(f["file"], f["delta"], f["bss"], f["rodata"]) for f in d["files"]] == \
        [("placements.c", GROWN_RAM + GROWN_FLASH, GROWN_RAM, GROWN_FLASH)]


def test_growth_limit_exit_codes(builds, capsys):
    (oe, om), (ne, nm) = builds
    base = ["diff", oe, ne, "--map-old", om, "--map-new", nm]
    assert main(base) == 0
    assert main(base + ["--fail-on-growth", "flash=1K", "--fail-on-growth", "ram=2K", "--fail-on-growth", ".bss=1024"]) == 0
    assert "Growth limits: all 3 kept." in capsys.readouterr().out
    assert main(base + ["--fail-on-growth", "flash=1K", "--fail-on-growth", "ram=0"]) == 2
    cap = capsys.readouterr()
    assert "Growth limit exceeded: ram changed by +1,024 B, allowed 0 B." in cap.out
    assert "Growth limit exceeded: ram" in cap.err and "flash" not in cap.err
    assert main(base + ["--fail-on-growth", f"flash={GROWN_FLASH - 1}"]) == 2
    assert main(base + ["--fail-on-growth", ".bss=1023"]) == 2
    assert main(base + ["--fail-on-growth", "ram=10%"]) == 2          # 10% of the old RAM use is less than 1 KB
    assert main(base + ["--fail-on-growth", "ram=90%"]) == 0
    # a build that got smaller never trips a limit
    assert main(["diff", ne, oe, "--fail-on-growth", "flash=0", "--fail-on-growth", "ram=0"]) == 0
    capsys.readouterr()
    assert main(base + ["--fail-on-growth", ".nosuch=0"]) == 1
    assert main(base + ["--fail-on-growth", "ram"]) == 1
    assert main(["diff", oe, os.path.join(os.path.dirname(ne), "missing.elf")]) == 1
    assert "memviz diff: error:" in capsys.readouterr().err
    with pytest.raises(SystemExit) as e:
        main(["diff", oe])
    assert e.value.code == 1
    capsys.readouterr()


def test_markdown_for_pull_requests(builds, capsys):
    (oe, om), (ne, nm) = builds
    t0, d0, b0 = size_berkeley(oe)
    t1, d1, b1 = size_berkeley(ne)
    assert main(["diff", oe, ne, "--map-old", om, "--map-new", nm, "--format", "md", "--fail-on-growth", "flash=1K"]) == 0
    md = capsys.readouterr().out
    lines = md.splitlines()
    assert lines[0] == (f"**Flash +512 B ({t0 + d0:,} -> {t1 + d1:,} B, {100 * (t1 + d1) / 65536:.1f}% of 65,536 B), "
                        f"RAM +1,024 B ({d0 + b0:,} -> {d1 + b1:,} B, {100 * (d1 + b1) / 20480:.1f}% of 20,480 B)**")
    assert re.fullmatch(r"\*\*Flash [+-][\d,]+ B \(.*\), RAM [+-][\d,]+ B \(.*\)\*\*", lines[0])
    assert "| Region | Old | New | Delta | Old % | New % |" in lines
    assert "| Limit on | Allowed | Delta | Result |" in lines and "| flash | +1,024 B | +512 B | ok |" in lines
    assert "| Section | Class | Old | New | Delta |" in lines and "| .bss | bss | 280 | 1,304 | +1,024 B |" in lines
    assert md.count("<details>") == 2 and md.count("</details>") == 2
    i = lines.index("<summary>Symbols: 1 added, 0 removed, 1 grown, 0 shrunk</summary>")
    assert lines[i + 1] == "" and lines[i + 2] == "| Symbol | Change | Old | New | Delta | File |"
    assert lines[i + 4] == "| `rx_buffer` | grown | 256 | 1,280 | +1,024 B | placements.o |"
    assert lines[i + 5] == "| `extra_table` | added | 0 | 512 | +512 B | placements.o |"
    j = lines.index("<summary>Files changed: 1 (from the GNU ld map)</summary>")
    assert lines[j + 2] == "| File | Old | New | Delta | text | rodata | data | bss |"
    assert lines[j + 4].endswith("| +1,536 B | 0 B | +512 B | 0 B | +1,024 B |")


def test_json_text_top_and_same_build(builds, capsys, tmp_path):
    (oe, om), (ne, nm) = builds
    dst = tmp_path / "d.json"
    assert main(["diff", oe, ne, "--map-old", om, "--map-new", nm, "--format", "json", "--top", "1", "-o", str(dst),
                 "--fail-on-growth", "ram=0"]) == 2
    doc = json.loads(dst.read_text())
    assert doc["schema"] == 1 and doc["kind"] == "diff" and doc["ok"] is False
    assert doc["old"] == {"elf": oe, "map": om} and doc["new"] == {"elf": ne, "map": nm}
    assert [s["name"] for s in doc["symbols"]] == ["rx_buffer"] and doc["symbol_changes"]["added"] == 1
    assert doc["limits"] == [{"name": "ram", "kind": "region", "target": "RAM", "limit": "0", "limit_bytes": 0,
                              "delta": GROWN_RAM, "ok": False, "over": GROWN_RAM}]
    capsys.readouterr()
    assert main(["diff", oe, ne, "--ld", LD, "--top", "1"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"memviz diff: {oe} -> {ne}\nFlash +512 B (")
    assert "(top 1 of 2 by size of change)" in out and "extra_table" not in out
    # the same build twice: nothing changed
    assert main(["diff", oe, oe, "--map-old", om, "--map-new", om, "--fail-on-growth", "flash=0", "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("**Flash 0 B (") and "No symbol changed size." in out and "<details>" not in out


def test_mixed_attribution_leaves_out_file_deltas(builds):
    (oe, om), (ne, _) = builds
    d = sizes.diff(sizes.analyze(oe, mapfile=om), sizes.analyze(ne))
    assert d["files"] == [] and any("per-file deltas are left out" in w for w in d["warnings"])
    assert [s["name"] for s in d["symbols"]] == ["rx_buffer", "extra_table"]
