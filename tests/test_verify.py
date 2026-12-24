"""memviz verify: software side, exercised on the unicorn simulator (no hardware).
Also checks the safety rules: dry run opens no probe, out-of-range writes and
TrustZone-enabled boards are refused, backups restore byte-exactly."""
import json
import os

import pytest

from memviz_mcu import toolchains
from memviz_mcu.verify import cli as vcli
from memviz_mcu.verify.firmware import load_board
from memviz_mcu.verify.probes import ProbeError, SimProbe

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
HAVE_CLANG = isinstance(toolchains.available()["clang"], toolchains.Toolchain)
try:
    import unicorn  # noqa: F401
    HAVE_UC = True
except ImportError:
    HAVE_UC = False
need = pytest.mark.skipif(not (HAVE_CLANG and HAVE_UC), reason="needs clang and unicorn")
need_uc = pytest.mark.skipif(not HAVE_UC, reason="needs unicorn")


def test_board_memory_from_linker_script():
    b = load_board("stm32h573i-dk")
    assert b["flash"] == (0x08000000, 2048 * 1024) and b["ram"] == (0x20000000, 256 * 1024)
    tz = [p for p in b["preflight"] if p["name"].endswith("TZEN")][0]
    assert tz["addr"] == "0x40022070" and tz["require"] == "0xc3"


@need
def test_dry_run_opens_no_probe(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("probe opened during a dry run")
    monkeypatch.setattr(vcli, "PyOCDProbe", boom)
    rc = vcli.main(["--board", "stm32h573i-dk", os.path.join(FIX, "example.c"), "--cc", "clang",
                    "--build-dir", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "dry run" in out and "0x08000000..0x08002000" in out


@need
@pytest.mark.parametrize("board", ["sim-cortex-m0", "sim-cortex-m4", "sim-cortex-m33"])
@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_sim_verify(board, opt, tmp_path):
    out = tmp_path / "v.json"
    rc = vcli.main(["--board", board, os.path.join(FIX, "placements.c"), "--cc", "clang", "--opt", opt,
                    "--build-dir", str(tmp_path), "--run", "--json", str(out)])
    m = json.loads(out.read_text())
    v = m["verify"]
    assert rc == 0 and v["passed"], v
    kinds = {c["kind"] for c in v["checks"]}
    assert {"data_init", "bss_zero", "rodata_bytes", "literal_bytes"} <= kinds
    if opt == "O0":
        assert {"stack_local", "heap_range", "param_register"} <= kinds
        names = {c["decl"]: c for c in v["checks"]}
        assert names["local"]["expected"] == "0a000000"
        assert names["a"]["note"] == "arrived in r0" and names["b"]["note"] == "arrived in r1"
    for c in v["checks"]:
        assert set(c) >= {"decl", "kind", "expected", "read", "addr", "ok"}


@need
def test_sim_detects_wrong_model(tmp_path):
    """A wrong expectation must fail: corrupt one .data initialiser in the simulated flash."""
    from memviz_mcu.analyze import analyze_elf
    from memviz_mcu.elfread import Binary
    from memviz_mcu.verify import checks as C
    from memviz_mcu.verify.firmware import build, flash_image
    board = load_board("sim-cortex-m4")
    elf, mp = build(board, [os.path.join(FIX, "example.c")], toolchains.find("clang"), "O0", [], str(tmp_path))
    model = analyze_elf(elf, os.path.join(FIX, "example.c"), ".", "cortex-m4", mapfile=mp)
    b = Binary(elf)
    addr, img = flash_image(b, board["flash"][0], board["flash"][0] + board["flash"][1])
    gi = [d for d in model["decls"] if d["name"] == "global_init"][0]
    lma = next(s["lma"] for s in model["sections"] if s["name"] == ".data")
    img = bytearray(img)
    off = lma - addr + (gi["addr"] - 0x20000000)
    img[off] ^= 0xFF
    p = SimProbe("cortex-m4", [board["flash"], board["ram"]])
    p.program(addr, bytes(img), board["flash"][0], board["flash"][0] + board["flash"][1])
    res = C.run(C.plan(model, b), p, model)
    bad = [c for c in res["checks"] if not c["ok"]]
    assert [c["decl"] for c in bad] == ["global_init"]


@need_uc
def test_program_refuses_out_of_range():
    p = SimProbe("cortex-m4", [(0x08000000, 0x10000), (0x20000000, 0x10000)])
    with pytest.raises(ProbeError):
        p.program(0x0800F000, b"\0" * 0x2000, 0x08000000, 0x08010000)


class FakeTZProbe(SimProbe):
    """Looks like an STM32H5 with TrustZone enabled (TZEN = 0xB4)."""
    def read32(self, addr):
        return {0x40022070: 0xB4000000, 0x40022050: 0x0000ED00}.get(addr, 0)


@need
def test_refuses_trustzone_enabled(tmp_path, monkeypatch):
    written = []
    monkeypatch.setattr(vcli, "_probe", lambda board, uid: FakeTZProbe("cortex-m33", [(0x08000000, 0x40000),
                                                                                       (0x20000000, 0x10000)]))
    monkeypatch.setattr(FakeTZProbe, "program", lambda self, *a: written.append(a))
    rc = vcli.main(["--board", "stm32h573i-dk", os.path.join(FIX, "example.c"), "--cc", "clang",
                    "--build-dir", str(tmp_path), "--run"])
    assert rc == 2 and written == []


@need_uc
def test_backup_and_restore_roundtrip(tmp_path):
    board = load_board("sim-cortex-m4")
    board["id"] = "sim"
    p = SimProbe("cortex-m4", [board["flash"], board["ram"]])
    p.reset_halt = lambda: None
    original = bytes(range(256)) * 32
    p.program(0x08000000, original, 0x08000000, 0x08040000)
    meta_path, meta = vcli._backup(board, p, 0x08000000, len(original), str(tmp_path), {"X": "0x0"})
    p.program(0x08000000, b"\x00" * len(original), 0x08000000, 0x08040000)
    assert vcli._restore(board, p, meta_path)
    assert p.read(0x08000000, len(original)) == original
