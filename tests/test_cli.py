import json
import os

import pytest

from memviz_mcu import toolchains
from memviz_mcu.cli import main

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
HAVE = {k: isinstance(v, toolchains.Toolchain) for k, v in toolchains.available().items()}


@pytest.mark.skipif(not HAVE["clang"], reason="clang missing")
def test_cli_json_keeps_objects(tmp_path):
    out = tmp_path / "m.json"
    bd = tmp_path / "build"
    rc = main([os.path.join(FIX, "example.c"), "--cc", "clang", "--cpu", "cortex-m33", "--opt", "O2",
               "--json", str(out), "--build-dir", str(bd)])
    assert rc == 0
    m = json.loads(out.read_text())
    assert m["cpu"] == "cortex-m33" and m["opt"] == "O2" and m["cc"] == "clang"
    assert (bd / "clang-cortex-m33-O2" / "example.o").exists()      # .o files are kept


@pytest.mark.skipif(not HAVE["clang"], reason="clang missing")
def test_cli_compare_skips_missing(tmp_path, capsys):
    out = tmp_path / "m.json"
    rc = main([os.path.join(FIX, "example.c"), "--compare", "gcc,clang", "--json", str(out),
               "--build-dir", str(tmp_path / "b")])
    assert rc == 0
    m = json.loads(out.read_text())
    if HAVE["gcc"]:
        assert m["compare"]["compilers"] == ["gcc", "clang"]
        d = {x["name"]: x for x in m["compare"]["diffs"]}
        # clang drops the unused static, gcc keeps it in .data at -O0
        assert d["static_init"]["per_compiler"]["gcc"]["section"] == ".data"
        assert d["static_init"]["per_compiler"]["clang"]["location"] == "optimised"
    else:
        assert m["compare"]["compilers"] == ["clang"] and m["compare"]["diffs"] == []
        assert "skipping gcc" in capsys.readouterr().err


@pytest.mark.skipif(not HAVE["gcc"], reason="arm-none-eabi-gcc missing")
def test_gcc_fcommon_common_block(tmp_path):
    """gcc -fcommon puts a tentative definition in COMMON; memviz shows it in .bss."""
    out = tmp_path / "m.json"
    src = tmp_path / "c.c"
    src.write_text("int tentative;\nint main(void) { return tentative; }\n")
    main([str(src), "--cc", "gcc", "--cflags=-fcommon", "--json", str(out), "--build-dir", str(tmp_path / "b")])
    d = [x for x in json.loads(out.read_text())["decls"] if x["name"] == "tentative"][0]
    assert d["section"] == "COMMON" and d["block"] == ".bss"


def test_list_compilers(capsys):
    assert main(["--list-compilers"]) == 0
    out = capsys.readouterr().out
    assert "gcc" in out and "clang" in out and "iar" in out


@pytest.mark.skipif(not HAVE["clang"], reason="clang missing")
def test_cc_accepts_toolchain_folder(tmp_path):
    """--cc may be a toolchain folder (e.g. an unpacked Arm GNU / LLVM embedded archive)."""
    import shutil
    (tmp_path / "bin").mkdir()
    os.symlink(shutil.which("clang"), tmp_path / "bin" / "clang")
    tc = toolchains.find(str(tmp_path))
    assert tc.kind == "clang" and tc.exe == str(tmp_path / "bin" / "clang")
    with pytest.raises(toolchains.ToolchainMissing):
        toolchains.find(str(tmp_path / "bin" / "nothing-here"))
