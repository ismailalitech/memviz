"""The JSON model must follow docs/MODEL.md (the renderer builds against it)."""
import json
import os

import pytest

from memviz_mcu import toolchains
from memviz_mcu.analyze import analyze_compile, compare

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
TOP = {"schema", "file", "path", "lines", "mode", "compiler", "cc", "cpu", "opt", "decls", "sections", "regions",
       "load_copy", "compare", "verify", "warnings"}
DECL = {"id", "line", "order", "name", "label", "kind", "block", "section", "region", "size", "location",
        "location_detail", "inferred", "faded", "volatile", "why", "source"}
KINDS = {"global", "static", "local_static", "function", "local", "param", "literal", "heap"}
LOCS = {"memory", "stack", "register", "loclist", "optimised", "heap"}


def check(m):
    assert TOP <= set(m), TOP - set(m)
    assert m["schema"] == 1 and m["mode"] in ("object", "elf")
    ids = set()
    for d in m["decls"]:
        assert DECL <= set(d), (DECL - set(d), d)
        assert d["kind"] in KINDS and d["location"]["type"] in LOCS
        assert d["region"] in ("FLASH", "RAM", "CPU", "NONE")
        assert 1 <= d["line"] <= len(m["lines"])
        assert d["id"] not in ids
        ids.add(d["id"])
        assert isinstance(d["why"], str) and d["why"]
        if d["kind"] == "param":
            assert "arrives_in" in d
        if d["location"]["type"] == "loclist":
            assert d["badge"] == "loclist"
        if d["block"] == "optimised":
            assert d["faded"] and d["region"] == "NONE"
    assert [r["name"] for r in m["regions"]] == ["FLASH", "RAM"]
    json.dumps(m)


def test_example_model_file():
    check(json.load(open(os.path.join(FIX, "model_example.json"))))


@pytest.mark.skipif(not isinstance(toolchains.available()["clang"], toolchains.Toolchain), reason="clang missing")
@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_generated_model(opt, tmp_path):
    tc = toolchains.find("clang")
    check(analyze_compile([os.path.join(FIX, "example.c")], tc, "cortex-m4", opt, [], str(tmp_path)))


@pytest.mark.skipif(not isinstance(toolchains.available()["clang"], toolchains.Toolchain), reason="clang missing")
def test_compare_block(tmp_path):
    """Compare mode with what is installed; with one compiler, compare O0 vs O2 models
    through the same function to exercise the diff logic."""
    tc = toolchains.find("clang")
    m0 = analyze_compile([os.path.join(FIX, "example.c")], tc, "cortex-m4", "O0", [], str(tmp_path))
    m2 = analyze_compile([os.path.join(FIX, "example.c")], tc, "cortex-m4", "O2", [], str(tmp_path))
    c = compare({"clang-O0": m0, "clang-O2": m2})
    assert c["compilers"] == ["clang-O0", "clang-O2"]
    names = {d["name"]: d for d in c["diffs"]}
    assert names["local"]["per_compiler"]["clang-O0"]["location"] == "stack"
    assert names["local"]["per_compiler"]["clang-O2"]["location"] == "optimised"
    assert "optimised" in names["local"]["reason"]
    assert "global_init" not in names        # same placement -> no diff
    for d in c["diffs"]:
        assert set(d["per_compiler"]) == {"clang-O0", "clang-O2"}
        assert set(d["per_compiler"]["clang-O0"]) == {"section", "region", "size", "location"}
