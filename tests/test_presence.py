"""memviz presence: every state and reason, built with arm-none-eabi-gcc and linked with GNU ld."""
import json
import os
import shutil
import subprocess

import pytest

from helpers import FIXTURES
from memviz import presence, toolchains
from memviz.cli import main

pytestmark = pytest.mark.skipif(not isinstance(toolchains.available()["gcc"], toolchains.Toolchain),
                                reason="arm-none-eabi-gcc missing")
LD = os.path.join(FIXTURES, "elfproj", "link.ld")

LIB = """int parse_tlv(const unsigned char *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
int never_called(int a) { return a * 7; }
#if 0
int compiled_out_fn(int a) { return a + 1; }
#endif
"""
UNLINKED = "int unlinked_fn(int a) { return a * 5; }\n"
MAIN = """extern int parse_tlv(const unsigned char *p, int n);
volatile unsigned char *const IN = (volatile unsigned char *)0x20000000;
static int tlv_sum(const unsigned char *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
int main(void) { return parse_tlv((const unsigned char *)IN, (int)IN[20]) + tlv_sum((const unsigned char *)IN, (int)IN[21]); }
"""


def _build(root, name, opt="-O2", g="-g", gc=True, strip=False):
    tc = toolchains.find("gcc")
    d = os.path.join(root, name)
    os.makedirs(d, exist_ok=True)
    files = {"lib.c": LIB, "unlinked.c": UNLINKED, "main.c": MAIN,
             "startup.c": open(os.path.join(FIXTURES, "elfproj", "startup.c")).read()}
    objs = {}
    for fn, text in files.items():
        c = os.path.join(d, fn)
        with open(c, "w") as f:
            f.write(text)
        o = c[:-2] + ".o"
        flags = [tc.exe, "-mcpu=cortex-m4", "-mthumb", opt, "-ffunction-sections", "-fno-builtin", "-c", c, "-o", o]
        if g:
            flags.insert(1, g)
        subprocess.run(flags, check=True)
        objs[fn] = o
    linked = [objs[k] for k in ("main.c", "lib.c", "startup.c")]       # unlinked.c is not linked
    elf, mp = os.path.join(d, "app.elf"), os.path.join(d, "app.map")
    subprocess.run([tc.exe, "-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-T", LD, f"-Wl,-Map={mp}"]
                   + (["-Wl,--gc-sections"] if gc else []) + ["-o", elf] + linked, check=True)
    if strip:
        subprocess.run(["arm-none-eabi-strip", "-s", elf], check=True)
    return d, elf, mp


@pytest.fixture(scope="module")
def img(tmp_path_factory):
    return _build(str(tmp_path_factory.mktemp("presence")), "g")


def _one(img, fn, file=None, **kw):
    d, elf, mp = img
    return presence.analyze(elf, [(fn, file)], kw.pop("map", mp), **kw)[0]


def test_present_symbol(img):
    r = _one(img, "parse_tlv", "lib.c")
    assert r["status"] == "present" and r["reason"] == ""
    assert any(e.startswith("symtab: parse_tlv defined, size") for e in r["evidence"])
    assert any("kept" in e for e in r["evidence"])


def test_absent_object_not_linked(img):
    r = _one(img, "unlinked_fn", "unlinked.c")
    assert (r["status"], r["reason"]) == ("absent", "object_not_linked")
    assert any(e.startswith("scope:") for e in r["evidence"])


def test_absent_section_gc_discarded(img):
    r = _one(img, "never_called", "lib.c")
    assert (r["status"], r["reason"]) == ("absent", "section_gc_discarded")
    assert any("Discarded" in e for e in r["evidence"])


def test_compiled_out_needs_source(img):
    d = img[0]
    r = _one(img, "compiled_out_fn", "lib.c", source_root=d)
    assert (r["status"], r["reason"]) == ("absent", "compiled_out")
    # without the source text the same facts are NOT enough: stay inconclusive
    r = _one(img, "compiled_out_fn", "lib.c")
    assert r["status"] == "inconclusive" and r["reason"] == "possible_inline"


def test_inlined_static_is_present(img):
    r = _one(img, "tlv_sum", "main.c")
    assert r["status"] == "present"
    assert any("inlined_subroutine" in e for e in r["evidence"])


def test_possible_inline_stays_inconclusive(img):
    """Linked object, static function, no symbol and no section: never reported absent."""
    r = _one(img, "no_such_function_anywhere", "lib.c")
    assert (r["status"], r["reason"]) == ("inconclusive", "possible_inline")


def test_no_map_never_absent(img):
    r = _one(img, "unlinked_fn", "unlinked.c", map=None)
    assert r["status"] == "inconclusive"
    r = _one(img, "never_called", "lib.c", map=None)
    assert r["status"] == "inconclusive"


def test_no_source_file_never_object_absent(img):
    r = _one(img, "unlinked_fn")
    assert r["status"] == "inconclusive"


def test_stripped(tmp_path):
    if not shutil.which("arm-none-eabi-strip"):
        pytest.skip("arm-none-eabi-strip missing")
    img = _build(str(tmp_path), "s", strip=True)
    r = _one(img, "unlinked_fn", "unlinked.c")
    assert (r["status"], r["reason"]) == ("inconclusive", "stripped")
    # the map still proves the kept section
    assert _one(img, "parse_tlv", "lib.c")["status"] == "present"


def test_no_debug(tmp_path):
    img = _build(str(tmp_path), "n", g=None, gc=True)
    r = _one(img, "no_such_function_anywhere", "lib.c")
    assert (r["status"], r["reason"]) == ("inconclusive", "no_debug")


def test_no_debug_blocks_absence(tmp_path):
    img = _build(str(tmp_path), "n2", g=None)
    # absence needs DWARF proof of no inlined instance: without -g nothing is absent
    for fn, f in (("unlinked_fn", "unlinked.c"), ("never_called", "lib.c")):
        assert _one(img, fn, f)["status"] == "inconclusive"


def test_lto_from_map():
    text = ("Discarded input sections\n\nMemory Configuration\n\nLinker script and memory map\n\n"
            ".text 0x0 0x10\n .text.foo 0x0 0x10 /tmp/ccXX.ltrans0.ltrans.o\n")
    lm = presence.LinkMap(text)
    assert lm.lto


def test_lto_blocks_absence():
    p = {"function": "f", "file": "a.c", "symtab": "absent", "symtab_detail": "", "dwarf": "none",
         "dwarf_detail": "", "die_present": False, "cu_for_file": True, "map": "object_absent",
         "map_detail": "", "stripped": False, "lto": True, "has_map": True, "source_defines": True}
    r = presence.decide(p)
    assert (r["status"], r["reason"]) == ("inconclusive", "lto")


def test_decide_inconclusive_never_absent_matrix():
    """Exhaustive: any evidence combination that lacks one required proof is not absent."""
    import itertools
    for sym, dw, mp, lto, strip in itertools.product(("absent", "no_symtab"), ("none", "no_dwarf"),
                                                     ("no_section", "no_map"), (True, False), (True, False)):
        p = {"function": "f", "file": "a.c", "symtab": sym, "symtab_detail": "", "dwarf": dw,
             "dwarf_detail": "", "die_present": None, "cu_for_file": True, "map": mp, "map_detail": "",
             "stripped": strip, "lto": lto, "has_map": mp != "no_map", "source_defines": False}
        assert presence.decide(p)["status"] == "inconclusive"


def test_non_gnu_map_rejected(tmp_path, img):
    bad = tmp_path / "x.map"
    bad.write_text("not a map\n")
    with pytest.raises(presence.PresenceError):
        presence.analyze(img[1], [("parse_tlv", None)], str(bad))


def test_cli_text_json_md_and_exit_codes(img, tmp_path, capsys):
    d, elf, mp = img
    base = ["presence", "--elf", elf, "--map", mp, "--function", "parse_tlv:lib.c",
            "--function", "unlinked_fn:unlinked.c"]
    assert main(base) == 0
    out = capsys.readouterr().out
    assert "parse_tlv: present" in out and "unlinked_fn: absent(object_not_linked)" in out
    assert "not reachability" in out
    assert main(base + ["--fail-on", "absent"]) == 2
    capsys.readouterr()
    assert main(base + ["--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [r["status"] for r in doc["results"]] == ["present", "absent"]
    assert main(base + ["--format", "md"]) == 0
    assert "| `parse_tlv` | present |" in capsys.readouterr().out
    ff = tmp_path / "fns.txt"
    ff.write_text("# comment\nparse_tlv:lib.c\n")
    assert main(["presence", "--elf", elf, "--functions-file", str(ff)]) == 0


def test_cli_usage_errors(img, capsys):
    assert main(["presence", "--elf", img[1]]) == 1
    assert main(["presence", "--elf", "/nonexistent.elf", "--function", "x"]) == 1
