"""memviz presence: every state and reason, built with arm-none-eabi-gcc and linked with GNU ld."""
import json
import os
import shutil
import subprocess

import pytest

from helpers import FIXTURES
from memviz_mcu import presence, toolchains
from memviz_mcu.cli import main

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


# ---------------------------------------------------------------- adversarial: the code IS in the image

START = open(os.path.join(FIXTURES, "elfproj", "startup.c")).read()
CALLER = "volatile int out;\nextern int g(int);\nint main(void) { out = g(3); return out; }\n"
F = "int f(const unsigned char *p, int n) { int s = 0; for (int i = 0; i < n; i++) s = s * 31 + p[i]; return s; }\n"
G = "int g(int a) { return f((const unsigned char *)0x20000000, a); }\n"


def _link(d, files, flags=None, common=("-O2", "-g"), obj=lambda f: os.path.splitext(f)[0] + ".o"):
    d = str(d)
    exe = toolchains.find("gcc").exe
    cpu = ["-mcpu=cortex-m4", "-mthumb"]
    objs = []
    for name, text in {**files, "startup.c": START}.items():
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)
        if name.endswith(".h"):
            continue
        cxx = ["-fno-exceptions", "-fno-rtti", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables"]
        r = subprocess.run([exe, *cpu, *common, "-ffunction-sections", "-ffreestanding",
                            *(cxx if name.endswith(".cpp") else []), *(flags or {}).get(name, ()),
                            "-c", name, "-o", obj(name)], cwd=d, capture_output=True, text=True)
        if r.returncode and name.endswith(".cpp"):
            pytest.skip("no C++ compiler")
        assert r.returncode == 0, r.stderr
        objs.append(obj(name))
    subprocess.run([exe, *cpu, "-nostdlib", "-T", LD, "-Wl,-Map=app.map", "-Wl,--gc-sections", "-o", "app.elf",
                    *objs], cwd=d, check=True)
    return d, os.path.join(d, "app.elf"), os.path.join(d, "app.map")


NOG = {"lib.c": ["-g0"]}
ADVERSARIAL = {
    "gc_discarded_but_inlined_without_g": (dict(files={"main.c": CALLER, "lib.c": F + G}, flags=NOG), "lib.c"),
    "gc_discarded_elsewhere_inlined_without_g": (dict(files={
        "main.c": CALLER, "lib.c": "static " + F + G, "o.c": "int f(int a) { return a * 9; }\n"}, flags=NOG), None),
    "static_inline_header_without_g": (dict(files={
        "main.c": CALLER, "h.h": "static inline " + F, "lib.c": '#include "h.h"\n' + G}, flags=NOG), "h.h"),
    "object_with_prefix_without_g": (dict(files={"main.c": CALLER, "lib.c": "static " + F + G}, flags=NOG,
                                          obj=lambda f: "libx_a-" + f[:-2] + ".o"), "lib.c"),
    "object_with_other_name_without_g": (dict(files={"main.c": CALLER, "lib.c": "static " + F + G}, flags=NOG,
                                              obj=lambda f: "x%d.o" % len(f)), "lib.c"),
    "split_dwarf": (dict(files={"main.c": CALLER, "lib.c": F + G}, common=("-O2", "-g", "-gsplit-dwarf")), "lib.c"),
    "folded_to_constant": (dict(files={
        "main.c": CALLER, "lib.c": "int f(int a) { return a + 1; }\nint g(int a) { return f(4); }\n"}), "lib.c"),
    "cpp_mangled": (dict(files={
        "main.cpp": 'volatile int out; int g(int); extern "C" int main(void) { out = g(3); return out; }\n',
        "lib.cpp": "__attribute__((noinline)) " + F + G}, obj=lambda f: f + ".o"), "lib.cpp"),
    "asm_label_without_size": (dict(files={
        "main.c": CALLER, "lib.S": '.syntax unified\n.thumb\n.section .text.zz,"ax"\nf: movs r0,#1\n bx lr\n'
                                   ".globl g\n.type g,%function\ng: b f\n"}, obj=lambda f: f + ".obj"), "lib.S"),
}


@pytest.mark.parametrize("case", sorted(ADVERSARIAL))
def test_adversarial_never_absent(case, tmp_path):
    kw, file = ADVERSARIAL[case]
    img = _link(tmp_path, **kw)
    r = _one(img, "f", file, source_root=img[0])
    assert r["status"] != "absent", r
    if r["status"] == "inconclusive":
        assert r["reason"] in presence.INCONCLUSIVE_REASONS


def test_cpp_inlined_method_is_present(tmp_path):
    img = _link(tmp_path, {
        "main.cpp": 'volatile int out; int g(int); extern "C" int main(void) { out = g(3); return out; }\n',
        "lib.cpp": "struct S { int f(const unsigned char *p, int n); };\n" + F.replace("int f(", "int S::f(", 1)
                   + "int g(int a) { S s; return s.f((const unsigned char *)0x20000000, a); }\n"})
    assert _one(img, "f", "lib.cpp")["status"] == "present"


def test_map_of_another_build_blocks_absence(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    img = _link(a, {"main.c": CALLER, "lib.c": "static " + F + G})
    other = _link(b, {"main.c": CALLER.replace("g(3)", "g(3) + out * 7"), "z.c": F + G})
    r = _one(img, "zz", "zz.c", map=other[2])
    assert (r["status"], r["reason"]) == ("inconclusive", "incomplete_evidence")
    assert _one(img, "zz", "zz.c")["status"] == "absent"          # with its own map the proof holds


def test_runtime_archives_need_a_toolchain_path():
    tc = "/opt/arm-gnu/bin/../lib/gcc/arm-none-eabi/14.3.1/thumb/v7-m/nofp/"
    for o in (tc + "libgcc.a(_udivsi3.o)", tc + "../../../../../../../arm-none-eabi/lib/thumb/libc_nano.a(libc_a-memcpy.o)",
              "/usr/lib/arm-none-eabi/newlib/thumb/v7e-m/nofp/libm.a(s_sin.o)", tc + "crti.o",
              "C:/gcc/lib/gcc/arm-none-eabi/13.2.1/libgcc.a(x.o)", "C:\\gcc\\arm-none-eabi\\lib\\libc.a(x.o)"):
        assert presence._is_runtime(o), o
    for o in ("libm.a(u.o)", "app/libm.a(u.o)", "/work/fw/lib/libgcc.a(u.o)", "arm-none-eabi/lib/libm.a(u.o)",
              tc + "libcrypto.a(sha.o)", tc + "u.o"):
        assert not presence._is_runtime(o), o


def test_path_rel():
    rel = presence.path_rel
    assert rel("/w/src/a/util.c", "a/util.c") == rel("/w/src/a/util.c", "util.c") == rel("util.c", "a/util.c") == "yes"
    assert rel("/w/a/util.c", "b/util.c") == rel("/w/a/util.c", "a/utils.c") == "no"
    assert rel("/w/x/a/util.c", "y/a/util.c") == rel("/w/a/Util.c", "a/util.c") == "maybe"


# ---------------------------------------------------------------- more images where the code IS linked

BODY = "{ *(volatile int *)0x40000000 = 0x1234567; for (int i = 0; i < x; i++) *(volatile int *)0x40000004 = i; return x; }"
TWO = "volatile int out;\nextern int g(int), k(int);\nint main(void) { out = g(3) + k(4); return out; }\n"
ONE = "volatile int out;\nextern int g(int);\nint main(void) { out = g(3); return out; }\n"


def _never_absent(img, queries, fn="f"):
    for q in queries:
        for root in (None, img[0]):
            r = _one(img, fn, q, source_root=root)
            assert r["status"] != "absent", (q, r)


def test_renamed_by_macro_with_source(tmp_path):
    """compiled_out: the source defines f, DWARF has no f, but the code is there under another name."""
    src = "#define f vnd_f\nint f(int x) %s\nint g(int x) { return f(x); }\n" % BODY
    img = _link(tmp_path, {"main.c": ONE, "lib.c": src})
    _never_absent(img, ["lib.c", None])
    assert any("vnd_f" in e for e in _one(img, "f", "lib.c", source_root=img[0])["evidence"])


def test_source_of_another_version_is_no_proof(tmp_path):
    img = _link(tmp_path, {"main.c": ONE, "lib.c": "#define f vnd_f\nint f(int x) %s\nint g(int x) { return f(x); }\n" % BODY})
    text = open(os.path.join(img[0], "lib.c")).read()
    with open(os.path.join(img[0], "lib.c"), "w") as fh:
        fh.write("/* new\n * header\n * text\n */\n\n\n" + text)
    _never_absent(img, ["lib.c"])


def test_merged_twin_with_source(tmp_path):
    src = "static int t(int x) %s\nstatic int f(int x) %s\nint g(int x) { return t(x) + t(x + 1) + t(x + 2); }\n" \
          "int k(int x) { return f(x) + f(x + 5) + f(x + 6); }\n" % (BODY, BODY)
    img = _link(tmp_path, {"main.c": TWO, "lib.c": src}, common=("-Os", "-g"))
    _never_absent(img, ["lib.c", None])


def test_compiled_then_assembled_with_g(tmp_path):
    """An object from compiler output (.s) assembled with -g has debug info, but of the assembler only."""
    lib = "static inline __attribute__((always_inline)) int f(int x) %s\nint g(int x) { return f(x); }\n" % BODY
    exe = toolchains.find("gcc").exe
    with open(tmp_path / "lib.c", "w") as fh:
        fh.write(lib)
    asm = subprocess.run([exe, "-mcpu=cortex-m4", "-mthumb", "-O2", "-ffunction-sections", "-S", "lib.c", "-o", "-"],
                         cwd=tmp_path, check=True, capture_output=True, text=True).stdout
    os.unlink(tmp_path / "lib.c")
    img = _link(tmp_path, {"main.c": ONE, "gen.s": asm, "other.c": "int f(int x) { return x * 9; }\n"})
    _never_absent(img, ["other.c", "gen.s", "lib.c", None])


def test_hand_written_assembly_does_not_block(tmp_path):
    img = _link(tmp_path, {"main.c": ONE, "lib.c": "int e(int);\nint g(int x) { return e(x); }\nint dead(int x) { return x * 9; }\n",
                           "v.S": '.syntax unified\n.thumb\n.section .text.e,"ax"\n.globl e\n.type e,%function\ne: bx lr\n'
                                  ".size e,.-e\n"}, flags={"v.S": ["-g"]})
    r = _one(img, "dead", "lib.c")
    assert r["status"] == "absent", r


def test_same_file_name_renamed_in_the_linked_one(tmp_path):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    img = _link(tmp_path, {
        "main.c": ONE, "a/util.c": "#define f a_f\nint f(int x) %s\nint g(int x) { return f(x); }\n" % BODY,
        "b/util.c": "int f(int x) { return x * 5; }\nint k(int x) { return f(x); }\n"})
    _never_absent(img, ["a/util.c", "util.c"])
    assert _one(img, "f", "b/util.c")["status"] == "absent"


def test_partly_debug_object_after_ld_r(tmp_path):
    exe = toolchains.find("gcc").exe
    img = _link(tmp_path, {"main.c": ONE, "lib.c": "static inline int f(int x) %s\nint g(int x) { return f(x); }\n" % BODY,
                           "o.c": "int f(int x) { return x * 9; }\n"}, flags=NOG)
    subprocess.run(["arm-none-eabi-ld", "-r", "-o", "both.o", "main.o", "lib.o"], cwd=tmp_path, check=True)
    subprocess.run([exe, "-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-T", LD, "-Wl,-Map=app.map", "-Wl,--gc-sections",
                    "-o", "app.elf", "both.o", "o.o", "startup.o"], cwd=tmp_path, check=True)
    _never_absent(img, ["o.c", "lib.c", None])


def test_removed_functions_do_not_cover_code_at_address_0(tmp_path):
    """DWARF of a discarded function says address 0. In an image linked at 0 that is not debug info for the code there."""
    ld = open(LD).read()
    img = _link(tmp_path, {
        "main.c": ONE, "lib.c": "static inline int f(int x) %s\nint g(int x) { return f(x); }\n" % BODY,
        "o.c": "int f(int x) { return x * 9; }\nint big(volatile int *x) { %s return 0; }\n" % ("*x += 77; x++; " * 400)}, flags=NOG)
    import re
    low = re.sub(r"0x0?8000000|0x0?0200000", "0x00000000", ld)
    assert low != ld
    (tmp_path / "low.ld").write_text(low)
    subprocess.run([toolchains.find("gcc").exe, "-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-T", "low.ld",
                    "-Wl,-Map=app.map", "-Wl,--gc-sections", "-o", "app.elf", "lib.o", "main.o", "o.o", "startup.o"],
                   cwd=tmp_path, check=True)
    _never_absent(img, ["o.c", None])


def test_cpp_mangled_name_inlined_elsewhere(tmp_path):
    h = "struct S { int f(int x) %s };\n" % BODY
    img = _link(tmp_path, {
        "main.cpp": 'volatile int out; int g(int); extern "C" int main(void) { out = g(3); return out; }\n',
        "s.h": h, "lib.cpp": '#include "s.h"\nint g(int x) { S s; return s.f(x); }\n',
        "o.cpp": '#include "s.h"\nint (S::*volatile pf)(int) = &S::f; int unused(int x) { S s; return (s.*pf)(x); }\n'})
    assert _one(img, "_ZN1S1fEi")["status"] == "present"
    _never_absent(img, ["o.cpp", "lib.cpp", "s.h", None], "_ZN1S1fEi")
    _never_absent(img, ["o.cpp", "lib.cpp", None], "S::f")


def test_every_truncation_of_the_map(tmp_path):
    """Cut the map after each line: code that is in the image is never absent, with and without -g for its object."""
    for sub, flags in (("g", None), ("nog", NOG)):
        d = tmp_path / sub
        d.mkdir()
        img = _link(d, {"main.c": ONE, "lib.c": "static inline int f(int x) %s\nint g(int x) { return f(x); }\n" % BODY,
                        "o.c": "int f(int x) { return x * 9; }\n"}, flags=flags)
        lines = open(img[2]).read().split("\n")
        cut = os.path.join(img[0], "cut.map")
        for n in range(1, len(lines), 1 if sub == "nog" else 7):
            with open(cut, "w") as fh:
                fh.write("\n".join(lines[:n]))
            try:
                rs = presence.analyze(img[1], [("f", "lib.c"), ("f", None), ("g", "lib.c")], cut)
            except presence.PresenceError:
                continue
            assert all(r["status"] != "absent" for r in rs), n


def test_random_damage_never_absent_and_never_a_crash(tmp_path):
    import random
    from memviz_mcu.elfread import Binary
    img = _link(tmp_path, {"main.c": ONE, "lib.c": "static inline int f(int x) %s\nint g(int x) { return f(x); }\n" % BODY,
                           "o.c": "int f(int x) { return x * 9; }\n"})
    data = open(img[1], "rb").read()
    secs = [s for s in Binary(img[1]).sections if s.size and s.name.startswith((".debug", ".symtab", ".strtab"))]
    rnd = random.Random(24)
    bad = str(tmp_path / "bad.elf")
    for n in range(150):
        b, s = bytearray(data), rnd.choice(secs)
        at = rnd.randrange(s.size)
        size = min(s.size - at, rnd.choice((1, 4, 64, s.size)))
        b[s.offset + at:s.offset + at + size] = bytes(size) if n % 3 == 0 else bytes(rnd.randrange(256) for _ in range(size))
        with open(bad, "wb") as fh:
            fh.write(b)
        try:
            rs = presence.analyze(bad, [("f", "lib.c"), ("f", None), ("g", "lib.c")], img[2])
        except presence.PresenceError as e:
            assert "cannot analyse" not in str(e)           # an exception that nobody expected
            continue
        assert all(r["status"] != "absent" for r in rs), (n, s.name)


def test_inlined_only_into_a_removed_function(tmp_path):
    """DWARF keeps the entries of functions that --gc-sections removed: an inlined copy there is not in the image."""
    img = _link(tmp_path, {"main.c": ONE, "lib.c": "static inline int f(int x) %s\nint g(int x) { return x * 3; }\n"
                                                   "int unused(int x) { return f(x); }\n" % BODY})
    r = _one(img, "f", "lib.c")
    assert r["status"] == "inconclusive", r


def test_unknown_layout_of_paths_is_not_confirmed(tmp_path):
    """No debug info and an object name that does not tell the file: f is there, but whose f is it?"""
    img = _link(tmp_path, {"main.c": ONE, "lib.c": F + "int g(int x) { return x; }\n" + "int (*volatile p)() = (int (*)())f;\n"
                                                   "int k(void) { return p(0, 0); }\n"},
                common=("-O1", "-g0", "-fno-inline"), obj=lambda f: "o%d.o" % len(f))
    r = _one(img, "g", "lib.c")
    assert (r["status"], r["reason"]) == ("inconclusive", "file_unconfirmed")
    assert _one(img, "g")["status"] == "present"
