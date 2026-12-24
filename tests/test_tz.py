"""memviz tz: veneer and region checks on hand-built Armv8-M images with seeded defects."""
import json
import re
import struct
import subprocess

import pytest

import tzbuild
from memviz_mcu import toolchains, tz
from memviz_mcu.cli import main

pytestmark = pytest.mark.skipif(not isinstance(toolchains.available()["gcc"], toolchains.Toolchain),
                                reason="arm-none-eabi-gcc missing")


@pytest.fixture(scope="module")
def imgs(tmp_path_factory):
    root = tmp_path_factory.mktemp("tz")
    return {v: tzbuild.build(root, v) for v in tzbuild.VARIANTS}


def run(elf, *a, **k):
    res = tz.analyze(elf, *a, **k)
    return res, {c["id"]: c["state"] for c in res["checks"]}, {c["id"]: "\n".join(c["evidence"]) for c in res["checks"]}


def patched(elf, tmp_path, addr, data):
    im = tz.Image(elf)
    s = next(s for s in im.sections if not s.nobits and s.addr <= addr < s.addr + s.size)
    raw = bytearray(open(elf, "rb").read())
    raw[s.offset + addr - s.addr:s.offset + addr - s.addr + len(data)] = data
    f = tmp_path / "patched.elf"
    f.write_bytes(raw)
    return str(f)


def test_clean_control(imgs):
    res, st, ev = run(imgs["clean"][0])
    assert res["verdict"] == "review"               # sec_sum takes a pointer: a human has to look
    assert {k: v for k, v in st.items() if v not in ("ok", "not_requested")} == {"TZ-P1": "review"}
    assert [g["name"] for g in res["gateways"]] == ["sec_add", "sec_sum"]
    assert [r["attr"] for r in res["regions"]] == ["ns", "ns", "nsc"]
    assert "an address check is reachable" in ev["TZ-P1"] and "sec_add(int a, int b): no pointer" in ev["TZ-P1"]


def test_gateways_match_objdump(imgs):
    elf = imgs["clean"][0]
    out = subprocess.run(["arm-none-eabi-objdump", "-d", "-j", ".gnu.sgstubs", elf], capture_output=True, text=True).stdout
    want = [(m[2], int(m[1], 16), int(m[3], 16)) for m in
            re.finditer(r"^([0-9a-f]{8}) <([^>]+)>:\n[^\n]*\tsg\s*\n[^\n]*b\.w\t([0-9a-f]+) ", out, re.M)]
    assert want and want == [(g["name"], g["address"], g["target"]) for g in run(elf)[0]["gateways"]]


@pytest.mark.parametrize("name,ids", [("n1_no_sg", ["TZ-V1"]), ("n2_stray_sg", ["TZ-V2", "TZ-V3"]),
                                      ("n3_overlap", ["TZ-R1", "TZ-R2"])])
def test_seeded_defects_fail(imgs, name, ids):
    res, st, _ = run(imgs[name][0])
    assert res["verdict"] == "fail"
    assert [i for i, s in st.items() if s == "fail"] == ids


def test_unchecked_pointer_and_large_nsc(imgs):
    assert "no TT or cmse_check_* found" in run(imgs["unchecked"][0])[2]["TZ-P1"]
    _, st, ev = run(imgs["big_nsc"][0])
    assert st["TZ-R3"] == "review" and "65536 bytes, the gateways need 32" in ev["TZ-R3"]


@pytest.mark.parametrize("off,data,check", [
    (4, b"\x00\xbf\x00\xbf", "TZ-V1"),              # SG not followed by B.W
    (0x1c, b"\x01\x00\x00\x00", "TZ-V4"),           # padding not zero
    (0x14, tz.SG, "TZ-V2"),                         # SG in the padding
    (0x12, tz.SG, "TZ-V2"),                         # the same on an odd halfword
])
def test_patched_veneers(imgs, tmp_path, off, data, check):
    assert run(patched(imgs["clean"][0], tmp_path, 0x10010000 + off, data))[1][check] == "fail"


def test_sau_table_patches(imgs, tmp_path):
    elf = imgs["clean"][0]
    tab = tz.Image(elf).b.symbols_named("sau_regions")[0].value
    moved = patched(elf, tmp_path, tab + 32 + 4, struct.pack("<2I", 0x10010100, 0x10010100))
    assert run(moved)[1]["TZ-V3"] == "fail"
    below = patched(elf, tmp_path, tab + 8, struct.pack("<I", 0))
    assert run(below)[1]["TZ-R1"] == "fail"
    limit = patched(elf, tmp_path, tab + 32 + 8, struct.pack("<I", 0x10010020))     # end address, not last byte
    assert "32 more than needed" in run(limit)[2]["TZ-R3"]


def test_missing_input_is_never_ok(imgs, tmp_path):
    elf, mp = tzbuild.build(tmp_path, "clean", g=False)
    res, st, _ = run(elf)
    assert res["verdict"] == "incomplete"
    assert all(st[i] == "not_checked" for i in ("TZ-V2", "TZ-V3", "TZ-P1", "TZ-R1", "TZ-R2", "TZ-R3"))
    _, st, _ = run(elf, mp, ["nsc=@NSC", "ns=0x20000000+32K"])
    assert all(st[i] == "ok" for i in ("TZ-V2", "TZ-V3", "TZ-R1", "TZ-R2", "TZ-R3")) and st["TZ-P1"] == "not_checked"
    s = str(tmp_path / "stripped.elf")
    subprocess.run(["arm-none-eabi-strip", "-s", "-o", s, imgs["clean"][0]], check=True)
    res, st, _ = run(s)
    assert res["verdict"] == "incomplete" and "ok" not in st.values()


def test_unreadable_table_blocks_ok():
    c = tz.check_overlap([tz.Region("ns", 0, 31, "a", "--region"), tz.Region("ns", 32, 63, "b", "--region")],
                         ["SAU-like table x: location not understood" + tz.UNREAD])
    assert c.state == "not_checked"


def test_region_conflicts_with_table(imgs):
    elf = imgs["clean"][0]
    assert run(elf, None, ["ns=0x10010000+32"])[1]["TZ-R1"] == "fail"       # the table says NSC
    assert run(elf, None, ["s=0x10000000+128K"])[1]["TZ-R1"] == "ok"        # NSC inside secure is normal


def test_ns_image_alias_and_mpc(imgs, tmp_path):
    elf = imgs["clean"][0]
    ns = _ns_image(tmp_path, 0x00020000, 0x20008000)
    assert run(elf, ns_elf=ns, alias_bit=28, mpc_block=256)[1] | {"TZ-P1": ""} == {
        **{i: "ok" for i in tz.RULES}, "TZ-P1": ""}
    same = _ns_image(tmp_path, 0x00000000, 0x20008000)              # secure flash seen through the other alias
    assert run(elf, ns_elf=same)[1]["TZ-R4"] == "review"            # only outside the NS regions
    assert run(elf, ns_elf=same, alias_bit=28)[1]["TZ-R4"] == "fail"
    assert run(elf, alias_bit=27)[1]["TZ-R5"] == "fail"
    assert run(elf, mpc_block=0x40000)[1]["TZ-R6"] == "fail"


def _ns_image(d, flash, ram):
    c, f = d / "ns.c", d / f"ns_{flash:x}.elf"
    c.write_text("int v = 3; int main(void) { return v; }\n")
    subprocess.run([toolchains.find("gcc").exe, "-mcpu=cortex-m33", "-mthumb", "-nostartfiles", "-nostdlib",
                    f"-Wl,-emain,-Ttext={flash:#x},-Tdata={ram:#x}", "-o", str(f), str(c)], check=True)
    return str(f)


def test_branch_decoder_against_objdump(imgs):
    im = tz.Image(imgs["clean"][0])
    out = subprocess.run(["arm-none-eabi-objdump", "-d", imgs["clean"][0]], capture_output=True, text=True).stdout
    n = 0
    for m in re.finditer(r"^\s*([0-9a-f]+):\t.*\t(bl|b\.w)\t([0-9a-f]+) ", out, re.M):
        a = int(m[1], 16)
        assert tz.branch_target(im.read(a, 4), a, m[2] == "bl") == int(m[3], 16)
        n += 1
    assert n >= 2


def test_cli(imgs, tmp_path, capsys):
    elf, mp = imgs["clean"]
    assert main(["tz", "--elf", elf]) == 0
    assert "Static lint of this image only" in capsys.readouterr().out
    assert main(["tz", "--elf", elf, "--fail-on", "review"]) == 2
    assert main(["tz", "--elf", imgs["n1_no_sg"][0]]) == 2
    assert main(["tz", "--elf", imgs["n1_no_sg"][0], "--fail-on", "never"]) == 0
    out = tmp_path / "r.json"
    assert main(["tz", "--elf", elf, "--map", mp, "--region", "nsc=@NSC", "--format", "json", "-o", str(out)]) == 0
    assert {c["id"] for c in json.loads(out.read_text())["checks"]} == set(tz.RULES)
    capsys.readouterr()
    assert main(["tz", "--elf", elf, "--format", "md"]) == 0
    assert "| TZ-V1 | veneer form | ok |" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--region", "nsc=@NSC"], ["--region", "ns=0x0+0"], ["--region", "x=0+32"],
                                  ["--secure-alias-bit", "40"], ["--ns-elf", "/nonexistent"]])
def test_usage_errors(imgs, args):
    assert main(["tz", "--elf", imgs["clean"][0], *args]) == 1


def test_not_armv8m_is_rejected(tmp_path, capsys):
    c, f = tmp_path / "m4.c", tmp_path / "m4.elf"
    c.write_text("int main(void) { return 0; }\n")
    subprocess.run([toolchains.find("gcc").exe, "-mcpu=cortex-m4", "-mthumb", "-nostartfiles", "-Wl,-emain",
                    "-o", str(f), str(c)], check=True)
    assert main(["tz", "--elf", str(f)]) == 1
    assert "not an Armv8-M image" in capsys.readouterr().err
    (tmp_path / "x.elf").write_bytes(b"not an elf")
    assert main(["tz", "--elf", str(tmp_path / "x.elf")]) == 1


# ---------------------------------------------------------------- pointer parameters: "ok" needs complete type information

E = "__attribute__((cmse_nonsecure_entry)) "
NEST = "struct s0 { const int *p; };\n" + "".join("struct s%d { struct s%d v[1]; };\n" % (i, i - 1) for i in range(1, 9))
PARAMS = {
    # name: (source, flags for the file, expected TZ-P1 state, text in the evidence)
    "g1": (E + "int e(const int *p) { return *p; }", ["-g1"], "not_checked", "reduced"),
    "g1_no_switches": (E + "int e(const int *p) { return *p; }", ["-g1", "-gno-record-gcc-switches"], "not_checked", "reduced"),
    "nested_deep": (NEST + E + "int e(struct s8 v) { return *v.v[0].v[0].v[0].v[0].v[0].v[0].v[0].v[0].p; }", [], "review", ""),
    "array_member": ("struct s { int n; const int *p[2]; };\n" + E + "int e(struct s v) { return *v.p[v.n]; }", [], "review", ""),
    "no_prototype": (E + "int e() { return 1; }", [], "not_checked", "prototype"),
    "kr": (E + "int e(p) const int *p; { return *p; }", ["-std=gnu89"], "review", ""),
    "opaque_enum_int": ("enum k { A, B };\ntypedef unsigned long u;\n" + E + "int e(enum k a, u b) { return a + (int)b; }", [], "ok", ""),
    "void": (E + "int e(void) { return 1; }", [], "ok", "e(void)"),
    "unused_pointer": (E + "int e(int a, int *unused) { return a; }", [], "review", "unused"),
}


def _entry(d, src, flags, extra=None):
    gcc = [toolchains.find("gcc").exe, "-mcpu=cortex-m33", "-mthumb", "-mcmse", "-O2", "-ffreestanding"]
    (d / "e.c").write_text(src + "\n")
    (d / "main.c").write_text("int main(void) { return 0; }\n")
    (d / "app.ld").write_text(tzbuild.LD.format(pre="", post="", nsc_len=96))
    objs = []
    for name, fl in (("main.c", []), *((extra or {}).items()), ("e.c", flags)):
        subprocess.run([*gcc, "-g", *fl, "-w", "-c", name, "-o", name[:-2] + ".o"], cwd=d, check=True)
        objs.append(name[:-2] + ".o")
    subprocess.run([*gcc, "-nostartfiles", "-nostdlib", "-T", "app.ld", "-o", "app.elf", *objs], cwd=d, check=True, capture_output=True)
    return str(d / "app.elf")


REGIONS = ["nsc=0x10010000+32", "ns=0x20000000+64K"]


@pytest.mark.parametrize("name", sorted(PARAMS))
def test_pointer_parameters(name, tmp_path):
    src, flags, want, text = PARAMS[name]
    res, st, ev = run(_entry(tmp_path, src, flags), regions=REGIONS)
    assert st["TZ-P1"] == want and text in ev["TZ-P1"], ev["TZ-P1"]
    assert (res["verdict"] == "no_findings") == (want == "ok"), res


def test_static_function_with_the_same_name(tmp_path):
    """The parameters come from the function at the entry address, not from the first one with that name."""
    (tmp_path / "a.c").write_text("static __attribute__((noinline, used)) int e(void) { return 5; }\nint a(void) { return e(); }\n")
    _, st, ev = run(_entry(tmp_path, E + "int e(const int *p) { return *p; }", [], {"a.c": []}), regions=REGIONS)
    assert st["TZ-P1"] == "review" and "const int * p" in ev["TZ-P1"]


def test_sau_table_in_a_g1_file(tmp_path):
    """The table is there, but -g1 does not describe it: the region checks must not say ok."""
    (tmp_path / "sau.c").write_text("struct r { unsigned RBAR, RLAR; };\n__attribute__((used)) const struct r sau[1] = "
                                    "{{ 0x10000000, 0x1000ffe1 }};\nint tab(int i) { return sau[i].RBAR; }\n")
    elf = _entry(tmp_path, E + "int e(int a) { return a; }", [], {"sau.c": []})
    assert run(elf, regions=REGIONS)[1]["TZ-R2"] == "fail"
    res, st, ev = run(_entry(tmp_path, E + "int e(int a) { return a; }", [], {"sau.c": ["-g1"]}), regions=REGIONS)
    assert res["verdict"] == "incomplete" and st["TZ-R1"] == "not_checked" and "reduced" in ev["TZ-R1"]


def test_hand_written_gateway_is_a_stray_one(tmp_path):
    src = E + "int e(int a) { return a; }\n__asm__(\".section .gnu.sgstubs.h,\\\"ax\\\",%progbits\\n.balign 8\\n.global h\\n" \
              ".type h,%function\\n.thumb_func\\nh: sg\\n bx lr\\n.size h,6\\n.text\\n\");"
    res, st, _ = run(_entry(tmp_path, src, []), regions=["nsc=0x10010000+96", REGIONS[1]])
    assert st["TZ-V1"] == st["TZ-V2"] == "review" and res["verdict"] in ("review", "fail")


@pytest.mark.parametrize("section", [".debug_line", ".debug_str", ".debug_info", ".debug_abbrev"])
def test_damaged_debug_info_is_incomplete(section, tmp_path):
    elf = _entry(tmp_path, E + "int e(int a) { return a; }", [])
    assert run(elf, regions=REGIONS)[0]["verdict"] == "no_findings"
    s = tz.Image(elf).b.by_name[section]
    raw = bytearray(open(elf, "rb").read())
    raw[s.offset:s.offset + s.size] = bytes((i * 167 + 13) & 255 for i in range(s.size))
    (tmp_path / "bad.elf").write_bytes(raw)
    assert run(str(tmp_path / "bad.elf"), regions=REGIONS)[0]["verdict"] == "incomplete"
