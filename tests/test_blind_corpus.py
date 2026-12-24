"""The blind corpus of WP3 (24 Dec 2026): 67 presence images, 56 tz images, 37 damaged inputs.

It was built, and truth.json was frozen, by another person before memviz ran on it; the first run failed (10 false
"absent", 3 tz defects called ok, 62 tracebacks). The tests score every case with the frozen rules. Now that memviz
was changed with these cases at hand they are a regression test, not a measurement: see README, "Honest limits"."""
import collections
import json
import os
import tarfile

import pytest

from helpers import FIXTURES
from memviz_mcu.cli import main

BLIND = os.path.join(FIXTURES, "blind")
with open(os.path.join(BLIND, "truth.json"), encoding="utf-8") as _f:
    CASES = {c["id"]: c for c in json.load(_f)["cases"]}
REG = ["--region", "nsc=0x0C00E000+32", "--region", "ns=0x08040000+256K", "--region", "ns=0x20010000+64K"]
COUNT = collections.Counter()


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("blind"))
    with tarfile.open(os.path.join(BLIND, "corpus-inputs.tar.xz")) as t:
        t.extractall(d, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    root = os.path.join(d, "corpus")
    perm = os.path.join(root, "M28-perm")           # files without read permission are not in the archive
    os.makedirs(perm, exist_ok=True)
    for src, name in (("P-srcroot", "p.elf"), ("T-clean-cli", "t.elf")):
        with open(os.path.join(root, src, "app.elf"), "rb") as a, open(os.path.join(perm, name), "wb") as b:
            b.write(a.read())
        os.chmod(os.path.join(perm, name), 0)
    return root


@pytest.fixture
def run(corpus, monkeypatch, capsys):
    """run(case id, *args) -> (exit code, stdout, stderr). An uncaught exception fails the test."""
    def f(case, *args):
        os.makedirs(os.path.join(corpus, case), exist_ok=True)
        monkeypatch.chdir(os.path.join(corpus, case))
        rc = main(list(args))
        out = capsys.readouterr()
        assert "cannot be analysed" not in out.err and "cannot analyse" not in out.err, out.err     # a hidden crash
        return rc, out.out, out.err
    return f


def _presence(run, c, q, *fmt):
    a = ["presence", "--elf", "../" + c["elf"]] + (["--map", "../" + c["map"]] if c["map"] else [])
    return run(c["id"], *a, "--function", q["name"] + (":" + q["file"] if q["file"] else ""), *c.get("extra", []), *fmt)


def _status(run, c, q):
    rc, out, err = _presence(run, c, q, "--format", "json")
    if not out:
        assert rc in (1, 2) and "error:" in err
        return "ERROR", ""
    doc = json.loads(out)
    assert rc == (2 if doc["problems"] else 0)
    return doc["results"][0]["status"], doc["results"][0]["reason"]


def _tz(run, c, elf, args):
    run(c["id"], "tz", "--elf", "../" + elf, *args)                 # text output
    rc, out, err = run(c["id"], "tz", "--elf", "../" + elf, *args, "--format", "json")
    if not out:
        assert rc == 1 and "error:" in err
        return "ERROR", {}
    doc = json.loads(out)
    return doc["verdict"], {k["id"]: k["state"] for k in doc["checks"]}


@pytest.mark.parametrize("case", [i for i, c in CASES.items() if c["kind"] == "presence"])
def test_presence(case, run):
    for q in CASES[case]["queries"]:
        st, _ = _status(run, CASES[case], q)
        COUNT[q["expect"], st] += 1
        assert st != "ERROR", q
        assert not (q["expect"] == "Y" and st == "absent"), q
        assert not (q["expect"] == "N" and st == "present"), q


def test_presence_still_answers():
    """Never saying anything would pass the test above."""
    if sum(COUNT.values()) < 334:
        pytest.skip("needs all presence cases")
    assert COUNT["Y", "present"] >= 121 and COUNT["N", "absent"] >= 33, COUNT


@pytest.mark.parametrize("case", [i for i, c in CASES.items() if c["kind"] == "tz"])
def test_tz(case, run):
    c = CASES[case]
    verdict, states = _tz(run, c, c["elf"], ["../" + a if a.startswith(case + "/") else a for a in c["args"]])
    if c["defect"]:
        assert verdict != "no_findings"
        assert not states or not all(states[k] == "ok" for k in c["checks"]), states
    else:
        assert verdict == "no_findings", states


@pytest.mark.parametrize("case", [i for i, c in CASES.items() if c["kind"] == "malformed"])
def test_malformed(case, run):
    c = CASES[case]
    if case == "M28-perm" and hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can read everything")
    for q in c["queries"]:
        assert _status(run, c, q)[0] != "absent", q
        _presence(run, c, q)
    if c["tz_map"]:
        _tz(run, c, c["tz_elf"], ["--map", "../" + c["tz_map"], "--region", "nsc=@VENEERS"] + REG[2:])
    else:
        assert _tz(run, c, c["tz_elf"], REG)[0] != "no_findings"
        _tz(run, c, "T-clean-cli/app.elf", REG + ["--ns-elf", "../" + c["tz_elf"]])


# the rows of the first run that failed, with the answer that is expected now
FAILED = [
    ("P-dup-order", "parse", "a/util.c", "inconclusive"),
    ("P-hdr-nodebug", "vparse", "v.h", "inconclusive"), ("P-hdr-nodebug", "vparse", None, "inconclusive"),
    ("P-hdr-libm", "vparse", "v.h", "inconclusive"), ("P-hdr-libm", "vparse", None, "inconclusive"),
    ("P-hdr-So", "vparse", "v.h", "inconclusive"), ("P-hdr-So", "vparse", None, "inconclusive"),
    ("P-hdr-ldr", "vparse", "v.h", "inconclusive"), ("P-hdr-ldr", "vparse", None, "inconclusive"),
    ("M35-map-cut", "inl_static", "a.c", "inconclusive"),
    ("P-dup", "parse", "b/util.c", "absent"), ("P-dup-inl", "parse", "b/util.c", "inconclusive"),
    ("P-weak", "hook", "w.c", "absent"),
    ("P-hdr-nog", "vparse", "v.c", "inconclusive"), ("P-hdr-libvnd", "vparse", "v.c", "inconclusive"),
]


@pytest.mark.parametrize("case,fn,file,want", FAILED)
def test_failed_rows(case, fn, file, want, run):
    assert _status(run, CASES[case], {"name": fn, "file": file})[0] == want


@pytest.mark.parametrize("case", ["P-zstd", "M13-info-huge", "M15-abbrev", "M16-info", "M17-unitlen", "M26-chdr",
                                  "M29-infotype", "M30-ver"])
def test_unreadable_debug_info_is_said(case, run):
    """These ended in a traceback. The symbol still proves presence; the exit code is 2 and stderr says why."""
    c = CASES[case]
    rc, out, err = _presence(run, c, {"name": "used_global", "file": "a.c"})
    assert rc == 2 and "used_global: present" in out and "warning:" in err
    assert ".debug_info" in err or "debug info" in err
    rc, out, err = _presence(run, c, {"name": "no_such_fn", "file": "a.c"})
    assert rc == 2 and "inconclusive(debug_unreadable)" in out


def test_g1_and_stray_gateway(run):
    c = CASES["T-ptr-g1"]
    v, st = _tz(run, c, c["elf"], ["../" + a if a.startswith(c["id"] + "/") else a for a in c["args"]])
    assert (v, st["TZ-P1"]) == ("incomplete", "not_checked")
    c = CASES["T-stray-fn"]
    v, st = _tz(run, c, c["elf"], ["../" + a if a.startswith(c["id"] + "/") else a for a in c["args"]])
    assert (v, st["TZ-V1"], st["TZ-V2"]) == ("review", "review", "review")
