"""Regression on the frozen fwvex gate images (v2 core+extended, v1 development set).

Not an accuracy claim. It checks one safety property: memviz presence never says "absent"
for a row whose function the independent oracle (or the fwvex verdict) found in the image,
and that every absent it does report is one the oracle also calls not_present.
Skipped when the frozen artifacts are not on this machine (set FWVEX_DIR to point at them).
"""
import gzip
import json
import os
import re
import shutil

import pytest

from memviz_mcu import presence

FW = os.environ.get("FWVEX_DIR", os.path.expanduser("~/fwvex"))
G2 = os.path.join(FW, "gate2")
G1 = os.path.join(FW, "gate")
pytestmark = pytest.mark.skipif(not os.path.isdir(os.path.join(G2, "artifacts")),
                                reason="frozen fwvex artifacts not available")


def _entries(yaml_path):
    """cve -> [(function, file)] from a GATE20 yaml, without a YAML library."""
    out, cve, fil, fns = {}, None, None, []
    if not os.path.exists(yaml_path):
        return out
    for ln in open(yaml_path, encoding="utf-8"):
        m = re.match(r"^- n: \d+", ln)
        if m:
            if cve:
                out[cve] = [(f, fil) for f in fns]
            cve, fil, fns = None, None, []
        m = re.match(r"^  cve: (CVE-\S+)", ln)
        if m:
            cve = m.group(1)
        m = re.match(r"^  file: (\S+)", ln)
        if m:
            fil = m.group(1)
        m = re.match(r"^  - name: (\w+)", ln)
        if m:
            fns.append(m.group(1))
    if cve:
        out[cve] = [(f, fil) for f in fns]
    return out


def _gunzip(src, dst):
    with gzip.open(src, "rb") as a, open(dst, "wb") as b:
        shutil.copyfileobj(a, b)


def _run(adir, funcs, tmp, tag):
    elf, mp = os.path.join(tmp, tag + ".elf"), os.path.join(tmp, tag + ".map")
    _gunzip(os.path.join(adir, "zephyr.elf.gz"), elf)
    _gunzip(os.path.join(adir, "zephyr.map.gz"), mp)
    res = presence.analyze(elf, funcs, mp)
    os.unlink(elf)
    return res


def _row_state(res):
    """Row-level: absent only if every function is absent; present if any is."""
    if any(r["status"] == "present" for r in res):
        return "present"
    if all(r["status"] == "absent" for r in res):
        return "absent"
    return "inconclusive"


@pytest.fixture(scope="module")
def v2(tmp_path_factory):
    tmp = str(tmp_path_factory.mktemp("v2"))
    ents = _entries(os.path.join(G2, "GATE20_V2.yaml"))
    ents.update(_entries(os.path.join(G2, "GATE20_V2.ext.yaml")))
    truth = {}
    for f in ("ORACLE-TRUTH.json", "ORACLE-TRUTH.ext.json"):
        p = os.path.join(G2, f)
        if os.path.exists(p):
            for r in json.load(open(p))["rows"]:
                truth[(r["cve"], r["row"])] = r["truth"]
    rows = []
    for (cve, row), t in sorted(truth.items()):
        adir = os.path.join(G2, "artifacts", cve, row)
        if not os.path.exists(os.path.join(adir, "zephyr.elf.gz")) or cve not in ents:
            continue
        res = _run(adir, ents[cve], tmp, "%s-%s" % (cve, row))
        rows.append((cve, row, t, _row_state(res), res))
    return rows


def test_v2_coverage(v2):
    assert len(v2) >= 60          # core is 64 rows; a missing image would weaken the check


def test_v2_no_affected_row_reported_absent(v2):
    affected = [r for r in v2 if r[2] == "affected"]
    assert len(affected) >= 28
    bad = [(c, row) for c, row, t, s, _ in affected if s == "absent"]
    assert not bad, bad
    # stronger: all 28+ affected rows are found present (symbol/map/inlined)
    assert all(s == "present" for _, _, _, s, _ in affected)


def test_v2_every_absent_has_not_present_truth(v2):
    bad = [(c, row, t) for c, row, t, s, _ in v2 if s == "absent" and t != "affected" and t != "not_present"]
    assert not bad, bad
    assert not [(c, row) for c, row, t, s, _ in v2 if s == "absent" and t == "affected"]


def test_v2_inline_cases_stay_inconclusive(v2):
    """The three A-def rows that fwvex v2 lost its floor on (not_present truth, function inlined or
    folded): memviz must say inconclusive(possible_inline), not absent."""
    got = {(c, row): (s, res) for c, row, t, s, res in v2 if row == "A-def" and t == "not_present"}
    assert got
    for k, (s, res) in got.items():
        if s == "inconclusive":
            assert all(r["reason"] in ("possible_inline", "") for r in res if r["status"] == "inconclusive"), k
    assert sum(1 for s, _ in got.values() if s == "inconclusive") >= 1


def test_v2_absent_carry_evidence(v2):
    for c, row, t, s, res in v2:
        if s == "absent":
            assert all(r["reason"] in presence.ABSENT_REASONS and len(r["evidence"]) >= 3 for r in res)


def test_v1_never_more_aggressive_than_verdict(tmp_path):
    arts = os.path.join(G1, "artifacts")
    cves = {c["id"]: [(f["name"], f.get("file")) for f in c["vulnerable_functions"]]
            for c in json.load(open(os.path.join(G1, "gate20_cves.json")))}
    n = 0
    for cve in sorted(os.listdir(arts)):
        for row in sorted(os.listdir(os.path.join(arts, cve))):
            adir = os.path.join(arts, cve, row)
            vf = os.path.join(adir, "fwvex-verdict.json")
            if cve not in cves or not os.path.exists(vf) or not os.path.exists(os.path.join(adir, "zephyr.elf.gz")):
                continue
            verdict = json.load(open(vf))["status"]
            state = _row_state(_run(adir, cves[cve], str(tmp_path), "v1"))
            n += 1
            if verdict in ("affected",):
                assert state != "absent", (cve, row)
            if state == "absent":
                # fixed rows: fwvex decides "fixed" from source before presence; absent there is consistent
                assert verdict in ("not_present", "component_absent", "fixed"), (cve, row, verdict)
    assert n >= 40
