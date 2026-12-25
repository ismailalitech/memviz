"""A DW_AT_sibling that points to its own entry made pyelftools loop for ever (second blind run, case M57). Damaged
DWARF must end in not_checked or a clean error, never in a hang."""
import json
import os
import subprocess
import sys

import pytest

from helpers import FIXTURES
from memviz_mcu import guard, tz
from memviz_mcu.cli import main

ELF = os.path.join(FIXTURES, "dwarf-sibling-loop", "t.elf")
REG = ["--region", "nsc=0x1000F000+32", "--region", "ns=0x00040000+256K", "--region", "ns=0x20010000+64K"]


def _cli(*args):
    """Run the command in its own process with a hard limit, so that a regression fails instead of hanging the suite."""
    return subprocess.run([sys.executable, "-c", "import sys; from memviz_mcu.cli import main; sys.exit(main(sys.argv[1:]))",
                           *args], capture_output=True, text=True, timeout=60)


def test_tz_loop_is_not_checked():
    r = _cli("tz", "--elf", ELF, *REG, "--format", "json")
    res = json.loads(r.stdout)
    st = {c["id"]: c["state"] for c in res["checks"]}
    assert st["TZ-P1"] == "not_checked" and res["verdict"] == "incomplete"
    assert "loops" in " ".join(res["notes"])
    assert "fail" not in st.values()                # no invented finding either


def test_tz_loop_text():
    r = _cli("tz", "--elf", ELF, *REG)
    assert r.returncode == 0 and "TZ-P1" in r.stdout and "Traceback" not in r.stderr


def test_report_loop_is_a_note():
    r = _cli("report", "--elf", ELF)
    assert r.returncode == 0 and "DWARF could not be read" in r.stdout + r.stderr and "Traceback" not in r.stderr


def test_default_mode_loop_is_a_clean_error():
    r = _cli("--elf", ELF)
    assert r.returncode == 1 and "cannot be read" in r.stderr and "Traceback" not in r.stderr


def test_step_budget(monkeypatch):
    real = guard.Budget
    monkeypatch.setattr(guard, "Budget", lambda seconds=30.0, steps=20_000_000: real(seconds, steps=3))
    res = tz.analyze(ELF, None, REG[1::2])
    st = {c["id"]: c["state"] for c in res["checks"]}
    assert st["TZ-P1"] == "not_checked" and "entries read" in " ".join(res["notes"])


def test_time_budget():
    b = guard.Budget(seconds=-1.0)
    with pytest.raises(guard.DwarfBudgetError, match="too long"):
        for _ in range(600):
            b.tick()
