import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))

_cells = defaultdict(lambda: {"passed": 0, "skipped": 0, "failed": 0})


def pytest_runtest_logreport(report):
    if "test_matrix.py" not in report.nodeid or "[" not in report.nodeid:
        return
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        parts = report.nodeid.split("[", 1)[1].rstrip("]").split("|")
        cc, cpu, opt = parts[0], parts[1], parts[2]
        _cells[(cc, cpu, opt)][report.outcome] += 1


def pytest_terminal_summary(terminalreporter):
    if not _cells:
        return
    tr = terminalreporter
    tr.write_sep("=", "memviz compiler x CPU x opt matrix (fixtures passed/skipped/failed)")
    ccs = sorted({k[0] for k in _cells}, key=lambda c: ["gcc", "clang", "armclang", "iar"].index(c)
                 if c in ["gcc", "clang", "armclang", "iar"] else 9)
    cols = sorted({(k[1], k[2]) for k in _cells}, key=lambda x: (["cortex-m0", "cortex-m4", "cortex-m33"].index(x[0])
                                                                 if x[0] in ["cortex-m0", "cortex-m4", "cortex-m33"]
                                                                 else 9, x[1]))
    head = f"{'':9}" + "".join(f"{c.replace('cortex-', '')}/{o:<4}".ljust(11) for c, o in cols)
    tr.write_line(head)
    for cc in ccs:
        row = f"{cc:9}"
        for c, o in cols:
            v = _cells.get((cc, c, o))
            if not v:
                cell = "-"
            elif v["failed"]:
                cell = f"FAIL {v['failed']}"
            elif v["passed"]:
                cell = f"ok {v['passed']}" + (f"+{v['skipped']}s" if v["skipped"] else "")
            else:
                cell = "SKIPPED"
            row += cell.ljust(11)
        tr.write_line(row)
