"""Text, Markdown, JSON and CSV output for `memviz report` and `memviz diff`.

The Markdown is written for a GitHub or GitLab pull-request comment and for
$GITHUB_STEP_SUMMARY: one headline line, then tables, with the long symbol and
file tables folded into <details> blocks.
"""
from __future__ import annotations

import csv
import io
import json
import os

from . import __version__
from .sizes import CLASSES

_SOURCE = {"gnu-map": "the GNU ld map", "armlink-map": "the armlink map", "iar-map": "the IAR map", "dwarf": "DWARF",
           "none": "no map or DWARF"}


def num(n) -> str:
    return f"{n:,}"


def delta(n: int) -> str:
    """+1,234 B / -56 B / 0 B"""
    return f"{n:+,} B" if n else "0 B"


def _pct(p) -> str:
    return "" if p is None else f"{p:.1f}%"


def _hex(a: int) -> str:
    return f"0x{a:08x}"


def _cut(rows: list, top: int) -> list:
    return rows if not top else rows[:top]


# ---------------------------------------------------------------- tables

def _text_table(headers: list[str], rows: list[list], right: set[int]) -> list[str]:
    cells = [headers] + [[str(c) for c in r] for r in rows]
    width = [max(len(r[i]) for r in cells) for i in range(len(headers))]
    out = []
    for r in cells:
        out.append("  " + "  ".join(c.rjust(width[i]) if i in right else c.ljust(width[i])
                                    for i, c in enumerate(r)).rstrip())
    return out


def _md_cell(c) -> str:
    return str(c).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list], right: set[int]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---:" if i in right else ":---" for i in range(len(headers))) + "|"]
    out += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]
    return out


def _code(s: str) -> str:
    return f"`{s}`" if "`" not in s else s


def _details(summary: str, table: list[str]) -> list[str]:
    return ["<details>", f"<summary>{summary}</summary>", ""] + table + ["", "</details>"]


# ---------------------------------------------------------------- report

def headline(rep: dict) -> str:
    """Flash 61.2% (80,456 / 131,072 B), RAM 23.4% (7,668 / 32,768 B)"""
    parts = []
    for r, label in zip(rep["regions"], ("Flash", "RAM")):
        if r["size"]:
            parts.append(f"{label} {r['percent']:.1f}% ({num(r['used'])} / {num(r['size'])} B)")
        else:
            parts.append(f"{label} {num(r['used'])} B")
    return ", ".join(parts)


def budget_lines(rep: dict) -> list[str]:
    """One sentence per exceeded budget, or one line saying that all passed."""
    b = rep["budgets"]
    if not b:
        return []
    bad = [x for x in b if not x["ok"]]
    if not bad:
        return [f"Budgets: all {len(b)} within limits." if len(b) > 1 else "Budget: within the limit."]
    return [f"Budget exceeded: {x['name']} uses {num(x['used'])} B, limit {_limit(x)}, over by {num(x['over'])} B."
            for x in bad]


def _limit(x: dict) -> str:
    if x["limit"].endswith("%"):
        return f"{x['limit']} ({num(x['limit_bytes'])} B)"
    return f"{num(x['limit_bytes'])} B"


def _report_tables(rep: dict, top: int):
    """(title, headers, rows, right-aligned columns) for each table of a report."""
    regions = [[r["name"] if not r["ld_name"] or r["ld_name"] == r["name"] else f"{r['name']} ({r['ld_name']})",
                _hex(r["origin"]), num(r["size"]) if r["size"] else "unknown", num(r["used"]), _pct(r["percent"]),
                num(r["remaining"]) if r["remaining"] is not None else ""] for r in rep["regions"]]
    budgets = [[b["name"], _limit(b), num(b["used"]), "ok" if b["ok"] else f"EXCEEDED by {num(b['over'])} B"]
               for b in rep["budgets"]]
    sections = [[s["name"], _hex(s["addr"]), num(s["size"]), s["class"]] for s in rep["sections"]]
    syms = _cut(rep["symbols"], top)
    symbols = [[s["name"], s["section"], num(s["size"]), s["file"]] for s in syms]
    files = [[f["file"]] + [num(f[c]) for c in CLASSES] + [num(f["total"])] for f in rep["files"]]
    n = rep["symbol_count"]
    sym_title = f"Top {len(syms)} symbols by size (of {num(n)})" if len(syms) < n else f"Symbols by size ({num(n)})"
    return {
        "regions": ("Regions", ["Region", "Origin", "Size", "Used", "Used %", "Remaining"], regions, {1, 2, 3, 4, 5}),
        "budgets": ("Budgets", ["Budget", "Limit", "Used", "Result"], budgets, {1, 2}),
        "sections": ("Sections", ["Section", "Address", "Size", "Class"], sections, {1, 2}),
        "symbols": (sym_title, ["Symbol", "Section", "Size", "File"], symbols, {2}),
        "files": (f"Size per file (from {_SOURCE.get(rep['attribution'], rep['attribution'])})",
                  ["File", "text", "rodata", "data", "bss", "Total"], files, {1, 2, 3, 4, 5}),
    }


def _totals_line(t: dict) -> str:
    return f"text {num(t['text'])}, data {num(t['data'])}, bss {num(t['bss'])} B"


def report_text(rep: dict, top: int = 20) -> str:
    t = _report_tables(rep, top)
    out = [f"memviz report: {rep['elf']}", headline(rep), _totals_line(rep["totals"]) + " (as arm-none-eabi-size)"]
    out += budget_lines(rep)
    for key in ("regions", "budgets", "sections", "symbols", "files"):
        title, headers, rows, right = t[key]
        if not rows:
            continue
        out += ["", title] + _text_table(headers, rows, right)
    out += [""] + [f"note: {w}" for w in rep["warnings"]]
    return "\n".join(out).rstrip() + "\n"


def report_md(rep: dict, top: int = 20) -> str:
    t = _report_tables(rep, top)
    out = [f"**{headline(rep)}**", ""]
    for ln in budget_lines(rep):
        out += [ln, ""]
    for key in ("regions", "budgets", "sections"):
        _title, headers, rows, right = t[key]
        if rows:
            out += _md_table(headers, rows, right) + [""]
    title, headers, rows, right = t["symbols"]
    if rows:
        out += _details(title, _md_table(headers, [[_code(r[0]), _code(r[1])] + r[2:] for r in rows], right)) + [""]
    title, headers, rows, right = t["files"]
    if rows:
        out += _details(title, _md_table(headers, rows, right)) + [""]
    for w in rep["warnings"]:
        out += [f"Note: {w}", ""]
    out.append(f"<sub>memviz {__version__}, {_code(os.path.basename(rep['elf']))}: {_totals_line(rep['totals'])}</sub>")
    return "\n".join(out) + "\n"


def report_json(rep: dict, top: int = 20) -> str:
    doc = dict(rep, symbols=_cut(rep["symbols"], top))
    return json.dumps(doc, indent=1) + "\n"


CSV_COLUMNS = ["kind", "name", "address", "size", "used", "percent", "remaining", "class", "section", "file",
               "text", "rodata", "data", "bss"]


def report_csv(rep: dict, top: int = 20) -> str:
    """One table, one row per region, section, symbol and file (column `kind` says which)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, restval="", lineterminator="\n")
    w.writeheader()
    for r in rep["regions"]:
        w.writerow({"kind": "region", "name": r["name"], "address": _hex(r["origin"]),
                    "size": "" if r["size"] is None else r["size"], "used": r["used"],
                    "percent": "" if r["percent"] is None else r["percent"],
                    "remaining": "" if r["remaining"] is None else r["remaining"]})
    for s in rep["sections"]:
        w.writerow({"kind": "section", "name": s["name"], "address": _hex(s["addr"]), "size": s["size"],
                    "class": s["class"]})
    for s in _cut(rep["symbols"], top):
        w.writerow({"kind": "symbol", "name": s["name"], "address": _hex(s["addr"]), "size": s["size"],
                    "class": s["class"], "section": s["section"], "file": s["file"]})
    for f in rep["files"]:
        w.writerow({"kind": "file", "name": f["file"], "size": f["total"], "file": f["file"],
                    **{c: f[c] for c in CLASSES}})
    return buf.getvalue()


def render_report(rep: dict, fmt: str = "text", top: int = 20) -> str:
    return {"text": report_text, "md": report_md, "json": report_json, "csv": report_csv}[fmt](rep, top)


# ---------------------------------------------------------------- diff

def diff_headline(d: dict) -> str:
    """Flash +1,536 B (866 -> 2,402 B, 3.7% of 65,536 B), RAM 0 B (2,352 B, 11.5% of 20,480 B)"""
    parts = []
    for r, label in zip(d["regions"], ("Flash", "RAM")):
        now = f"{num(r['old'])} -> {num(r['new'])} B" if r["delta"] else f"{num(r['new'])} B"
        if r["size"]:
            now += f", {r['percent_new']:.1f}% of {num(r['size'])} B"
        parts.append(f"{label} {delta(r['delta'])} ({now})")
    return ", ".join(parts)


def limit_lines(d: dict) -> list[str]:
    lim = d["limits"]
    if not lim:
        return []
    bad = [x for x in lim if not x["ok"]]
    if not bad:
        return [f"Growth limits: all {len(lim)} kept." if len(lim) > 1 else "Growth limit: kept."]
    return [f"Growth limit exceeded: {x['name']} changed by {delta(x['delta'])}, allowed {_grow_limit(x)}."
            for x in bad]


def _grow_limit(x: dict) -> str:
    if x["limit"].endswith("%"):
        return f"{x['limit']} ({delta(x['limit_bytes'])})"
    return delta(x["limit_bytes"])


def _diff_tables(d: dict, top: int):
    regions = [[r["name"], num(r["old"]), num(r["new"]), delta(r["delta"]), _pct(r["percent_old"]),
                _pct(r["percent_new"])] for r in d["regions"]]
    limits = [[x["name"], _grow_limit(x), delta(x["delta"]), "ok" if x["ok"] else f"EXCEEDED by {num(x['over'])} B"]
              for x in d["limits"]]
    sections = [[s["name"], s["class"], num(s["old"]), num(s["new"]), delta(s["delta"])] for s in d["sections"]]
    syms = _cut(d["symbols"], top)
    symbols = [[s["name"], s["status"], num(s["old"]), num(s["new"]), delta(s["delta"]), s["file"]] for s in syms]
    files = [[f["file"], num(f["old"]), num(f["new"]), delta(f["delta"])] + [delta(f[c]) for c in CLASSES]
             for f in d["files"]]
    c = d["symbol_changes"]
    total = len(d["symbols"])
    sym_title = (f"Symbols: {c['added']} added, {c['removed']} removed, {c['grown']} grown, {c['shrunk']} shrunk"
                 + (f" (top {len(syms)} of {total} by size of change)" if len(syms) < total else ""))
    return {
        "regions": ("Regions", ["Region", "Old", "New", "Delta", "Old %", "New %"], regions, {1, 2, 3, 4, 5}),
        "limits": ("Growth limits", ["Limit on", "Allowed", "Delta", "Result"], limits, {1, 2}),
        "sections": ("Sections", ["Section", "Class", "Old", "New", "Delta"], sections, {2, 3, 4}),
        "symbols": (sym_title, ["Symbol", "Change", "Old", "New", "Delta", "File"], symbols, {2, 3, 4}),
        "files": (f"Files changed: {len(files)} (from {_SOURCE.get(d['attribution'], d['attribution'])})",
                  ["File", "Old", "New", "Delta", "text", "rodata", "data", "bss"], files, {1, 2, 3, 4, 5, 6, 7}),
    }


def diff_text(d: dict, top: int = 20) -> str:
    t = _diff_tables(d, top)
    out = [f"memviz diff: {d['old']['elf']} -> {d['new']['elf']}", diff_headline(d)]
    out += limit_lines(d)
    for key in ("regions", "limits", "sections", "symbols", "files"):
        title, headers, rows, right = t[key]
        if not rows:
            if key == "symbols":
                out += ["", "No symbol changed size."]
            continue
        out += ["", title] + _text_table(headers, rows, right)
    out += [""] + [f"note: {w}" for w in d["warnings"]]
    return "\n".join(out).rstrip() + "\n"


def diff_md(d: dict, top: int = 20) -> str:
    t = _diff_tables(d, top)
    out = [f"**{diff_headline(d)}**", ""]
    for ln in limit_lines(d):
        out += [ln, ""]
    for key in ("regions", "limits", "sections"):
        _title, headers, rows, right = t[key]
        if rows:
            out += _md_table(headers, rows, right) + [""]
    title, headers, rows, right = t["symbols"]
    if rows:
        out += _details(title, _md_table(headers, [[_code(r[0])] + r[1:] for r in rows], right)) + [""]
    else:
        out += ["No symbol changed size.", ""]
    title, headers, rows, right = t["files"]
    if rows:
        out += _details(title, _md_table(headers, rows, right)) + [""]
    for w in d["warnings"]:
        out += [f"Note: {w}", ""]
    tt = d["totals"]
    out.append(f"<sub>memviz {__version__}, {_code(d['old']['elf'])} -> {_code(d['new']['elf'])}: "
               f"text {delta(tt['text']['delta'])}, "
               f"data {delta(tt['data']['delta'])}, bss {delta(tt['bss']['delta'])}</sub>")
    return "\n".join(out) + "\n"


def diff_json(d: dict, top: int = 20) -> str:
    return json.dumps(dict(d, symbols=_cut(d["symbols"], top)), indent=1) + "\n"


def render_diff(d: dict, fmt: str = "text", top: int = 20) -> str:
    return {"text": diff_text, "md": diff_md, "json": diff_json}[fmt](d, top)
