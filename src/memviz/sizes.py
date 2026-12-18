"""Size accounting for a linked ELF: regions, sections, symbols and per-file bytes,
budgets, and the difference between two builds.

Everything is computed from the ELF (elfread.Binary). A linker map, when given,
supplies the region sizes and says which object file each byte came from.
The dictionaries built here are the "report" and "diff" JSON documents of docs/MODEL.md.
"""
from __future__ import annotations

import bisect
import os
import posixpath
import re

from . import mapfile as _mapfile
from .elfread import SHF_EXECINSTR, SHF_WRITE, Binary, read_placements
from .regions import berkeley_usage, build_regions

CLASSES = ("text", "rodata", "data", "bss")
UNATTRIBUTED = "(unattributed)"
SCHEMA = 1


class UsageError(ValueError):
    """Bad command-line value or unusable input file (exit code 1)."""


def section_class(s) -> str:
    """text | rodata | data | bss by flags. text + rodata is the `size` text column."""
    if s.nobits:
        return "bss"
    if s.flags & SHF_WRITE:
        return "data"
    if s.flags & SHF_EXECINSTR:
        return "text"
    return "rodata"


# ---------------------------------------------------------------- values

_SIZE = re.compile(r"^(0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)\s*(?:([KkMmGg])(?:i?[Bb])?|[Bb])?$")
_MULT = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}


def parse_size(text: str) -> int:
    """"4096", "0x1000", "16K", "1.5M", "16KiB" -> bytes (K = 1024)."""
    m = _SIZE.match(text.strip())
    if not m:
        raise UsageError(f"not a size: {text!r} (use bytes or a K/M suffix, for example 16K)")
    num = m.group(1)
    v = int(num, 16) if num[:2].lower() == "0x" else float(num)
    return int(v * _MULT[(m.group(2) or "").lower()])


def parse_limit(spec: str, option: str) -> tuple[str, str, float]:
    """"NAME=VALUE" -> (name, "percent" | "bytes", value)."""
    name, sep, val = spec.partition("=")
    name, val = name.strip(), val.strip()
    if not sep or not name or not val:
        raise UsageError(f"{option} expects NAME=VALUE, got {spec!r}")
    if val.endswith("%"):
        try:
            pct = float(val[:-1])
        except ValueError:
            raise UsageError(f"{option} {spec!r}: not a percentage") from None
        if pct < 0:
            raise UsageError(f"{option} {spec!r}: negative percentage")
        return name, "percent", pct
    return name, "bytes", parse_size(val)


# ---------------------------------------------------------------- names

_ARCHIVE = re.compile(r"^(.*?)\(([^()]+)\)$")


def short_names(paths) -> dict[str, str]:
    """Display names. Archive members become "libc.a(memcpy.o)". Other absolute paths are
    shown relative to their common directory, or to the current directory when they share
    none. A file outside that directory (toolchain start files, library sources) is shown
    by its base name when no other file has that name."""
    norm = {}
    for p in paths:
        n = p.replace("\\", "/")
        if n.startswith("/") and not _ARCHIVE.match(n):
            n = posixpath.normpath(n)
        norm[p] = n
    absolute = [n for n in norm.values() if not _ARCHIVE.match(n) and (n.startswith("/") or re.match(r"[A-Za-z]:/", n))]
    common = ""
    if absolute:
        try:
            common = posixpath.commonpath([posixpath.dirname(n) for n in absolute])
        except ValueError:
            common = ""
    if common in ("", "/") or re.fullmatch(r"[A-Za-z]:/?", common):
        common = os.getcwd().replace("\\", "/")
    prefix = common.rstrip("/") + "/"
    out, outside = {}, []
    for p, n in norm.items():
        m = _ARCHIVE.match(n)
        if m and m.group(1):
            out[p] = f"{posixpath.basename(m.group(1))}({m.group(2)})"
        elif n.startswith(prefix):
            out[p] = n[len(prefix):]
        elif n in absolute:
            outside.append(p)
        else:
            out[p] = n
    taken = list(out.values()) + [posixpath.basename(norm[p]) for p in outside]
    for p in outside:
        base = posixpath.basename(norm[p])
        out[p] = base if taken.count(base) == 1 else norm[p]
    return out


# ---------------------------------------------------------------- one build

def _symbols(b: Binary) -> list[dict]:
    """Sized function/object symbols in loaded sections, one per address."""
    best = {}
    for s in b.symbols:
        if not s.name or not s.size or not isinstance(s.shndx, int) or not 0 < s.shndx < len(b.sections):
            continue
        if s.type not in ("STT_OBJECT", "STT_FUNC") and not (s.type == "STT_NOTYPE" and not s.name.startswith("$")):
            continue
        sec = b.sections[s.shndx]
        if not sec.alloc:
            continue
        addr = s.value & ~1 if s.type == "STT_FUNC" else s.value
        cur = best.get(addr)
        if cur is None or s.size > cur[0].size or \
           (s.size == cur[0].size and cur[0].bind != "STB_GLOBAL" and s.bind == "STB_GLOBAL"):
            best[addr] = (s, sec)
    return [{"name": s.name, "addr": addr, "size": s.size, "section": sec.name, "class": section_class(sec),
             "file": UNATTRIBUTED} for addr, (s, sec) in best.items()]


def own_bytes(symbols: list[dict]):
    """(symbol, bytes not already covered by a symbol at a lower address). Symbols can nest
    (several entry points inside one assembly routine), and a byte is counted once."""
    end = 0
    for sym in sorted(symbols, key=lambda s: (s["addr"], -s["size"])):
        hi = sym["addr"] + sym["size"]
        yield sym, max(0, hi - max(sym["addr"], end))
        end = max(end, hi)


def _dwarf_files(b: Binary, warnings: list[str]) -> dict[int, str]:
    """address -> source file (compile unit, else the declaration's file) from DWARF."""
    if not b.has_dwarf:
        return {}
    try:
        placements, _, _ = read_placements(b)
    except Exception as e:                      # odd DWARF must not stop a size report
        warnings.append(f"DWARF could not be read ({type(e).__name__}: {e}); no source-file attribution")
        return {}
    out = {}
    for p in placements:
        f = p.cu or p.file
        if p.addr is None or not f or p.loc.get("type") != "memory":
            continue
        out.setdefault(p.addr & ~1 if p.kind == "function" else p.addr, f)
    return out


def analyze(elf: str, mapfile: str | None = None, ld: str | None = None) -> dict:
    """The report document (without budgets) for one linked ELF. It holds every symbol,
    the formatters cut the list to --top."""
    try:
        b = Binary(elf)
    except OSError as e:
        raise UsageError(f"cannot read {elf}: {e.strerror or e}") from None
    except Exception as e:
        raise UsageError(f"{elf} is not a readable ELF file ({e})") from None
    if b.is_rel:
        raise UsageError(f"{elf} is a relocatable object, report and diff need a linked ELF")
    warnings: list[str] = []
    minfo = None
    if mapfile:
        try:
            minfo = _mapfile.parse(mapfile)
        except OSError as e:
            raise UsageError(f"cannot read {mapfile}: {e.strerror or e}") from None
        if minfo.kind == "unknown":
            warnings.append(f"{os.path.basename(mapfile)}: map format not recognised (GNU ld, armlink and IAR are read)")
    if ld and not os.path.isfile(ld):
        raise UsageError(f"cannot read {ld}")

    totals = berkeley_usage(b)
    regions = []
    for r in build_regions(b, ld=ld, mem=minfo.regions if minfo else None):
        size, used = r["size"], r["used"]
        regions.append({"name": r["name"], "ld_name": r.get("ld_name"), "origin": r["origin"], "size": size,
                        "used": used, "percent": round(100.0 * used / size, 1) if size else None,
                        "remaining": size - used if size else None, "source": r["source"]})

    secs = sorted((s for s in b.sections if s.alloc and s.size), key=lambda s: (s.addr, s.index))
    sections = [{"name": s.name, "addr": s.addr, "size": s.size, "class": section_class(s)} for s in secs]
    class_total = {c: 0 for c in CLASSES}
    for s in sections:
        class_total[s["class"]] += s["size"]

    symbols = _symbols(b)
    raw: dict[str, dict[str, int]] = {}         # file as the source names it -> class -> bytes
    attribution = "none"

    def add(f, cls, n):
        row = raw.setdefault(f, {c: 0 for c in CLASSES})
        row[cls] += n

    if minfo is not None and minfo.kind == "gnu" and minfo.inputs:
        attribution = "gnu-map"
        by_name = {}
        for s in secs:
            by_name.setdefault(s.name, s)
        ranges = []
        for i in minfo.inputs:
            sec = by_name.get(i.out)
            if not i.size or sec is None or i.addr < sec.addr or i.addr + i.size > sec.addr + sec.size:
                continue                        # debug info, discarded or empty input sections
            add(i.owner, section_class(sec), i.size)
            ranges.append((i.addr, i.addr + i.size, i.owner))
        if not ranges:
            warnings.append(f"{os.path.basename(mapfile)}: no input section of the map lies inside a section of "
                            "this ELF. Is the map from another build?")
        ranges.sort()
        starts = [r[0] for r in ranges]
        for sym in symbols:
            k = bisect.bisect_right(starts, sym["addr"]) - 1
            if k >= 0 and sym["addr"] < ranges[k][1]:
                sym["file"] = ranges[k][2]
    else:
        where = _dwarf_files(b, warnings)
        for sym in symbols:
            sym["file"] = where.get(sym["addr"], UNATTRIBUTED)
        if minfo is not None and minfo.objects:
            attribution = f"{minfo.kind}-map"   # armlink / IAR: the vendor's own per-object table
            for obj, row in minfo.objects.items():
                for c in CLASSES:
                    if row.get(c):
                        add(obj, c, row[c])
        elif where:
            attribution = "dwarf"
            for sym, n in own_bytes(symbols):
                if n and sym["file"] != UNATTRIBUTED:
                    add(sym["file"], sym["class"], n)

    names = short_names(set(raw) | {s["file"] for s in symbols if s["file"] != UNATTRIBUTED})
    for sym in symbols:
        sym["file"] = names.get(sym["file"], sym["file"])
    merged: dict[str, dict[str, int]] = {}
    for f, row in raw.items():
        m = merged.setdefault(names[f], {c: 0 for c in CLASSES})
        for c in CLASSES:
            m[c] += row[c]
    if attribution in ("gnu-map", "dwarf"):
        # what no file accounts for: padding, linker-generated bytes, code without debug info
        rest = {c: class_total[c] - sum(r[c] for r in merged.values()) for c in CLASSES}
        if any(v > 0 for v in rest.values()):
            merged[UNATTRIBUTED] = {c: max(0, v) for c, v in rest.items()}
    files = [{"file": f, **row, "total": sum(row.values())} for f, row in merged.items()]
    files.sort(key=lambda r: (r["file"] == UNATTRIBUTED, -r["total"], r["file"]))
    symbols.sort(key=lambda s: (-s["size"], s["name"], s["addr"]))

    return {"schema": SCHEMA, "kind": "report", "elf": elf, "map": mapfile, "totals": totals, "regions": regions,
            "sections": sections, "symbols": symbols, "symbol_count": len(symbols), "files": files,
            "attribution": attribution, "budgets": [], "ok": True, "warnings": warnings}


# ---------------------------------------------------------------- budgets

def _find_target(doc: dict, name: str):
    low = name.lower()
    for r in doc["regions"]:
        if low == r["name"].lower() or (r.get("ld_name") and low == r["ld_name"].lower()):
            return "region", r
    for s in doc["sections"]:
        if s["name"] == name:
            return "section", s
    return None, None


def _unknown(doc: dict, name: str, option: str) -> UsageError:
    known = ["flash", "ram"] + [s["name"] for s in doc["sections"]]
    return UsageError(f"{option} {name}: no such region or section (known: {', '.join(known)})")


def check_budgets(rep: dict, specs: list[str]) -> list[dict]:
    """Evaluate --budget NAME=VALUE against a report. Fills rep["budgets"] and rep["ok"]."""
    out = []
    for spec in specs:
        name, kind, value = parse_limit(spec, "--budget")
        tkind, t = _find_target(rep, name)
        if t is None:
            raise _unknown(rep, name, "--budget")
        used = t["used"] if tkind == "region" else t["size"]
        if kind == "percent":
            if tkind != "region" or not t["size"]:
                raise UsageError(f"--budget {spec}: a percentage needs a region of known size "
                                 "(pass --ld or --map, or give bytes)")
            limit = int(t["size"] * value / 100)
        else:
            limit = int(value)
        out.append({"name": name, "kind": tkind, "target": t["name"], "limit": spec.partition("=")[2].strip(),
                    "limit_bytes": limit, "used": used, "ok": used <= limit, "over": max(0, used - limit)})
    rep["budgets"] = out
    rep["ok"] = all(b["ok"] for b in out)
    return out


# ---------------------------------------------------------------- two builds

def _sym_index(symbols: list[dict], dup: set[str]) -> dict[tuple, dict]:
    idx: dict[tuple, dict] = {}
    for s in symbols:
        key = (s["name"], s["file"]) if s["name"] in dup else (s["name"],)
        if key in idx:                          # same name in the same file: count them together
            idx[key] = dict(idx[key], size=idx[key]["size"] + s["size"])
        else:
            idx[key] = s
    return idx


def _dup_names(symbols: list[dict]) -> set[str]:
    seen, dup = set(), set()
    for s in symbols:
        (dup if s["name"] in seen else seen).add(s["name"])
    return dup


def diff(old: dict, new: dict) -> dict:
    """The diff document for two reports made by analyze() (old = base build)."""
    warnings = [f"old: {w}" for w in old["warnings"]] + [f"new: {w}" for w in new["warnings"]]
    same_source = old["attribution"] == new["attribution"]
    if not same_source:
        warnings.append(f"file attribution differs (old: {old['attribution']}, new: {new['attribution']}), so "
                        "per-file deltas are left out. Give a map for both builds or for neither")

    regions = []
    for ro, rn in zip(old["regions"], new["regions"]):
        regions.append({"name": rn["name"], "ld_name": rn.get("ld_name"), "size": rn["size"],
                        "old": ro["used"], "new": rn["used"], "delta": rn["used"] - ro["used"],
                        "percent_old": ro["percent"], "percent_new": rn["percent"]})

    so = {s["name"]: s for s in old["sections"]}
    sn = {s["name"]: s for s in new["sections"]}
    sections = []
    for name in list(sn) + [n for n in so if n not in sn]:
        a, b = so.get(name), sn.get(name)
        sections.append({"name": name, "class": (b or a)["class"], "old": a["size"] if a else 0,
                         "new": b["size"] if b else 0, "delta": (b["size"] if b else 0) - (a["size"] if a else 0)})

    dup = _dup_names(old["symbols"]) | _dup_names(new["symbols"])
    io, inew = _sym_index(old["symbols"], dup), _sym_index(new["symbols"], dup)
    symbols = []
    for key in list(inew) + [k for k in io if k not in inew]:
        a, b = io.get(key), inew.get(key)
        osz, nsz = (a["size"] if a else 0), (b["size"] if b else 0)
        if osz == nsz:
            continue
        ref = b or a
        status = "added" if a is None else "removed" if b is None else "grown" if nsz > osz else "shrunk"
        symbols.append({"name": ref["name"], "section": ref["section"], "file": ref["file"], "old": osz, "new": nsz,
                        "delta": nsz - osz, "status": status})
    symbols.sort(key=lambda s: (-abs(s["delta"]), s["name"], s["file"]))

    fo = {f["file"]: f for f in old["files"]}
    fn = {f["file"]: f for f in new["files"]}
    zero = {c: 0 for c in CLASSES}
    files = []
    for name in (list(fn) + [n for n in fo if n not in fn]) if same_source else []:
        a, b = fo.get(name, zero), fn.get(name, zero)
        per = {c: b[c] - a[c] for c in CLASSES}
        if not any(per.values()):
            continue
        files.append({"file": name, "old": a.get("total", 0), "new": b.get("total", 0),
                      "delta": b.get("total", 0) - a.get("total", 0), **per})
    files.sort(key=lambda f: (-abs(f["delta"]), -sum(abs(f[c]) for c in CLASSES), f["file"]))

    totals = {k: {"old": old["totals"][k], "new": new["totals"][k], "delta": new["totals"][k] - old["totals"][k]}
              for k in ("text", "data", "bss")}
    count = {st: sum(1 for s in symbols if s["status"] == st) for st in ("added", "removed", "grown", "shrunk")}
    return {"schema": SCHEMA, "kind": "diff", "old": {"elf": old["elf"], "map": old["map"]},
            "new": {"elf": new["elf"], "map": new["map"]}, "totals": totals, "regions": regions,
            "sections": sections, "symbols": symbols, "symbol_changes": count, "files": files,
            "attribution": new["attribution"], "limits": [], "ok": True, "warnings": warnings}


def check_growth(d: dict, specs: list[str]) -> list[dict]:
    """Evaluate --fail-on-growth NAME=VALUE against a diff. Fills d["limits"] and d["ok"].
    VALUE is the allowed growth in bytes, or a percentage of the old size."""
    out = []
    for spec in specs:
        name, kind, value = parse_limit(spec, "--fail-on-growth")
        tkind, t = _find_target(d, name)
        if t is None:
            raise _unknown(d, name, "--fail-on-growth")
        limit = int(t["old"] * value / 100) if kind == "percent" else int(value)
        out.append({"name": name, "kind": tkind, "target": t["name"], "limit": spec.partition("=")[2].strip(),
                    "limit_bytes": limit, "delta": t["delta"], "ok": t["delta"] <= limit,
                    "over": max(0, t["delta"] - limit)})
    d["limits"] = out
    d["ok"] = all(x["ok"] for x in out)
    return out
