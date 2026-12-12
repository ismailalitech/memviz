"""Compile / ELF / compare analysis front-ends that produce the JSON model."""
from __future__ import annotations

import os
import re

from . import toolchains
from .elfread import Binary, read_placements
from .model import build_model


def _float_abi(cflags: list[str]) -> str:
    for f in cflags:
        if f.startswith("-mfloat-abi="):
            return f.split("=", 1)[1]
    return ""


def analyze_compile(sources: list[str], tc: toolchains.Toolchain, cpu: str = "cortex-m4", opt: str = "O0",
                    cflags: list[str] | None = None, build_dir: str = "memviz-build",
                    ld: str | None = None, mapfile: str | None = None) -> dict:
    cflags = cflags or []
    out_dir = os.path.join(build_dir, f"{tc.kind}-{cpu}-{opt}")
    objs, warns = [], []
    for s in sources:
        o = os.path.join(out_dir, os.path.splitext(os.path.basename(s))[0] + ".o")
        warns += toolchains.compile_one(tc, s, o, cpu, opt, cflags)
        objs.append(Binary(o))
    return build_model(objs, sources[0], compiler=tc.display, cc=tc.kind, cpu=cpu, opt=opt, mode="object",
                       ld=ld, mapfile=mapfile, float_abi=_float_abi(cflags), warnings=sorted(set(warns)))


def _producer_info(b: Binary):
    """compiler id, version and -O level from DW_AT_producer of the first CU."""
    try:
        dw = b.elf.get_dwarf_info(relocate_dwarf_sections=False)
        for cu in dw.iter_CUs():
            p = cu.get_top_DIE().attributes.get("DW_AT_producer")
            if p is None:
                continue
            s = p.value.decode("utf-8", "replace")
            opt = ""
            m = re.search(r"\s-O([0-3sgz])\b", s)
            if m:
                opt = "O" + m.group(1)
            if "GNU" in s:
                v = re.search(r"(\d+\.\d+\.\d+)", s)
                return "gcc", f"arm-none-eabi-gcc {v.group(1) if v else ''}".strip(), opt
            if "Arm Compiler" in s or "armclang" in s.lower() or "Component: Arm" in s:
                return "armclang", s.split("(")[0].strip(), opt
            if "IAR" in s:
                return "iar", s.strip(), opt
            if "clang" in s:
                v = re.search(r"clang version (\S+)", s)
                return "clang", f"clang {v.group(1) if v else ''}".strip(), opt
            return "unknown", s, opt
    except Exception:
        pass
    return "unknown", "unknown compiler", ""


def _pick_source(b: Binary, src_root: str) -> str:
    """The source file that defines main(), resolved under src_root."""
    ps, _, _ = read_placements(b)
    for p in ps:
        if p.kind == "function" and p.name == "main" and p.file:
            cand = p.file if os.path.exists(p.file) else os.path.join(src_root, os.path.basename(p.file))
            if os.path.exists(cand):
                return cand
    raise SystemExit("memviz: could not find the source of main(); pass the .c file to show")


def analyze_elf(elf: str, source: str | None = None, src_root: str = ".", cpu: str | None = None,
                ld: str | None = None, mapfile: str | None = None) -> dict:
    b = Binary(elf)
    cc, comp, opt = _producer_info(b)
    if source is None:
        source = _pick_source(b, src_root)
    elif not os.path.isabs(source) and not os.path.exists(source):
        source = os.path.join(src_root, source)
    cpu = cpu or b.arm_cpu_name() or "cortex-m"
    cpu = cpu.lower().replace("cortex-m4.fp", "cortex-m4")
    if not cpu.startswith("cortex"):
        cpu = "cortex-" + cpu if cpu.startswith("m") else cpu
    return build_model([b], source, compiler=comp, cc=cc, cpu=cpu, opt=opt, mode="elf", ld=ld,
                       mapfile=mapfile, elf_path=elf)


def _brief(d):
    if d is None:
        return {"section": "", "region": "ABSENT", "size": None, "location": "absent"}
    return {"section": d["section"], "region": d["region"], "size": d["size"], "location": d["location"]["type"]}


def _reason(a, b, ka, kb):
    la, lb = a["location"], b["location"]
    for x, y, kx, ky in ((a, b, ka, kb), (b, a, kb, ka)):
        if x["location"] == "optimised" and y["location"] != "optimised":
            return f"{kx} optimised it away, {ky} kept it ({y['location']}{' in ' + y['section'] if y['section'] else ''})"
        if x["location"] == "absent":
            return f"{kx} emitted nothing for it"
    if la != lb:
        return f"{ka} uses {la}, {kb} uses {lb}"
    if a["section"] != b["section"]:
        return f"section name differs: {a['section']} vs {b['section']}"
    if a["size"] != b["size"]:
        return f"size differs: {a['size']} vs {b['size']} B"
    return "region differs"


def compare(models: dict[str, dict]) -> dict:
    """Build the Compare block from per-compiler models (keys = compiler ids)."""
    ccs = list(models)

    def key(d):
        return (d["line"], d["kind"] if d["kind"] != "local_static" else "local", d["name"], d.get("scope"))

    idx = {cc: {} for cc in ccs}
    for cc in ccs:
        for d in models[cc]["decls"]:
            idx[cc].setdefault(key(d), d)
    keys = []
    for cc in ccs:
        for k in idx[cc]:
            if k not in keys:
                keys.append(k)
    diffs = []
    for k in sorted(keys, key=lambda k: (k[0], k[2])):
        per = {cc: _brief(idx[cc].get(k)) for cc in ccs}
        vals = list(per.values())
        first = vals[0]
        if any((v["section"], v["region"], v["size"], v["location"]) != (first["section"], first["region"],
                                                                      first["size"], first["location"])
               for v in vals[1:]):
            # section-name-only spelling differences of the same block are still reported
            ref = next(cc for cc in ccs)
            other = next(cc for cc in ccs if per[cc] != per[ref])
            diffs.append({"name": k[2], "line": k[0], "scope": k[3], "per_compiler": per,
                          "reason": _reason(per[ref], per[other], ref, other)})
    return {"compilers": ccs, "models": models, "diffs": diffs}
