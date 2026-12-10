"""Find and drive compilers: arm-none-eabi-gcc, clang (incl. Arm LLVM embedded
toolchain), armclang (Arm Compiler 6) and IAR iccarm."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

STUB_DIR = os.path.join(os.path.dirname(__file__), "stubs")

CLANG_TRIPLES = {
    "cortex-m0": "thumbv6m-none-eabi", "cortex-m0plus": "thumbv6m-none-eabi", "cortex-m1": "thumbv6m-none-eabi",
    "cortex-m3": "thumbv7m-none-eabi", "cortex-m4": "thumbv7em-none-eabi", "cortex-m7": "thumbv7em-none-eabi",
    "cortex-m23": "thumbv8m.base-none-eabi", "cortex-m33": "thumbv8m.main-none-eabi",
    "cortex-m35p": "thumbv8m.main-none-eabi", "cortex-m55": "thumbv8.1m.main-none-eabi",
    "cortex-m85": "thumbv8.1m.main-none-eabi",
}
IAR_CPU = {c: "Cortex-" + c.split("-")[1].upper().replace("PLUS", "+") for c in CLANG_TRIPLES}
IAR_OPT = {"O0": "-On", "O1": "-Ol", "O2": "-Oh", "Os": "-Ohz", "O3": "-Ohs"}
KINDS = ("gcc", "clang", "armclang", "iar")
EXE = {"gcc": "arm-none-eabi-gcc", "clang": "clang", "armclang": "armclang", "iar": "iccarm"}
ALIASES = {"arm-none-eabi-gcc": "gcc", "gcc": "gcc", "clang": "clang", "llvm": "clang",
           "armclang": "armclang", "vendorcc": "armclang", "iar": "iar", "iccarm": "iar"}


@dataclass
class Toolchain:
    kind: str        # gcc clang armclang iar
    exe: str         # full path of the compiler
    version: str

    @property
    def display(self):
        name = {"gcc": "arm-none-eabi-gcc", "clang": "clang", "armclang": "armclang", "iar": "iccarm"}[self.kind]
        return f"{name} {self.version}".strip()


class ToolchainMissing(RuntimeError):
    pass


def _version(exe: str, kind: str) -> str:
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        text = out.stdout + out.stderr
    except Exception:
        return ""
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", text.split("\n")[0] if kind != "iar" else text)
    if kind == "armclang":
        m = re.search(r"Arm Compiler[^\n]*?(\d+\.\d+(?:\.\d+)?)", text) or m
    return m.group(1) if m else ""


def _in_folder(folder: str, kind: str | None):
    cands = []
    for k in ([kind] if kind else KINDS):
        for sub in ("bin", "arm/bin", ""):
            p = os.path.join(folder, sub, EXE[k])
            if os.path.isfile(p) and os.access(p, os.X_OK):
                cands.append((k, p))
    return cands


def find(spec: str | None = None) -> Toolchain:
    """spec: None (auto, prefer gcc), a kind/alias, an executable path, or a toolchain folder."""
    if spec is None:
        for k in ("gcc", "clang", "armclang", "iar"):
            try:
                return find(k)
            except ToolchainMissing:
                continue
        raise ToolchainMissing("no ARM compiler found (looked for arm-none-eabi-gcc, clang, armclang, iccarm)")
    if os.path.isdir(spec):
        c = _in_folder(spec, None)
        if not c:
            raise ToolchainMissing(f"no compiler found in folder {spec} (looked in bin/ for "
                                   + ", ".join(EXE.values()) + ")")
        k, p = c[0]
        return Toolchain(k, p, _version(p, k))
    if os.sep in spec and os.path.isfile(spec):
        base = os.path.basename(spec)
        k = next((ALIASES[a] for a in ALIASES if base.startswith(a) or base == a), None)
        if k is None:
            k = "gcc" if "gcc" in base else "clang" if "clang" in base else "iar" if "icc" in base else None
        if k is None:
            raise ToolchainMissing(f"cannot tell which compiler {spec} is")
        return Toolchain(k, spec, _version(spec, k))
    k = ALIASES.get(spec)
    if k is None:
        raise ToolchainMissing(f"unknown compiler '{spec}' (use gcc, clang, armclang, iar or a path)")
    p = shutil.which(EXE[k])
    if p is None:
        raise ToolchainMissing(f"{EXE[k]} is not installed")
    if k == "clang" and not _clang_has_arm(p):
        raise ToolchainMissing("clang has no ARM target")
    return Toolchain(k, p, _version(p, k))


def _clang_has_arm(exe):
    try:
        r = subprocess.run([exe, "--target=thumbv7em-none-eabi", "-x", "c", "-c", "-o", os.devnull, "-"],
                           input="int x;", capture_output=True, text=True, timeout=30)
        return r.returncode == 0
    except Exception:
        return False


def available() -> dict[str, Toolchain | str]:
    """kind -> Toolchain, or the reason it is missing."""
    out = {}
    for k in KINDS:
        try:
            out[k] = find(k)
        except ToolchainMissing as e:
            out[k] = str(e)
    return out


def base_flags(tc: Toolchain, cpu: str, opt: str) -> list[str]:
    if tc.kind == "iar":
        return ["--cpu", IAR_CPU.get(cpu, cpu), "--debug", IAR_OPT.get(opt, "-On"), "--no_wrap_diagnostics"]
    flags = ["-g", "-c", "-fno-common", "-ffreestanding", f"-mcpu={cpu}", "-mthumb", f"-{opt}"]
    if tc.kind == "clang":
        flags = [f"--target={CLANG_TRIPLES.get(cpu, 'thumbv7em-none-eabi')}"] + flags
    elif tc.kind == "armclang":
        flags = ["--target=arm-arm-none-eabi"] + flags
    return flags


_stub_cache: dict[tuple, list[str]] = {}


def stub_flags(tc: Toolchain, cpu: str, src_text: str) -> tuple[list[str], list[str]]:
    """If the toolchain has no C library headers (e.g. plain clang without newlib), add
    memviz's minimal declaration-only stubs. Returns (flags, warnings)."""
    wanted = [h for h in sorted(os.listdir(STUB_DIR)) if re.search(r"#\s*include\s*<" + re.escape(h) + ">", src_text)]
    if not wanted or tc.kind == "iar":
        return [], []
    key = (tc.exe, cpu, tuple(wanted))
    if key not in _stub_cache:
        missing = []
        for h in wanted:
            r = subprocess.run([tc.exe] + base_flags(tc, cpu, "O0")[:-1] + ["-fsyntax-only", "-x", "c", "-"],
                               input=f"#include <{h}>\n", capture_output=True, text=True)
            # -c and -fsyntax-only together are fine for gcc/clang
            if r.returncode != 0:
                missing.append(h)
        _stub_cache[key] = missing
    missing = _stub_cache[key]
    if not missing:
        return [], []
    tmp = tempfile.mkdtemp(prefix="memviz-stubs-")
    for h in missing:
        shutil.copy(os.path.join(STUB_DIR, h), os.path.join(tmp, h))
    return ["-isystem", tmp], [f"{tc.display} has no C library headers: used memviz declaration stubs for "
                              + ", ".join(missing) + " (declarations only, placements unaffected)"]


def compile_one(tc: Toolchain, src: str, out_o: str, cpu: str, opt: str, cflags: list[str]) -> list[str]:
    """Compile src to out_o. Returns warnings. Raises RuntimeError with compiler output on failure."""
    os.makedirs(os.path.dirname(os.path.abspath(out_o)), exist_ok=True)
    text = open(src, encoding="utf-8", errors="replace").read()
    sflags, warns = stub_flags(tc, cpu, text)
    if tc.kind == "iar":
        cmd = [tc.exe, src, "-o", out_o] + base_flags(tc, cpu, opt) + cflags
    else:
        cmd = [tc.exe] + base_flags(tc, cpu, opt) + sflags + cflags + [src, "-o", out_o]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return warns
