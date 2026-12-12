"""Board definitions and minimal verification firmware (startup + board linker script)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

from .. import toolchains
from ..regions import parse_ld

BOARDS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "boards")


def list_boards() -> list[str]:
    return sorted(d for d in os.listdir(BOARDS_DIR) if os.path.isfile(os.path.join(BOARDS_DIR, d, "board.json")))


def load_board(name: str) -> dict:
    path = os.path.join(BOARDS_DIR, name.lower(), "board.json")
    if not os.path.isfile(path):
        raise SystemExit(f"memviz verify: unknown board '{name}'. Known: {', '.join(list_boards())}")
    b = json.load(open(path))
    b["id"] = name.lower()
    b["dir"] = os.path.dirname(path)
    if b.get("ld"):
        b["ld_path"] = os.path.join(b["dir"], b["ld"])
        mem = parse_ld(b["ld_path"])          # origins and sizes come from the linker script
        b["memory"] = mem
        flash = next((v for k, v in mem.items() if "FLASH" in k.upper() or "ROM" in k.upper()), None)
        ram = next((v for k, v in mem.items() if "RAM" in k.upper()), None)
        if flash is None or ram is None:
            raise SystemExit(f"memviz verify: {b['ld_path']} needs FLASH and RAM regions in MEMORY")
        b["flash"], b["ram"] = flash, ram
    return b


def linker() -> str:
    ld = shutil.which("arm-none-eabi-ld")
    if ld is None:
        raise SystemExit("memviz verify: arm-none-eabi-ld (binutils-arm-none-eabi) is needed to link the firmware")
    return ld


def build(board: dict, sources: list[str], tc: toolchains.Toolchain, opt: str, cflags: list[str],
          out_dir: str) -> tuple[str, str]:
    """Compile sources + startup for the board, link with the board's linker script.
    Returns (elf, map)."""
    if tc.kind == "iar":
        raise SystemExit("memviz verify: IAR firmware builds need ilinkarm + an .icf file; not supported in v1 "
                         "(analyse an IAR-built ELF with --elf instead)")
    os.makedirs(out_dir, exist_ok=True)
    objs = []
    startup = os.path.join(BOARDS_DIR, "startup.c")
    for src in list(sources) + [startup]:
        o = os.path.join(out_dir, os.path.splitext(os.path.basename(src))[0] + ".o")
        extra = list(cflags)
        if src == startup:
            extra += ["-O1"] if tc.kind != "iar" else []
        if tc.kind == "gcc":
            extra.append("-fno-builtin")
        toolchains.compile_one(tc, src, o, board["cpu"], opt, extra)
        objs.append(o)
    elf = os.path.join(out_dir, "firmware.elf")
    mp = os.path.join(out_dir, "firmware.map")
    cmd = [linker(), "-L", BOARDS_DIR, "-T", board["ld_path"], "-Map", mp,
           "--undefined=memviz_vectors", "-o", elf] + objs
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"memviz verify: link failed\n{' '.join(cmd)}\n{r.stderr}")
    return elf, mp


def flash_image(binary, lo: int, hi: int) -> tuple[int, bytes]:
    """Flat image of every PT_LOAD segment that lands in [lo, hi) (by LMA)."""
    segs = []
    for seg in binary.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD" or not seg["p_filesz"]:
            continue
        a = seg["p_paddr"]
        if not (lo <= a and a + seg["p_filesz"] <= hi):
            raise SystemExit(f"memviz verify: segment at 0x{a:08x} is outside the flash range "
                             f"0x{lo:08x}..0x{hi:08x}")
        segs.append((a, seg.data()))
    start = min(a for a, _ in segs)
    end = max(a + len(d) for a, d in segs)
    img = bytearray(b"\xff" * (end - start))
    for a, d in segs:
        img[a - start:a - start + len(d)] = d
    return start, bytes(img)
