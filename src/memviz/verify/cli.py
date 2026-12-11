"""memviz verify: build minimal firmware, flash it (after a backup), halt at main and
read memory through the debug probe, then compare with the JSON model."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shlex
import sys

from .. import toolchains
from ..analyze import analyze_elf
from ..elfread import Binary
from . import checks as C
from .firmware import build, flash_image, list_boards, load_board
from .probes import ProbeError, PyOCDProbe, SimProbe


def _parser():
    p = argparse.ArgumentParser(prog="memviz verify",
                                description="Check memviz placements on a real board (or the simulator).")
    p.add_argument("sources", nargs="*", help="C files to build into the test firmware (first one is checked)")
    p.add_argument("--board", required=False, help="board id: " + ", ".join(list_boards()))
    p.add_argument("--elf", help="use this ELF (built for the board's linker script) instead of building")
    p.add_argument("--cc", default=None)
    p.add_argument("--opt", default="O0")
    p.add_argument("--cflags", default="")
    p.add_argument("--build-dir", default="memviz-build")
    p.add_argument("--probe-uid", help="debug probe unique ID (when more than one is connected)")
    p.add_argument("--run", action="store_true",
                   help="really connect to the board: back up flash, program, run the checks. Without it memviz "
                        "only builds the firmware and prints the plan (no probe access)")
    p.add_argument("--keep-firmware", action="store_true",
                   help="leave the test firmware on the board (default: restore the backup afterwards)")
    p.add_argument("--restore", metavar="BACKUP_JSON", help="write a saved flash backup back (needs --run)")
    p.add_argument("--json", help="write the model with its verify block here")
    p.add_argument("--report", help="write the text report here")
    p.add_argument("--list-boards", action="store_true")
    return p


def _probe(board, uid):
    if board["backend"] == "sim":
        return SimProbe(board["cpu"], [board["flash"], board["ram"]])
    return PyOCDProbe(board["pyocd_target"], uid)


def _preflight(board, probe):
    """Read-only state checks (never writes option bytes)."""
    state, problems = {}, []
    for item in board.get("preflight", []):
        addr = int(item["addr"], 16)
        v = probe.read32(addr)
        state[item["name"]] = f"0x{v:08x}"
        if "require" in item:
            field = (v >> item.get("shift", 0)) & int(item.get("mask", "0xffffffff"), 16)
            if field != int(item["require"], 16):
                problems.append(f"{item['name']} = 0x{field:02x}, need {item['require']}: {item['why']}")
    return state, problems


def _backup(board, probe, lo, n, out_dir, state):
    data = probe.read(lo, n)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    binp = os.path.join(out_dir, f"backup-{board['id']}-{stamp}-0x{lo:08x}.bin")
    with open(binp, "wb") as f:
        f.write(data)
    meta = {"board": board["name"], "addr": lo, "size": n, "file": os.path.abspath(binp),
            "sha256": hashlib.sha256(data).hexdigest(), "preflight_state": state, "time": stamp,
            "probe": probe.name}
    jp = binp[:-4] + ".json"
    with open(jp, "w") as f:
        json.dump(meta, f, indent=1)
    # read back the file and compare, so a bad disk write is noticed before flashing
    if hashlib.sha256(open(binp, "rb").read()).hexdigest() != meta["sha256"]:
        raise SystemExit("memviz verify: backup file does not match what was read; not flashing")
    return jp, meta


def _restore(board, probe, meta_path):
    meta = json.load(open(meta_path))
    data = open(meta["file"], "rb").read()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise SystemExit("memviz verify: backup checksum mismatch; not restoring")
    lo, size = board["flash"]
    probe.program(meta["addr"], data, lo, lo + min(size, board.get("app_max", size)))
    back = probe.read(meta["addr"], len(data))
    ok = back == data
    print(f"memviz verify: restored {len(data)} bytes at 0x{meta['addr']:08x} from {meta['file']} "
          f"({'verified' if ok else 'READ-BACK MISMATCH'})")
    return ok


def main(argv=None):
    args = _parser().parse_args(argv)
    if args.list_boards:
        for b in list_boards():
            bd = load_board(b)
            flag = "" if bd.get("enabled", True) else "  (disabled: " + bd.get("disabled_reason", "") + ")"
            print(f"{b:18} {bd['name']} [{bd['backend']}]{flag}")
        return 0
    if not args.board:
        raise SystemExit("memviz verify: --board is required")
    board = load_board(args.board)
    if not board.get("enabled", True):
        raise SystemExit(f"memviz verify: {board['name']}: {board.get('disabled_reason')}")
    out_dir = os.path.join(args.build_dir, f"verify-{board['id']}")
    os.makedirs(out_dir, exist_ok=True)

    if args.restore:
        if not args.run:
            raise SystemExit("memviz verify: --restore writes flash; add --run to confirm")
        probe = _probe(board, args.probe_uid)
        try:
            probe.reset_halt()
            return 0 if _restore(board, probe, args.restore) else 1
        finally:
            probe.close()

    if args.elf:
        elf, mp = args.elf, None
        src = args.sources[0] if args.sources else None
    else:
        if not args.sources:
            raise SystemExit("memviz verify: give a C file (or --elf)")
        tc = toolchains.find(args.cc)
        elf, mp = build(board, args.sources, tc, args.opt, shlex.split(args.cflags), out_dir)
        src = args.sources[0]
    model = analyze_elf(elf, src, ".", board["cpu"], ld=board.get("ld_path"), mapfile=mp)
    if not args.elf and not model["opt"]:
        model["opt"] = args.opt
    b = Binary(elf)
    flash_lo, flash_size = board["flash"]
    flash_hi = flash_lo + min(flash_size, board.get("app_max", flash_size))
    img_addr, img = flash_image(b, flash_lo, flash_hi)
    sector = board.get("flash_sector", 8192)
    span = ((img_addr - flash_lo + len(img) + sector - 1) // sector) * sector - (img_addr - flash_lo)
    pl = C.plan(model, b)
    print(f"memviz verify: {board['name']}  firmware {elf}")
    print(f"  image 0x{img_addr:08x}..0x{img_addr + len(img):08x} ({len(img)} B); "
          f"backup/erase range 0x{img_addr:08x}..0x{img_addr + span:08x}; allowed 0x{flash_lo:08x}..0x{flash_hi:08x}")
    print(f"  plan: {len(pl['static'])} static checks, "
          f"{sum(len(f['params']) + len(f['locals']) for f in pl['funcs'].values())} function checks "
          f"in {', '.join(pl['funcs']) or '-'}; {len(pl['skipped'])} skipped")
    if not args.run:
        print("  dry run: no probe was opened. Add --run to back up, flash and check the board.")
        return 0

    probe = _probe(board, args.probe_uid)
    meta_path = None
    try:
        probe.reset_halt()
        state, problems = _preflight(board, probe)
        for k, v in state.items():
            print(f"  {k}: {v}")
        if problems:
            for pr in problems:
                print(f"memviz verify: REFUSING: {pr}", file=sys.stderr)
            return 2
        if board["backend"] != "sim":
            meta_path, meta = _backup(board, probe, img_addr, span, out_dir, state)
            print(f"  backup: {meta['file']} sha256 {meta['sha256'][:16]}..")
        probe.program(img_addr, img, flash_lo, flash_hi)
        if probe.read(img_addr, len(img)) != img:
            raise ProbeError("flash read-back after programming does not match the image")
        result = C.run(pl, probe, model)
        v = {"board": board["name"], "probe": probe.name,
             "passed": bool(result["checks"]) and all(c["ok"] for c in result["checks"]),
             "checks": result["checks"], "skipped": result["skipped"]}
        if meta_path and not args.keep_firmware:
            probe.reset_halt()
            _restore(board, probe, meta_path)
    except ProbeError as e:
        print(f"memviz verify: probe error: {e}", file=sys.stderr)
        if meta_path:
            print(f"memviz verify: flash backup kept at {meta_path}; restore with "
                  f"memviz verify --board {board['id']} --restore {meta_path} --run", file=sys.stderr)
        return 3
    finally:
        try:
            probe.resume()
        except Exception:
            pass
        probe.close()
    model["verify"] = v
    text = C.report_text(v)
    print(text)
    if args.report:
        open(args.report, "w").write(text + "\n")
    if args.json:
        json.dump(model, open(args.json, "w"), indent=1)
    return 0 if v["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
