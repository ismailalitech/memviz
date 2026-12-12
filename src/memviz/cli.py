"""memviz command line."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import sys

from . import __version__, toolchains
from .analyze import analyze_compile, analyze_elf, compare


def _parser():
    p = argparse.ArgumentParser(prog="memviz", description="Show where every C variable lives in an MCU's memory, "
                                "read from the real ELF symbol table and DWARF.")
    p.add_argument("sources", nargs="*", help="C source files (the first one is shown)")
    p.add_argument("--cc", help="arm-none-eabi-gcc | clang | armclang | iar | path to a compiler or toolchain "
                   "folder (default: auto, prefer arm-none-eabi-gcc)")
    p.add_argument("--cpu", default=None, help="default cortex-m4")
    p.add_argument("--opt", default="O0", choices=["O0", "O1", "O2", "O3", "Os"])
    p.add_argument("--cflags", default="", help='extra flags, e.g. "-Iinc -DFOO=1"')
    p.add_argument("--elf", help="analyse an existing linked ELF instead of compiling")
    p.add_argument("--src-root", default=".", help="where the ELF's sources are (ELF mode)")
    p.add_argument("--map", dest="mapfile", help="GNU ld map file (region sizes)")
    p.add_argument("--ld", help="linker script (FLASH/RAM origin and length)")
    p.add_argument("--compare", help="comma list of compilers, e.g. gcc,clang")
    p.add_argument("--build-dir", default="memviz-build", help="where the .o files are kept")
    p.add_argument("--lines", help="line range to animate, e.g. 1-40")
    p.add_argument("--only-decls", action="store_true", help="show only lines with declarations")
    p.add_argument("-o", "--output", default=None, help="HTML output (default memviz.html)")
    p.add_argument("--json", help="write the JSON model here")
    p.add_argument("--gif")
    p.add_argument("--mp4")
    p.add_argument("--size", default="1080x1350")
    p.add_argument("--title", default="Where does each variable live?")
    p.add_argument("--author", default="")
    p.add_argument("--list-compilers", action="store_true", help="show which compilers were found")
    p.add_argument("--version", action="version", version=f"memviz {__version__}")
    return p


def build(args) -> dict:
    cflags = shlex.split(args.cflags)
    cpu = args.cpu or "cortex-m4"
    if args.elf:
        src = args.sources[0] if args.sources else None
        return analyze_elf(args.elf, src, args.src_root, args.cpu, args.ld, args.mapfile)
    if not args.sources:
        raise SystemExit("memviz: give a C file (or --elf app.elf)")
    if args.compare:
        models = {}
        skipped = []
        for spec in [c.strip() for c in args.compare.split(",") if c.strip()]:
            try:
                tc = toolchains.find(spec)
            except toolchains.ToolchainMissing as e:
                skipped.append(f"{spec}: {e}")
                print(f"memviz: skipping {spec}: {e}", file=sys.stderr)
                continue
            models[tc.kind] = analyze_compile(args.sources, tc, cpu, args.opt, cflags, args.build_dir,
                                              args.ld, args.mapfile)
        if not models:
            raise SystemExit("memviz: none of the compilers in --compare is installed")
        first = next(iter(models.values()))
        model = dict(first)
        model["compare"] = compare(models)
        model["warnings"] = first["warnings"] + [f"compare: skipped {s}" for s in skipped]
        return model
    try:
        tc = toolchains.find(args.cc)
    except toolchains.ToolchainMissing as e:
        raise SystemExit(f"memviz: {e}")
    return analyze_compile(args.sources, tc, cpu, args.opt, cflags, args.build_dir, args.ld, args.mapfile)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "verify":
        from .verify.cli import main as vmain
        return vmain(argv[1:])
    args = _parser().parse_args(argv)
    if args.list_compilers:
        for k, v in toolchains.available().items():
            print(f"{k:9} {v.display + '  ' + v.exe if isinstance(v, toolchains.Toolchain) else 'SKIPPED: ' + v}")
        return 0
    model = build(args)
    for w in model.get("warnings", []):
        print(f"memviz: note: {w}", file=sys.stderr)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(model, f, indent=1)
        print(f"memviz: wrote {args.json}")
    want_render = args.output or args.gif or args.mp4 or not args.json
    if want_render:
        try:
            from . import render
        except ImportError:
            print("memviz: the renderer (memviz.render) is not available; only the JSON model was produced",
                  file=sys.stderr)
            return 0 if args.json else 1
        opts = {"html": args.output or "memviz.html", "gif": args.gif, "mp4": args.mp4, "size": args.size,
                "title": args.title, "author": args.author, "lines": args.lines, "only_decls": args.only_decls}
        render.run(model, opts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
