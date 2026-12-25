"""memviz command line."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import sys

from . import __version__, toolchains
from .analyze import analyze_compile, analyze_elf, compare
from .guard import DwarfBudgetError


def _parser():
    p = argparse.ArgumentParser(prog="memviz", description="Show where every C variable lives in an MCU's memory, "
                                "read from the real ELF symbol table and DWARF.",
                                epilog="Other commands: memviz report (memory budget report), memviz diff (size "
                                "difference between two builds), memviz verify (check on a board). "
                                "Experimental, gate failed, see limits in the README: memviz presence (is a function "
                                "in the image), memviz tz (TrustZone-M boundary lint). "
                                "Each has its own --help.")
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
        try:
            return analyze_elf(args.elf, src, args.src_root, args.cpu, args.ld, args.mapfile)
        except DwarfBudgetError as e:               # a looping child list, or too much DWARF: stop with a clean error
            raise SystemExit(f"memviz: {args.elf}: the DWARF cannot be read ({e})")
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


class _SizeParser(argparse.ArgumentParser):
    """report/diff keep exit code 2 for "over budget", so usage errors exit with 1."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _top(text):
    n = int(text)
    if n < 0:
        raise argparse.ArgumentTypeError("must be 0 (all) or more")
    return n


def _report_parser():
    p = _SizeParser(prog="memviz report", description="Memory budget report for a linked ELF: regions, sections, "
                    "largest symbols and bytes per file. Exit code 2 when a --budget is exceeded.")
    p.add_argument("elf_pos", nargs="?", metavar="ELF", help="linked ELF (same as --elf)")
    p.add_argument("--elf", help="linked ELF to report on")
    p.add_argument("--map", dest="mapfile", help="linker map (GNU ld, armlink or IAR): region sizes and per-file bytes")
    p.add_argument("--ld", help="GNU linker script (region origin and length)")
    p.add_argument("--budget", action="append", default=[], metavar="NAME=VALUE",
                   help="limit for flash, ram, a region or a section: a percentage of the region (90%%) or bytes "
                   "with an optional K/M suffix (16K). May be repeated")
    p.add_argument("--top", type=_top, default=20, metavar="N", help="symbols to list (default 20, 0 = all)")
    p.add_argument("--format", choices=["text", "md", "json", "csv"], default="text")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report here instead of stdout")
    return p


def _diff_parser():
    p = _SizeParser(prog="memviz diff", description="Size difference between two linked ELFs (old = base build). "
                    "Exit code 2 when a --fail-on-growth limit is exceeded.")
    p.add_argument("old", help="ELF of the base build")
    p.add_argument("new", help="ELF of the new build")
    p.add_argument("--map-old", help="linker map of the old build")
    p.add_argument("--map-new", help="linker map of the new build")
    p.add_argument("--ld", help="GNU linker script (region origin and length), used for both builds")
    p.add_argument("--fail-on-growth", action="append", default=[], metavar="NAME=VALUE",
                   help="allowed growth of flash, ram, a region or a section: bytes with an optional K/M suffix "
                   "(1K, 0) or a percentage of the old size (2%%). May be repeated")
    p.add_argument("--top", type=_top, default=20, metavar="N", help="changed symbols to list (default 20, 0 = all)")
    p.add_argument("--format", choices=["text", "md", "json"], default="text")
    p.add_argument("-o", "--output", metavar="FILE", help="write the diff here instead of stdout")
    return p


def _emit(text, path):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"memviz: wrote {path}")
    else:
        sys.stdout.write(text)


def report_main(argv) -> int:
    """memviz report: 0 = ok, 1 = usage or input error, 2 = a budget is exceeded."""
    from . import reportfmt, sizes
    p = _report_parser()
    args = p.parse_args(argv)
    if args.elf and args.elf_pos:
        p.error("give the ELF once (positional or --elf)")
    elf = args.elf or args.elf_pos
    if not elf:
        p.error("an ELF is required: memviz report --elf app.elf")
    try:
        rep = sizes.analyze(elf, mapfile=args.mapfile, ld=args.ld)
        sizes.check_budgets(rep, args.budget)
        _emit(reportfmt.render_report(rep, args.format, args.top), args.output)
    except (sizes.UsageError, OSError) as e:
        print(f"memviz report: error: {e}", file=sys.stderr)
        return 1
    if not rep["ok"]:
        for ln in reportfmt.budget_lines(rep):
            print(f"memviz: {ln}", file=sys.stderr)
        return 2
    return 0


def diff_main(argv) -> int:
    """memviz diff: 0 = ok, 1 = usage or input error, 2 = a growth limit is exceeded."""
    from . import reportfmt, sizes
    args = _diff_parser().parse_args(argv)
    try:
        old = sizes.analyze(args.old, mapfile=args.map_old, ld=args.ld)
        new = sizes.analyze(args.new, mapfile=args.map_new, ld=args.ld)
        d = sizes.diff(old, new)
        sizes.check_growth(d, args.fail_on_growth)
        _emit(reportfmt.render_diff(d, args.format, args.top), args.output)
    except (sizes.UsageError, OSError) as e:
        print(f"memviz diff: error: {e}", file=sys.stderr)
        return 1
    if not d["ok"]:
        for ln in reportfmt.limit_lines(d):
            print(f"memviz: {ln}", file=sys.stderr)
        return 2
    return 0


def _presence_parser():
    p = argparse.ArgumentParser(
        prog="memviz presence", description="[experimental: gate failed, see limits in the README] "
        "Is a function in this linked image, and if not, why not. Static "
        "evidence only (symbol table, GNU ld map, DWARF); states: present, absent(reason), inconclusive(reason). "
        "Statements are about this image build, never about vulnerability or reachability.")
    p.add_argument("--elf", required=True, help="linked ELF (with .symtab and -g for the strongest answers)")
    p.add_argument("--map", dest="mapfile", help="GNU ld map (needed to prove absence)")
    p.add_argument("--function", action="append", default=[], metavar="NAME[:FILE.c]",
                   help="function to look for; optional source file after a colon: the answer is then about "
                   "the function of that file only. Give enough folders to make the path unique. May be repeated")
    p.add_argument("--functions-file", help="one NAME[:FILE.c] per line; # starts a comment")
    p.add_argument("--source-file", help="source file of the function(s) without :FILE, e.g. net/ip/net_if.c")
    p.add_argument("--source-root", help="folder holding the sources; with it a function that the source defines "
                   "but DWARF has no DIE for is reported absent(compiled_out)")
    p.add_argument("--format", choices=["text", "md", "json"], default="text")
    p.add_argument("-o", "--output", metavar="FILE")
    p.add_argument("--fail-on", choices=["absent", "present", "inconclusive"], action="append", default=[],
                   help="exit code 2 when any function is in this state (default: never)")
    return p


def presence_main(argv) -> int:
    """memviz presence: 0 = done, 1 = usage or input error, 2 = damaged or unreadable ELF or debug info, or a
    --fail-on state occurred."""
    from . import presence
    args = _presence_parser().parse_args(argv)
    specs = list(args.function)
    try:
        if args.functions_file:
            with open(args.functions_file, encoding="utf-8") as f:
                specs += [ln.split("#")[0].strip() for ln in f if ln.split("#")[0].strip()]
        funcs = []
        for sp in specs:
            name, _, fil = sp.partition(":")
            funcs.append((name.strip(), fil.strip() or args.source_file))
        if not funcs:
            raise presence.PresenceError("give --function NAME (repeatable) or --functions-file")
        res, damage = presence.analyze_all(args.elf, funcs, args.mapfile, args.source_root)
        if args.format == "json":
            text = json.dumps({"scope": presence.SCOPE_NOTE, "status": "experimental", "problems": damage, "results": res},
                              indent=1) + "\n"
        elif args.format == "md":
            text = presence.render_md(res)
        else:
            text = presence.render_text(res)
        _emit(text, args.output)
    except (presence.PresenceError, OSError) as e:
        print(f"memviz presence: error: {e}", file=sys.stderr)
        return 2 if isinstance(e, presence.DamagedInput) else 1
    for d in damage:
        print(f"memviz presence: warning: {args.elf}: {d}", file=sys.stderr)
    return 2 if damage or any(r["status"] in args.fail_on for r in res) else 0


def _tz_parser():
    p = argparse.ArgumentParser(
        prog="memviz tz", description="[experimental: gate failed, see limits in the README] "
        "Static TrustZone-M boundary lint for a linked secure Armv8-M ELF: secure "
        "gateway veneers, entry function pointer parameters, and the secure / non-secure region map. States: ok, "
        "review, not_checked, fail. No result means that the boundary is secure.")
    p.add_argument("--elf", required=True, help="linked secure ELF (with .symtab, and -g for parameters and SAU table)")
    p.add_argument("--map", dest="mapfile", help="linker map, for --region ATTR=@NAME")
    p.add_argument("--region", action="append", default=[], metavar="ATTR=START+SIZE|ATTR=@NAME",
                   help="ATTR is s, ns or nsc; @NAME is a memory region of the --map. May be repeated. A SAU table "
                   "in the image (array of structs with RBAR and RLAR members) is found through DWARF")
    p.add_argument("--ns-elf", metavar="FILE", help="non-secure image: check that the two do not overlap")
    p.add_argument("--secure-alias-bit", type=int, metavar="N", help="address bit that is 1 in the secure alias "
                   "(device specific, 28 on many parts)")
    p.add_argument("--mpc-block", type=lambda v: int(v, 0), metavar="BYTES", help="block size of the memory "
                   "protection controller (device specific)")
    p.add_argument("--format", choices=["text", "md", "json"], default="text")
    p.add_argument("-o", "--output", metavar="FILE")
    p.add_argument("--fail-on", choices=["fail", "review", "not_checked", "never"], action="append", default=[],
                   help="exit code 2 when a check is in this state (default: fail). May be repeated")
    return p


def tz_main(argv) -> int:
    """memviz tz: 0 = done, 1 = usage or input error, 2 = a check is in a --fail-on state."""
    from . import tz
    args = _tz_parser().parse_args(argv)
    try:
        res = tz.analyze(args.elf, args.mapfile, args.region, args.ns_elf, args.secure_alias_bit, args.mpc_block)
        if args.format == "json":
            text = json.dumps(res, indent=1) + "\n"
        else:
            text = tz.render_md(res) if args.format == "md" else tz.render_text(res)
        _emit(text, args.output)
    except (tz.TzError, OSError) as e:
        print(f"memviz tz: error: {e}", file=sys.stderr)
        return 1
    return 2 if any(c["state"] in (args.fail_on or ["fail"]) for c in res["checks"]) else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "verify":
        from .verify.cli import main as vmain
        return vmain(argv[1:])
    if argv and argv[0] == "report":
        return report_main(argv[1:])
    if argv and argv[0] == "diff":
        return diff_main(argv[1:])
    if argv and argv[0] == "presence":
        return presence_main(argv[1:])
    if argv and argv[0] == "tz":
        return tz_main(argv[1:])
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
            print("memviz: the renderer (memviz_mcu.render) is not available; only the JSON model was produced",
                  file=sys.stderr)
            return 0 if args.json else 1
        opts = {"html": args.output or "memviz.html", "gif": args.gif, "mp4": args.mp4, "size": args.size,
                "title": args.title, "author": args.author, "lines": args.lines, "only_decls": args.only_decls}
        render.run(model, opts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
