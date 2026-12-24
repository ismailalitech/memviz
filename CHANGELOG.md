# Changelog

## 0.3.0 (2026-12-24)

Breaking

- The Python import path changed from `memviz` to `memviz_mcu` (`from memviz_mcu import sizes`), and
  the distribution name is `memviz-mcu`, because `memviz` on PyPI is an unrelated C++ project. There
  is no `memviz` compatibility module. The repository and the `memviz` command keep their name;
  `memviz-mcu` is a second name for the same command. Coming from an older source install, run
  `pip uninstall memviz` first.

Packaging

- PyPI metadata (classifiers, keywords, authors), release workflow with trusted publishing,
  composite GitHub Action (`action.yml`) and pre-commit hooks (`.pre-commit-hooks.yaml`).
  See RELEASE-STEPS.md.
- Test workflow (`.github/workflows/test.yml`): Python 3.9 to 3.13, gcc/clang fixtures, tests run against the installed package; tests that need unicorn, Playwright, armclang or IAR skip when those are missing. The two verify tests that only need unicorn are now skipped without it.

Added

- `memviz presence --elf app.elf --map app.map --function NAME[:FILE.c]`: static check whether a
  function is in a linked image: present, absent (object_not_linked, section_gc_discarded,
  compiled_out) or inconclusive (lto, stripped, no_debug, possible_inline, incomplete_evidence), with
  the evidence. Absence is not claimed when linked code lacks debug info, DWARF is split, the map is
  from another build, or a C++ mangled or size-0 symbol may be the function. Text, Markdown or JSON output,
  `--fail-on STATE` for CI. See the README section for the limits.
- `memviz tz --elf secure.elf`: static TrustZone-M boundary lint for a linked secure Armv8-M image.
  Checks the secure gateway veneers (form, stray SG patterns, placement, alignment), lists entry
  functions with pointer parameters, and checks the region map (overlap, secure content in non-secure
  memory, NSC size) from `--region` or a SAU table found through DWARF. Optional: non-secure image,
  secure alias bit, MPC block size. Missing input is reported as `not_checked`, never as `ok`. Exit
  code 2 on `fail`, or on the `--fail-on` states. See the README section for the limits.

## 0.2.0 (2026-12-18)

Added

- `memviz report`: memory budget report for a linked ELF. Flash and RAM use (same numbers as
  `arm-none-eabi-size`), sections, largest symbols and bytes per object or source file.
  `--budget NAME=VALUE` sets a limit on flash, ram, a region or a section, as a percentage or in
  bytes. Exit code 2 when a budget is exceeded, 1 for usage errors. Output as text, Markdown, JSON
  or CSV.
- `memviz diff old.elf new.elf`: region, section, symbol and per-file deltas between two builds.
  `--fail-on-growth NAME=VALUE` sets the allowed growth. Exit code 2 when it is exceeded. Output as
  text, Markdown or JSON.
- Per-file attribution from linker maps: GNU ld input sections (one-line and two-line form, archive
  members, merged string sections), the armlink "Image component sizes" table and the IAR
  "MODULE SUMMARY". Without a map the DWARF compile unit of each symbol is used.
- `--map` for `report` and `diff` also reads region sizes from armlink and IAR maps.
- docs/CI.md: GitHub Actions and GitLab CI jobs (step summary, sticky pull-request comment, fail on
  budget). docs/MODEL.md: the `report` and `diff` JSON documents.
- New modules `memviz.sizes`, `memviz.mapfile`, `memviz.reportfmt`.

Unchanged

- The visualiser, `--json`, `--compare` and `memviz verify` behave as in 0.1.0. The JSON model is
  still `"schema": 1`.

## 0.1.0 (2026-12-11)

- First version: animated memory map from the ELF symbol table and DWARF, compile mode, ELF mode,
  compiler comparison, HTML/GIF/MP4 output, `memviz verify` on a board or the built-in simulator.
