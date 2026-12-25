# Changelog

## 0.3.0 (2026-12-24)

**`presence` and `tz` are EXPERIMENTAL in 0.3.0.** They failed two blind tests; use them as hints, never as proof.

Second blind test (24 Dec 2026): `presence` and `tz` failed again. Fixes made after the test are not a re-score; no further scored round is planned.

- Result, `presence`: 11 false `absent` answers from 8 images, of 1164 questions about functions that are in a valid image
  (7 of the 11 were documented limits). `absent` was proven for 29 % of the functions that are not in the image (225 of 773),
  55 % in plain gcc `-g` images without LTO. 0 false `absent` on 121 damaged inputs.
- Result, `tz`: 0 false `ok` of 88 seeded defects (and 107 damaged files); 80 % (70 of 88) found by a check for that defect,
  20 % (18) `not_checked`. One hang on a damaged file.
- Fixed: `tz` ran for ever on DWARF whose `DW_AT_sibling` points to its own entry. DWARF child lists are now read with a guard
  (offsets must grow, step and 30 s time budget); the file gives `not_checked` and a note. `report` gives a note and the
  default `--elf` mode a clean error with exit code 1 for the same file. Tests: `tests/test_dwarf_guard.py`.
- Changed: `presence` no longer says `object_not_linked` when a function of that name is linked from another file (the file
  may have been renamed, for example by `-ffile-prefix-map`), and no longer says `absent` for a bare name or an assembly file
  when assembly code is linked and the symbol table has no local symbols (`-Wl,-x`). Both are `inconclusive`
  (`incomplete_evidence`). Fewer functions are reported absent (2 of the 225 correct answers of the test corpus). Tests: `tests/test_known_limits.py`. These two classes were
  fixed after the test, without a new scored round.
- README: the remaining false-`absent` classes are listed under "Honest limits".

### Earlier 0.3.0 notes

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

Fixed after a blind test (`presence` and `tz` failed it; both stay experimental until an independent test passes)

- `presence` said `absent` for code that is in the image: objects were matched by base name (`b/util.o` for
  `a/util.c`), clang `nodebug` functions, truncated maps, project archives named like `libm.a`, objects named
  `*.S.o` and objects merged by `ld -r`. `absent` now needs a complete map that fits the ELF and full debug info
  for every byte of linked code; everything else is `inconclusive`. Fewer functions are reported absent than before
  (for example none in images with clang or `-g1` objects).
- `presence --function f:FILE.c`: the file now also limits `present` answers. New reason `file_unconfirmed`.
- `presence`: damaged or unreadable debug info (zstd compression, malformed DWARF) no longer ends in a traceback.
  New reason `debug_unreadable`, a warning on stderr and exit code 2. JSON has a `problems` list and `"status": "experimental"`.
- `tz`: with `-g1`, split or damaged debug info, or an incompletely described type, TZ-P1 is `not_checked` and not
  `ok`. Parameters are taken from the function at the entry address, not from the first one with the same name;
  pointers in deeply nested structures are found; C++ entry functions are checked. TZ-R1 is `not_checked` when a file
  with reduced debug info could hold a SAU table. TZ-V2 is `review` for a function in NSC memory that starts with SG and
  has no `__acle_se_` symbol. TZ-R2 is `not_checked` for a section without a load segment.
- `verify` reports no longer contain the serial number of the debug probe. The old reports in `out/` are removed, a
  redacted one is in `examples/verify-h573i-dk-example.txt`.

Added

- **Experimental: gate failed, see limits.** `memviz presence --elf app.elf --map app.map --function NAME[:FILE.c]`: static check whether a
  function is in a linked image: present, absent (object_not_linked, section_gc_discarded,
  compiled_out) or inconclusive (lto, stripped, no_debug, possible_inline, incomplete_evidence), with
  the evidence. Absence is not claimed when linked code lacks debug info, DWARF is split, the map is
  from another build, or a C++ mangled or size-0 symbol may be the function. Text, Markdown or JSON output,
  `--fail-on STATE` for CI. See the README section for the limits.
- **Experimental: gate failed, see limits.** `memviz tz --elf secure.elf`: static TrustZone-M boundary lint for a linked secure Armv8-M image.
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
