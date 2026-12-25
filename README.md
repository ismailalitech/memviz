Not related to the C++ MemViz project (pip install memviz).

# memviz

**Where does each C variable live?** memviz compiles your C file for an ARM Cortex-M
(or reads your linked `.elf`), finds every declaration in the **real** symbol table
and DWARF debug info, and turns it into an animated memory map: each declaration
flies from its source line into the memory block where the compiler actually put it.

![memviz example](examples/example.gif)

Everything shown comes from the binary. The few things a binary cannot tell
(string literals matched by content, `malloc` sizes) are marked **inferred**.
memviz never guesses a location: if the compiler removed something, memviz
shows it as **optimised away**.

The commands `memviz presence` and `memviz tz` are **experimental: both failed two blind tests, see limits** in their sections. They stay experimental and no further scored round is planned: use them as hints, never as proof of absence.

## Install

```sh
pipx install memviz-mcu                 # from PyPI (once published)
uv tool install memviz-mcu              # the same with uv
pip install -e '.[video,verify,test]'   # from source
```

**PyPI name:** the package is `memviz-mcu`, the command is `memviz` (alias `memviz-mcu`) and the
Python import is `memviz_mcu`. The PyPI package `memviz` is a different project that also installs a
`memviz` command, so install this tool with pipx or uv, or in its own virtual environment. If both
are in one environment, use the `memviz-mcu` command. Up to 0.2.0 the import was `memviz`.

You need an ARM compiler: `arm-none-eabi-gcc` (preferred) or `clang`
(and `arm-none-eabi-ld` from binutils for ELF builds). armclang (Arm Compiler 6)
and IAR `iccarm` are used if installed. GIF/MP4 export needs Playwright with
Chrome or Chromium plus `ffmpeg`.

## 30-second quick start

```sh
memviz examples/example.c                     # -> memviz.html (open it in a browser)
memviz main.c --cpu cortex-m33 --opt O2 --gif out.gif --mp4 out.mp4
memviz main.c --json model.json               # just the placement data
memviz --elf build/app.elf --map build/app.map --src-root .   # a real linked build
memviz main.c --compare gcc,clang --json diff.json            # what differs between compilers
memviz --list-compilers
```

## In CI: memory budgets and size diffs

```sh
memviz report --elf build/app.elf --map build/app.map                 # regions, sections, top symbols, bytes per file
memviz report --elf build/app.elf --ld link.ld --budget flash=90% --budget ram=80%   # exit code 2 when over budget
memviz report --elf build/app.elf --map build/app.map --budget .bss=16K --top 30
memviz report --elf build/app.elf --map build/app.map --format md >> "$GITHUB_STEP_SUMMARY"
memviz report --elf build/app.elf --map build/app.map --format json -o size.json    # also: --format csv
memviz diff base/app.elf build/app.elf --map-old base/app.map --map-new build/app.map
memviz diff base/app.elf build/app.elf --fail-on-growth flash=1K --fail-on-growth ram=0 --format md
```

`report` prints Flash and RAM use the way `arm-none-eabi-size` counts them (Flash = text + data,
RAM = data + bss), each section, the largest symbols and the bytes each object or source file
contributes. Region sizes come from `--map` or `--ld`. Without them the report gives bytes only.
`diff` compares two builds: region and section deltas, symbols added, removed, grown and shrunk,
and per-file deltas. Per-file numbers come from the linker map (GNU ld input sections, the armlink
"Image component sizes" table, the IAR "MODULE SUMMARY"). Without a map they come from DWARF
compile units, and bytes that no file accounts for are listed as `(unattributed)`.

Exit codes: 0 = within limits, 2 = a `--budget` or `--fail-on-growth` limit is exceeded,
1 = usage or input error. The Markdown output starts with one headline line, for example
`Flash 61.2% (80,456 / 131,072 B), RAM 23.4% (7,668 / 32,768 B)`, and folds the symbol and file
tables into `<details>` blocks. Complete GitHub Actions and GitLab CI jobs are in
[docs/CI.md](docs/CI.md).


## Is this function in the image? `memviz presence` (experimental)

> **Experimental: gate failed twice, see limits.** Two blind tests of this command failed (false `absent`
> answers and crashes, see "Honest limits"). No further scored round is planned. Use an answer as a hint,
> never as proof of absence, and not as the only evidence for a security statement.

```
memviz presence --elf build/app.elf --map build/app.map --function parse_tlv:lib/tlv.c --function other_fn
memviz presence --elf app.elf --map app.map --functions-file fns.txt --format json
memviz presence --elf app.elf --map app.map --function f:src/f.c --source-root . --fail-on absent
```

For each function the answer is one of three states, with the evidence lines (symbol size and bind,
map entry, DWARF finding) printed under it:

* `present`: a defined function symbol, a kept `.text.<name>` input section, or a DWARF function with code
  or an inlined instance exists. With `:FILE.c` it must belong to that file.
* `absent(reason)`: `object_not_linked` (no object for the given source file is in the map),
  `section_gc_discarded` (the section is listed under "Discarded input sections"), or
  `compiled_out` (needs `--source-root`: the linked compile unit has no DWARF entry for a function
  that the source file defines).
* `inconclusive(reason)`: `lto`, `stripped`, `no_debug`, `debug_unreadable`, `possible_inline`,
  `file_unconfirmed` or `incomplete_evidence`. `file_unconfirmed` means that a function of this name is in the
  image, but nothing proves that it is the one of the file. `incomplete_evidence` means that the map says "not linked"
  or "discarded" but something weakens that proof; the `blocks absent:` lines say what.

`absent` needs all of this, and anything less stays `inconclusive`:

* no symbol, kept section, DWARF function or inlined instance has the name (for the file that was asked);
* the map is complete and belongs to the ELF: same address and size for every loaded section, input sections
  for all code, the same symbols at the same addresses. A truncated or foreign map proves nothing;
* all linked code is covered, byte by byte, by readable GNU C/C++ debug info at `-g` (`-g2`) level. One object
  without `-g`, with `-g1`, with split DWARF or built by clang (its `nodebug` functions can be inlined without
  a trace) blocks the answer, also when it was merged with `ld -r`. Accepted without it are only: assembly files that
  were assembled with `-g`, and libgcc, libc, libm and similar inside a cross toolchain's folder
  (`.../lib/gcc/<triplet>/<version>/`, `.../<triplet>/lib/`). A project archive with such a name is not;
* for a given file: objects are matched by path and by the compile units found in them. `b/util.o` says nothing
  about `a/util.c`.

Statements are about this image build ("not in this binary"): they are not a statement that the
code is not vulnerable, and nothing is said about reachability. Exit code: 0 when the question was answered (in any
state), 1 for usage errors and missing files, 2 when the ELF or its debug info is damaged or unreadable
(for example zstd-compressed debug sections; the answers that are still possible are printed and stderr says
what is wrong) or when a `--fail-on absent|present|inconclusive` state occurred. Output: text, md, json.

Honest limits:

* **Blind test, 24 Dec 2026: failed.** On 67 images (334 questions) and 37 damaged files built by another person,
  the version before this one gave 10 false `absent` answers from 6 inputs, 3 `present` answers for the wrong file,
  and 62 crashes. The corpus is now in `tests/fixtures/blind` and gives 0 / 0 / 0, but the fix was made with these
  cases at hand, so this is a regression test and not a measurement.
* **Second blind test, 24 Dec 2026: failed again.** The version after the first fix was run once by another person on
  115 images (1947 questions; 1164 about functions that are in a valid image) and 121 damaged inputs. Result: 11 false
  `absent` answers from 8 images, on 1164 questions (7 of the 11 are limits listed below, 4 were not); 0 false `absent`
  on the damaged inputs; no traceback. `absent` was proven for 225 of 773 functions that are not in the image (29 %); the
  rest stayed `inconclusive`. Static functions, `#ifdef`-ed functions and unused header functions are nearly always
  `inconclusive`. The four answers that were not documented: a file renamed by `-ffile-prefix-map` whose object has a hash
  name, while the answer's own evidence showed the function linked from another file (3 answers), and assembly built with
  `-g` whose local label was removed by `-Wl,-x` while a C function of the same name was discarded (1 answer). Both
  classes now give `inconclusive`: `object_not_linked` is not claimed when a function of that name is linked from
  another file, and an assembly unit with no local symbols in the symbol table blocks `absent` for a bare name or an
  assembly file. On the test corpus this turns the 4 undocumented answers into `inconclusive` and costs 2 of the 225 correct `absent` answers (223 remain). This was changed after the test and without a new scored round, so it is not a measurement. Known
  false-`absent` classes that remain (documented, not fixed): see the next item.
* The rule was also measured by its source project (fwvex) on 12 Zephyr/MCUboot CVEs, 64 images,
  gcc 14.3.1, no LTO, not stripped, one board. That gate FAILED its pre-registered floor as well: of 4
  default-app images where the oracle said the function is not in the image, only 1 was reported
  absent; a linked object with a static function that has no symbol and no section (possibly
  inlined or folded) is `inconclusive(possible_inline)` by design. No function that is in an image was
  reported absent (0 of 28 rows, 95% upper bound about 10%).
* Not detected (can give a false `absent`): a function that a macro, `-D` or token pasting renames in its source file, when the
  question has no `:FILE.c` and another function with the original name was discarded; code that was compiled from standard
  input and renamed; code that was compiled under another file name *and* renamed; a renamed file whose object has another
  name, when no other function of that name is linked (the other-file case above is now `inconclusive`); an assembly label that
  is not in the symbol table for a reason other than `-Wl,-x` (a `.L` label, `strip`); compiler output that was assembled
  later with `-g` and has no `.comment` section; machine code stored as data (a second image, a binary blob);
  files whose damage still looks like valid debug info.
* `absent` needs a GNU ld map and an unstripped ELF. armlink, IAR, lld and gold maps are not read here. Without
  `:FILE.c` for a function (or with a header file), `object_not_linked` cannot be proven.
* DWARF and symbols are read with pyelftools; function-name clones (`.isra`, `.part`, `.cold`,
  `.constprop`) are treated as the function. LTO is recognised from object names in the map
  and from the DWARF producer. For C++ give the mangled name of a function that was not found.
* No CVE data, no fix or backport detection, no VEX output in this command.

## TrustZone-M boundary lint: `memviz tz` (experimental)

> **Experimental: gate failed twice, see limits.** Two blind tests of this command failed (an unsafe `ok`, then a
> hang on a damaged file, see "Honest limits"). No further scored round is planned. Use it as a hint, never as proof.

```
memviz tz --elf build/secure.elf
memviz tz --elf secure.elf --map secure.map --region nsc=@VENEERS --region ns=0x20008000+32K --format md
memviz tz --elf secure.elf --ns-elf app_ns.elf --secure-alias-bit 28 --mpc-block 512 --fail-on fail --fail-on not_checked
```

Reads a linked **secure** Armv8-M ELF and compares it with rules from Arm's public documents (each
check prints its source). It is a static check of one file: no board, no register readback.

| check | what is compared |
|---|---|
| TZ-V1 | each entry function (`__acle_se_X`) has a gateway `X`: SG, then B.W to the function (or an inline SG) |
| TZ-V2 | no other SG bit pattern in non-secure callable (NSC) memory; a function there that starts with SG but has no `__acle_se_` symbol is `review` |
| TZ-V3 | gateways are inside the NSC region, and nothing else from the image is |
| TZ-V4 | the veneer vector starts on 32 bytes and is zero padded to 32 bytes |
| TZ-P1 | entry functions with pointer parameters, and whether an address check (TT, `cmse_check_*`) is reachable |
| TZ-R1 | regions do not overlap, after the 32-byte rounding of the SAU registers |
| TZ-R2 | no section or load image of the secure ELF is in a non-secure region |
| TZ-R3 | the NSC region is not larger than the gateways need |
| TZ-R4 | `--ns-elf`: the non-secure image does not overlap the secure image or secure regions |
| TZ-R5, TZ-R6 | `--secure-alias-bit`, `--mpc-block`: device specific, only on request |

Regions come from `--region` and from a SAU table in the image: an array of structs with `RBAR` and
`RLAR` members (and an optional `nsc` member), found through DWARF. Check states are `ok`, `review` (a
human must look), `not_checked` (input is missing) and `fail`. The verdict is `fail`, `incomplete`,
`review` or `no_findings`, in that order. Exit code: 2 when a check is in a `--fail-on` state (default
`fail`), 1 for usage errors, else 0. Output: text, md, json.

Honest limits:

* **Blind test, 24 Dec 2026: failed.** On 56 images (53 with a defect) built by another person, one answer was
  unsafe: with `-g1`, which does not record parameters, a pointer parameter was reported as "no pointer
  parameter" and the verdict was `no_findings`. Reduced (`-g1`), split, damaged or missing debug info is now `not_checked`.
  The corpus is in `tests/fixtures/blind`; it is a regression test now, not a measurement.
* **Second blind test, 24 Dec 2026: failed again.** On 97 valid images and 121 damaged inputs: 0 false `ok` of 88 images
  with a seeded defect (and 0 of 107 damaged ones). 70 of the 88 defects (80 %) gave `fail` or `review` on a check for that
  defect; the other 18 (20 %) were `not_checked` (`incomplete`: no NSC region given, stripped, pointer parameters with no,
  reduced, split, zstd or type-unit debug info, or an assembly entry). The defects were seeded by the tester, so 80 % is
  for this corpus and not a field detection rate. Failure: one damaged file (a `DW_AT_sibling` that points to its own
  entry) made `tz` run for ever. Reading DWARF now rejects a child list whose offsets do not grow and has a step and time
  budget (30 s); the file gives `not_checked` / `incomplete` and a note. `report` and the default mode use the same guard
  (a note, or a clean error). The fix is covered by a regression test, not by a new scored round.
* No result means that the boundary is secure. `no_findings` only says that these checks found nothing.
* TZ-P1 cannot tell whether a pointer is checked correctly, so a pointer parameter is always `review`.
  SVC and indirect calls are not followed. Addresses passed as integers, or inside structures that a
  pointer refers to, are not judged. Double fetches, register clearing and stack sealing are not checked.
* A SAU table is assumed to be written unchanged to the SAU. Regions set by code, by an IDAU or by a
  vendor controller (MPC, SPU, GTZC and similar) are not seen: without a table, give `--region`.
  DMA and other bus masters are not covered.
* Only memory described by ELF sections is compared. Heaps or stacks that exist only as addresses in
  code are not seen.
* TZ-P1 and the SAU table need `-g` (`-g2`). A SAU table in an object without any debug info is not found and not
  reported. The gateway checks need an unstripped ELF.
* Tested with GNU ld images only: three hand-built negative images and a clean one, 13 mutations of a
  TF-M image, and 7 different unmodified TF-M images (two SoC families, no `fail`). The defects were
  seeded by the author of the tool, so this shows that these defect shapes are found. It is not a
  detection rate. No armlink, IAR or LLVM image was tested.

## Command line

```
memviz main.c [more.c ...]
       [--cc arm-none-eabi-gcc | clang | armclang | iar | <path to compiler or toolchain folder>]
       [--cpu cortex-m33] [--opt O0|O1|O2|Os]   # default cortex-m4, O0
       [--cflags "-Iinc -DFOO=1"]
       [--elf build/app.elf --src-root .]       # analyse an existing build
       [--map build/app.map] [--ld linker.ld]   # region origins/sizes (usage bars in ELF mode)
       [--compare gcc,clang]
       [--lines 1-40] [--only-decls]
       [-o memviz.html] [--gif out.gif] [--mp4 out.mp4] [--size 1080x1350]
       [--json model.json] [--title ...] [--author ...] [--build-dir memviz-build]

memviz report --elf app.elf [--map app.map] [--ld link.ld]
       [--budget NAME=VALUE ...]                # NAME: flash | ram | region | section, VALUE: 90% or 16K
       [--top N] [--format text|md|json|csv] [-o FILE]

memviz diff old.elf new.elf [--map-old old.map] [--map-new new.map] [--ld link.ld]
       [--fail-on-growth NAME=VALUE ...]        # allowed growth: bytes (1K, 0) or percent of the old size
       [--top N] [--format text|md|json] [-o FILE]

# experimental: gate failed, see limits
memviz presence --elf app.elf [--map app.map] --function NAME[:FILE.c] ... [--functions-file FILE]
       [--source-root DIR] [--fail-on absent|present|inconclusive ...] [--format text|md|json] [-o FILE]

# experimental: gate failed, see limits
memviz tz --elf secure.elf [--map secure.map] [--region ATTR=START+SIZE|ATTR=@NAME ...]   # ATTR: s | ns | nsc
       [--ns-elf app_ns.elf] [--secure-alias-bit N] [--mpc-block BYTES]
       [--fail-on fail|review|not_checked|never ...] [--format text|md|json] [-o FILE]
```

* **Compile mode** compiles each file with `-g -c -fno-common -ffreestanding -mcpu=... -mthumb -O..`
  and keeps the `.o` files in `memviz-build/<cc>-<cpu>-<opt>/`.
* **ELF mode** reads a linked image: real addresses, section sizes, the `.data` load
  address (LMA) from the program headers, and Flash/RAM usage computed the same way
  as `arm-none-eabi-size` (Flash = text + data, RAM = data + bss).
* **Compare mode** analyses the same file with several compilers and lists every
  declaration whose section, region, size or location type differs (for example
  gcc's `calls.0` vs clang's `example.calls`, `.rodata.str1.1` vs `.rodata`, statics
  one compiler drops).

## How placements are found

* **Sections**: classified by name and flags (`.text*`, `.rodata*`, `.data*`, `.bss*`/`COMMON`/`.sbss`);
  anything else (`.noinit`, `.ccmram`, `.isr_vector` ...) is shown under its raw name.
  armlink/IAR output names (`ER_IROM1`, `RW_IRAM1`, `P1`...) are classified by flags.
* **Globals and statics**: `DW_TAG_variable` with `DW_OP_addr`/`DW_OP_addrx`. In a `.o`
  the address operand is followed through its **relocation** to the symbol and its
  `st_shndx`, so function-local statics resolve exactly whatever their symbol is called;
  name + scope matching is only a fallback. In an ELF the address is mapped to its section.
* **Functions**: `DW_TAG_subprogram` with code, size from `st_size`.
* **Locals and parameters**: `DW_OP_fbreg`/`DW_OP_breg13` -> stack, `DW_OP_regN` -> register,
  location lists -> "register or stack, changes during the function", no location ->
  optimised away (with the constant when DWARF has `DW_AT_const_value`). Parameters also
  show the AAPCS register they arrive in.
* **String literals**: clang lists them in DWARF (anonymous variables); otherwise they are
  found by scanning the source and searching read-only sections for the bytes + NUL
  (excluding bytes that belong to named objects) and marked *inferred*. A literal that
  initialises a `char x[]` is the array's contents, not a separate object.
* **Heap**: `malloc(N)`, `calloc(a,b)`, `pvPortMalloc(N)` are found in the source (sizes
  with `sizeof` of DWARF types are evaluated) and marked *inferred*.
* The JSON model is documented in [docs/MODEL.md](docs/MODEL.md), together with the JSON
  written by `memviz report` and `memviz diff`.

## Checking on real hardware: `memviz verify`

```sh
memviz verify --list-boards
memviz verify --board stm32h573i-dk main.c            # dry run: builds firmware, prints the plan
memviz verify --board stm32h573i-dk main.c --run      # back up, flash, halt, read, compare, restore
memviz verify --board sim-cortex-m4 main.c --run      # same flow on the built-in simulator (unicorn)
```

memviz builds a minimal firmware (startup + the board's linker script; Flash/RAM origins
and sizes are read from that script), backs up the flash range it will program, flashes
only that range, halts at `main()` and inside the functions, and checks through the debug
probe (pyOCD): `.data` initial values at their ELF addresses, `.bss` reads zero, `.rodata`
objects and literal bytes in Flash, stack locals at their DWARF frame offsets, the
`malloc` pointer inside the linker heap, and parameters equal to the AAPCS argument
registers at function entry. Afterwards the backup is written back and read back.
Only reversible actions are used: memviz never writes option bytes, readout protection,
TrustZone, OTP or lock bits. Before flashing it reads (read-only) the STM32H5
`TZEN` and product-state fields and refuses to run if TrustZone is enabled, because the
secure and non-secure address aliases then differ.

## Tests

```sh
pytest -q
```

The matrix test compiles every fixture with every installed compiler for Cortex-M0, M4
and M33 at -O0, -O2 and -Os, checks every placement against `objdump -t`, and prints a
compiler x CPU x opt summary table. Compilers that are not installed are reported as
SKIPPED and switch on automatically when they are installed.

### Real-board result (11 Dec 2026)

Run on an STM32H573I-DK (ST-LINK V3, pyocd 0.47.0, clang): `tests/fixtures/placements.c`
passed **23/23** checks, `examples/example.c` passed **18/18**. Each run backed up the first
8 KB of flash and restored it byte-exact (verified). Locals that live only in registers
and `.noinit` values are reported as skipped, not as passed. Sample report (probe serial number
removed): `examples/verify-h573i-dk-example.txt`. gcc (arm-none-eabi 13.2.1) and clang matrices pass on the host.

## Limitations / decisions

* String literals (without DWARF entries) and heap blocks are **inferred**: literals by
  content, heap sizes from the source text. A heap chip shows `? B` when the size is not
  a compile-time constant.
* LTO and C++ (name mangling) are not supported in v1.
* clang does not emit unused file-scope `static` variables even at -O0 (for example
  `static int static_init = 200;` in the example). There is then no symbol and no DWARF
  entry, so memviz shows the declaration as *not emitted* (faded) instead of `.data`.
  gcc keeps it in `.data` at -O0.
* Declarations that left no trace in the binary are found by a conservative source
  scan and shown faded; anything the scan does not recognise is simply not shown.
* If the compiler has no C library headers (plain clang without newlib), memviz adds
  declaration-only stubs for `stdlib.h`, `string.h`, `stdio.h` and says so; placements
  are not affected.
* Multiple source files: the first file is the one shown; the others are compiled and
  analysed (they appear in the JSON sections).
* Object mode has no addresses: regions use the usual STM32 origins (0x0800 0000 /
  0x2000 0000) unless `--ld` or `--map` gives them; usage bars need ELF mode.
* `report` and `diff`: Flash and RAM are the two totals `arm-none-eabi-size` gives. Extra memory
  regions of a linker script (a second RAM, external flash) are not reported one by one. Put a
  `--budget` on their sections instead. LLD map files are not read (DWARF is used then). The
  armlink and IAR map parsers are tested on short excerpts only, not on a full vendor build.
  Strings and constants that the linker merged across objects are listed as `(merged strings)`
  and `(merged constants)`.
* `verify`: IAR firmware builds are not supported (analyse an IAR ELF with `--elf`).
  Locals kept in registers at -O2 and functions that were fully inlined are reported
  as skipped, not checked. The FRDM-RW612 board definition is not enabled yet (external
  FlexSPI boot flash).
* Rendering: the slide is a fixed 1080x1350 layout; `--size` only scales the MP4.
  Declarations that were removed (not emitted / optimised away) are struck through in
  the code instead of getting a chip. Long files show only the declaration lines that
  fit (`--lines` picks another range), and full blocks fold extra chips into "+N more"
  (hover lists them). GIF/MP4 export needs Playwright, a local Chrome/Chromium and
  ffmpeg, and takes a few minutes (one frame at a time).

## License

MIT, see [LICENSE](LICENSE).
