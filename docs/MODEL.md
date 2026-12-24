# memviz JSON model (contract between extraction and rendering)

Version: `"schema": 1`. Produced by `memviz ... --json out.json` and embedded in the
HTML. The extraction side (src/memviz_mcu/*.py outside render/) writes it; the renderer
(src/memviz_mcu/render/) only reads it. Every field below is always present unless it is
marked "optional" (then it may be absent or `null`). Unknown extra fields must be
ignored by the renderer. Example: `tests/fixtures/model_example.json`.

Numbers are plain JSON integers (addresses too, not hex strings). Sizes are bytes.

## Top level

| field | type | meaning |
|---|---|---|
| `schema` | int | 1 |
| `file` | string | displayed source file name (basename as shown in the editor tab) |
| `path` | string | absolute path of that source file |
| `lines` | string[] | every line of the displayed file, 1-based line N is `lines[N-1]`, no trailing newline |
| `mode` | `"object"` \| `"elf"` | analysed `.o` files (compile mode) or a linked image |
| `compiler` | string | e.g. `"clang 18.1.3"`, `"arm-none-eabi-gcc 13.2.1"`, `"armclang 6.22"`, `"iccarm 9.50"` |
| `cc` | string | short compiler id: `gcc` \| `clang` \| `armclang` \| `iar` \| `unknown` |
| `cpu` | string | e.g. `"cortex-m4"` |
| `opt` | string | `"O0"`, `"O1"`, `"O2"`, `"Os"`, or `""` if unknown (ELF mode) |
| `elf` | string, optional | ELF path in ELF mode |
| `decls` | Decl[] | placements, sorted by (line, order on line) |
| `sections` | Section[] | sections that hold something (alloc sections only) |
| `regions` | Region[] | FLASH and RAM regions (always both, in address order) |
| `load_copy` | LoadCopy, optional | `.data` initial values stored in Flash |
| `compare` | Compare, optional | only in `--compare` mode |
| `verify` | Verify, optional | only after `memviz verify` on a board |
| `warnings` | string[] | human-readable notes (e.g. "stdlib.h stub used") |

## Decl

| field | type | meaning |
|---|---|---|
| `id` | string | unique, stable within the model, e.g. `"d7"` |
| `line` | int | 1-based source line in `file` (declarations of other files are not in `decls`) |
| `order` | int | 0,1,2... order of the chips sent from this line (pointer before its literal) |
| `name` | string | C name; literals are the quoted text (`"\"Embedded\""`); heap is `"malloc(40)"` |
| `label` | string | short chip text chosen by extraction, e.g. `"rx_buffer 256 B"`, `"add()"`, `"a (r0)"`, `"40 B (runtime)"` (size only when >= 16 B, as SPEC says) |
| `kind` | string | `global` \| `static` \| `local_static` \| `function` \| `local` \| `param` \| `literal` \| `heap` |
| `scope` | string, optional | enclosing function for locals, params and local statics |
| `type` | string, optional | C type text from DWARF, e.g. `"uint8_t[256]"` |
| `block` | string | logical block the chip lands in, one of: `.text` `.rodata` `.data` `.bss` `heap` `stack` `registers` `optimised`, or a raw section name (`.noinit`, `.ccmram`, `.isr_vector` ...) for anything else |
| `section` | string | raw section name from the binary (`.rodata.str1.1`, `.bss.rx_buffer`, `COMMON`, IAR `.bss`/`P2` ...), or `""` for stack/registers/heap/optimised |
| `region` | string | `FLASH` \| `RAM` \| `CPU` (registers) \| `NONE` (optimised away) |
| `size` | int or null | bytes (`st_size`, else DWARF type size); null if unknown (e.g. heap size not a constant) |
| `addr` | int, optional | absolute address (ELF mode, and stack/register entries never have it) |
| `offset` | int, optional | offset inside `section` (object mode) or frame offset (stack) |
| `location` | Location | see below |
| `location_detail` | string | short text for the tooltip, e.g. `"DW_OP_fbreg -12"`, `"r0"`, `"0x20000004"`, `".rodata.str1.1 + 0x9"` |
| `symbol` | string, optional | symbol-table name it was matched to (`calls.0` gcc, `example.calls` clang); additive field, renderer may ignore |
| `inferred` | bool | true when not proven by DWARF/symbols: heap chips, literals matched only by content |
| `faded` | bool | true for optimised away / not emitted (render as faded chip) |
| `badge` | string, optional | `"loclist"` = register or stack, changes during the function |
| `arrives_in` | string, optional | params only: AAPCS register(s) the argument arrives in, `"r0"`, `"r2:r3"`, or `"stack"` |
| `volatile` | bool | DWARF type has `volatile` |
| `why` | string | one short plain-English reason, for the tooltip |
| `source` | string | where the placement came from: `dwarf+symtab`, `dwarf`, `content-match`, `source-scan` |

### Location

`{"type": T, ...}` where T is:
- `"memory"` - static storage; plus `section`, `addr` or `offset` above.
- `"stack"` - `{"type":"stack","base":"fbreg"|"sp"|"r7","offset":-12}`; with `base: "fbreg"` an
  additive `"frame_base"` (`"r7"`, `"CFA"`, `"sp+0"`) says what the offset is relative to.
- `"register"` - `{"type":"register","reg":"r3"}`
- `"loclist"` - `{"type":"loclist","first":<Location of the first range>}` (badge `loclist`)
- `"optimised"` - `{"type":"optimised","const_value":10}` (`const_value` optional)
- `"heap"` - `{"type":"heap","call":"malloc","size_expr":"40"}`

## Section

`{"name": ".bss", "block": ".bss", "region": "RAM", "size": 272, "addr": 536870912 (optional), "lma": 134221000 (optional), "type": "NOBITS"|"PROGBITS", "file": "example.o" (object mode)}`

## Region

`{"name": "FLASH", "origin": 134217728, "size": 2097152 or null, "used": 1234 or null, "source": "map"|"ld"|"default"}`

- `used` is only set in ELF mode: FLASH used = text + data, RAM used = data + bss, the same
  rule as `arm-none-eabi-size` (Berkeley format).
- `size` comes from `--map` or `--ld`; null when unknown. `origin` defaults to
  0x08000000 / 0x20000000 in object mode (`source: "default"`).

## LoadCopy

`{"size": 12, "lma": 134221000 (optional), "vma": 536870912 (optional), "explanatory": true|false}`
`explanatory: true` in object mode (no program headers yet), false when read from the ELF.

## Compare (optional, `--compare gcc,clang`)

```
{"compilers": ["gcc", "clang"],
 "models": {"gcc": <full model without compare/verify>, "clang": <...>},
 "diffs": [{"name": "calls", "line": 20, "scope": "example",
            "per_compiler": {"gcc":   {"section": ".bss", "region": "RAM", "size": 4, "location": "memory"},
                             "clang": {"section": "", "region": "NONE", "size": 4, "location": "optimised"}},
            "reason": "clang dropped the unused static"}]}
```
The top-level model fields are those of the first compiler. A diff is listed when
section, region, size or location type differ.

## Verify (optional, `memviz verify`)

```
{"board": "STM32H573I-DK", "probe": "pyocd 0.36 / ST-LINK V3", "passed": true,
 "checks": [{"decl": "global_init", "kind": "data_init", "expected": "64000000",
             "read": "64000000", "addr": 536870912, "ok": true}]}
```
`kind`: `data_init`, `bss_zero`, `rodata_bytes`, `literal_bytes`, `stack_local`,
`heap_range`, `param_register`. `expected`/`read` are lowercase hex byte strings in
memory order, except `heap_range`: `expected` is `"<lo>-<hi>"` (linker heap, hex) and
`read` the pointer value (hex). `addr` is null for a value read from a register.
Optional per check: `note` (e.g. `"arrived in r0"`). Optional on the block:
`skipped: [{"decl", "reason"}]` (e.g. function never called, value only in a register).

## report

Written by `memviz report --format json`. It is a separate document, not part of the model
above. `"schema": 1`, `"kind": "report"`. Sizes are bytes, addresses are plain integers.

| field | type | meaning |
|---|---|---|
| `schema` | int | 1 |
| `kind` | string | `"report"` |
| `elf` | string | ELF path as given on the command line |
| `map` | string or null | map path as given, null without `--map` |
| `totals` | object | `{"text", "data", "bss"}` exactly as `arm-none-eabi-size` (Berkeley format) prints them |
| `regions` | ReportRegion[] | always two, FLASH then RAM |
| `sections` | ReportSection[] | loaded sections (SHF_ALLOC) with a size, in address order |
| `symbols` | ReportSymbol[] | largest first, cut to `--top N` (`--top 0` = all) |
| `symbol_count` | int | number of sized symbols before the cut |
| `files` | ReportFile[] | bytes per object or source file, largest total first, `(unattributed)` last |
| `attribution` | string | where `files` came from: `gnu-map` \| `armlink-map` \| `iar-map` \| `dwarf` \| `none` |
| `budgets` | Budget[] | one entry per `--budget`, in command-line order (empty without budgets) |
| `ok` | bool | false when at least one budget is exceeded (exit code 2) |
| `warnings` | string[] | notes, for example an unrecognised map format |

ReportRegion: `{"name": "FLASH", "ld_name": "FLASH" or null, "origin": 134217728, "size": 65536 or null, "used": 866, "percent": 1.3 or null, "remaining": 64670 or null, "source": "map"|"ld"|"elf"}`

- `used`: FLASH = text + data, RAM = data + bss.
- `size`, `percent` (one decimal) and `remaining` are null when neither `--map` nor `--ld` gave the
  region length (`source: "elf"`, `origin` is then the address of the first executable section
  for FLASH and of the first writable section for RAM).
- `ld_name` is the region's name in the linker script or map (for example `ER_IROM1`).

ReportSection: `{"name": ".bss", "addr": 536870928, "size": 280, "class": "bss"}`.
`class` is decided by the section flags: `bss` = NOBITS, `data` = writable, `text` = executable,
`rodata` = everything else. text + rodata is the `size` text column.

ReportSymbol: `{"name": "rx_buffer", "addr": 536870936, "size": 256, "section": ".bss", "class": "bss", "file": "uart.o"}`.
Function and object symbols with a size in a loaded section, one per address (when several
symbols share an address the largest is kept, and of equal ones a global one). `file` is the object file whose map input section holds
the address (GNU ld map), else the source file of its DWARF compile unit, else `"(unattributed)"`.

ReportFile: `{"file": "uart.o", "text": 124, "rodata": 28, "data": 4, "bss": 256, "total": 412}`.

- `gnu-map`: sizes of the map's input sections, classed by the flags of the ELF output section.
  Archive members are named `libc.a(memcpy.o)`. Strings and constants that ld merged across
  objects are the rows `(merged strings)` and `(merged constants)`.
- `armlink-map`: the "Image component sizes" table (Code = text, RO Data = rodata, RW Data = data,
  ZI Data = bss). `iar-map`: "MODULE SUMMARY" (ro code = text, ro data = rodata, rw data = data,
  bss stays 0 because IAR does not split rw data there).
- `dwarf`: the sizes of the symbols of each compile unit. Where symbols nest (entry points inside
  one assembly routine) a byte is counted once, for the symbol at the lower address.
- With `gnu-map` and `dwarf` the row `(unattributed)` holds what is left per class (padding, bytes
  made by the linker script such as heap and stack, code without debug info), so each column adds
  up to the section total of that class.
- Paths are shown relative to the files' common directory, or to the current directory when they
  share none. A file outside it is shown by its base name when that name is unique.

Budget: `{"name": "ram", "kind": "region"|"section", "target": "RAM", "limit": "80%", "limit_bytes": 16384, "used": 2352, "ok": true, "over": 0}`.
`name` and `limit` are the two halves of `--budget NAME=VALUE` as typed. A percentage is taken
of the region size and rounded down to bytes. `ok` is `used <= limit_bytes`, `over` is the
number of bytes above the limit (0 when ok).

The CSV output (`--format csv`) is one table with the columns
`kind,name,address,size,used,percent,remaining,class,section,file,text,rodata,data,bss`.
`kind` is `region`, `section`, `symbol` or `file`, and cells that do not apply are empty.
Addresses are hex strings there (`0x08000000`).

## diff

Written by `memviz diff old.elf new.elf --format json`. `"schema": 1`, `"kind": "diff"`.
Every `delta` is new minus old, in bytes.

| field | type | meaning |
|---|---|---|
| `schema` | int | 1 |
| `kind` | string | `"diff"` |
| `old`, `new` | object | `{"elf": path, "map": path or null}` |
| `totals` | object | `{"text": {"old", "new", "delta"}, "data": {...}, "bss": {...}}` |
| `regions` | DiffRegion[] | FLASH then RAM |
| `sections` | DiffSection[] | every section of either build (unchanged ones have `delta` 0) |
| `symbols` | DiffSymbol[] | only symbols whose size changed, largest absolute delta first, cut to `--top N` |
| `symbol_changes` | object | `{"added", "removed", "grown", "shrunk"}` counts before the cut |
| `files` | DiffFile[] | only files with a change, largest absolute delta first |
| `attribution` | string | as in the report, of the new build |
| `limits` | Limit[] | one entry per `--fail-on-growth` (empty without limits) |
| `ok` | bool | false when at least one growth limit is exceeded (exit code 2) |
| `warnings` | string[] | notes of both builds, prefixed `old:` / `new:` |

DiffRegion: `{"name": "RAM", "ld_name": "RAM" or null, "size": 20480 or null, "old": 2352, "new": 3376, "delta": 1024, "percent_old": 11.5 or null, "percent_new": 16.5 or null}` (`size` is the new build's region size).

DiffSection: `{"name": ".bss", "class": "bss", "old": 280, "new": 1304, "delta": 1024}`. A section
missing in one build counts as 0 there.

DiffSymbol: `{"name": "rx_buffer", "section": ".bss", "file": "uart.o", "old": 256, "new": 1280, "delta": 1024, "status": "grown"}`.
`status`: `added` (old is 0), `removed` (new is 0), `grown`, `shrunk`. Symbols are matched by name.
A name that occurs more than once in a build (statics of the same name in several files) is
matched by name and file. `section` and `file` are those of the new build, or of the old build
for a removed symbol.

DiffFile: `{"file": "uart.o", "old": 556, "new": 2092, "delta": 1536, "text": 0, "rodata": 512, "data": 0, "bss": 1024}`.
`old` and `new` are the file totals, the four class fields are deltas. When the two builds use
different attribution sources (a map for one, DWARF for the other) `files` is empty and a
warning says so.

Limit: `{"name": "ram", "kind": "region"|"section", "target": "RAM", "limit": "0", "limit_bytes": 0, "delta": 1024, "ok": false, "over": 1024}`.
`limit` is the VALUE of `--fail-on-growth NAME=VALUE` as typed: bytes with an optional K or M
suffix, or a percentage of the old size (rounded down to bytes). `ok` is `delta <= limit_bytes`.
