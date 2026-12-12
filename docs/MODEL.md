# memviz JSON model (contract between extraction and rendering)

Version: `"schema": 1`. Produced by `memviz ... --json out.json` and embedded in the
HTML. The extraction side (src/memviz/*.py outside render/) writes it; the renderer
(src/memviz/render/) only reads it. Every field below is always present unless it is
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
