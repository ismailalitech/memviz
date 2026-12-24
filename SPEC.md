# Build "memviz": an animated view of where every C variable lives in memory

## Goal
Build an open-source command-line tool, `memviz`, for embedded C developers.
Input: a C source file (or a project's `.elf` plus its sources).
Output: a self-contained animated HTML page, and optionally a GIF/MP4. The page shows the C code on the left and the MCU memory map on the right. Each declaration "flies" from its source line into the memory block where the compiler REALLY placed it.

Every placement must come from the real compiler output: the symbol table and DWARF debug info. Never guess from the C syntax when the binary can tell you. When something can only be inferred (string literals, malloc), mark it as inferred in the output.

Target users: embedded engineers on ARM Cortex-M, often with very small parts (for example 1 kB RAM / 8 kB Flash), who want to see where their RAM and Flash go.

## Inputs and CLI
```
memviz main.c [more.c ...]
       [--cc arm-none-eabi-gcc | clang]        # default: auto-detect, prefer arm-none-eabi-gcc
       [--cpu cortex-m33] [--opt O0|O1|O2|Os]  # default cortex-m4, O0
       [--cflags "..."]                        # extra flags (-I, -D ...)
       [--elf build/app.elf --src-root .]      # analyse an existing build instead of compiling
       [--map build/app.map]                   # optional: real addresses and region sizes from the linker map
       [--ld linker.ld]                        # optional: FLASH/RAM origin and length
       [--lines 1-40] [--only-decls]           # pick which part of a long file to animate
       [-o memviz.html] [--gif out.gif] [--mp4 out.mp4] [--size 1080x1350]
```
- Compile mode: compile each file with `-g -c -fno-common -ffreestanding` plus `-mcpu`, `-mthumb` and the chosen `-O` level. Keep the `.o` files.
- ELF mode: analyse the linked image. This mode gives real addresses, real section sizes and usage percentages.

## How to extract placements (the core)
Use pyelftools (pure Python, `pip install pyelftools`) to read the ELF and DWARF. Do NOT parse the text output of readelf or objdump. Add a fallback to `arm-none-eabi-readelf --debug-dump=info` only if pyelftools is missing.

1. **Sections.** Read the section headers and classify each section by name and flags. Handle the naming variants:
   - `.text*` and `.text.*` -> Flash, code.
   - `.rodata*` and `.rodata.str1.1` -> Flash, constants.
   - `.data*` -> RAM, initialised (a copy of the initial values is stored in Flash).
   - `.bss*`, `COMMON` and `.sbss` -> RAM, zeroed at reset.
   - Anything else: show the raw name (`.ccmram`, `.noinit`, custom sections) as its own block.
2. **Globals and statics.** Read the DWARF `DW_TAG_variable` entries with `DW_AT_location` = `DW_OP_addr`/`DW_OP_addrx`. Get the source line from `DW_AT_decl_line` and the file from `DW_AT_decl_file`. Find the section through the symbol table:
   - Match by name.
   - Function-local statics get decorated names: `calls.0` / `calls.1` (gcc), plain `calls` (clang), sometimes `example.calls`. Match on name plus scope (the enclosing `DW_TAG_subprogram`).
   - In a `.o` file every address is 0 plus a relocation, so resolve through the symbols' `st_shndx`, not the addresses.
   - In an `.elf`, map the address to a section by range.
3. **Functions.** Read `DW_TAG_subprogram` with `DW_AT_low_pc`; the section comes from the symbol. Show `name()` in `.text` with its size from `st_size`.
4. **Locals and parameters** (`DW_TAG_variable` / `DW_TAG_formal_parameter` inside a subprogram). Decode `DW_AT_location`:
   - `DW_OP_fbreg` or `DW_OP_breg13` (sp) -> stack, with its frame offset.
   - `DW_OP_reg0..reg12` -> register rN.
   - A location list -> "register or stack, changes during the function". Show the first range, plus a badge saying so.
   - No location -> "optimised away" (common at -O2). Show it as a faded chip.
   - For parameters, also show the AAPCS register they arrive in (r0-r3 for the first 4 word-sized arguments).
5. **String literals.** These have no DWARF entry. Find them by scanning the source tokens, and confirm that a `.rodata.str*` or `.rodata` section exists with matching bytes (search the section contents for the string followed by NUL).
   - A literal that initialises a `char x[]` array is NOT a separate object; it becomes the array's contents, wherever the array lives.
   - Mark literals as "found in .rodata (matched by content)".
6. **Heap.** Detect `malloc(N)`, `calloc(a,b)` and `pvPortMalloc(N)` calls by scanning tokens. Show an "N B (runtime)" chip in the heap block, marked inferred. The pointer variable itself still comes from DWARF (usually stack or .bss).
7. **`.data` load copy.** In ELF mode, read the program headers (LMA vs VMA) to show that `.data`'s initial values are stored in Flash and copied to RAM by the startup code. In `.o` mode, draw it as an explanatory block.
8. **Sizes.** Take each chip's size in bytes from `st_size` or the DWARF type size. Show it on hover, and in the chip label when it is at least 16 B (for example `rx_buffer 256 B`).
9. Produce one JSON model before rendering: `{file, lines[], decls:[{line, name, kind, section, region, size, addr?, location_detail, inferred:bool}], sections:[{name, region, size, addr?}]}`. Write it with `--json` too. It is useful on its own and makes testing easy.

## Visual specification (keep it exactly in this style)
Canvas 1080x1350 (4:5), light theme, made to look engineer-made rather than AI-generated.
- **Background:** radial gradient #FBFCFF -> #EDF1F9 with a dotted grid (dots #D9E1F0, 40 px).
- **Font:** Inter for text, DejaVu Sans Mono / Menlo for code (fall back to system fonts; the page must not need external fonts).
- **Title area:** a light-blue vertical accent bar (#5BB8E8). Title at 50 px weight 800 (default "Where does each variable live?", configurable). Subtitle at 25 px #44537E with the real build info, e.g. "C on a Cortex-M33 · checked with clang -O0". The author's name in italic #0076AD at the top right (configurable, `--author`).
- **Left: code card.** White, 18 px radius, #A9B6D5 border, editor tab with three dots and the file name.
  - Line numbers in #B5BFD6.
  - Syntax colours: keywords #5B3DC8, strings #C26A00, numbers #0076AD, function names #0B6E4F.
  - Code at 19-20 px mono, about 40 px line height.
  - If the file has more lines than fit, animate only the lines with declarations (keep blank lines and braces for context) or honour `--lines`.
- **Right: memory map,** in address order:
  - "CPU registers" strip.
  - FLASH box (label + origin, e.g. 0x0800 0000) containing `.text`, `.rodata`, and the dashed ".data initial values" block.
  - SRAM box (label + origin, e.g. 0x2000 0000) containing `.data`, `.bss`, heap, a hatched "free" gap, and the stack.
- **Section colours (border / fill):** registers #44537E / #EEF1F7; .text #0076AD / #E3F3FB; .rodata #5B3DC8 / #EFEAFC; .data #C26A00 / #FDF1E0; .bss #0E8A7A / #E0F4F1; heap #B0306A / #FBE6F0; stack #2F5BB7 / #E6EDFA.
  Each block has its mono name at top-left and a short plain-English description at top-right, e.g. "zero / uninitialised".
- **Block heights** grow with the number of chips (flow layout, chips wrap). If ELF/map data is available, show "used / total" and a thin usage bar per region.
- **Animation, all inside ONE fixed slide** (no scene changes):
  - A highlight band moves down the code line by line, about 0.6 s per declaration line and about 0.2 s per other line.
  - For each declaration, a coloured chip (mono 18 px, white text on the section colour, radius 8) flies from the end of the source line to its slot along a slight arc (ease-out, about 0.5 s). It glows briefly when it lands.
  - A line with two placements (a pointer and its literal) sends two chips, about 0.15 s apart.
  - When a line is done, a small dot in the section's colour appears in the code card's right gutter.
  - **End of the sequence:** an arrow shows ".data copied at reset" (Flash copy -> SRAM .data), and ".bss zeroed at reset" sweeps over .bss. Then hold the finished state for at least 3 s.
  - **Frame 0 of the exported GIF/MP4** must show the finished diagram (LinkedIn may show the first frame as a still), then the animation resets and builds.
- **Interactive page (HTML only):**
  - Hover a chip to see name, section, address, size, and why it is there (one short plain-English reason).
  - Click a line to replay only that line.
  - Play/pause and speed controls.
  - The page must work offline as a single file: no CDN and no external fonts required (fall back to system fonts).
- **Clean rules (learned from user feedback):**
  - No more than 1-2 things moving at once.
  - No captions or paragraphs on the slide: labels only.
  - No text smaller than 16 px at 1080 px wide.
  - Everything must stay readable on a phone, where the 1080 px image is shown about 400 px wide.

## Export
Render frames headlessly (Playwright + Chromium). Expose `window.draw(t)` with a deterministic time parameter (no `requestAnimationFrame` timing in capture mode), then take screenshots at 30 fps.
- **MP4:** H.264, `-preset veryfast -crf 18 -pix_fmt yuv420p`.
- **GIF** (must stay under 5 MB for LinkedIn): 12 fps, scaled to 864 px wide, `palettegen=max_colors=96:stats_mode=diff`, `paletteuse=dither=none:diff_mode=rectangle`. If the file is over 5 MB, lower the width, then the fps.

## Verification (must pass before you call it done)
Write tests (pytest) that compile fixture files with BOTH arm-none-eabi-gcc and clang (`--target=thumbv8m.main-none-eabi -mcpu=cortex-m33`, and `thumbv6m` / cortex-m0) at -O0 and -O2. Assert placements against `nm` / `objdump -t` output. Required fixture cases and expected results:

| Declaration | Expected placement |
|---|---|
| `int global_init = 100;` | .data |
| `static int static_init = 200;` | .data |
| `int global_uninit;` | .bss (needs -fno-common on older gcc, otherwise COMMON -> .bss after linking) |
| `int global_zero = 0;` | .bss (not .data) |
| `uint8_t rx_buffer[256];` | .bss, 256 B |
| `const int global_const = 500;` | .rodata |
| `const char message[] = "Hello";` | .rodata, 6 B |
| `const char *ptr1 = "Embedded";` | ptr1 in .data, the literal in .rodata |
| `const char *const ptr2 = "ARM";` | ptr2 and the literal both in .rodata |
| `int *ptr3;` | .bss |
| function-local `static int calls;` | .bss |
| function-local `static int seed = 30;` | .data |
| local `int local = 10;` | stack at -O0 (`DW_OP_fbreg`); register or optimised away at -O2 |
| local `char buf[] = "Hello";` | stack; no separate literal object (at -O0 clang builds it with immediates) |
| local `const char *p = "Hello";` | p on the stack, "Hello" in .rodata |
| `int *dyn = malloc(40);` | dyn on the stack, 40 B heap chip (inferred) |
| params `int add(int a, int b)` | arrive in r0 and r1 (AAPCS) |
| `volatile` variables and `__attribute__((section(".noinit")))` | own block, raw section name |
| `static const int local_static_const = 40;` inside a function | .rodata, or removed when unused |

The tool must report "optimised away" rather than invent a location.

Also test:
- a 300-line file (layout must not overflow; use `--lines` or auto-select declaration lines);
- a file with a struct global (one chip with the struct's size);
- an ELF built from 3 `.c` files plus a startup file, with a linker map (usage bars must match `arm-none-eabi-size`).

## Deliverables
- A Python package `memviz` with a CLI entry point.
- A README with the install line (`pip install memviz-mcu` / from source), a 30-second quick start, a screenshot or GIF, and a limitations section (literals and heap are inferred; LTO and C++ name mangling are not supported in v1).
- An `examples/` folder with the post's example file (below) and its generated HTML and GIF.
- The tests above, passing with both compilers.
- License: MIT.

## Example input to reproduce first (it must produce exactly these placements)
```c
#include <stdint.h>
#include <stdlib.h>
int global_init = 100;
static int static_init = 200;
int global_uninit;
int global_zero = 0;
uint8_t rx_buffer[256];
const int global_const = 500;
const char message[] = "Hello";
const char *ptr1 = "Embedded";
const char *const ptr2 = "ARM";
int *ptr3;

int add(int a, int b) {
    return a + b;
}

void example(void) {
    int local = 10;
    static int calls;
    static int seed = 30;
    char buf[] = "Hello";
    const char *p = "Hello";
}

int main(void) {
    int *dyn = malloc(40);
    example();
}
```
