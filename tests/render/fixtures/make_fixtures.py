"""Generate hand-written render fixtures in the docs/MODEL.md format (schema 1).

Run: python tests/render/fixtures/make_fixtures.py
Writes example.json, crowded.json, compare.json, verified.json next to this file.
The placements follow SPEC.md (example: clang -O0, Cortex-M33). They are
renderer test inputs only; real placements come from the extraction side.
"""
import copy
import json
from pathlib import Path

HERE = Path(__file__).parent

EXAMPLE_SRC = """#include <stdint.h>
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
}""".split("\n")

BLOCK_SECTION = {".data": ".data", ".bss": ".bss", ".rodata": ".rodata", ".text": ".text"}
REGION = {".data": "RAM", ".bss": "RAM", ".rodata": "FLASH", ".text": "FLASH", "stack": "RAM",
          "heap": "RAM", "registers": "CPU", "optimised": "NONE", ".noinit": "RAM"}
WHY = {
    ".data": "Starts with a non-zero value: RAM, plus a Flash copy of that value.",
    ".bss": "No initial value (or zero): RAM that is cleared at reset.",
    ".rodata": "const: read-only, stays in Flash.",
    ".text": "Function code lives in Flash.",
    "stack": "Local variable: lives in the stack frame while the function runs.",
    "heap": "Allocated by malloc at run time; size read from the source, so inferred.",
    "registers": "Kept in a CPU register.",
    "optimised": "The compiler removed it: no storage in the binary.",
}


def decl(i, line, order, name, kind, block, size, label=None, scope=None, why=None, **kw):
    loc = {"type": "memory"}
    if block == "stack":
        loc = {"type": "stack", "base": "fbreg", "offset": -8 - 4 * order}
    elif block == "registers":
        loc = {"type": "register", "reg": kw.get("arrives_in", "r3")}
    elif block == "optimised":
        loc = {"type": "optimised"}
    elif block == "heap":
        loc = {"type": "heap", "call": "malloc", "size_expr": str(size)}
    d = {
        "id": f"d{i}", "line": line, "order": order, "name": name,
        "label": label or (name + (f" {size} B" if size and size >= 16 else "")),
        "kind": kind, "block": block, "section": kw.pop("section", BLOCK_SECTION.get(block, block if block.startswith(".") else "")),
        "region": REGION.get(block, "RAM"), "size": size, "location": loc,
        "location_detail": kw.pop("detail", loc.get("type")), "inferred": kind in ("literal", "heap"),
        "faded": block == "optimised", "volatile": False, "why": why or WHY.get(block, "Custom section."),
        "source": "dwarf+symtab",
    }
    if scope:
        d["scope"] = scope
    d.update(kw)
    return d


def example_decls(cc="clang"):
    D = []
    def add(*a, **k):
        D.append(decl(len(D), *a, **k))
    add(3, 0, "global_init", "global", ".data", 4)
    if cc == "clang":
        add(4, 0, "static_init", "static", "optimised", 4, label="static_init",
            why="Not emitted: clang drops an unused file-scope static.")
    else:
        add(4, 0, "static_init", "static", ".data", 4)
    add(5, 0, "global_uninit", "global", ".bss", 4)
    add(6, 0, "global_zero", "global", ".bss", 4, why="Initialised to 0, so .bss (zeroed) instead of .data.")
    add(7, 0, "rx_buffer", "global", ".bss", 256)
    add(8, 0, "global_const", "global", ".rodata", 4)
    add(9, 0, "message", "global", ".rodata", 6)
    add(10, 0, "ptr1", "global", ".data", 4, why="The pointer is writable and starts non-zero: .data.")
    add(10, 1, '"Embedded"', "literal", ".rodata", 9, section=".rodata.str1.1",
        why="String literal: found in .rodata (matched by content).")
    add(11, 0, "ptr2", "global", ".rodata", 4, why="const pointer to const: read-only, Flash.")
    add(11, 1, '"ARM"', "literal", ".rodata", 4, section=".rodata.str1.1",
        why="String literal: found in .rodata (matched by content).")
    add(12, 0, "ptr3", "global", ".bss", 4)
    add(14, 0, "add", "function", ".text", 20 if cc == "clang" else 28, label="add() 20 B" if cc == "clang" else "add() 28 B")
    add(14, 1, "a", "param", "registers", 4, label="a (r0)", scope="add", arrives_in="r0",
        why="Arrives in r0 (AAPCS).")
    add(14, 2, "b", "param", "registers", 4, label="b (r1)", scope="add", arrives_in="r1",
        why="Arrives in r1 (AAPCS).")
    add(18, 0, "example", "function", ".text", 40, label="example() 40 B")
    add(19, 0, "local", "local", "stack", 4, scope="example", detail="DW_OP_fbreg -8")
    add(20, 0, "calls", "local_static", ".bss", 4, scope="example")
    add(21, 0, "seed", "local_static", ".data", 4, scope="example")
    add(22, 0, "buf", "local", "stack", 6, scope="example", why="Local array: its bytes are built on the stack.")
    add(23, 0, "p", "local", "stack", 4, scope="example")
    add(23, 1, '"Hello"', "literal", ".rodata", 6, section=".rodata.str1.1",
        why="String literal: found in .rodata (matched by content).")
    add(26, 0, "main", "function", ".text", 24, label="main() 24 B")
    add(27, 0, "dyn", "local", "stack", 4, scope="main")
    add(27, 1, "malloc(40)", "heap", "heap", 40, label="40 B (runtime)")
    return D


def sections_of(decls):
    out = {}
    for d in decls:
        if d["section"] and d["block"].startswith("."):
            s = out.setdefault(d["section"], {"name": d["section"], "block": d["block"], "region": d["region"],
                                              "size": 0, "type": "NOBITS" if d["block"] == ".bss" else "PROGBITS"})
            s["size"] += d["size"] or 0
    return list(out.values())


def base_model(cc, decls, lines, file="example.c", opt="O0", cpu="cortex-m33"):
    data = sum(d["size"] for d in decls if d["block"] == ".data")
    return {
        "schema": 1, "file": file, "path": "/fixtures/" + file, "lines": lines, "mode": "object",
        "compiler": "clang 18.1.3" if cc == "clang" else "arm-none-eabi-gcc 13.2.1", "cc": cc,
        "cpu": cpu, "opt": opt, "decls": decls, "sections": sections_of(decls),
        "regions": [
            {"name": "FLASH", "origin": 0x08000000, "size": None, "used": None, "source": "default"},
            {"name": "RAM", "origin": 0x20000000, "size": None, "used": None, "source": "default"},
        ],
        "load_copy": {"size": data, "explanatory": True} if data else None,
        "compare": None, "verify": None, "warnings": [],
    }


def crowded():
    """A 300-line file with ~70 declarations spread out (layout must not overflow)."""
    lines, decls = [], []
    def add(*a, **k):
        decls.append(decl(len(decls), *a, **k))
    lines += ["#include <stdint.h>", "#include <stdlib.h>", "#include \"board_config_and_peripheral_definitions.h\"", ""]
    for i in range(24):
        n = len(lines) + 1
        kind = i % 4
        if kind == 0:
            lines.append(f"volatile uint32_t sensor_sample_count_{i} = {i + 1};")
            add(n, 0, f"sensor_sample_count_{i}", "global", ".data", 4)
        elif kind == 1:
            lines.append(f"static uint16_t adc_history_buffer_{i}[64];")
            add(n, 0, f"adc_history_buffer_{i}", "static", ".bss", 128)
        elif kind == 2:
            lines.append(f"const uint8_t crc_table_{i}[32] = {{0}};")
            add(n, 0, f"crc_table_{i}", "global", ".rodata", 32)
        else:
            lines.append(f"const char *fault_name_{i} = \"FAULT_{i}\";")
            add(n, 0, f"fault_name_{i}", "global", ".data", 4)
            add(n, 1, f'"FAULT_{i}"', "literal", ".rodata", len(f"FAULT_{i}") + 1, section=".rodata.str1.1")
        if i % 3 == 0:
            lines.append("/* filler comment line for spacing */")
    lines.append("__attribute__((section(\".noinit\"))) uint32_t boot_magic;")
    add(len(lines), 0, "boot_magic", "global", ".noinit", 4, section=".noinit", why="Placed in .noinit by the section attribute: not zeroed at reset.")
    lines.append("")
    for f in range(12):
        lines.append(f"int handler_{f}(int arg0, int arg1) {{")
        n = len(lines)
        add(n, 0, f"handler_{f}", "function", ".text", 64 + f * 8, label=f"handler_{f}() {64 + f * 8} B")
        add(n, 1, "arg0", "param", "registers", 4, label="arg0 (r0)", scope=f"handler_{f}", arrives_in="r0")
        lines.append(f"    int scratch_{f} = arg0 * {f + 3};")
        add(len(lines), 0, f"scratch_{f}", "local", "stack" if f % 3 else "optimised", 4, scope=f"handler_{f}")
        for k in range(14):
            lines.append(f"    scratch_{f} += (arg1 >> {k}) & 0x{k:02x}; // step {k}")
        if f % 4 == 1:
            lines.append(f"    static uint32_t call_count_{f};")
            add(len(lines), 0, f"call_count_{f}", "local_static", ".bss", 4, scope=f"handler_{f}")
        lines.append(f"    return scratch_{f};")
        lines.append("}")
        lines.append("")
    while len(lines) < 299:
        lines.append(f"/* trailing line {len(lines) + 1} */")
    lines.append("int main(void) { return handler_0(1, 2); }")
    add(300, 0, "main", "function", ".text", 16, label="main() 16 B")
    m = base_model("gcc", decls, lines, file="firmware_main.c", opt="O0", cpu="cortex-m4")
    return m


def main():
    ex = base_model("clang", example_decls("clang"), EXAMPLE_SRC)
    (HERE / "example.json").write_text(json.dumps(ex, indent=1))

    (HERE / "crowded.json").write_text(json.dumps(crowded(), indent=1))

    gcc = base_model("gcc", example_decls("gcc"), EXAMPLE_SRC)
    clang = base_model("clang", example_decls("clang"), EXAMPLE_SRC)
    # extra -O2-style differences for the compare view
    for d in clang["decls"]:
        if d["name"] == "local":
            d.update(block="registers", region="CPU", label="local (r3)", location={"type": "register", "reg": "r3"},
                     location_detail="r3", why="Kept in r3: clang avoids the stack slot.")
        if d["name"] == "calls":
            d.update(block="optimised", region="NONE", faded=True, section="", label="calls",
                     location={"type": "optimised"}, why="Not emitted: clang drops the unused static.")
    cmp = copy.deepcopy(gcc)
    diffs = []
    for a, b in zip(gcc["decls"], clang["decls"]):
        if a["block"] != b["block"]:
            reason = {"static_init": "clang dropped the unused static",
                      "local": "clang kept it in a register",
                      "calls": "clang dropped the unused static"}[a["name"]]
            diffs.append({"name": a["name"], "line": a["line"], "scope": a.get("scope"),
                          "per_compiler": {c: {"section": x["section"], "region": x["region"], "size": x["size"],
                                               "location": x["location"]["type"]} for c, x in (("gcc", a), ("clang", b))},
                          "reason": reason})
    cmp["compare"] = {"compilers": ["gcc", "clang"], "models": {"gcc": gcc, "clang": clang}, "diffs": diffs}
    (HERE / "compare.json").write_text(json.dumps(cmp, indent=1))

    ver = base_model("gcc", example_decls("gcc"), EXAMPLE_SRC)
    ver["mode"] = "elf"
    ver["opt"] = "O0"
    ver["regions"] = [
        {"name": "FLASH", "origin": 0x08000000, "size": 2 * 1024 * 1024, "used": 3412, "source": "map"},
        {"name": "RAM", "origin": 0x20000000, "size": 640 * 1024, "used": 1832, "source": "map"},
    ]
    ver["verify"] = {"board": "STM32H573I-DK", "probe": "pyocd 0.36 / ST-LINK V3", "passed": True,
                     "checks": [{"decl": "global_init", "kind": "data_init", "expected": "64000000",
                                 "read": "64000000", "addr": 0x20000000, "ok": True}]}
    (HERE / "verified.json").write_text(json.dumps(ver, indent=1))


if __name__ == "__main__":
    main()
