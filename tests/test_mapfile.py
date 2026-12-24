"""Linker map parsers on small hand-written excerpts (tests/fixtures/maps/)."""
import os

from memviz_mcu import mapfile, regions

MAPS = os.path.join(os.path.dirname(__file__), "fixtures", "maps")


def _map(name):
    return mapfile.parse(os.path.join(MAPS, name))


def test_gnu_input_sections():
    m = _map("gnu.map")
    assert m.kind == "gnu"
    assert m.regions == {"FLASH": (0x08000000, 0x20000), "RAM": (0x20000000, 0x8000)}
    assert m.regions == regions.parse_map(os.path.join(MAPS, "gnu.map"))
    by = {(s.name, s.obj): s for s in m.inputs}
    # one-line form
    s = by[(".text.main", "build/main.o")]
    assert (s.out, s.addr, s.size) == (".text", 0x08000040, 0x58)
    # two-line form: the section name stands alone, address and size follow on the next line
    s = by[(".text.uart_write_blocking_with_timeout", "build/uart.o")]
    assert (s.out, s.addr, s.size) == (".text", 0x08000098, 0x7C)
    s = by[(".rodata.str1.1", "build/main.o")]
    assert (s.out, s.size) == (".rodata", 0x12)          # not the "size before relaxing"
    # uart.o's strings were merged into that section: its own line occupies nothing,
    # and the merged bytes belong to no single object
    assert by[(".rodata.str1.1", "build/uart.o")].size == 0
    assert s.shared == mapfile.MERGED_STRINGS and s.owner == mapfile.MERGED_STRINGS and s.obj == "build/main.o"
    assert by[(".text.main", "build/main.o")].owner == "build/main.o"
    # archive member, COMMON, and an output section whose name stands alone
    assert by[(".text.memcpy", "/opt/gcc/lib/libc.a(lib_a-memcpy.o)")].size == 0x58
    assert by[("COMMON", "build/main.o")].out == ".bss"
    assert by[(".a_very_long_output_section_name", "build/main.o")].addr == 0x20000130
    # *fill* lines and the "Discarded input sections" chapter are not input sections
    assert not [s for s in m.inputs if s.name.startswith("*") or s.name == ".text.unused_helper"]


def test_gnu_objects_by_class():
    o = _map("gnu.map").objects
    assert o["build/main.o"] == {"text": 0x58, "rodata": 0x40, "data": 0xC, "bss": 0x4 + 0x1C, "other": 8}
    assert o[mapfile.MERGED_STRINGS] == {"text": 0, "rodata": 0x12, "data": 0, "bss": 0}
    assert o["build/uart.o"] == {"text": 0x7C, "rodata": 0x1C, "data": 0x4, "bss": 0x100}
    assert o["/opt/gcc/lib/libc.a(lib_a-memcpy.o)"] == {"text": 0x58, "rodata": 0, "data": 0, "bss": 0}
    assert "linker stubs" not in o                       # zero bytes
    # debug info and .comment are not loaded and are not counted
    assert sum(sum(v.values()) for v in o.values()) == 0x40 + 0x58 + 0x7C + 0x58 + 0x12 + 0x1C + 0x10 + 0x120 + 8


def test_gnu_class_names():
    assert mapfile.gnu_class(".text") == "text" and mapfile.gnu_class(".rodata") == "rodata"
    assert mapfile.gnu_class(".data") == "data" and mapfile.gnu_class(".bss", "COMMON") == "bss"
    assert mapfile.gnu_class(".init_array") == "data" and mapfile.gnu_class(".ARM.exidx") == "rodata"
    assert mapfile.gnu_class(".noinit") == "bss" and mapfile.gnu_class(".ccmram", ".bss.x") == "bss"
    assert mapfile.gnu_class(".debug_info") is None and mapfile.gnu_class("/DISCARD/") is None
    assert mapfile.gnu_class(".mysection") == "other"


def test_armlink_image_component_sizes():
    m = _map("armlink.map")
    assert m.kind == "armlink" and not m.inputs
    o = m.objects
    # Code -> text, RO Data -> rodata, RW Data -> data, ZI Data -> bss ("inc. data" and Debug are ignored)
    assert o["main.o"] == {"text": 308, "rodata": 16, "data": 40, "bss": 600}
    assert o["startup_stm32f407xx.o"] == {"text": 36, "rodata": 192, "data": 0, "bss": 1024}
    assert o["uart.o"] == {"text": 412, "rodata": 0, "data": 0, "bss": 0}
    # library members are read, the per-library table and the totals rows are not
    assert o["__dczerorl2.o"]["text"] == 86 and o["libspace.o"]["bss"] == 96
    assert set(o) == {"main.o", "startup_stm32f407xx.o", "uart.o", "__dczerorl2.o", "__scatter.o", "libspace.o"}
    assert m.regions == {"ER_IROM1": (0x08000000, 0x100000), "RW_IRAM1": (0x20000000, 0x20000)}


def test_iar_module_summary():
    m = _map("iar.map")
    assert m.kind == "iar"
    o = m.objects
    # ro code -> text, ro data -> rodata, rw data -> data. blank cells are 0, "1 312" is 1312
    assert o["main.o"] == {"text": 196, "rodata": 12, "data": 268, "bss": 0}
    assert o["startup_stm32f407xx.o"] == {"text": 420, "rodata": 0, "data": 0, "bss": 0}
    assert o["system_stm32f4xx.o"] == {"text": 48, "rodata": 0, "data": 4, "bss": 0}
    assert o["uart.o"] == {"text": 1312, "rodata": 28, "data": 1024, "bss": 0}
    assert o["rt7M_tl.a(copy_init3.o)"]["text"] == 46 and o["dl7M_tln.a(exit.o)"]["text"] == 4
    assert o["(gaps)"]["text"] == 2 and o["(linker created)"] == {"text": 0, "rodata": 36, "data": 1024, "bss": 0}
    # the rows add up to the map's own "Grand Total" line
    assert [sum(v[c] for v in o.values()) for c in ("text", "rodata", "data")] == [2100, 76, 2320]
    assert m.regions == {"P1": (0x08000000, 0x100000), "P2": (0x20000000, 0x20000)}


def test_unknown_text_and_region_helper(tmp_path):
    p = tmp_path / "x.map"
    p.write_text("this is not a linker map\n")
    m = mapfile.parse(str(p))
    assert m.kind == "unknown" and not m.objects and not m.regions
    assert mapfile.parse_regions(str(p)) == {}
    assert mapfile.parse_regions(os.path.join(MAPS, "armlink.map"))["ER_IROM1"] == (0x08000000, 0x100000)
    assert mapfile.parse_regions(os.path.join(MAPS, "gnu.map"))["RAM"] == (0x20000000, 0x8000)


def test_gnu_merged_sections():
    """A merged section that only one object contributes to stays with that object."""
    text = """Linker script and memory map

.rodata         0x08000100       0x30
 .rodata.str1.1
                0x08000100        0xe main.o
                                 0x10 (size before relaxing)
 *fill*         0x0800010e        0x2 
 .rodata.cst8   0x08000110       0x10 a.o
 .rodata.cst8   0x08000120        0x8 b.o
 .rodata.cst8   0x08000120       0x10 c.o
 .rodata.tbl    0x08000120       0x10 c.o
"""
    m = mapfile.parse_text(text)
    assert [(s.obj, s.name, s.size, s.shared) for s in m.inputs] == [
        ("main.o", ".rodata.str1.1", 0xE, None), ("a.o", ".rodata.cst8", 0x10, mapfile.MERGED_CONSTANTS),
        ("b.o", ".rodata.cst8", 0, None), ("c.o", ".rodata.cst8", 0, None), ("c.o", ".rodata.tbl", 0x10, None)]
    assert m.objects == {"main.o": {"text": 0, "rodata": 0xE, "data": 0, "bss": 0},
                         mapfile.MERGED_CONSTANTS: {"text": 0, "rodata": 0x10, "data": 0, "bss": 0},
                         "c.o": {"text": 0, "rodata": 0x10, "data": 0, "bss": 0}}
