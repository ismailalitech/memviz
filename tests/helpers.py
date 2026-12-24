"""Test helpers: read nm/objdump TEXT output (allowed in tests; memviz itself never does)."""
import os
import re
import subprocess

OBJDUMP = "arm-none-eabi-objdump"


def objdump_syms(path):
    """name -> (section, size, flags) from `objdump -t`."""
    out = subprocess.run([OBJDUMP, "-t", path], capture_output=True, text=True, check=True).stdout
    syms = {}
    for ln in out.splitlines():
        m = re.match(r"^([0-9a-f]{8}) (.{7}) (\S+)\s+([0-9a-f]{8}) (.+)$", ln)
        if not m:
            continue
        addr, flags, sec, size, name = m.groups()
        syms.setdefault(name.strip(), (sec, int(size, 16), flags, int(addr, 16)))
    return syms


def section_bytes(path, section):
    out = subprocess.run([OBJDUMP, "-s", "-j", section, path], capture_output=True, text=True).stdout
    data = bytearray()
    for ln in out.splitlines():
        m = re.match(r"^ ([0-9a-f]{4,8}) ((?:[0-9a-f]{2,8} ?){1,4})", ln)
        if m:
            data += bytes.fromhex(m.group(2).replace(" ", ""))
    return bytes(data)


def size_berkeley(path):
    out = subprocess.run(["arm-none-eabi-size", path], capture_output=True, text=True, check=True).stdout
    text, data, bss = map(int, out.splitlines()[1].split()[:3])
    return text, data, bss


FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
GROWN_RAM = 1024        # rx_buffer[256] -> rx_buffer[1280]
GROWN_FLASH = 512       # new const table in .rodata


def build_placements(dirpath, grown=False, opt="O0"):
    """fixtures/placements.c + elfproj/startup.c + a sink() -> (elf, map), compiled with
    arm-none-eabi-gcc and linked with -Wl,-Map and elfproj/link.ld (FLASH 64K, RAM 20K).
    grown=True enlarges rx_buffer by GROWN_RAM bytes and adds extra_table (GROWN_FLASH bytes)."""
    from memviz_mcu import toolchains
    tc = toolchains.find("gcc")
    os.makedirs(dirpath, exist_ok=True)
    src = open(os.path.join(FIXTURES, "placements.c")).read()
    if grown:
        assert "rx_buffer[256]" in src
        src = src.replace("rx_buffer[256]", f"rx_buffer[{256 + GROWN_RAM}]")
        src += f"\nconst uint8_t extra_table[{GROWN_FLASH}] = {{1, 2, 3}};\n"
    files = {"placements.c": src,
             "startup.c": open(os.path.join(FIXTURES, "elfproj", "startup.c")).read(),
             "sink.c": "void sink(const void *p) { (void)p; }\n"}
    objs = []
    for name, text in files.items():
        c = os.path.join(dirpath, name)
        with open(c, "w") as f:
            f.write(text)
        o = c[:-2] + ".o"
        subprocess.run([tc.exe] + toolchains.base_flags(tc, "cortex-m4", opt) + ["-fno-builtin", c, "-o", o],
                       check=True)
        objs.append(o)
    elf, mp = os.path.join(dirpath, "app.elf"), os.path.join(dirpath, "app.map")
    subprocess.run([tc.exe, "-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-T",
                    os.path.join(FIXTURES, "elfproj", "link.ld"), f"-Wl,-Map={mp}", "-o", elf] + objs, check=True)
    return elf, mp
