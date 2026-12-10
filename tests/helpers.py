"""Test helpers: read nm/objdump TEXT output (allowed in tests; memviz itself never does)."""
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
