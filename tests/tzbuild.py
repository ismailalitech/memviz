"""Hand-built secure Armv8-M images for the memviz tz tests: one clean control and seeded defects."""
import os
import subprocess

from memviz_mcu import toolchains

LD = """ENTRY(main)
MEMORY {{ FLASH (rx): ORIGIN = 0x10000000, LENGTH = 64K
         NSC (rx): ORIGIN = 0x10010000, LENGTH = {nsc_len}
         RAM (rwx): ORIGIN = 0x30000000, LENGTH = 32K }}
SECTIONS {{
  .text : {{ *(.text .text.*) *(.rodata .rodata.*) }} > FLASH
  .gnu.sgstubs : ALIGN(32) {{ {pre} *(.gnu.sgstubs*) . = ALIGN(32); {post} }} > NSC
  .data : {{ *(.data .data.*) }} > RAM AT> FLASH
  .bss (NOLOAD) : {{ *(.bss .bss.* COMMON) }} > RAM
}}
"""
SRC = """#include <arm_cmse.h>
#include <stdint.h>
struct sau_cfg {{ uint32_t RNR, RBAR, RLAR; int nsc; }};
const struct sau_cfg sau_regions[] = {{ {sau} }};
int secret = 42;
static int buffer[16];
#define ENTRY __attribute__((cmse_nonsecure_entry))
int ENTRY sec_add(int a, int b) {{ return a + b + secret; }}
int ENTRY sec_sum(const int *p, unsigned n) {{
  int s = 0;
  {check}
  for (unsigned i = 0; i < n && i < 16; i++) s += buffer[i] = p[i];
  return s;
}}
{extra}
int main(void) {{
  for (unsigned i = 0; i < sizeof sau_regions / sizeof sau_regions[0]; i++) {{
    *(volatile uint32_t *)0xE000EDD8 = sau_regions[i].RNR;
    *(volatile uint32_t *)0xE000EDDC = sau_regions[i].RBAR;
    *(volatile uint32_t *)0xE000EDE0 = sau_regions[i].RLAR | (sau_regions[i].nsc ? 2 : 0) | 1;
  }}
  return secret;
}}
"""
CHECK = "p = cmse_check_address_range((void *)p, n * sizeof *p, CMSE_NONSECURE | CMSE_MPU_READ); if (!p) return -1;"
SAU_OK = ("{0, 0x00020000, 0x0003ffe0, 0}, {1, 0x20008000, 0x2000ffe0, 0}, {2, 0x10010000, 0x1001001f, 1}")
# N1: a hand-written veneer that lacks its SG (NOP.W instead). GNU ld refuses such a pair in one object, so the
# special symbol is assigned in the linker script
NO_SG = """int bad_entry(int a);
__asm__(".syntax unified\\n.section .gnu.sgstubs.bad,\\"ax\\",%progbits\\n.balign 32\\n.global bad_entry\\n"
        ".type bad_entry,%function\\n.thumb_func\\nbad_entry: nop.w\\n b.w bad_body\\n"
        ".size bad_entry,8\\n.text\\n.global bad_body\\n.type bad_body,%function\\n"
        ".thumb_func\\nbad_body: bxns lr\\n.size bad_body,2\\n");
"""
# N2: ordinary code in the NSC region whose literal data is an SG bit pattern
STRAY = """__attribute__((naked, used, section(".nsc_code"))) int helper(void) {
  __asm__("ldr r0, 1f\\n bx lr\\n .balign 4\\n 1: .word 0xe97fe97f\\n"); }
"""
VARIANTS = {
    "clean": {},
    "n1_no_sg": {"extra": NO_SG, "post": "__acle_se_bad_entry = bad_body;", "nsc_len": 96, "sau": SAU_OK.replace("0x1001001f", "0x1001005f")},
    "n2_stray_sg": {"extra": STRAY, "post": "*(.nsc_code) . = ALIGN(32);", "nsc_len": 64,
                    "sau": SAU_OK.replace("0x1001001f", "0x1001003f")},
    # N3: a non-secure region that covers the secure RAM and overlaps the next region
    "n3_overlap": {"sau": SAU_OK.replace("{1, 0x20008000, 0x2000ffe0, 0}",
                                         "{1, 0x20008000, 0x3000ffe0, 0}, {3, 0x30000000, 0x30007fe0, 0}")},
    "unchecked": {"check": ""},
    "big_nsc": {"sau": SAU_OK.replace("0x1001001f", "0x1001ffff")},
}


def build(root, name, g=True):
    v = {"sau": SAU_OK, "extra": "", "check": CHECK, "pre": "", "post": "", "nsc_len": 32,
         **VARIANTS[name]}
    d = os.path.join(str(root), name)
    os.makedirs(d, exist_ok=True)
    c, ld, elf, mp = (os.path.join(d, f) for f in ("app.c", "app.ld", "app.elf", "app.map"))
    with open(c, "w") as f:
        f.write(SRC.format(**v))
    with open(ld, "w") as f:
        f.write(LD.format(**v))
    subprocess.run([toolchains.find("gcc").exe, "-mcpu=cortex-m33", "-mthumb", "-mcmse", "-Os", "-ffreestanding"]
                   + (["-g"] if g else [])
                   + ["-nostartfiles", "-T", ld, f"-Wl,-Map={mp}", "-o", elf, c], check=True, capture_output=True)
    return elf, mp
