/* STM32H573I-DK (STM32H573IIK3Q), TrustZone DISABLED (TZEN = 0xC3):
   non-secure aliases. Flash 2 MB at 0x08000000, SRAM1 256 KB at 0x20000000.
   With TZEN enabled the secure aliases are 0x0C000000 / 0x30000000 and this
   script must not be used (memviz verify refuses to run). */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 2048K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}
_heap_size  = 0x1000;
_stack_size = 0x1000;
INCLUDE common.ld.inc
