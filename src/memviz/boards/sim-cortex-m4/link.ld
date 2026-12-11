MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 256K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
}
_heap_size  = 0x800;
_stack_size = 0x800;
INCLUDE common.ld.inc
