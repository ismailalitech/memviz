/* Minimal Cortex-M linker script for memviz tests (STM32-style addresses). */
ENTRY(Reset_Handler)
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 64K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 20K
}
_heap_size  = 0x400;
_stack_size = 0x400;
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text .text.*) } > FLASH
  .rodata : { . = ALIGN(4); *(.rodata .rodata.*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data .data.*) . = ALIGN(4); _edata = .; } > RAM AT> FLASH
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss .bss.* COMMON) . = ALIGN(4); _ebss = .; } > RAM
  .noinit (NOLOAD) : { *(.noinit .noinit.*) } > RAM
  .heap (NOLOAD) : { . = ALIGN(8); _heap_start = .; . = . + _heap_size; _heap_end = .; } > RAM
  .stack (NOLOAD) : { . = ALIGN(8); . = . + _stack_size; _estack = .; } > RAM
  /DISCARD/ : { *(.ARM.attributes.discard) }
}
