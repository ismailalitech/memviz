/* Shared section layout. The board's link.ld defines MEMORY (FLASH, RAM),
   _heap_size and _stack_size, then INCLUDEs this file. */
ENTRY(Reset_Handler)
SECTIONS
{
  .isr_vector : { . = ALIGN(4); KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text .text.*) } > FLASH
  .rodata : { . = ALIGN(4); *(.rodata .rodata.*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data .data.*) . = ALIGN(4); _edata = .; } > RAM AT> FLASH
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss .bss.* COMMON) . = ALIGN(4); _ebss = .; } > RAM
  .noinit (NOLOAD) : { *(.noinit .noinit.*) } > RAM
  .heap (NOLOAD) : { . = ALIGN(8); _heap_start = .; . = . + _heap_size; _heap_end = .; } > RAM
  .stack (NOLOAD) : { . = ALIGN(8); . = . + _stack_size; _estack = .; } > RAM
}
