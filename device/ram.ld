/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 0xb2401000..10cf: mailbox + approval. Stack grows down below code. */
OUTPUT_ARCH(mips)
ENTRY(_start)
SECTIONS {
    . = 0xb2401800;
    .text : { KEEP(*(.text.start)) *(.text*) *(.rodata*) }
    .data : { *(.data*) *(.sdata*) }
    .bss : { *(.bss*) *(.sbss*) *(COMMON) }
    /DISCARD/ : { *(.MIPS.*) *(.reginfo) *(.pdr) *(.comment) *(.gnu.*) *(.note*) }
    ASSERT(_start == 0xb2401800, "bad PROGRAM_START1 entry")
    ASSERT(SIZEOF(.bss) == 0, "no C runtime to initialize BSS")
    ASSERT(. <= 0xb2404000, "SPL exceeds the USB TCSM window")
}
