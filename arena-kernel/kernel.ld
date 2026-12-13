/* ArenaOS kernel link layout (ABI version 1).
 *
 * The loader maps the PT_LOAD segments at their link addresses
 * (identity mapping) inside the 16 MiB window at 0x01000000. Keep this file in
 * sync with `arena_abi::elf::{KERNEL_LOAD_BASE, KERNEL_WINDOW_SIZE}`; the
 * loader rejects an image that does not fit.
 *
 * Invariants checked by the loader for every PT_LOAD segment:
 *   - within [0x01000000, 0x02000000)
 *   - p_vaddr == p_paddr (no relocation)
 *   - non-overlapping after 4 KiB alignment
 *   - entry point inside an executable segment
 */

ENTRY(_start)

SECTIONS
{
    . = 0x01000000;

    .text : ALIGN(4K) {
        KEEP(*(.text._start))
        *(.text .text.*)
    }

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(4K) {
        *(.data .data.*)
    }

    .bss : ALIGN(4K) {
        *(.bss .bss.*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
        *(.llvm_addrsig)
        *(.gcc_except_table .gcc_except_table.*)
    }
}
