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

    /* Every output section is assigned explicitly and page-aligned.
     *
     * An output section the script does not name becomes an *orphan*, and lld
     * places orphans by its own rules, with no page alignment. That is exactly
     * what went wrong here: `.got` was not named, so it landed at 0x010044e0 —
     * inside the 4 KiB page that begins at 0x01004000 and already holds
     * `.rodata`. The bytes did not overlap, but the *pages* did, and the loader
     * maps whole pages (a second mapping of a page would zero-fill the first
     * segment's bytes), so it rejected the image as `segment-overlap`. The
     * rejection was correct; the layout was not.
     *
     * `.got` is emitted even with `-no-pie` because LLVM still uses it for
     * relocations against static data. It is writable at load time until the
     * dynamic loader would fix it up, and this kernel does no relocations, so
     * it belongs with `.data` (RW) rather than with `.rodata` (R).
     */
    .data : ALIGN(4K) {
        *(.got .got.*)
        *(.got.plt .got.plt.*)
        *(.data .data.*)
        *(.sdata .sdata.*)
    }

    /* Zero-initialised data must stay in `.bss`: putting it in `.data` would
     * enlarge the file with zeros. */
    .bss : ALIGN(4K) {
        *(.bss .bss.*)
        *(.sbss .sbss.*)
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
