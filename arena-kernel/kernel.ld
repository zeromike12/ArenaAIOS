/* ArenaOS kernel link layout (ABI version 1, static PIE).
 *
 * The kernel is linked as a freestanding position-independent executable
 * (`ET_DYN`) based at 0x0 and relocated by `arena-boot` into memory allocated
 * legitimately via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData, ...)`.
 *
 * Every output section is assigned explicitly and grouped into three
 * page-disjoint PT_LOAD segments (RX text, R rodata+relocations, RW data+bss)
 * plus PT_DYNAMIC so the loader can validate and apply `R_X86_64_RELATIVE`
 * relocations before `ExitBootServices`.
 */

ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);   /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data PT_LOAD FLAGS(6);   /* R | W */
    dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS
{
    . = 0x0;

    .text : ALIGN(4K) {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
    } :rodata
    .rela.dyn : { *(.rela.dyn .rela.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .dynstr : { *(.dynstr) } :rodata

    .data.rel.ro : ALIGN(4K) {
        *(.data.rel.ro .data.rel.ro.*)
    } :data
    .dynamic : { *(.dynamic) } :data :dynamic
    .got : {
        *(.got .got.*)
        *(.got.plt .got.plt.*)
    } :data
    .data : {
        *(.data .data.*)
        *(.sdata .sdata.*)
    } :data

    /* Zero-initialised data must stay in `.bss`: putting it in `.data` would
     * enlarge the file with zeros. */
    .bss : ALIGN(4K) {
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
        *(.llvm_addrsig)
        *(.gcc_except_table .gcc_except_table.*)
    }
}
