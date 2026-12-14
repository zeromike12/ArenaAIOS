//! Kernel-owned static CPU control tables (GDT, 64-bit TSS, IST1 stack, IDT).
//!
//! # Concurrency & lifetime invariants
//!
//! * P01 executes strictly single-CPU (`-smp 1`, no APs started).
//! * [`init_gdt_and_tss`] and [`init_idt`] execute once during early kernel
//!   bring-up with interrupts masked (`IF = 0`).
//! * All tables reside in static kernel `.bss` (`'static` lifetime, mapped for
//!   the entire boot inside the kernel's `EfiLoaderData` window) and are never
//!   deallocated or moved.
//! * Because `BootInfo::kernel.image_sha256` covers the entire loaded image
//!   window including `.bss`, the qualification image executes its initial
//!   loaded-image integrity assertion *before* calling [`init_gdt_and_tss`].

use crate::arch;
use crate::cpu::{
    align_stack_top, build_kernel_gdt, DescriptorTablePointer, Tss64, DOUBLE_FAULT_IST_INDEX,
    GDT_LIMIT, GDT_QWORDS, IST_STACK_SIZE, KERNEL_CS, KERNEL_DS, KERNEL_TSS_SELECTOR,
};
use crate::idt::{stub_address, IdtEntry, IDT_ENTRIES, IDT_LIMIT, VEC_DF};
use core::cell::UnsafeCell;

/// 16-byte aligned static cell for single-CPU kernel tables initialized with
/// `IF = 0`.
#[repr(C, align(16))]
struct TableCell<T>(UnsafeCell<T>);

// SAFETY: P01 is strictly single-CPU (`-smp 1`). Tables are initialized once
// with interrupts disabled before any handler or timer runs, and read-only
// thereafter (except hardware setting the TSS Busy bit during `ltr`).
unsafe impl<T> Sync for TableCell<T> {}

impl<T> TableCell<T> {
    const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Dedicated 16 KiB, 16-byte-aligned IST1 stack for `#DF` Double Fault
/// containment. Lives in `.bss` (zero-filled by the loader).
static DOUBLE_FAULT_STACK: TableCell<[u8; IST_STACK_SIZE]> = TableCell::new([0u8; IST_STACK_SIZE]);

/// Kernel-owned 64-bit Task State Segment (104 bytes).
static KERNEL_TSS: TableCell<Tss64> = TableCell::new(Tss64::new());

/// Kernel-owned 64-bit Global Descriptor Table (5 qwords = 40 bytes).
static KERNEL_GDT: TableCell<[u64; GDT_QWORDS]> = TableCell::new([0u64; GDT_QWORDS]);

/// Kernel-owned 256-entry Interrupt Descriptor Table (4096 bytes).
static KERNEL_IDT: TableCell<[IdtEntry; IDT_ENTRIES]> =
    TableCell::new([IdtEntry::MISSING; IDT_ENTRIES]);

/// Exclusive `[bottom, top)` bounds of the dedicated `#DF` IST1 stack.
pub fn ist1_bounds() -> (u64, u64) {
    let bottom = DOUBLE_FAULT_STACK.get() as u64;
    let top = align_stack_top(bottom, IST_STACK_SIZE as u64);
    (bottom, top)
}

/// Explicit `(start, end)` byte ranges for static GDT, TSS, IDT, and IST1
/// stack so P02 physical reservations and pre-CR3 validation check them
/// directly.
pub fn table_byte_ranges() -> [(u64, u64); 4] {
    let gdt = KERNEL_GDT.get() as u64;
    let tss = KERNEL_TSS.get() as u64;
    let idt = KERNEL_IDT.get() as u64;
    let (ist_bottom, ist_top) = ist1_bounds();
    [
        (gdt, gdt + core::mem::size_of::<[u64; GDT_QWORDS]>() as u64),
        (tss, tss + core::mem::size_of::<Tss64>() as u64),
        (
            idt,
            idt + core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() as u64,
        ),
        (ist_bottom, ist_top),
    ]
}

/// Install the kernel-owned 64-bit GDT, 64-bit TSS, IST1 stack, and reload
/// `CS`, `DS`/`ES`/`SS`, `FS`/`GS`, and `TR`.
///
/// Replaces inherited UEFI firmware descriptor tables deliberately. Keeps
/// interrupts disabled (`IF = 0`).
pub fn init_gdt_and_tss() {
    arch::cli();

    let (_ist1_bottom, ist1_top) = ist1_bounds();
    let tss_ptr = KERNEL_TSS.get();
    let gdt_ptr = KERNEL_GDT.get();

    // SAFETY: single-CPU, IF = 0, exclusive initialization before `lgdt`/`ltr`.
    unsafe {
        let mut tss = Tss64::new();
        let _ = tss.set_ist(DOUBLE_FAULT_IST_INDEX, ist1_top);
        let _ = tss.set_rsp(0, arch::read_rsp() & !0xf);
        core::ptr::write(tss_ptr, tss);

        let gdt = build_kernel_gdt(tss_ptr as u64);
        core::ptr::write(gdt_ptr, gdt);

        let gdtr = DescriptorTablePointer::new(GDT_LIMIT, gdt_ptr as u64);
        arch::lgdt_and_reload_segments(&gdtr, KERNEL_CS, KERNEL_DS);
        arch::ltr(KERNEL_TSS_SELECTOR);
    }
}

/// Populate all 256 entries of the kernel-owned IDT from the fixed-stride stub
/// table at `stubs_base` and load `IDTR` via `lidt`.
///
/// Vector 8 (`#DF`) is bound to `IST1` (`DOUBLE_FAULT_IST_INDEX`); all gates
/// are 64-bit Present Interrupt Gates (`DPL = 0`, `type = 0xE`) targeting
/// `KERNEL_CS`.
pub fn init_idt(stubs_base: u64) {
    arch::cli();

    let idt_ptr = KERNEL_IDT.get();
    // SAFETY: single-CPU, IF = 0, exclusive initialization before `lidt`;
    // `stubs_base` covers 256 16-byte stubs inside `.text`.
    unsafe {
        let entries = &mut *idt_ptr;
        for (vec, slot) in entries.iter_mut().enumerate() {
            let v = vec as u8;
            let ist = if v == VEC_DF {
                DOUBLE_FAULT_IST_INDEX
            } else {
                0
            };
            *slot = IdtEntry::new_interrupt_gate(stub_address(stubs_base, v), KERNEL_CS, ist, 0);
        }
        let idtr = DescriptorTablePointer::new(IDT_LIMIT, idt_ptr as u64);
        arch::lidt(&idtr);
    }
}

/// Expected kernel `GDTR` value for guest assertions.
#[cfg(feature = "test-exit")]
pub fn expected_gdtr() -> DescriptorTablePointer {
    DescriptorTablePointer::new(GDT_LIMIT, KERNEL_GDT.get() as u64)
}

/// Expected kernel `IDTR` value for guest assertions.
#[cfg(feature = "test-exit")]
pub fn expected_idtr() -> DescriptorTablePointer {
    DescriptorTablePointer::new(IDT_LIMIT, KERNEL_IDT.get() as u64)
}

/// Read the live 16-byte TSS64 descriptor from the installed GDT.
#[cfg(feature = "test-exit")]
pub fn live_tss_descriptor() -> [u64; 2] {
    let idx = (KERNEL_TSS_SELECTOR / 8) as usize;
    // SAFETY: volatile read of static GDT qwords written during `init_gdt_and_tss`
    // and updated by hardware `ltr` (Available -> Busy).
    unsafe {
        let base = KERNEL_GDT.get() as *const u64;
        [
            core::ptr::read_volatile(base.add(idx)),
            core::ptr::read_volatile(base.add(idx + 1)),
        ]
    }
}

/// Read the live `Tss64` snapshot for guest verification.
#[cfg(feature = "test-exit")]
pub fn live_tss() -> Tss64 {
    // SAFETY: static TSS initialized during `init_gdt_and_tss`.
    unsafe { core::ptr::read_volatile(KERNEL_TSS.get()) }
}

/// Read one entry from the installed kernel IDT for guest verification.
#[cfg(feature = "test-exit")]
pub fn live_idt_entry(vector: u8) -> IdtEntry {
    // SAFETY: static 256-entry IDT initialized during `init_idt`.
    unsafe { core::ptr::read_volatile((KERNEL_IDT.get() as *const IdtEntry).add(vector as usize)) }
}
