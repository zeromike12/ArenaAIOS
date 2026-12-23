//! ArenaOS kernel (freestanding, `x86_64-unknown-none`).
//!
//! # Contract
//!
//! Entered by `arena-boot` after `ExitBootServices` (Boot ABI v2) with:
//! * `cr3` = bootstrap 4-level PML4 mapping the kernel image at
//!   `KERNEL_VIRT_BASE` (`0xFFFF_FFFF_8000_0000`) and boot stack below
//!   `KERNEL_BOOT_STACK_VIRT_TOP` (`0xFFFF_FFFF_8200_0000`) in `PML4[511]`,
//!   while temporarily preserving OVMF's lower-half identity map in
//!   `PML4[0..256]` for `BootInfo` and loader metadata until `mm::init_memory`
//!   activates the pure higher-half kernel `CR3`;
//! * `rdi` = physical address of a filled, pre-validated `BootInfo`;
//! * `rsp` = `BootInfo::kernel.stack_top` (`KERNEL_BOOT_STACK_VIRT_TOP`,
//!   16-byte aligned, owned, zeroed);
//! * interrupts disabled, direction flag clear (the entry stub also clears it
//!   defensively), all other GPRs zero, no return address expected.
//!
//! The kernel never returns: a normal image installs kernel-owned CPU tables,
//! PIC/PIT timer interrupts, and idles with interrupts enabled; qualification
//! and negative-probe images terminate through the test-only exit port.
//!
//! # Entry order
//!
//! 1. `_start` (assembly, `entry.rs`) clears DF, aligns the stack per SysV and
//!    calls [`kernel_main`] with the handoff pointer.
//! 2. COM1 is re-initialised and `ARENAOS-KERNEL-ENTRY` is emitted *before*
//!    touching handoff memory, so evidence exists even for a garbage handoff.
//! 3. `arena_abi::validate` checks the handoff (rules are host-tested and
//!    implemented by the same crate the loader used).
//! 4. `variant::cross_check` refuses behaviour/build mismatches.
//! 5. The behaviour selects the resident product path or a test-only probe/suite
//!    (in `qualify`, the pristine loaded-image SHA-256 check runs *before*
//!    mutable CPU tables modify `.bss`).
//!
//! P01 scope: GDT/TSS/IST1, 256-entry IDT, exception handling/containment,
//! remapped 8259A PIC + 8254 PIT periodic timer, interrupt-driven normal idle.
//! No frame allocator, page tables, scheduler, user mode, or SMP yet.
//!
//! # Host testing
//!
//! This binary only links for `x86_64-unknown-none` (it defines `_start` and
//! has no `main`). The pure modules it uses are compiled from the `lib`
//! target of the same crate, which *is* host-testable:
//! `cargo test -p arena-kernel --lib`.

#![no_std]
#![no_main]
#![deny(missing_docs)]

extern crate alloc;

mod arch;
mod context;
mod cpu_tables;
mod fpu;
mod mm;
mod objects;
mod sched;
mod serial;
mod sync;
mod syscall;
mod timer;
mod traps;
mod usermem;

// The guest qualification suite and test-only exception triggers/probes are
// compiled out of the production image.
#[cfg(feature = "test-exit")]
mod guest;
#[cfg(feature = "test-exit")]
mod test_probes;

mod entry;
mod runtime;

// Pure modules live in the library target so host tests can reach them
// without linking a freestanding binary.
pub use arena_kernel::{
    cap_model, clock, cpu, fpu_model, heap, idt, paging, phys, pic_pit, sched_core, sha256, stack,
    sync_model, variant,
};

use arena_abi::handoff::BootInfo;
use arena_abi::marker;
use arena_abi::validate::{validate, TestBehavior};

/// Kernel entry, called from `_start` with the handoff pointer.
///
/// # Safety
///
/// `handoff` must be the physical address of a `BootInfo` in identity-mapped
/// memory (the loader guarantees it) and boot services must already have
/// exited. Called exactly once per boot; never returns.
#[no_mangle]
pub unsafe extern "C" fn kernel_main(handoff: u64) -> ! {
    serial::init();
    serial::print(marker::KERNEL_ENTRY);
    serial::kv_hex(" handoff", handoff);
    serial::kv_hex(" rsp", arch::read_rsp());
    serial::kv(" if", arch::interrupts_enabled() as u64);
    serial::kv_hex(" cr0", arch::read_cr0());
    serial::kv_hex(" cr3", arch::read_cr3());
    serial::kv_hex(" cr4", arch::read_cr4());
    serial::kv(" abi", arena_abi::handoff::ABI_VERSION as u64);
    serial::print(" build=");
    serial::print(variant::KIND);
    serial::kv(" test_exit", variant::HAS_TEST_EXIT as u64);
    serial::print(" source=");
    serial::print(variant::SOURCE);
    serial::print("\n");

    // Guard the dereference: a corrupt pointer must produce a diagnostic, not
    // a silent triple fault with no evidence. The loader places the handoff on
    // a page boundary in conventional RAM, so obvious nonsense is rejected
    // before any read.
    if handoff == 0 || !handoff.is_multiple_of(8) || handoff > 0x0000_ffff_ffff_ffff {
        serial::print(marker::KERNEL_REJECT);
        serial::print(" reason=bad-handoff-pointer addr=");
        serial::print_hex(handoff);
        serial::print("\n");
        runtime::fault_fail("bad-handoff-pointer");
    }

    // SAFETY: loader contract above; `validate` bounds-checks every
    // dereference it performs before performing it.
    let info = unsafe { &*(handoff as *const BootInfo) };
    let validated = match validate(info) {
        Ok(v) => v,
        Err(e) => {
            serial::print(marker::KERNEL_REJECT);
            serial::print(" reason=");
            serial::print(e.as_str());
            serial::kv(" version_seen", info.abi_version as u64);
            serial::kv(" size_seen", info.size as u64);
            serial::kv_hex(" magic_seen", info.magic as u64);
            serial::print("\n");
            runtime::fault_fail(e.as_str());
        }
    };

    serial::print(marker::KERNEL_HANDOFF);
    serial::kv(" version", info.abi_version as u64);
    serial::kv(" size", info.size as u64);
    serial::kv(" behavior", validated.behavior as u64);
    serial::print(" behavior_name=");
    serial::print(validated.behavior.as_str());
    serial::kv(" variant", validated.boot_variant as u64);
    serial::kv(" mm", validated.memory_map_entries);
    serial::kv(" usable_pages", validated.usable_pages);
    serial::kv(" fb", validated.framebuffer as u64);
    serial::kv(" acpi", validated.acpi_rsdp_present as u64);
    serial::kv_hex(" image_base", info.kernel.load_address);
    serial::kv_hex(" image_size", info.kernel.image_size);
    serial::kv_hex(" entry", info.kernel.entry);
    serial::kv_hex(" stack_top", info.kernel.stack_top);
    serial::print(" image_sha256=");
    serial::print_digest(&validated.image_sha256);
    serial::print("\n");

    // Refuse behaviour/build mismatches: a normal product image must never
    // accept a qualified behaviour and a qualification image must never
    // silently run as "normal". Both are evidence-forging conditions.
    if let Err(reason) = variant::cross_check(validated.behavior) {
        serial::print(marker::KERNEL_REJECT);
        serial::print(" reason=");
        serial::print(reason);
        serial::print("\n");
        runtime::fault_fail(reason);
    }

    // Only the product behaviour is compiled into the product kernel. The
    // test-only behaviours are behind the feature so that no test marker
    // string, no test exception probes, and no `test_exit` symbol exist in
    // `arenaos.img` at all (`xtask::purity` verifies this on the built ELF).
    match validated.behavior {
        TestBehavior::Normal => runtime::normal_boot(info),
        #[cfg(feature = "test-exit")]
        TestBehavior::Qualify => runtime::qualification_boot(info),
        #[cfg(feature = "test-exit")]
        TestBehavior::Hang => runtime::hang_boot(info),
        // A taken panic, not a fabricated log line: the probe exists so panic
        // detection is proven on the real panic handler and the real exit
        // status.
        #[cfg(feature = "test-exit")]
        TestBehavior::PanicProbe => panic!("arenaos panic probe (test-only image)"),
        #[cfg(feature = "test-exit")]
        TestBehavior::FatalExceptionProbe => runtime::fatal_exception_boot(info),
        #[cfg(feature = "test-exit")]
        TestBehavior::DoubleFaultProbe => runtime::double_fault_boot(info),
        #[cfg(feature = "test-exit")]
        TestBehavior::GuardPageProbe => runtime::guard_page_boot(info),
        // Unreachable: `variant::cross_check` already refused every
        // behaviour this build was not made for. Refused again so the
        // property survives any future relaxation of that check.
        #[cfg(not(feature = "test-exit"))]
        _ => runtime::fault_fail("test-only-behavior-in-production-kernel"),
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // One record, one exit. `panic_boot` is the single implementation of
    // "a panic happened": it prints `ARENAOS-KERNEL-PANIC source=kernel` with
    // the source location and terminates through the test-only exit in
    // qualification builds or a halt in the product image.
    let message = info.message().as_str().unwrap_or("non-static message");
    runtime::panic_boot(message, info.location());
}
