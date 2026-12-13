# P00 foundation — implementation contract

Status: engineering candidate; independent review and M acceptance are pending. This document records the actual implementation, not a production-readiness claim. Rust stable is pinned by `rust-toolchain.toml`; the license remains undecided and no license grant is made.

## Layout

- `boot/`: original, dependency-free Rust UEFI application (`x86_64-unknown-uefi`).
- `kernel/`: separate freestanding Rust ELF (`x86_64-unknown-none`), linker script fixes its first load address at 2 MiB.
- `crates/boot-abi/`: versioned `repr(C)` handoff and structural validation; no foreign source or OS code is used.
- `xtask/`: canonical host-side task runner. Image, guest, evidence and verifier utilities live in `tools/`.
- `infra/`: P00-E environment fixtures and qualification runner only. They remain separate and cannot satisfy any product guest assertion.
- `out/`: ignored build products and qualification evidence; never commit generated images/logs.

## Executable and handoff ABI (version 1)

The removable-media FAT image contains `\EFI\BOOT\BOOTX64.EFI` and `/kernel.elf`. The firmware starts the PE32+ UEFI application. It obtains the loaded-image device handle, opens the filesystem, reads and validates ELF64 little-endian x86-64 `ET_EXEC`, checks each `PT_LOAD` range/size/flags and entry, reserves the exact linked physical pages, copies file bytes and zeroes BSS. The linked image starts at physical/virtual `0x200000`; the current design assumes identity-mapped physical addresses and UEFI's pre-existing x86-64 mappings remain usable until the kernel later owns page tables. Load segments with W+X are rejected.

The handoff is 80 bytes, 8-byte aligned, `repr(C)` and passed as `RDI`:

| Offset | Field | Type / contract |
|---:|---|---|
| 0 | `magic` | `u64`, `ARENAOS0` (`0x4152454e414f5330`) |
| 8 | `version` | `u32`, exactly 1 |
| 12 | `size` | `u32`, exactly 80 |
| 16 | `flags` | `u64`; bit 0 means validated GOP data, all other bits rejected |
| 24 | `memory_map` | `u64` physical/identity address, 8-byte aligned |
| 32 | `memory_map_size` | `u64`, byte length, nonzero and divisible by descriptor stride |
| 40 | `memory_descriptor_size` | `u32`, at least the UEFI v1 prefix (40 bytes) |
| 44 | `memory_descriptor_version` | `u32`, exactly 1 |
| 48, 56 | framebuffer base, byte size | `u64`, physical/identity address and bounded size |
| 64, 68, 72, 76 | width, height, stride, pixel format | `u32`; stride >= width, supported GOP format, checked byte extent |

Without GOP, framebuffer fields are zero and flag bit 0 is clear. The memory-map storage is a 256 KiB UEFI LoaderData allocation; descriptors are interpreted by stride, not Rust struct size. The kernel validates pointer/size arithmetic, descriptor version/stride, then each descriptor's page count and address extent before printing `MEMORY_MAP_VALID`. The memory map is a snapshot collected immediately before `ExitBootServices`; it is not a live service. The allocation backing it, the handoff page, kernel pages, stack, and firmware's other allocations remain reserved as described by the returned map. P02 must design ownership/reclamation before reusing them.

The loader retries `ExitBootServices` on `EFI_INVALID_PARAMETER` only, immediately reacquiring the map and making no intervening firmware allocation/service call. It bounds retries to eight and fails closed otherwise. The `test-stale-map` loader build deliberately allocates after capturing the first key, then requires the stale-key rejection/retry marker; production loader builds do not contain this injection. After successful exit, no UEFI boot service is called. The loader disables maskable interrupts (`CLI`) and transfers to the ELF entry. It switches to a 256 KiB loader-owned stack, aligned to 16 bytes, reserves the SysV return-address slot so `RSP % 16 == 8` on entry, passes the handoff in `RDI`, and jumps (the entry must not return). Interrupts remain disabled. There are no IDT/TSS handlers yet.

The first diagnostics use COM1 (`0x3f8`) direct port I/O at 115200 8N1. This is an explicit x86-64/QEMU reference assumption, not a general serial-device abstraction. Kernel success/failure/panic test builds use QEMU `isa-debug-exit` at `0xf4`; normal builds do not terminate QEMU and reach a `HLT` idle loop after `ARENA-KERNEL normal_boot=ready`.

## Unsafe-code review boundaries

Review all raw UEFI ABI declarations and table field order in `boot/src/main.rs`, especially `BootServices`, file/GOP structures and function signatures against the UEFI specification. The code assumes 64-bit UEFI pointers, COM1 ownership, x86-64 identity mapping, and valid firmware protocol pointers for the duration of each call. ELF copying is permitted only after all lengths, ranges, address alignment, W^X and entry conditions are checked; validate the arithmetic and exact-address allocation independently. No allocator, page-table switch or firmware call occurs after EBS. Kernel raw-pointer dereference is gated by null/alignment/ABI validation and the UEFI memory-map range is walked at the declared stride. The SysV entry stack and register contract, disabled interrupts, and absence of a return address are deliberate and require independent assembly/ABI review. There is no SIMD/FPU use or interrupt entry path.

## Engineering commands

All commands run from the repository root; `--locked` is mandatory for product builds:

```sh
./tools/doctor.sh
cargo run --locked --release -p xtask -- doctor  # same doctor via canonical runner
cargo run --locked --release -p xtask -- build   # normal loader + ELF + image
cargo run --locked --release -p xtask -- run     # normal image under OVMF/TCG; stops after READY
cargo run --locked --release -p xtask -- quick   # host ABI tests + one real product guest
cargo run --locked --release -p xtask -- guest   # complete P00 real-guest matrix
cargo run --locked --release -p xtask -- accept  # host checks + complete P00 acceptance
```

`accept` also records cold/default and warm/no-op compilation, kernel variant builds, image construction, per-guest boot duration and acceptance wall time in `out/qualification/product/`. It builds all images before running the corresponding guest assertions. The full matrix is success (including forced stale-key EBS retry), intentional failure, deliberate kernel panic, bounded hang/timeout, malformed handoff rejection, and normal product image reaching READY. The pass/fail/panic/hang/malformed cases use explicit test-feature images; none is presented as the normal image. Test modes are compiled explicitly, not selected by untrusted runtime data.

Host-only ABI and evidence-verdict regressions are labeled in logs; they never count as guest evidence. Product receipts require exact image/component/serial/firmware SHA-256 values, commit identity, TCG machine configuration, raw serial/debug/QEMU logs, unique expected case set, expected result/exit pairing, kernel-entry and handoff/map markers, no contradictory verdict markers and case-specific image identity. `verify-product.sh` checks its internal manifest. The enclosing P00-E summary and `verify-artifact.sh` also require and verify the product archive, so green fixture-only results cannot pass the workflow. CI runs both `.github/workflows/quick.yml` and `.github/workflows/qualification.yml`; full acceptance retains all P00-E fixtures and adds ArenaOS product boots.

## Limitations and risks for review

- x86-64 UEFI/QEMU Q35-style `pc`, TCG, one CPU and 256 MiB only. No KVM or physical machine claim.
- The map buffer is currently a fixed 256 KiB allocation; unusually fragmented firmware maps fail closed instead of dynamically growing.
- Kernel image is linked at 2 MiB and allocated at its exact physical address; non-identity firmware mappings, occupied low memory, other firmware, and alternate memory layouts are unverified.
- No paging ownership, allocator, interrupt/exception tables, timer, SMP, scheduler, user mode, drivers, storage or GUI. The kernel only validates the handoff, emits diagnostics and halts.
- GOP metadata is captured and validated, but the kernel does not render or map a display.
- Direct UEFI ABI definitions have no external binding crate and need source-level review against the current UEFI spec; no dependency is vendored.
- Test-only stale-key injection uses a UEFI allocation to force a stale map key. Qualification must demonstrate the expected firmware status and second EBS success; if the emulator's behavior differs, fail and investigate rather than weakening the assertion.
- License, physical reference machine and later memory ownership/reclamation policy remain decisions for M/C.

## P01 handoff

After C's source/evidence review and M acceptance, P01 should start from the accepted P00 SHA, not this candidate by assumption. Preserve the boot ABI and normal guest smoke. Add a versioned GDT/TSS/IDT contract, minimal exception entry/return assembly with stack-alignment and register-save audit, exception diagnostics, and controlled divide/page-fault fixtures. Keep IF disabled until valid IDT/TSS setup; do not add scheduling, allocators, user mode or drivers. Qualify deliberate exceptions and return/failure behavior in guest execution on the same TCG machine, retain the P00 matrix as regression, and ask C to review descriptor/entry assembly before implementation expands.
