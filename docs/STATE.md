# Project state — P02 Physical and Virtual Memory

Date: 2026-12-14
Status: READY_FOR_REVIEW (P02 Physical and Virtual Memory — C reviews independently, M accepts; P03 not started)
Accepted phase: P01 CPU Tables, Exceptions, and Interrupts (authoritative mainline `main` @ `63f9b9bc368f84d995a2cd36aba33905a4fb88bf`, CI run [49207906219](https://github.com/zeromike12/ArenaAIOS/actions/runs/49207906219))
Accepted source SHA: `63f9b9bc368f84d995a2cd36aba33905a4fb88bf`
Current candidate branch: `arena/p02-physical-virtual-memory`
Proposed next phase: P03 — Clock, execution, and scheduler (only after C review and M acceptance; see `docs/P03-HANDOFF.md`)

## Summary of P02 implementation

1. **Physical memory ownership and deterministic frame allocator (`arena-kernel/src/phys.rs`, `mm.rs`, ADR-0008):**
   - Pure `#![forbid(unsafe_code)]`, host-tested UEFI memory-map validator and region-indexed physical frame allocator (`reserved_bits` + `allocated_bits` + 1-byte per-frame `FrameMapState` = `320 KiB` per `1 GiB` of managed conventional RAM; zero large static `.bss` metadata; physical holes consume zero metadata storage).
   - Validates descriptor alignment, nonzero pages, arithmetic overflow, CPU `MAXPHYSADDR` width (`CPUID 0x8000_0008`), and pairwise non-overlap; uses only `EfiConventionalMemory` (`type_id == 7`) and never automatically reclaims `EfiBootServices*`, `EfiLoader*`, ACPI, MMIO, or firmware memory.
   - Explicitly subtracts/locks page 0, kernel image window and segments, initial kernel stack (including its guard page), `BootInfo`, loader arena, static GDT/TSS/IDT/IST1 stack, ACPI RSDP, GOP framebuffer, allocator metadata frames, newly allocated kernel page-table frames, and **every active inherited firmware page-table frame** walked from inherited `CR3` before switching.
   - Zeroes every physical frame before assignment or reassignment (`AGENTS.md` #8) and detects exhaustion (`OutOfMemory`), unaligned frees, out-of-bounds frees, double frees (`DoubleFree`), reserved-frame frees (`ReservedFrame`), and premature frees of frames still referenced by live dynamic mappings (`FrameStillMapped`).

2. **Kernel-owned x86-64 4-level page tables, W^X alias policy, and safe `CR3` switch (`arena-kernel/src/paging.rs`, `arch.rs`, `mm.rs`, ADR-0008):**
   - Pure `#![forbid(unsafe_code)]`, host-tested 4-level page-table encoder/walker (`PageTableRoot`, `PageTableMemory`) enforcing canonical 48-bit virtual addresses, 4 KiB alignment, `MAXPHYSADDR` bounds, non-zero page 0, supervisor-only (`U/S = 0`), strict W^X (`!(writable && executable)`), and duplicate-mapping rejection.
   - Inspects CPU paging capabilities (`CR0.PG`, `CR4.PAE`, `EFER.LMA`, fail closed on `CR4.LA57` or missing `NX`), enables and read-back-verifies `EFER.NXE` and `CR0.WP`.
   - Filtered higher-half direct map (`HHDM_BASE = 0xFFFF_8000_0000_0000`) maps only frame-allocator-managed RAM, metadata, and kernel page tables — excluding kernel `.text`, `.rodata`, `.data`/`.bss`, stack/guard, `BootInfo`, loader arena, ACPI, framebuffer, MMIO, physical holes, and inherited PT frames. Per-frame `FrameMapState` enforces at most one non-HHDM writable mapping (`ExclusiveRw`) or up to 254 simultaneous protected (`RO`/`RX`) mappings (`Protected(1..=254)`), demoting HHDM to `RO + NX` with `invlpg` and restoring `RW + NX` only when the final protected mapping is removed; direct HHDM bypasses fail with `HhdmPolicyViolation`, and failed `map_page` operations never mutate existing mappings.
   - Conservative strong-uncacheable (`PCD | PWT`) attributes for GOP framebuffer MMIO.
   - Validates all active code, trap stubs, stack, unmapped guard pages, GDT/TSS/IDT/IST1, `BootInfo`, loader metadata, HHDM metadata/PML4, ACPI, and framebuffer mappings before switching `CR3` with `IF = 0`; preserves inherited firmware page tables without freeing them.

3. **Guard pages and hardware fault containment (`arena-kernel/src/mm.rs`, `test_probes.rs`, `runtime.rs`, `guest.rs`):**
   - Unmapped 4 KiB guard page at `[stack_bottom, stack_bottom + 4096)` (owned bottom page of the 96 KiB kernel stack, guaranteed disjoint from adjacent allocations) plus unmapped lower (`0xFFFF_9000_0000_0000`) and upper (`KERNEL_HEAP_BASE + heap_size`) heap guard pages.
   - Proves real CPU-generated `#PF` (vector 14, `CR2`, hardware error-code bits, faulting `RIP`) for unmapped memory after `unmap + invlpg`, stack/heap guard pages, `CR0.WP` supervisor write-protection on `.rodata` + dynamic `RO` + demoted HHDM alias (`error = 0x3`), and `EFER.NXE` instruction fetch (`error = 0x11`) + live `RX` execution.
   - Adds dedicated `guardfault` (`x2`) negative containment boot proving fail-closed `#PF` containment (`vector=14, name=page-fault, error=0x2, cr2=<stack_guard>`, status `63`) with no recovery hook, while preserving `x0` (`#UD`) and `x1` (`#DF` IST1) on kernel-owned `CR3`.

4. **Bounded higher-half kernel heap (`arena-kernel/src/heap.rs`, `mm.rs`, `tests/heap_aliasing.rs`):**
   - Pure `#![forbid(unsafe_code)]`, host-tested boundary-tag allocator operating over a range-scoped `HeapMemory` trait (never constructing a whole-heap `&mut [u8]` slice aliasing live allocations) with 32-byte magic-checked headers, arbitrary power-of-two alignments, immediate forward + backward coalescing, payload zeroing on alloc/free, exhaustion (`OutOfMemory`), double-free/corruption/layout-mismatch detection, and full integrity walking.
   - Mapped over owned physical frames at `KERNEL_HEAP_BASE = 0xFFFF_9000_0000_1000` (default 2 MiB, capped to available RAM) after `CR3` activation, accessed via audited raw-pointer `RawHeapMemory` and wired to Rust `alloc` via `#[global_allocator]` with single-CPU non-reentrant critical-section guard (interrupt-context allocation forbidden in P02).

5. **Verification and preservation of P00/P01:**
   - All 13 P00 assertions (with `handoff-image-identity` before mutable `.bss` changes) + all 5 P01 live CPU/exception/timer assertions (run post-`CR3` switch) + 7 new P02 assertions = 25/25 guest assertions in `qualify`.
   - Full 13-case phase matrix including `q` (256 MiB), `q512` (512 MiB multi-RAM qualification), `n` (normal product boot verifying live kernel `cr3`, `heap_bytes`, `if=1`, and advancing timer heartbeats), `h`, `p`, `x0`, `x1`, `x2`, and `f0`..`f4`, plus expanded `xtask::purity` verification of `arenaos.img`.

## Open decisions

- License selection (pending M).
- Reference physical hardware and KVM/hardware qualification cadence for later phases (current evidence is TCG-only).
- Higher-half kernel image relocation ABI v2 timing (expected for P04 user-mode lower-half address spaces).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; PR opened from `arena/p02-physical-virtual-memory`, not self-merged).
