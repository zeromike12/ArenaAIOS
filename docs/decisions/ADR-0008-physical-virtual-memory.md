# ADR-0008 — Physical Frame Allocator, Kernel-Owned 4-Level Page Tables, W^X Alias Policy, and Bounded Kernel Heap (P02)

- **Status:** proposed (P02)
- **Context:** P00/P01 left `arena-kernel` executing on inherited UEFI identity-mapped page tables with no physical frame allocator, no kernel virtual memory manager, no stack guard page, and no dynamic heap. P02 establishes kernel-owned physical and virtual memory while preserving all P00/P01 contracts (static-PIE `ET_DYN` kernel image, `BootInfo` ABI v1, pristine-image SHA-256 verification before mutable `.bss` writes, kernel-owned GDT/TSS/IST1/IDT, and PIC/PIT timer interrupts) and keeping zero third-party runtime dependencies (ADR-0004).
- **Constraints:**
  - Single CPU (`-smp 1`), x86-64 4-level paging (`LA48`), QEMU TCG + OVMF (`-machine pc,accel=tcg`), no SMP locking, no user-mode address spaces (P04), no thread scheduler (P03), no demand paging/swapping/CoW.
  - Strict supervisor-only W^X **across all virtual aliases**: a physical direct map must never create writable aliases of executable (`.text`) or read-only (`.rodata`, `BootInfo`, loader arena, ACPI, or dynamically RO/RX-mapped) kernel pages.
  - Must avoid large static `.bss` metadata arrays or arbitrary undocumented RAM ceilings; must work across multiple bounded VM RAM sizes (e.g. 256 MiB and 512 MiB).
  - Must never allocate any active inherited firmware page-table frame, even if a firmware descriptor mislabels it as `EfiConventionalMemory`, and must not reclaim `EfiBootServices*`, `EfiLoader*`, or inherited page-table memory merely because `ExitBootServices` completed.
  - Pure algorithms must remain `#![forbid(unsafe_code)]` in the `arena_kernel` library target so host unit tests exercise the exact production logic.

## Alternatives considered

1. **Static fixed-size frame bitmap in `.bss` + full-RAM RW direct map:**
   - Rejected. A static bitmap either wastes kernel image window bytes or imposes an arbitrary RAM cap; a blanket RW direct map over `[0, max_phys)` creates writable aliases of `.text` and `.rodata`, violating W^X across aliases, and maps physical holes/MMIO unnecessarily.
2. **Recursive PML4 page-table mapping without a direct map:**
   - Rejected for P02. Recursive mapping cannot easily access arbitrary physical frames for zeroing before assignment/reassignment without temporary scratch mappings and TLB shootdowns on every frame allocation, and complicates future multi-address-space page-table construction (P04).
3. **Dynamically-placed region-indexed dual-bitmap physical allocator + 4 KiB filtered higher-half direct map (HHDM) with alias-aware W^X enforcement + bounded higher-half kernel heap** — **chosen**.

## Decision

### 1. Physical Memory Ownership and Frame Allocator (`arena-kernel/src/phys.rs`, `mm.rs`)

- **UEFI memory map validation:**
  - Validate every descriptor's 4 KiB alignment, nonzero page count, `checked_mul`/`checked_add` overflow bounds, physical address ceiling (`end <= (1 << MAXPHYSADDR)` from CPUID `0x8000_0008`), and reject overlapping descriptors (fail closed).
  - Only `EfiConventionalMemory` (`type_id == 7`) descriptors are candidates for managed RAM. All other UEFI types (`EfiReservedMemoryType`, `EfiLoaderCode`, `EfiLoaderData`, `EfiBootServicesCode`, `EfiBootServicesData`, `EfiRuntimeServicesCode`, `EfiRuntimeServicesData`, `EfiACPIReclaimMemory`, `EfiACPIMemoryNVS`, `EfiMemoryMappedIO`, `EfiMemoryMappedIOPortSpace`, etc.) remain **permanently reserved** in P02 — no automatic reclamation post-`ExitBootServices`.
- **Explicit reservations (subtracted/locked regardless of descriptor type):**
  - Page zero (`0x0000..0x1000`).
  - Kernel image window (`[kernel.load_address, kernel.load_address + kernel.image_size)`) and all `SegmentRecord` ranges.
  - Initial kernel stack (`[kernel.stack_top - kernel.stack_size, kernel.stack_top)`), including its unmapped bottom guard page.
  - `BootInfo` handoff page (`[handoff_phys, handoff_phys + 4096)`).
  - Loader arena (`[memory_map.entries, entries + count * descriptor_size)`, `[kernel.segments, segments + 8 * 32)`, and full 1 MiB arena span when owned as `EfiLoaderData`).
  - GDT, TSS, IDT, and IST1 stack page ranges (defense-in-depth inside `.bss`).
  - ACPI RSDP page(s) (if `acpi_rsdp_present == 1`).
  - GOP framebuffer MMIO range (if `framebuffer_present == 1`).
  - **Every active inherited firmware page-table frame:** before switching `CR3`, walk the active 4-level page-table hierarchy rooted at inherited `CR3` (PML4 -> PDPT -> PD -> PT, respecting `PS` huge-page bits) and mark every active page-table frame as permanently reserved, even if firmware listed it as `EfiConventionalMemory`.
  - Allocator metadata frames themselves and all newly allocated kernel page-table frames.
- **Metadata placement, capacity, and complexity:**
  - Coalesced, sorted, disjoint `EfiConventionalMemory` spans are recorded as `UsableRegion { base_frame, frame_count, bit_offset }` (`MAX_USABLE_REGIONS = 256` disjoint spans; physical address holes consume zero metadata storage).
  - Metadata uses **2 bitmap bits + 1 dynamic mapping-state byte per managed 4 KiB frame** (`reserved_bits`, `allocated_bits`, and packed `FrameMapState` bytes), totaling **320 KiB per 1 GiB of usable RAM** (~68 KiB on a 256 MiB VM; ~148 KiB on a 512 MiB VM; zero large static `.bss` arrays).
  - Bootstrap places the metadata pages inside a verified clean conventional region that does not overlap any explicit reservation or any active inherited page-table frame, zeroes them, marks the metadata frames themselves as permanently reserved, and switches its backing slice pointer from identity-mapped physical address to `HHDM_BASE + meta_phys` upon `CR3` activation.
  - **Complexity:** `alloc_frame()` uses a rolling region/word cursor with `!(reserved | allocated)` and `trailing_zeros()` — **O(1) amortized**, **O(N / 64)** worst-case deterministic scan. `free_frame()` uses binary search over sorted regions — **O(log R)** lookup + **O(1)** bit and `FrameMapState` check/clear.
  - **Safety and error detection:**
    - Every allocated frame is **zero-filled** (4096 zero bytes) before assignment or reassignment (`AGENTS.md` #8).
    - `alloc_frame()` returns `Err(FrameError::OutOfMemory)` on exhaustion.
    - `free_frame()` detects and rejects: `FrameError::Unaligned`, `FrameError::OutOfPhysicalBounds`, `FrameError::ReservedFrame` (page 0, kernel/loader/firmware/inherited-PT/metadata/hole), `FrameError::DoubleFree` (managed frame already free), and `FrameError::FrameStillMapped` (managed frame still referenced by at least one live dynamic non-HHDM mapping).

### 2. Kernel-Owned 4-Level Virtual Memory and W^X Alias Policy (`arena-kernel/src/paging.rs`, `mm.rs`)

- **CPU capability validation (fail closed):**
  - Verify `CR0.PG == 1`, `CR4.PAE == 1`, `EFER.LMA == 1`, and `CR4.LA57 == 0` (fail closed if 5-level paging is active).
  - Verify CPUID `0x8000_0000 >= 0x8000_0008`, CPUID `0x8000_0001` EDX bit 20 (`NX` supported), and CPUID `0x8000_0008` `36 <= MAXPHYSADDR <= 52` and `MAXLINADDR >= 48`.
  - Enable and read-back-verify `EFER.NXE` (MSR `0xC000_0080` bit 11) and `CR0.WP` (bit 16) before activating kernel page tables.
- **Address-space layout (4 KiB page granularity throughout P02, supervisor-only `U/S = 0` everywhere):**

| Virtual Address Range | Region | Permissions | Notes |
|---|---|---|---|
| `0x0000_0000_0000_0000 .. 0x1000` | Page 0 (null guard) | **Unmapped** | Traps null dereferences |
| Identity: `.text` (`PF_R\|PF_X`) | Kernel executable code & trap stubs | `P` (RO + Exec) | Derived from `SegmentRecord`; `PF_W\|PF_X` rejected |
| Identity: `.rodata` (`PF_R`) | Kernel read-only data & reloc tables | `P \| NX` (RO + NX) | Supervisor write traps `#PF` (`CR0.WP=1`) |
| Identity: `.data`/`.bss` (`PF_R\|PF_W`) | Mutable data, BSS, GDT, TSS, IDT, IST1 | `P \| W \| NX` (RW + NX) | Instruction fetch traps `#PF` (`EFER.NXE=1`) |
| Identity: `[stack_bottom, +4 KiB)` | **Kernel stack guard page** | **Unmapped** | Owned bottom page of 96 KiB stack; never overlaps adjacent allocation |
| Identity: `[stack_bottom + 4 KiB, stack_top)` | Active initial kernel stack (92 KiB) | `P \| W \| NX` (RW + NX) | Verified `rsp >= stack_bottom + 2 * 4 KiB` pre-switch |
| Identity: `BootInfo` (4 KiB) | Boot handoff struct | `P \| NX` (RO + NX) | Immutable post-handoff |
| Identity: Loader arena slices | Memory map + `SegmentRecord[8]` | `P \| NX` (RO + NX) | Exact page-aligned spans |
| Identity: ACPI RSDP page(s) (if present) | ACPI RSDP | `P \| NX` (RO + NX) | Conservative 64 B span aligned to pages |
| Identity: GOP framebuffer (if present) | Linear framebuffer MMIO | `P \| W \| NX \| PCD \| PWT` | Conservative UC device attributes (no PAT mutation in P02) |
| `0xFFFF_8000_0000_0000 .. +16 TiB` | Filtered HHDM (PML4 `256..288`) | `P \| W \| NX` (or `P \| NX` when aliased RO/RX) | Maps **only** managed conventional RAM, metadata, and kernel page tables; **excludes** kernel image, stack/guard, `BootInfo`, arena, ACPI, framebuffer, MMIO, holes, and inherited PT frames |
| `0xFFFF_9000_0000_0000 .. +4 KiB` | Kernel heap lower guard page | **Unmapped** | Traps heap underflow |
| `0xFFFF_9000_0000_1000 .. +heap_size` | Bounded kernel heap (PML4 `288`) | `P \| W \| NX` (RW + NX) | Backed by owned frames; default 2 MiB (capped to available RAM) |
| `HEAP_END .. +4 KiB` | Kernel heap upper guard page | **Unmapped** | Traps heap overflow |
| `0xFFFF_A000_0000_0000 .. +512 GiB` | Dynamic kernel `vmap` region (PML4 `320`) | Explicit per-page (W^X enforced) | Validated dynamic map/unmap/protect API |

- **Strict W^X across all aliases (HHDM and non-HHDM):**
  - Kernel image pages (`.text`, `.rodata`) live in `EfiLoaderData`, so they are **never mapped in the HHDM at all** — zero writable aliases exist anywhere in the page-table hierarchy.
  - Every managed 4 KiB physical frame tracks its live dynamic non-HHDM mapping ownership in a 1-byte `FrameMapState` inside `FrameTracker`'s dynamically placed metadata buffer:
    - `Unmapped (0)`: zero non-HHDM dynamic mappings; HHDM alias is `RW + NX`; frame is eligible for `free_frame`.
    - `ExclusiveRw (0xFF)`: at most **one** non-HHDM writable (`RW + NX`) mapping exists; any second non-HHDM mapping (`RW`, `RO`, or `RX`) is rejected with `MapError::AliasWxConflict`, and `free_frame` is rejected with `FrameError::FrameStillMapped`.
    - `Protected(1..=254)`: `n` simultaneous non-HHDM protected (`RO` or `RX`) mappings exist (capped at `MAX_PROTECTED_ALIASES = 254`, beyond which `MapError::AliasLimitReached` is returned). While `Protected(n)` holds, the frame's HHDM PTE is demoted to `RO + NX` (`P | NX`), any attempt to add a writable alias or promote one mapping to `RW` while `n > 1` fails with `MapError::AliasWxConflict`, and `free_frame` fails with `FrameError::FrameStillMapped`.
  - **Refcounted HHDM restoration:** `PageTableRoot::unmap_page(mem, vaddr)` decrements `Protected(n)` and restores the HHDM PTE back to `RW + NX` (reporting `TlbInvalidations::hhdm_alias`) **only** when the final protected mapping is removed (`Protected(1) -> Unmapped`). While `n > 1`, unmapping one alias leaves HHDM `RO + NX` and `hhdm_alias = None`.
  - **Direct HHDM bypass rejection:** `map_page` inside `HHDM_BASE..HHDM_LIMIT` requires `vaddr == HHDM_BASE + paddr`, a managed frame (`frame_map_state(paddr).is_some()`), non-executable normal RAM, and no `Protected(_)` conflict when requesting writability; `protect_page` and `unmap_page` targeting `HHDM_BASE..HHDM_LIMIT` are unconditionally rejected with `MapError::HhdmPolicyViolation`.
  - **Atomic failure semantics:** `map_page` completes all validation checks (duplicate leaf, HHDM policy, `FrameMapState` conflict) and intermediate page-table allocations (`ensure_child_table`) **before** mutating any existing HHDM leaf PTE or `FrameMapState`, so `AlreadyMapped`, `AliasWxConflict`, `HhdmPolicyViolation`, and `OutOfMemory` failures never leave existing mappings silently modified without TLB invalidation.
  - Any request with `writable && executable` (`W^X` violation), noncanonical virtual address, unaligned address, overflow, physical address beyond `MAXPHYSADDR`, or duplicate mapping of an already-present virtual page is rejected with a typed `MapError`.
- **TLB invalidation rules:**
  - Activation of the new root `CR3` (`mov cr3, reg`) performs a full non-global TLB flush (P02 does not set the PTE `Global` bit, ensuring `CR3` reload flushes all entries cleanly).
  - Every post-activation `map_page`, `unmap_page`, `protect_page`, and HHDM alias permission change executes `invlpg [vaddr]` for every modified virtual page on the local CPU (`-smp 1`).

### 3. Safe `CR3` Transition

1. Mask interrupts (`cli`, assert `IF == 0`).
2. Inspect CPU paging capabilities, enable/verify `EFER.NXE` and `CR0.WP`, record inherited `old_cr3`.
3. Build physical frame allocator (with explicit walk of `old_cr3` reserving all inherited PT frames).
4. Construct the complete 4-level kernel page-table tree using identity-mapped access while `old_cr3` is still active; allocate all new PT frames from the physical frame allocator (zeroed on allocation).
5. Validate the constructed page-table tree before activation: verify translations and exact flags for currently executing RIP, active RSP (and unmapped stack guard page), GDT, TSS, IDT, IST1 stack, trap stubs, `BootInfo`, loader arena, allocator metadata (via HHDM), new PML4 (via HHDM), and ACPI/framebuffer (when present); verify `new_cr3 != old_cr3` and `new_cr3` is owned by the kernel.
6. Rebase the physical allocator's metadata slice pointer and the active page-table accessor to `HHDM_BASE + phys`, then execute `mov cr3, new_cr3`.
7. Confirm live `read_cr3() == new_cr3`, verify execution continues, initialize the bounded kernel heap, and (in production boot / timer tests) re-enable interrupts (`sti`) to prove PIC/PIT IRQ 0 delivery continues normally.
8. Inherited firmware page tables are **never freed or reused** in P02.

### 4. Bounded Kernel Heap (`arena-kernel/src/heap.rs`, `mm.rs`)

- **Initialization ordering:**
  1. Validate `BootInfo` (zero allocations).
  2. Install GDT/TSS/IST1/IDT/PIC/PIT (static `.bss`, zero allocations).
  3. Initialize physical frame allocator (dynamically placed metadata in conventional RAM, zero heap dependence).
  4. Construct and activate kernel-owned page tables (uses only physical frame allocator, zero heap dependence).
  5. Allocate backing physical frames from the physical allocator, map them at `KERNEL_HEAP_BASE` (`RW + NX`, flanked by unmapped lower and upper guard pages), and initialize the bounded kernel heap.
- **Algorithm:** Deterministic intrusive boundary-tag allocator with 32-byte magic-checked headers, arbitrary power-of-two alignment support, immediate forward+backward coalescing on deallocation, payload zeroing on alloc/free, explicit exhaustion (`HeapError::OutOfMemory` / null pointer, never panicking inside the core allocator), and detection of invalid/corrupt/double/layout-mismatched frees.
- **Rust ownership and aliasing contract:**
  - `BoundedHeap` operates exclusively through a range-scoped `HeapMemory` trait (`len`, `read_bytes`, `write_bytes`, `zero_range`) rather than a whole-heap `&mut [u8]` slice.
  - In `arena-kernel/src/mm.rs`, `RawHeapMemory` wraps the raw base pointer `mm.heap_ptr: *mut u8` and uses bounds-checked `core::ptr::copy_nonoverlapping` / `core::ptr::write_bytes` only on the exact requested subranges (32-byte block headers strictly disjoint from live caller payloads, or unowned/just-freed payload ranges).
  - `ArenaGlobalAllocator::alloc` and `heap_try_alloc` derive returned pointers directly from `mm.heap_ptr.add(off)` so pointer provenance stays valid across interleaved allocations, deallocations, coalescing, and `heap_verify_integrity()`, without ever materializing an aliasing whole-heap Rust slice.
  - Host tests verify payload disjointness both with a pure `TrackingHeapMemory` (panicking if any byte of a live payload is read/written/zeroed by the allocator) and with a Miri-ready raw-pointer integration test (`arena-kernel/tests/heap_aliasing.rs`) holding simultaneous `&mut [u8]` references to live allocations across interleaved alloc/dealloc/coalescing/verify cycles.
- **Rust `alloc` integration:** `extern crate alloc` with a `#[global_allocator]` wrapping the bounded heap behind a single-CPU non-reentrant critical-section guard (`AtomicBool` reentrancy check + interrupt-masking guard).
- **Interrupt-context restrictions & future synchronization:**
  - P02 is strictly single-CPU (`-smp 1`). Heap allocation/deallocation MUST NOT be invoked from interrupt or exception handlers (the guard fails closed on reentrant entry rather than corrupting free lists; interrupt/trap paths use zero heap allocations).
  - P03 (preemptive threads) and P22 (SMP) will replace the single-CPU reentrancy guard with an IRQ-safe spinlock (`SpinLock` with saved `RFLAGS.IF`) and per-CPU caches only after measurement.

## Consequences

- **Positive:** Strict W^X holds across all aliases (HHDM and non-HHDM) with refcounted HHDM restoration, direct HHDM bypass rejection, atomic mapping failures, and live-mapping frame-release protection; heap metadata accesses never alias live Rust allocations; zero static `.bss` metadata bloat; works cleanly on 256 MiB, 512 MiB, and larger RAM configurations; 100% of pure allocator/paging/heap logic is host-tested under `#![forbid(unsafe_code)]`; genuine hardware `#PF` faults prove CR0.WP, EFER.NXE, unmapped access, and stack guard-page containment.
- **Trade-offs / limitations:** 4 KiB HHDM pages use ~0.2% of managed RAM for page tables (~508 KiB on 256 MiB VM) and per-frame metadata uses 320 KiB per 1 GiB of usable RAM (~68 KiB on 256 MiB VM); `EfiBootServices*` and inherited page tables are intentionally not reclaimed in P02; single-CPU only; no demand paging or huge-page splitting.

## Affected interfaces and tests

- `arena-kernel/src/{phys,paging,heap}.rs` (pure `#![forbid(unsafe_code)]` library modules + comprehensive host unit tests).
- `arena-kernel/tests/heap_aliasing.rs` (Miri-ready host raw-pointer aliasing regression test).
- `arena-kernel/src/mm.rs` (hardware glue, `KernelTableMem`, `ReadOnlyTableMem`, `RawHeapMemory`, CR3 switch, `#[global_allocator]`).
- `arena-abi/src/{marker,validate}.rs`, `arena-boot/src/loader.rs`, `arena-kernel/src/{main,runtime,guest,test_probes,traps,variant}.rs`, `xtask/src/{build,classify,pipeline,purity,vm,verify}.rs`: P02 guest assertions, guard-page negative boot (`x2`), multi-RAM qualification (`q512`), and product purity checks.

## Reconsideration trigger

- **P03/P04:** Per-process user address spaces (`U/S = 1` lower half) will require moving the kernel image to the higher half (updating `arena-boot` ABI v2 / linker script) so the entire lower half is clean for Ring 3 user processes, and adding IRQ-safe spinlocks for preemptive scheduling.
- **P09 (Display):** Framebuffer write-combining (PAT `WC`) may replace conservative `UC` (`PCD | PWT`) once display rendering performance is measured.
- **P22 (SMP):** Multi-core TLB shootdowns via LAPIC IPIs and SMP-safe allocator locking.
