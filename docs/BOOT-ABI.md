# ArenaOS boot ABI (P00, ABI version 1)

This is the normative contract between `arena-boot` (UEFI loader) and
`arena-kernel` (freestanding kernel). The implementation lives in
`arena-abi/`; this document describes it for reviewers and for the next
engineer. **If the two disagree, the code and its tests win, and this document
is a bug.**

Status: P00 implementation. ABI version 1. Reviewed invariants are pinned by
host tests, by the loader's pre-flight validation and by guest assertions.

## 1. Memory layout and UEFI ownership

Physical = virtual for everything below (identity mapping inherited from UEFI in
P00; the kernel sets up its own page tables in P02). All addresses are `u64`,
little endian.

No region uses hardcoded physical addresses. The loader allocates every kernel
and handoff region legitimately via UEFI `AllocatePages(AllocateAnyPages,
EfiLoaderData, …)`, checks mutual non-overlap, zeroes non-segment allocations,
and never calls `FreePages` on firmware-owned `EfiBootServicesData` or
`EfiBootServicesCode` descriptors before `ExitBootServices`:

| Region | Size | Memory type | Purpose |
|---|---|---|---|
| Kernel image window | page-aligned `ET_DYN` span (`<= 16 MiB`) | `EfiLoaderData` (`2`) | all relocated `PT_LOAD` segments |
| Kernel stack | `KERNEL_STACK_SIZE` (96 KiB) | `EfiLoaderData` (`2`) | initial `rsp = stack_bottom + stack_size` |
| Handoff (`BootInfo`) | 4 KiB (first 256 B used) | `EfiLoaderData` (`2`) | `rdi` at entry |
| Loader arena | `LOADER_ARENA_SIZE` (1 MiB) | `EfiLoaderData` (`2`) | memory-map descriptors, segment records |

Constants: `arena_abi::elf::{KERNEL_STACK_SIZE, LOADER_ARENA_SIZE,
KERNEL_WINDOW_SIZE, PAGE_SIZE}`. Exact allocated physical bases are passed in
`BootInfo::kernel` (`load_address`, `stack_top`, `segments`) and
`BootInfo::memory_map.entries`.

If any allocation fails, `GetMemoryMap` reports missing ownership, or two
regions overlap, the loader prints `ARENAOS-BOOT-FAIL reason=…` and returns an
error status to firmware without calling `ExitBootServices`.

## 2. Kernel ELF requirements

The kernel is linked by `arena-kernel/kernel.ld` at virtual address `0x0` as a
static position-independent executable (`-pie --no-dynamic-linker`) with
explicit `PHDRS`, producing page-disjoint `PT_LOAD` segments and `PT_DYNAMIC`.
The loader enforces (`arena_abi::elf` and `arena-boot::kernel_image`):

| Rule | Rejection token |
|---|---|
| ELF64, little endian, `EM_X86_64` | `not-elf64` / `not-little-endian` / `wrong-machine` |
| `ET_DYN` (static PIE) | `not-pie-executable` |
| `e_phentsize == 56`, `0 < e_phnum <= 8` | `bad-program-header-size` / `bad-segment-count` |
| Program headers inside the file | `program-headers-out-of-file` |
| No `PT_INTERP`, no `PT_TLS`, at most one `PT_DYNAMIC` | `bad-segment-type` / `duplicate-dynamic` |
| 1..=8 `PT_LOAD` segments inside `[0, +16 MiB)` window | `no-loadable-segments` / `too-many-segments` / `segment-outside-window` |
| Each segment inside the file bytes | `segment-file-out-of-bounds` |
| `p_memsz >= p_filesz` | `segment-memsz-smaller-than-filesz` |
| `p_vaddr == p_paddr` | `segment-not-identity-mapped` |
| No overlap after 4 KiB alignment | `segment-overlap` |
| Entry offset inside an executable `PT_LOAD` segment | `entry-not-executable` |
| Only `R_X86_64_RELATIVE` relocations (`DT_NEEDED`/`DT_TEXTREL`/symbol relocs rejected); every `r_offset` inside a writable `PT_LOAD` and resolved target inside `[0, window_size)` | `bad-relocation` |

The loader zeroes the `EfiLoaderData` image window, copies each segment's
`p_filesz` bytes, verifies byte-for-byte copy fidelity, applies each
`R_X86_64_RELATIVE` relocation (`*(load_address + r_offset) = load_address +
r_addend`) with a read-back verification, and computes SHA-256 over the
**relocated image window**. `BootInfo::kernel.image_sha256` records that final
window digest.

## 3. Calling convention at the jump

After `ExitBootServices` succeeds the loader executes exactly:

1. `cli` (interrupt flag cleared);
2. `rsp = kernel.stack_top` (allocated `EfiLoaderData` stack top, 16-byte aligned);
3. `rdi = handoff_phys` (allocated `BootInfo` page);
4. every other general-purpose register zeroed (`r9` holds entry target, then cleared/not relied upon by ABI);
5. `jmp kernel.entry` (an indirect jump, not a call: there is no return
   address on the stack).

`kernel.entry == kernel.entry_phys` and both equal `load_address + e_entry`.
`_start` (`arena-kernel/src/entry.rs`) then executes `cli`, `cld`, aligns
`rsp` to 16 bytes, subtracts 8 and calls `kernel_main(rdi)` under the System V
AMD64 convention used by `x86_64-unknown-none`. Result: at `kernel_main` the
callee sees `rsp % 16 == 8`, the standard SysV frame, with the handoff pointer
as its first argument.

## 4. `BootInfo` (version 1)

`#[repr(C)]`, `size_of == 0x100`, `align_of == 8`. Field order and offsets are
asserted at compile time in `arena-abi/src/handoff.rs`.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0x000 | 4 | `magic` | `u32::from_le_bytes(*b"ARNA")` = `0x414E_5241` |
| 0x004 | 4 | `abi_version` | `1` |
| 0x008 | 4 | `size` | `0x100` |
| 0x00c | 4 | `flags` | bit 0 = `FLAG_BOOT_VARIANT_VALID`; no other bits defined |
| 0x010 | 4 | `boot_variant` | 0 = normal product, 1 = qualification image |
| 0x014 | 4 | `acpi_rsdp_present` | 0 or 1 |
| 0x018 | 4 | `framebuffer_present` | 0 or 1 |
| 0x01c | 4 | `test_behavior` | 0 normal, 1 qualify, 2 hang, 3 panic-probe, 4 fatal-exception-probe, 5 double-fault-probe, 6 guard-page-probe |
| 0x020 | 8 | `memory_map.count` | descriptor count (1..=1024) |
| 0x028 | 8 | `memory_map.entries` | physical address of the descriptor array |
| 0x030 | 8 | `memory_map.descriptor_size` | stride (40..=4096, multiple of 8) |
| 0x038 | 8 | `memory_map.descriptor_version` | must be 1 |
| 0x040 | 8 | `memory_map.key` | last `GetMemoryMap` key (informational) |
| 0x048 | 8 | `acpi_rsdp` | RSDP physical address; 0 when absent |
| 0x050 | 8 | `framebuffer.address` | linear framebuffer base |
| 0x058 | 8 | `framebuffer.size` | bytes |
| 0x060 | 4 | `framebuffer.width` | pixels |
| 0x064 | 4 | `framebuffer.height` | pixels |
| 0x068 | 4 | `framebuffer.stride` | pixels per scan line |
| 0x06c | 4 | `framebuffer.pixel_format` | GOP enum (0 = RGBX 8-bit) |
| 0x070 | 4 | `framebuffer.red_mask` | channel mask |
| 0x074 | 4 | `framebuffer.green_mask` | channel mask |
| 0x078 | 4 | `framebuffer.blue_mask` | channel mask |
| 0x07c | 4 | `framebuffer.reserved_pixels` | `stride - width` |
| 0x080 | 8 | `kernel.load_address` | lowest page-aligned segment start |
| 0x088 | 8 | `kernel.image_size` | highest page-aligned end − start |
| 0x090 | 32 | `kernel.image_sha256` | SHA-256 of the loaded image window |
| 0x0b0 | 8 | `kernel.entry` | virtual entry (== physical) |
| 0x0b8 | 8 | `kernel.entry_phys` | physical entry |
| 0x0c0 | 8 | `kernel.stack_top` | initial `rsp` |
| 0x0c8 | 8 | `kernel.stack_size` | bytes below `stack_top` owned by the kernel |
| 0x0d0 | 2 | `kernel.mapped_pages` | `image_size/4096 + stack_size/4096` |
| 0x0d2 | 2 | `kernel.reserved0` | 0 |
| 0x0d4 | 4 | `kernel.reserved1` | 0 |
| 0x0d8 | 8 | `kernel.segments` | physical address of the `SegmentRecord[8]` array |
| 0x0e0 | 8 | `kernel.reserved2` | 0 |
| 0x0e8 | 24 | `reserved` | 0 (forward compatibility) |

`MemoryDescriptor` is the UEFI 40-byte layout:
`u32 type_id, u64 physical_start, u64 virtual_start, u64 number_of_pages,
u64 attribute`. `Type 7` (`EfiConventionalMemory`) is free RAM available for future
allocators; `Type 2` (`EfiLoaderData`) is the only loader-owned type permitted for
`BootInfo`, `memory_map.entries`, `kernel.segments`, the kernel image window, and
the kernel stack.

`SegmentRecord` is `u64 physical_start, u64 virtual_start, u64 mem_size,
u32 flags, u32 reserved`, filled in image order, unused entries all zero.

In production boots, `BootInfo`, `memory_map.entries`, `kernel.segments`, the
kernel image window, and the kernel stack must all lie inside `EfiLoaderData`
descriptors and remain pairwise non-overlapping (`validate` rejects any overlap
or firmware/conventional-memory placement). Host tests (`validate_in_region`)
additionally pin arrays inside a test arena.

## 5. Kernel validation (`arena_abi::validate::validate`)

Run before any other kernel logic. Rejection reasons (stable tokens in serial
evidence `ARENAOS-KERNEL-REJECT reason=<token>`):

| Check | Token |
|---|---|
| `magic` | `bad-magic` |
| `abi_version` in `1..=1` | `bad-version` |
| `size == 0x100` | `bad-size` |
| Undefined flags set or required flag clear | `bad-flags` |
| `boot_variant` ∈ {0,1} | `bad-variant` |
| `test_behavior` ∈ {0..=6} | `bad-test-behavior` |
| Nonzero behaviour in the normal image | `test-behavior-in-normal-image` |
| Reserved fields, present-booleans | `bad-reserved` |
| Map count/stride/pointer or no conventional pages | `bad-memory-map` |
| `descriptor_version != 1` | `bad-descriptor-version` |
| Malformed descriptor | `bad-descriptor` |
| RSDP absent-but-set / set-but-invalid | `bad-acpi` |
| Framebuffer present-but-unusable | `bad-framebuffer` |
| Kernel image range/hash/reserved | `bad-kernel-image` / `bad-hash` |
| Entry outside a segment or in non-exec | `bad-entry` |
| Stack size/alignment/ownership | `bad-stack` |
| Segment records / `mapped_pages` | `bad-segments` |

The loader runs the same function on the handoff it fills (pre-flight). A
handoff that the kernel would reject therefore never reaches the kernel; the
loader prints `reason=preflight:<token>` and fails before exiting boot
services. This is deliberate redundancy: producer and consumer share one
implementation and one test suite.

## 6. `ExitBootServices` and the stale-map retry

UEFI returns `EFI_INVALID_PARAMETER` (code 2) when the memory map changed since
the `GetMemoryMap` call that produced the key. The loader:

1. cancels the firmware watchdog (`SetWatchdogTimer(0,0,0,NULL)`);
2. captures the map into the arena and calls `ExitBootServices(image_handle,
   key)`;
3. on `EFI_INVALID_PARAMETER`, prints `ARENAOS-BOOT-EXITSTALE attempt=<n>`,
   re-captures the map (the arena buffer is reused: nothing reads the old
   contents between capture and call) and retries, up to 5 attempts total;
4. on success prints `ARENAOS-BOOT-EXITOK map_key=<key>`;
5. on any other status prints `ARENAOS-BOOT stage=exit-boot-services-failed
   status=0x…` and returns an error to firmware.

The descriptor array in the final handoff is the one from the successful
attempt. Nothing after `EFI_SUCCESS` calls a boot service: the remaining code
is `cli`, register writes, the jump, and the loader's serial writes through
raw port I/O (which do not touch firmware).

## 7. Ownership and lifetimes

| Object | Owner before exit | Owner after exit | Lifetime |
|---|---|---|---|
| Kernel image window (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel | rest of the boot |
| Kernel stack (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel | rest of the boot |
| `BootInfo` page (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel | immortal until reused |
| Descriptor array, segment records (`EfiLoaderData` arena) | loader (`AllocateAnyPages`) | kernel | immortal until reused |
| `EfiBootServicesData` / `EfiBootServicesCode` | firmware (never freed pre-exit) | permanently reserved in P02 (not auto-reclaimed) | intact through `ExitBootServices` and P02 |
| Framebuffer (GOP) | firmware | kernel (mapped `RW + NX + PCD + PWT` in P02) | rest of the boot; kernel does not write pixels in P00–P02 |
| RSDP / ACPI tables | firmware | kernel (mapped `RO + NX` in P02) | rest of the boot |
| COM1, 8259A PIC, 8254 PIT | firmware/loader, then kernel | kernel | diagnostic channel and P01/P02 timer/IRQ controller |

Pre-exit invariant (UEFI Spec §7.2): the loader allocates kernel/handoff storage
solely from `EfiConventionalMemory` via `AllocatePages(AllocateAnyPages,
EfiLoaderData, …)` and never modifies or frees firmware-owned
`EfiBootServicesData` or `EfiBootServicesCode` descriptors before
`ExitBootServices` succeeds.

In P02 (`docs/decisions/ADR-0008-physical-virtual-memory.md`), the kernel
manages only verified `EfiConventionalMemory` frames after subtracting all
loader/kernel/firmware/ACPI/framebuffer/inherited-page-table reservations and
never frees or reclaims loader or firmware regions automatically.

## 8. What the kernel must not assume at entry

* No page tables of its own; only what firmware set up (identity).
* At `_start` entry: `IF = 0`, firmware GDT/IDT still active until the kernel
  installs its own GDT/TSS/IST1, 256-entry IDT, remapped 8259A PIC, and 8254
  PIT timer (P01).
* No allocator, no floating point (P00/P01 do not touch SSE state).
* No firmware services, no filesystem, no block device.
* Single CPU; APs are not started.

## 9. Evidence grammar

Producer and consumer share `arena_abi::marker`. The loader prints
`ARENAOS-BOOT …`, `ARENAOS-BOOT-EXITOK …` / `-EXITSTALE …` / `-FAIL …`. The
kernel prints `ARENAOS-KERNEL-ENTRY …`, `-HANDOFF …`, `-REJECT reason=…`,
`-EXCEPTION vector=…`, `-PANIC`, `-EXIT` (test only), `-IDLE` / `-HEARTBEAT`
(normal interrupt-driven idle), and the qualification image adds
`ARENAOS-TEST-BEGIN/-PASS/-FAIL` plus `ARENAOS-KERNEL-TESTPASS/-TESTFAIL/-HANG`.
`docs/TESTING.md` defines how the runner consumes each line; `xtask::classify`
implements it and is regression-tested against fabricated logs.
