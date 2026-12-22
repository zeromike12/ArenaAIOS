# ArenaOS boot ABI (ABI version 2 — higher-half kernel relocation)

This is the normative contract between `arena-boot` (UEFI loader) and
`arena-kernel` (freestanding kernel). The implementation lives in
`arena-abi/`; this document describes it for reviewers and for the next
engineer. **If the two disagree, the code and its tests win, and this document
is a bug.**

Status: P04 Slice 1 implementation. ABI version 2 (`MIN_ACCEPTED_VERSION = 2`;
legacy ABI v1 identity handoffs are rejected fail-closed with `bad-version`).
Reviewed invariants are pinned by host tests, by the loader's pre-flight
validation and by guest assertions.

## 1. Memory layout and UEFI ownership

All addresses are `u64`, little endian. In ABI version 2, the loader relocates
the kernel image into the canonical x86-64 higher half (`PML4[511]`) and
constructs bootstrap 4-level page tables before transferring control:

* `KERNEL_VIRT_BASE = 0xFFFF_FFFF_8000_0000` (`PML4[511]`, `-2 GiB`) — virtual
  load base of the static-PIE kernel image.
* `KERNEL_BOOT_STACK_VIRT_TOP = 0xFFFF_FFFF_8200_0000` (`32 MiB` above
  `KERNEL_VIRT_BASE`) — initial higher-half `rsp`.
* `PML4[0..256]` of the bootstrap `CR3` temporarily mirrors OVMF's active
  lower-half identity mapping so `arena-boot`'s jump instruction, `BootInfo`,
  the loader arena, ACPI RSDP, and framebuffer remain readable until
  `arena-kernel`'s `mm::init_memory` activates its own pure higher-half `CR3`
  with `PML4[0..256]` completely zeroed and boot data remapped under
  `KERNEL_BOOT_DATA_BASE = 0xFFFF_B000_0000_0000` (`PML4[352]`).

No region uses hardcoded physical addresses. The loader allocates every kernel,
page-table, and handoff region legitimately via UEFI
`AllocatePages(AllocateAnyPages, EfiLoaderData, …)`, checks mutual non-overlap,
zeroes non-segment allocations, and never calls `FreePages` on firmware-owned
`EfiBootServicesData` or `EfiBootServicesCode` descriptors before
`ExitBootServices`:

| Region | Size | Memory type | Purpose |
|---|---|---|---|
| Kernel image window | page-aligned `ET_DYN` span (`<= 16 MiB`) | `EfiLoaderData` (`2`) | all relocated `PT_LOAD` segments (mapped at `KERNEL_VIRT_BASE`) |
| Kernel boot stack | `KERNEL_STACK_SIZE` (96 KiB) | `EfiLoaderData` (`2`) | mapped at `[KERNEL_BOOT_STACK_VIRT_TOP - stack_size, KERNEL_BOOT_STACK_VIRT_TOP)` |
| Handoff (`BootInfo`) | 4 KiB (first 256 B used) | `EfiLoaderData` (`2`) | physical address passed in `rdi` at entry |
| Loader arena | `LOADER_ARENA_SIZE` (1 MiB) | `EfiLoaderData` (`2`) | memory-map descriptors (offset 0), segment records (offset 512 KiB) |
| Bootstrap page tables | `BOOT_PT_ARENA_SIZE` (64 KiB, 16 pages) | `EfiLoaderData` (`2`) | `page 0 = boot_pml4`, `pages 1..16 = PDPT/PD/PT` for `PML4[511]` |

Constants: `arena_abi::elf::{KERNEL_STACK_SIZE, LOADER_ARENA_SIZE,
KERNEL_WINDOW_SIZE, PAGE_SIZE}` and `arena_abi::handoff::{KERNEL_VIRT_BASE,
KERNEL_BOOT_STACK_VIRT_TOP}`. Exact allocated physical bases are passed in
`BootInfo::kernel` (`load_address`, `entry_phys`, `segments`),
`BootInfo::stack_phys_base`, and `BootInfo::memory_map.entries`.

If any allocation fails, `CR4.LA57` (5-level paging) is set, bootstrap page
tables exceed 16 pages, `GetMemoryMap` reports missing ownership, or two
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
| `ET_DYN` (static PIE) | `not-executable` |
| `e_phentsize == 56`, `0 < e_phnum <= 64` | `bad-program-header-size` / `bad-segment-count` |
| Program headers inside the file | `program-headers-out-of-file` |
| No `PT_INTERP`, no `PT_TLS`, at most one `PT_DYNAMIC` | `unsupported-program-header` |
| 1..=8 `PT_LOAD` segments inside `[0, +16 MiB)` window | `no-loadable-segments` / `too-many-segments` / `segment-outside-window` |
| Each segment inside the file bytes | `segment-file-out-of-bounds` |
| `p_memsz >= p_filesz` | `segment-memsz-smaller-than-filesz` |
| `p_vaddr == p_paddr` (link-time offset) | `segment-not-identity-mapped` |
| No overlap after 4 KiB alignment | `segment-overlap` |
| Entry offset inside an executable `PT_LOAD` segment | `entry-not-executable` |
| Only `R_X86_64_RELATIVE` relocations (`DT_NEEDED`/`DT_REL`/`DT_JMPREL`/symbol relocs rejected); every `r_offset` inside a writable `PT_LOAD` and resolved addend inside `[image_start, image_end]` | `dynamic-linkage-not-allowed` / `unsupported-relocation` / `relocation-out-of-bounds` |

The loader zeroes the `EfiLoaderData` image window, copies each segment's
`p_filesz` bytes, verifies byte-for-byte copy fidelity, applies each
`R_X86_64_RELATIVE` relocation against `KERNEL_VIRT_BASE`
(`*(load_address + r_offset - link_base) = KERNEL_VIRT_BASE + r_addend - link_base`)
with a read-back verification, and computes SHA-256 over the **relocated image
window**. `BootInfo::kernel.image_sha256` records that final window digest.

Bootstrap page tables map every `PT_LOAD` segment at `KERNEL_VIRT_BASE +
seg_off -> load_base + seg_off` (`P | W` for writable segments, `P` for RO/RX)
and the boot stack at `[KERNEL_BOOT_STACK_VIRT_TOP - KERNEL_STACK_SIZE,
KERNEL_BOOT_STACK_VIRT_TOP) -> [stack_phys_base, +KERNEL_STACK_SIZE)` (`P | W`).
Bootstrap PTEs leave `NX = 0` because firmware may leave `IA32_EFER.NXE = 0`;
the kernel's `mm::init_memory` enables `EFER.NXE` and `CR0.WP` and enforces
strict W^X on its own page tables.

## 3. Calling convention at the jump

After `ExitBootServices` succeeds (and optional fault injection on fault
qualification builds) the loader executes:

1. `cli` (interrupt flag cleared) and re-verifies `CR4.LA57 == 0`;
2. copies active firmware `old_cr3[0..256]` into `boot_pml4[0..256]`;
3. `mov cr3, boot_pml4_phys` (activating the higher-half kernel and boot stack);
4. `rsp = KERNEL_BOOT_STACK_VIRT_TOP` (16-byte aligned higher-half stack top);
5. `rdi = handoff_phys` (allocated `BootInfo` page, identity-mapped via `PML4[0..256]`);
6. every other general-purpose register zeroed except `rax` (entry jump target);
7. `jmp kernel.entry` (an indirect jump into higher-half `_start`, not a call).

`kernel.entry_phys == load_address + e_entry_off` and
`kernel.entry == KERNEL_VIRT_BASE + e_entry_off`.
`_start` (`arena-kernel/src/entry.rs`) then executes `cli`, `cld`, aligns
`rsp` to 16 bytes (`and rsp, -16`), and calls `kernel_main(rdi)` under the
System V AMD64 convention used by `x86_64-unknown-none`. Because `call` pushes
an 8-byte return address, `kernel_main` enters with exact SysV alignment
`rsp % 16 == 8`, with the handoff pointer as its first argument.

## 4. `BootInfo` (version 2)

`#[repr(C)]`, `size_of == 0x100`, `align_of == 8`. Field order and offsets are
asserted at compile time in `arena-abi/src/handoff.rs`.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0x000 | 4 | `magic` | `u32::from_le_bytes(*b"ARNA")` = `0x414E_5241` |
| 0x004 | 4 | `abi_version` | `2` |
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
| 0x080 | 8 | `kernel.load_address` | lowest page-aligned physical segment start |
| 0x088 | 8 | `kernel.image_size` | highest page-aligned end − start |
| 0x090 | 32 | `kernel.image_sha256` | SHA-256 of the higher-half-relocated loaded image window |
| 0x0b0 | 8 | `kernel.entry` | higher-half virtual entry (`virtual_base + (entry_phys - load_address)`) |
| 0x0b8 | 8 | `kernel.entry_phys` | physical entry inside `[load_address, load_address + image_size)` |
| 0x0c0 | 8 | `kernel.stack_top` | initial higher-half `rsp` (`KERNEL_BOOT_STACK_VIRT_TOP`) |
| 0x0c8 | 8 | `kernel.stack_size` | bytes below `stack_top` owned by the kernel |
| 0x0d0 | 2 | `kernel.mapped_pages` | `image_size/4096 + stack_size/4096` |
| 0x0d2 | 2 | `kernel.reserved0` | 0 |
| 0x0d4 | 4 | `kernel.reserved1` | 0 |
| 0x0d8 | 8 | `kernel.segments` | physical address of the `SegmentRecord[8]` array |
| 0x0e0 | 8 | `kernel.virtual_base` | higher-half virtual load base (`KERNEL_VIRT_BASE`) |
| 0x0e8 | 8 | `stack_phys_base` | page-aligned physical base of the boot stack (`EfiLoaderData`) |
| 0x0f0 | 16 | `reserved` | 0 (forward compatibility) |

`MemoryDescriptor` is the UEFI 40-byte layout:
`u32 type_id, u64 physical_start, u64 virtual_start, u64 number_of_pages,
u64 attribute`. `Type 7` (`EfiConventionalMemory`) is free RAM available for
allocators; `Type 2` (`EfiLoaderData`) is the only loader-owned type permitted
for `BootInfo`, `memory_map.entries`, `kernel.segments`, the kernel image
window, the kernel boot stack (`stack_phys_base`), and the bootstrap page-table
arena (`boot_pt_base`).

`SegmentRecord` is `u64 physical_start, u64 virtual_start, u64 mem_size,
u32 flags, u32 reserved`, filled in image order, unused entries all zero. Each
populated record satisfies `virtual_start == kernel.virtual_base +
(physical_start - kernel.load_address)`.

In production boots, `BootInfo`, `memory_map.entries`, `kernel.segments`, the
kernel image window, and `[stack_phys_base, stack_phys_base + stack_size)` must
all lie inside `EfiLoaderData` descriptors and remain pairwise non-overlapping
(`validate` rejects any overlap or firmware/conventional-memory placement).
Host tests (`validate_in_region`) additionally pin arrays inside a test arena.

## 5. Kernel validation (`arena_abi::validate::validate`)

Run before any other kernel logic. Rejection reasons (stable tokens in serial
evidence `ARENAOS-KERNEL-REJECT reason=<token>`):

| Check | Token |
|---|---|
| `magic` | `bad-magic` |
| `abi_version` in `2..=2` (v1 rejected) | `bad-version` |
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
| Kernel image range/`virtual_base != KERNEL_VIRT_BASE`/hash/reserved | `bad-kernel-image` / `bad-hash` |
| `entry_phys` outside image, `entry != virtual_base + (entry_phys - load_address)`, or outside an executable segment | `bad-entry` |
| `stack_top != KERNEL_BOOT_STACK_VIRT_TOP`, stack size/alignment, `stack_phys_base` ownership or overlap | `bad-stack` |
| Segment records (`physical_start`, `virtual_start` formula, non-overlap) / `mapped_pages` | `bad-segments` |

The loader runs the same function on the handoff it fills (pre-flight) and
additionally checks that the 64 KiB bootstrap page-table arena is owned in
`EfiLoaderData`. A handoff that the kernel would reject therefore never reaches
the kernel; the loader prints `reason=preflight:<token>` and fails before
exiting boot services.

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
is `cli`, `CR4.LA57` verification, copying `old_cr3[0..256]` into `boot_pml4`,
loading `cr3`, setting `rsp`/`rdi`, zeroing GPRs, jumping to `kernel.entry`,
and serial writes through raw port I/O.

## 7. Ownership and lifetimes

| Object | Owner before exit | Owner after exit | Lifetime |
|---|---|---|---|
| Kernel image window (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel (mapped at `KERNEL_VIRT_BASE`) | rest of the boot |
| Kernel boot stack (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel (mapped at `KERNEL_BOOT_STACK_VIRT_TOP`, bottom page unmapped as guard in `mm::init_memory`) | rest of the boot |
| Bootstrap page tables (`EfiLoaderData`, 64 KiB) | loader (`AllocateAnyPages`) | kernel (reserved via `EfiLoaderData` and inherited-PT walk; retired on `new_cr3` activation) | intact through `CR3` switch |
| `BootInfo` page (`EfiLoaderData`) | loader (`AllocateAnyPages`) | kernel (remapped `RO + NX` under `KERNEL_BOOT_DATA_BASE`) | immortal until reused |
| Descriptor array, segment records (`EfiLoaderData` arena) | loader (`AllocateAnyPages`) | kernel (remapped `RO + NX` under `KERNEL_BOOT_DATA_BASE`) | immortal until reused |
| `EfiBootServicesData` / `EfiBootServicesCode` | firmware (never freed pre-exit) | permanently reserved (not auto-reclaimed) | intact through `ExitBootServices` |
| Framebuffer (GOP) | firmware | kernel (remapped `DEVICE_RW` under `KERNEL_BOOT_DATA_BASE`) | rest of the boot |
| RSDP / ACPI tables | firmware | kernel (remapped `RO + NX` under `KERNEL_BOOT_DATA_BASE`) | rest of the boot |
| COM1, 8259A PIC, 8254 PIT | firmware/loader, then kernel | kernel | diagnostic channel and timer/IRQ controller |

Pre-exit invariant (UEFI Spec §7.2): the loader allocates kernel/handoff/page-table
storage solely from `EfiConventionalMemory` via `AllocatePages(AllocateAnyPages,
EfiLoaderData, …)` and never modifies or frees firmware-owned
`EfiBootServicesData` or `EfiBootServicesCode` descriptors before
`ExitBootServices` succeeds.

In `mm::init_memory` (`docs/decisions/ADR-0008-physical-virtual-memory.md`),
the kernel manages only verified `EfiConventionalMemory` frames after
subtracting all loader/kernel/firmware/ACPI/framebuffer/inherited-page-table
reservations, zeroes `PML4[0..256]` completely in `new_cr3` (freeing the entire
lower half for user address spaces), and never frees or reclaims loader or
firmware regions automatically.

## 8. What the kernel must not assume at entry

* `EFER.NXE` and `CR0.WP` may not yet be set by firmware; `mm::init_memory`
  enables and verifies both before activating `new_cr3`.
* Bootstrap page tables remain temporary until `mm::init_memory` activates
  `new_cr3` (strict W^X, HHDM, higher-half boot data, zeroed lower half).
* At `_start` entry: `IF = 0`, firmware GDT/IDT still active until the kernel
  installs its own GDT/TSS/IST1, 256-entry IDT, remapped 8259A PIC, and 8254
  PIT timer.
* No allocator, no floating point (FPU/SIMD prohibited in kernel; `CR0.TS = 1`
  enabled before scheduler dispatch).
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
