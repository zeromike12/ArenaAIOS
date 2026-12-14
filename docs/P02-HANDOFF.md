# P02 Engineering Handoff — Physical and Virtual Memory

Status: Prerequisite gate (`P01 CPU Tables, Exceptions, and Interrupts`) is
`READY_FOR_REVIEW`; begin P02 only after C independent review and M acceptance.

## 1. Entry machine state handed off by P01

After `arena-kernel` validates `BootInfo` and executes
`runtime::init_cpu_and_interrupts()`:

- **Execution mode:** 64-bit long mode, single CPU (`-smp 1`), currently still
  running on inherited UEFI identity-mapped `CR3` page tables.
- **CPU descriptor tables (kernel-owned, static `.bss`):**
  - **GDT:** 5 qwords (`GDT_LIMIT = 0x27`, 16-byte aligned): null (`0x00`),
    kernel 64-bit code (`KERNEL_CS = 0x08`, `L=1, D=0, DPL=0`), kernel 64-bit
    data (`KERNEL_DS = 0x10`, `DPL=0`), 16-byte 64-bit TSS descriptor
    (`KERNEL_TSS_SELECTOR = 0x18`, marked Busy `0xB` by `ltr`).
  - **TSS64:** 104 bytes (`iomap_base = 104`), `RSP0` initialized, `IST1`
    pointing to the 16-byte-aligned top of the 16 KiB static
    `DOUBLE_FAULT_STACK`.
  - **IDT:** 256 present 64-bit Interrupt Gates (`IDT_LIMIT = 0x0FFF`, `DPL=0`,
    `type = 0xE`), targeting 16-byte-strided static-PIE stubs
    (`[arena_trap_stubs_start, arena_trap_stubs_end)`). Vector 8 (`#DF`) uses
    `IST1`; all other vectors use the active kernel stack.
- **Interrupt controller and timer (ADR-0007):**
  - Dual 8259A PIC remapped to vectors `32..47` (`0x20..0x2F`), all IRQs masked
    except IRQ 0 (`0xFE`/`0xFF`), spurious IRQ 7/15 ISR handling active.
  - 8254 PIT Channel 0 programmed in Mode 2 rate generator at ~100 Hz
    (`divisor = 11932`).
  - Monotonic `AtomicU64` tick counter in `timer::ticks()`.
  - Normal product boot runs with `IF = 1` in an interrupt-driven `hlt` idle
    loop emitting `ARENAOS-KERNEL-IDLE` and `ARENAOS-KERNEL-HEARTBEAT`.
- **Reserved physical memory regions from P00/P01 (MUST NOT be handed out by
  the P02 frame allocator):**
  - Page 0 (`0x0000..0x1000`, null-guard / low real-mode vector area) and any
    non-`EfiConventionalMemory` descriptors (`type_id != 7`).
  - `EfiLoaderData` (`type_id = 2`) allocations from `arena-boot`:
    - Relocated kernel image window `[kernel.load_address, kernel.load_address
      + kernel.image_size)` (contains `.text`, `.rodata`, `.data`, `.bss`
      including static GDT/TSS/IDT/`DOUBLE_FAULT_STACK`).
    - Initial kernel stack `[kernel.stack_top - kernel.stack_size,
      kernel.stack_top)` (`96 KiB`).
    - `BootInfo` handoff page (`4 KiB`).
    - Loader arena (`1 MiB`, containing `memory_map.entries` and
      `kernel.segments`).
  - ACPI tables (`BootInfo::acpi_rsdp` and `EfiACPIReclaimMemory` /
    `EfiACPIMemoryNVS`) and GOP framebuffer MMIO (`BootInfo::framebuffer`).
  - Active inherited UEFI page-table frames until P02 has loaded its own
    validated `CR3` and verified execution on kernel-owned page tables.

## 2. P02 Scope (`docs/ROADMAP.md`)

1. **Firmware memory map reservations and physical frame allocator:**
   - Parse validated `BootInfo::memory_map` descriptors, reserve all kernel,
     loader, firmware, ACPI, MMIO, and active page-table regions explicitly,
     and construct a deterministic physical frame allocator over verified
     `EfiConventionalMemory` (`type_id = 7`).
   - Zero physical frames before assignment/reassignment (`AGENTS.md` #8).
   - Provide host unit tests for overlap rejection, reservation splitting,
     alignment, exhaustion (`OutOfMemory`), and double-free detection.
2. **Kernel-owned x86-64 4-level page tables (PML4 -> PDPT -> PD -> PT):**
   - Build kernel-owned page tables mapping:
     - Kernel `PT_LOAD` segments with strict W^X permissions (`RX` for `.text`,
       `R` + `NX` for `.rodata`, `RW` + `NX` for `.data`/`.bss` — ensure
       `EFER.NXE` is checked/enabled before setting NX bit!).
     - Kernel stack with an **unmapped guard page** below the stack so stack
       overflow faults deterministically into `#PF` / `#DF` (using the P01 IST1
       stack!).
     - `BootInfo` / loader metadata (read-only or copied before release),
       physical direct map / identity map as defined by P02 ADR, and GOP/ACPI
       regions with appropriate cache/NX attributes.
   - Switch `CR3` cleanly without breaking active GDT/TSS/IDT/IST1 or timer
     interrupts (`IF = 0` during switch, verify `IF = 1` ticks continue
     afterward!).
3. **Kernel heap allocator:**
   - Implement a bounded kernel heap mapped over allocated frames with explicit
     exhaustion handling and `alloc` support (or explicit fixed/slab/linked
     allocator per ADR).
4. **Verification targets:**
   - Host unit tests for frame allocator, page-table flag/index encoders, W^X
     enforcement, overlap, exhaustion, and invalid mapping rejection.
   - Guest qualification tests proving: kernel-owned `CR3` active (distinct from
     firmware `CR3`), W^X enforcement, dynamic frame allocation/zeroing/free,
     heap allocation/free, `#PF` (`CR2` + error-code) on unmapped/guard page
     with clean containment (using P01's IDT and IST1!), and all P00 + P01
     regressions intact.

## 3. Critical invariants to preserve

- Keep `handoff-image-identity` executing before mutable kernel state modifies
  `.bss` in `qualify`.
- Keep all P01 exception/IST1/PIC/PIT tests passing after the `CR3` switch.
- Keep `arenaos.img` free of all `test-exit` code, test markers, and exception
  recovery probes (`xtask::purity`).
- Do **not** build thread scheduling (`P03`), Ring 3 / syscalls (`P04`),
  FPU/SIMD context switching (`P05`), or SMP AP startup (`P22`).
