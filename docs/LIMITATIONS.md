# Limitations and unverified behaviour (P00)

Everything here is a deliberate P00 boundary or a known gap. Nothing in this
list is a surprise found later; if something is missing, that is a bug in this
document.

## 1. Environment truth

| Claim | Status |
|---|---|
| Builds and runs under QEMU/OVMF on x86-64 TCG | **Verified** (CI, real guest boots) |
| Runs on any hardware | **Not claimed, not tested.** No bare-metal boot has been attempted. |
| KVM / hardware acceleration | **Not used.** The VM spec pins `accel=tcg` explicitly (ADR-0003). |
| Other hypervisors, other firmware | **Not tested.** Only `-machine pc` with OVMF code+vars pflash. |
| Physical memory layout | Physical addresses for image, stack, handoff and arena are chosen dynamically via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData)`; firmware without enough contiguous `EfiConventionalMemory` fails closed with `reason=allocate-failed`. |

## 2. Kernel capabilities that do not exist yet

No page tables of its own (identity mapping inherited from firmware), no
interrupt controller, no IDT, no timer, no scheduler, no allocator, no
floating point/SSE state, no SMP (APs are never started), no user mode, no
syscalls, no device drivers, no filesystem, no network, no ACPI table parsing
(the RSDP pointer is captured and validated as a pointer only), and no
framebuffer writes (GOP metadata is captured, pixels are never touched).

`hlt` with `IF = 0` is permanent. The normal boot is therefore a resident,
parked kernel, and the only proof that it works is that it reached
`ARENAOS-KERNEL-IDLE` and emitted no test markers.

## 3. Boot path limitations

* **Static PIE (`R_X86_64_RELATIVE` only).** The kernel is built as a static
  PIE (`ET_DYN` linked at `0x0`, `--no-dynamic-linker`); fixed-address
  `ET_EXEC` images, `PT_INTERP`, `PT_TLS`, `DT_NEEDED`, and non-relative
  relocations are rejected before loading.
* **One image, no modules.** The loader embeds exactly one kernel ELF. There is
  no module loading, no initrd, no ESP reader.
* **16 MiB kernel window, 8 segment records.** Larger kernels fail closed
  (`segment-outside-window`, `too-many-segments`). P00's kernel uses 3 `PT_LOAD`
  records (`R E`, `R`, `RW`).
* **Identity mapping only.** Any address beyond what firmware identity-mapped
  is unreachable, and the kernel does not query what that is; it verifies via
  `BootInfo.memory_map` that all loader-supplied regions lie inside `EfiLoaderData`
  (`type_id = 2`) descriptors.
* **Stale-map retry is exercised by construction, not by an injected race.**
  The retry loop is implemented and its evidence token is classified, but no
  test forces a *real* firmware stale key. Such a race is not deterministically
  injectable under OVMF, so the claim is "the documented retry exists and is
  reached if firmware returns `EFI_INVALID_PARAMETER`", not "observed in a
  run". The guest exercises a *forced* stale path only insofar as the loop is
  compiled in. This is recorded as a known unverified behaviour.
* **Fault injection is applied after `ExitBootServices`**, not before, because
  the loader pre-validates the handoff it produces. This is the honest threat
  model (corruption between producer validation and consumer use), but it is
  not the same as "the loader itself cannot produce a bad handoff"; that is
  covered by the loader's pre-flight check plus host tests.

## 4. Test-coverage limits

* Guest claims are TCG-only and single-CPU.
* Timing budgets are measured on the CI runner class, not on arbitrary hosts.
  A slower machine will exceed them; the gate reports the budget breach
  explicitly instead of hiding it (see `docs/TESTING.md`).
* Host-side negative suites (transport fixtures, receipt negatives, classifier
  regressions) are labelled `host_side: true, guest_executed: false`. They prove
  the *gate*, never the kernel.
* `verify.sh` proves archive integrity and verdict consistency. It cannot prove
  that a serial log corresponds to a real boot; that chain is the hashes
  (image, loader, firmware) plus the receipt's command line, and it is only as
  strong as the runner that produced them.
* No bit-for-bit reproducibility claim: serial logs contain timings and hashes
  vary with build inputs (`ARENA_KERNEL_SOURCE_SHA256` embeds the commit, so
  identical sources produce identical kernels, but the PE/EFI containers are
  not claimed reproducible).

## 5. Product-purity claim and its limits

`xtask::purity` proves, on the built `arenaos.img` files, that the production
kernel contains no test marker strings and no `test_exit` symbol, and that the
qualification kernel *does* contain them. It does not prove the absence of
other instrumentation, and it relies on `strings`/`readelf` parsing.

## 6. Open items for P01 in

1. Page tables and an explicit mapping model (the handoff currently assumes
   firmware identity mapping).
2. Interrupt/exception bring-up, GDT/IDT, timer; the normal boot becomes a real
   idle loop with interrupts enabled (ADR-0005's reconsideration trigger).
3. A frame allocator that takes ownership of the regions listed in
   `docs/BOOT-ABI.md` §7.
4. Deciding whether the `BootInfo` arena survives into P01 or is consumed and
   released before the first allocation.
5. `docs/P01-HANDOFF.md` lists the concrete continuation points.
