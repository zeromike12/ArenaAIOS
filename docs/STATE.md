# Project state — P00 Foundation

Date: 2026-12-14
Status: READY_FOR_REVIEW (P00 Foundation — C reviews independently, M accepts; P01 not started)
Accepted phase: P00-E (authoritative mainline `main` @ `0e164c78b92ffbca896ac021e8c54176e1d95a43`)
Accepted source SHA: `0e164c78b92ffbca896ac021e8c54176e1d95a43`
Current authorized phase: P00 Foundation (`arena/e0f7789e-arenaaios`, finalizing prior P00 handoff `e5ccbc989ffcf3661afe78b75f4a29db2fbd3c71`)
Proposed next phase: P01 CPU tables, traps, interrupts (only after C review and M acceptance)

## Summary of P00 implementation and finalization

1. **Workspace crates (`arena-abi`, `arena-boot`, `arena-kernel`, `xtask`):**
   - `arena-abi` (`no_std`): versioned `BootInfo` v1 (`0x100` bytes), `MemoryDescriptor`, `SegmentRecord`, static-PIE ELF64 header/segment/relocation validators (`R_X86_64_RELATIVE` only), SHA-256 (`kernel` & `boot` window integrity), fail-closed `validate()` / `validate_in_region()`, and shared serial evidence markers.
   - `arena-boot` (`x86_64-unknown-uefi`): embeds the compiled kernel via `ARENA_KERNEL_ELF` + `arena-boot/build.rs` (constant `kernel_blob.rs`), validates static-PIE ELF (`ET_DYN`), allocates kernel window, stack, `BootInfo` handoff page, and arena legitimately via `AllocatePages(AllocateAnyPages, EfiLoaderData)` without reclaiming or freeing firmware-owned `EfiBootServicesData`/`EfiBootServicesCode`, zeroes non-segment allocations, copies segments and verifies fidelity, applies and verifies `R_X86_64_RELATIVE` relocations, hashes the relocated window, captures GOP/ACPI/MemoryMap, preflight-validates `BootInfo`, exits boot services with stale-key retry, and transfers control with `IF = 0`.
   - `arena-kernel` (`x86_64-unknown-none`): static-PIE entry (`_start` linked at `0x0`, `-pie --no-dynamic-linker`, 3 page-disjoint `PT_LOAD` segments + `PT_DYNAMIC`), fail-closed handoff validation before any kernel work, resident `ARENAOS-KERNEL-IDLE` in production (`normal`), and gated 13-test guest qualification + deliberate panic/hang/fault cases under `test-exit`.
   - `xtask`: canonical runner (`doctor`, `build`, `run`, `test --lane quick|guest|phase|release`, `accept`, `verify`, `selftest`), ELF/PE/purity enforcement, QEMU/OVMF TCG VM runner, classifier, and hash-manifested archives with executable `verify.sh`.

2. **Firmware memory ownership correction (`arena-boot/src/loader.rs`, `arena-kernel/kernel.ld`, `arena-abi`):**
   - Replaced unauthorized pre-exit `FreePages` reclamation of `EfiBootServicesData`/`EfiBootServicesCode` and hardcoded fixed physical addresses (`0x00B0_0000`, `0x00C0_0000`, `0x00C1_0000`, `0x0100_0000`) with legitimate `AllocatePages(AllocateAnyPages, EfiLoaderData)` allocations and static-PIE (`ET_DYN`) `R_X86_64_RELATIVE` relocation.
   - Enforced `MemoryType::LoaderData` (`type_id = 2`) ownership and pairwise non-overlap for `BootInfo`, `memory_map.entries`, `kernel.segments`, `kernel`, and `stack` across `arena-abi::validate`, `arena-boot`, `arena-kernel`, and host unit tests.

3. **Host checks, cache invalidation, and cleanup:**
   - `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, target `clippy` (`x86_64-unknown-none`, `x86_64-unknown-uefi`), and all 90 workspace host tests pass without lint suppression.
   - `ARENA_KERNEL_ELF` cache invalidation verified for both path switches and in-place kernel content modifications.
   - `xtask` emits `verify.sh` with mode `0755` so `./out/phase/verify.sh` executes directly both locally and in CI.
   - Removed temporary diagnostic files (`.github/workflows/diagnose.yml`, `.github/workflows/format.yml`, `tools/annotate-{diag,chunks,elf}.py`), retaining `.github/workflows/product.yml`, `tools/annotate-gate.py`, and `tools/annotate-text.py`.

4. **Engineering environment and handoff:**
   - Documented Antigravity local-development-first workflow (`cargo fmt`, `clippy`, `test`, `cargo xtask` with local Rust 1.100.1 / QEMU 8.2.2 / OVMF / TCG) with GitHub Actions retained for independent CI qualification (`docs/BUILD-ENVIRONMENT.md`, `docs/WORKFLOW.md`).
   - Created `docs/P01-HANDOFF.md` defining P01 entry assumptions, scope, and non-goals.

## Open decisions

- License selection (pending M).
- Reference physical hardware and KVM/hardware qualification cadence for later phases (current evidence is TCG-only).
- Access/merge policy for `main` (M retains merge authority; PR opened from `arena/e0f7789e-arenaaios`, not self-merged).
