# P00 Foundation — completion status

Date: 2026-12-14
Branch: `arena/e0f7789e-arenaaios` (branched from `main` @ `0e164c78b92ffbca896ac021e8c54176e1d95a43`)
Status: **READY_FOR_REVIEW** — P00 host checks, firmware memory ownership fix, relocatable kernel boot, all nine guest cases, and archive verification pass locally and on CI (`product.yml`).

## Resolution of C's P00 finalization items

1. **Firmware memory ownership (`arena-boot/src/loader.rs`, `arena-kernel/kernel.ld`, `arena-abi`):**
   - Removed pre-`ExitBootServices` `FreePages` reclamation of firmware-owned `EfiBootServicesData` / `EfiBootServicesCode` descriptors and hardcoded physical bases (`0x00B0_0000`, `0x00C0_0000`, `0x00C1_0000`, `0x0100_0000`).
   - Compiled `arena-kernel` as a static PIE (`ET_DYN` linked at `0x0`, `-pie --no-dynamic-linker`, explicit `PHDRS` yielding 3 page-disjoint `PT_LOAD` segments + `PT_DYNAMIC`).
   - Allocated `image`, `stack`, `handoff`, and `arena` exclusively via `AllocatePages(AllocateAnyPages, EfiLoaderData)` (type `2`), enforced mutual disjointness, validated and applied `R_X86_64_RELATIVE` relocations (`DT_NEEDED`/`PT_INTERP`/`PT_TLS`/non-relative relocations rejected), hashed the relocated window, and strictly enforced `EfiLoaderData` ownership across all five regions in `arena_abi::validate::validate`.

2. **Host and target checks (zero warnings, zero suppressions):**
   - Resolved all remaining lints and host unit test failures across `arena-abi`, `arena-boot`, `arena-kernel`, and `xtask`.
   - Hardened `xtask::build::check_kernel_elf` to enforce `ET_DYN`, page-disjoint `PT_LOAD` segments, zero `DT_NEEDED`, and `R_X86_64_RELATIVE`-only relocations.
   - Hardened `xtask::classify::guest_test_lines` to catch malformed `ARENAOS-TEST-*` lines lacking `test=`.
   - Verified `ARENA_KERNEL_ELF` cache invalidation when kernel contents change in place or `ARENA_KERNEL_ELF` switches paths.
   - Fixed `xtask::pipeline::write_verify_script` to set `0o755` permissions on generated `verify.sh` scripts so `./out/phase/verify.sh` executes cleanly.
   - Fixed `image_build` duration measurement in `xtask/src/pipeline.rs`.

3. **Guest qualification matrix:**
   - `q` (`qualify`): exit `33`, `PASS` — 13/13 internal guest assertions pass post-`ExitBootServices` under relocated `ET_DYN` execution in `EfiLoaderData`.
   - `n` (`normal`): exit `124` (runner deadline), `PASS` — resident `ARENAOS-KERNEL-IDLE`, zero test markers (`xtask::purity` verified).
   - `h` (`hang`): exit `124`, `EXPECTED` — silent after `ARENAOS-KERNEL-HANG`.
   - `p` (`panic`): exit `63`, `EXPECTED` — explicit panic report after handoff.
   - `f0..f4` (`fault:bad-magic`, `bad-version`, `bad-size`, `bad-flags`, `behavior-not-qualify`): exit `63`, `EXPECTED`.
   - `test --lane release`: exits `3` (fail-closed unimplemented placeholder).

4. **Cleanup & workflow documentation:**
   - Removed temporary diagnostic files: `.github/workflows/diagnose.yml`, `.github/workflows/format.yml`, `tools/annotate-diag.py`, `tools/annotate-chunks.py`, and `tools/annotate-elf.py`.
   - Retained `tools/annotate-gate.py` and `tools/annotate-text.py` (both invoked by `.github/workflows/product.yml`) and permanent failure diagnostics in `xtask/src/purity.rs`.
   - Documented Antigravity local-development-first workflow + GitHub Actions independent CI qualification in `docs/BUILD-ENVIRONMENT.md` and `docs/WORKFLOW.md`.
   - Added concise P01 handoff at `docs/P01-HANDOFF.md`.
