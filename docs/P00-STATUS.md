# P00 Foundation — status at session end

Date: 2026-12-13
Branch: `arena/e0f7789e-arenaaios` (branched from `main` @ `0e164c78`)
Status: **P00 product behaviour proven in CI; the product gate is not yet green**
because `cargo clippy -D warnings` still reports lints. No claim is made that
P00 is complete.

## What is genuinely proven, and where

The product gate (`P00 product qualification`, `.github/workflows/product.yml`)
boots all nine images under QEMU/OVMF with TCG. On run
<https://github.com/zeromike12/ArenaAIOS/actions/runs/49185537785>
(commit `987233ea`) it reported every case with the expected
classification:

| case | family | exit | verdict |
|---|---|---:|---|
| q | qualify | 33 | PASS — 13/13 guest tests |
| n | normal | 124 (runner deadline) | PASS — resident idle |
| h | hang | 124 (runner deadline) | EXPECTED |
| p | panic | 63 | EXPECTED |
| f0 | fault:bad-magic | 63 | EXPECTED |
| f1 | fault:bad-version | 63 | EXPECTED |
| f2 | fault:bad-size | 63 | EXPECTED |
| f3 | fault:bad-flags | 63 | EXPECTED |
| f4 | fault:behavior-not-qualify | 63 | EXPECTED |

A representative qualification boot, quoted from the gate's own annotation:

```
ARENAOS-BOOT stage=reserved  image=0x1000000  stack=0xb00000  handoff=0xc00000  arena=0xc10000
ARENAOS-BOOT stage=loaded copy_fidelity=ok window_sha256=...
ARENAOS-BOOT stage=framebuffer  width=1280  height=800  stride=1280  format=1  base=0x80000000
ARENAOS-BOOT stage=acpi rsdp=0xfb7e014
ARENAOS-BOOT stage=memory-map  entries=133  stride=48  version=1  buffer=0xc10000
ARENAOS-BOOT-EXITOK  map_key=2152 backend=exitbootservices
ARENAOS-BOOT stage=jump entry=0x1000000  handoff=0xc00000  stack_top=0xb18000
ARENAOS-KERNEL-ENTRY  handoff=0xc00000  rsp=0xb17f28  if=0  cr0=0x80010033  cr3=0xfc01000
ARENAOS-KERNEL-HANDOFF version=1 size=256 behavior_name=qualify ... usable_pages=58030
```

That is the milestone the phase was sequenced around: the first genuine
post-`ExitBootServices` kernel execution, followed by the complete
qualification suite and the resident product path.

## The defect chain that was fixed (each with evidence)

1. **`EFI_SYSTEM_TABLE` signature byte order.** The constant spelled
   `"UIBISYST"` in memory instead of `"IBI SYST"`, so the loader died on its
   first branch and all nine boots produced empty serial output.
2. **`.got` was an orphan output section.** `kernel.ld` never named it, so lld
   placed it at `0x010044e0` — inside the 4 KiB page already holding
   `.rodata`. The bytes did not overlap; the pages did, and the loader
   (correctly) rejected the image. `.got` now lives in `.data` and every
   output section is assigned. The gate's `check_kernel_elf` now parses
   `readelf -lW` and fails if any two page-aligned ranges intersect.
3. **`EfiBootServicesData` owned the whole ABI window.** OVMF reports one
   descriptor `[0x00900000, 0x01780000)`, covering the kernel window *and*
   the stack, handoff and arena. The image cannot relocate, so the window has
   to be obtained: `reserve` now reclaims intersecting
   `EfiBootServicesData`/`EfiBootServicesCode` pages (all-or-nothing, and
   never the loader's own image) and re-allocates.
4. **Memory-map scratch wrote into the arena it was trying to reserve.** It
   is now a loader-owned static in the image's own data.
5. **`EfiLoaderData` numbered 4 instead of 2.** Every real map was therefore
   rejected as `bad-memory-map`, because no reserved region was ever of the
   type the kernel looked for. The whole `EFI_MEMORY_TYPE` enum is now listed
   with the specification's names, in both `arena-abi` and `arena-boot`.
6. **16-byte RSDP alignment required for a configured table.** ACPI requires
   that only for the legacy search window; OVMF reports `0xFB7E014`.
7. **The image digest had two incompatible definitions.** The loader recorded
   a digest of segment file bytes while the kernel recomputed SHA-256 over
   the whole loaded window (which also contains padding and `.bss`), so
   `handoff-image-identity` failed on every boot. The window digest is now the
   single definition, documented in `KernelImageInfo::image_sha256`; the loader
   separately verifies copy fidelity per segment.
8. **`jump_to_kernel` zeroed its own jump target.** `entry` was passed with
   `in(reg)` and the block then `xor`ed `eax, ebx, ecx, edx, esi, ebp,
   r8..r15` before `jmp {entry}`; if the allocator chose one of those, control
   went to 0 — a silent triple fault. All three inputs are now pinned
   (`rsi` stack, `rdi` handoff, `r9` entry) and `rax` is loaded last.
9. **`kernel_blob.rs` made the tree unfixably unformatted.** `xtask`
   regenerated it with a host-absolute `include_bytes!`, so
   `cargo fmt --check` could never pass on a checkout. The file is now
   constant and reads `env!("ARENA_KERNEL_ELF")`, forwarded by a new
   `arena-boot/build.rs`.
10. **The tamper negative test could not fail.** Every synthetic case wrote
    its serial to one shared temp path, so the manifest listed one file and
    tampering another changed nothing. Serials are now per-case inside the
    fixture's own directory.

## What remains

* **`cargo clippy --workspace --all-targets -- -D warnings` is the only
  failing host check.** Each run has revealed one lint at a time; fixed so
  far: `manual_is_multiple_of` (twelve sites), `bool_assert_comparison`,
  `unnecessary_cast`, `if_same_then_else`. The last of those is in the commit
  immediately preceding this document, and has not yet been confirmed by a
  green run. Expect a small number more in the same families. Nothing here
  is a product defect — it is lint debt accumulated while no Rust toolchain
  could be run locally.
* **Once clippy is clean**, run the product gate to completion and confirm
  step 8 (`Verify shipped archive`) executes; it has been skipped every run
  because step 7 failed first.
* **Then**: delete the developer-aid workflows and files before review —
  `.github/workflows/diagnose.yml`, `.github/workflows/format.yml`,
  `tools/annotate-diag.py`, `tools/annotate-text.py`,
  `tools/annotate-chunks.py`, `tools/annotate-elf.py`, and the temporary
  diagnostics in `xtask/src/purity.rs`. Keep `tools/annotate-gate.py`: the
  gate calls it to publish its own evidence.
* **Then**: open the PR to `main` with the real CI evidence, and produce the
  nine-item completion report.
* `docs/STATE.md` still describes the P00-E environment and has not been
  rewritten for P00.

## How to read CI evidence from a sandbox like this one

Job logs and artifacts are on hosts the sandbox cannot reach, so the gate
emits its own evidence as check-run annotations (`tools/annotate-gate.py`
prints the verdict, the case table, every `ARENAOS-*` line per case, and the
failure reasons). Read them with:

```
JID=$(gh api repos/zeromike12/ArenaAIOS/actions/runs/<run>/jobs --jq '.jobs[0].id')
gh api repos/zeromike12/ArenaAIOS/check-runs/$JID/annotations \
  --jq '.[] | "\(.annotation_level)|\(.title)|\(.message)"' \
  | sed 's/\x1b\[[0-9;]*m//g'
```

Annotations are size-limited and a step keeps roughly ten, which is why the
gate emits four combined annotations rather than one per case.
