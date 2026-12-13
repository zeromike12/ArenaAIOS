# ADR-0001 — UEFI loader embeds and maps the kernel (no `LoadImage`)

- **Status:** accepted (P00)
- **Context:** P00 must produce a genuine UEFI application that loads a
  *separate* Rust kernel ELF, establishes a documented handoff, exits boot
  services and transfers control. The firmware offers `LoadImage`/`StartImage`,
  which would run the kernel as another UEFI application in firmware-managed
  memory with boot services still active — the opposite of the contract.
- **Constraints:** no network access at build/test time (dependencies must be
  vendored or absent); firmware quirks must be diagnosable from evidence; the
  loader must work under OVMF/TCG and be reviewable by one engineer.
- **Alternatives:**
  1. `LoadImage` + `StartImage` — rejected: boot services stay live, memory is
     firmware-chosen, and the kernel would run in a firmware environment.
  2. Read the kernel from the ESP at runtime via the Simple File System
     protocol — rejected for P00: a second firmware subsystem on the critical
     path, no compile-time guarantee the kernel matches the loader, and image
     hashing would be weaker (`BuildInfo`/`exit-boot-services` ordering).
  3. Embed the kernel in the loader (`include_bytes!`) and map it ourselves —
     **chosen**.
- **Decision:** `xtask build` compiles `arena-kernel`, then regenerates
  `arena-boot/src/kernel_blob.rs` with `include_bytes!`, then builds the
  loader. The loader validates the ELF with `arena_abi::elf`, reserves an
  identity-mapped window, copies segments itself, hashes the *loaded memory*,
  fills and pre-validates `BootInfo`, calls `ExitBootServices`, and jumps.
- **Consequences:**
  - Loader and kernel are built together and shipped as one PE/ELF pair; the
    image contains exactly one `\EFI\BOOT\BOOTX64.EFI` plus the embedded
    kernel window.
  - A kernel that does not satisfy the loader contract fails at *boot* with a
    specific token, and `xtask` also fail-closes at build time on shape errors.
  - Regenerating a source file during the build is intentional and the file is
    committed (with an empty placeholder) so a plain `cargo build` links.
  - P07 (native executable lifecycle) will add a real file-loaded user program;
    this loader remains kernel-only.
- **Reconsideration trigger:** when a second stage image, modules or a
  filesystem-loaded kernel become necessary, or when P02 page tables require
  the kernel to own its own address space before `ExitBootServices`.

