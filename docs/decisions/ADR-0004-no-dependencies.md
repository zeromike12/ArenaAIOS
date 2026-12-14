# ADR-0004 — Zero third-party runtime dependencies in P00

- **Status:** accepted (P00)
- **Context:** AGENTS.md requires pinned, audited dependencies and no network
  access during ordinary builds. The loader needs UEFI FFI and SHA-256; the
  runner needs a JSON writer.
- **Alternatives:**
  1. Use the `uefi`/`uefi-raw` crates plus `serde_json` — would be reasonable
     eventually, but adds a dependency graph, a license review, and a supply
     chain the P00 reviewer must audit in addition to the new kernel.
  2. Hand-write the small FFI surface and helpers — **chosen**.
- **Decision:** the four product crates have **no external dependencies**.
  UEFI structures are hand-declared in `arena-boot/src/efivar.rs` with
  compile-time offset assertions against the UEFI 2.10 layout. SHA-256 has three
  independent implementations (loader, kernel, host) cross-checked by FIPS
  vectors in host tests. JSON is a tiny writer/parser in `xtask`, tested for
  malformed input.
- **Consequences:** the build works fully offline after provisioning; the
  licence question (pending M) is untouched by dependencies. Review cost is the
  FFI file and the offset assertions rather than an unfamiliar crate tree.
- **Reconsideration trigger:** when a phase needs a substantial protocol
  library (PCI, ACPI parser, filesystem, TLS). Then vendor it, pin the version,
  record the license and add it to the deliberate-dependency list in
  `docs/BUILD-ENVIRONMENT.md`.

