# ADR-0006 — Evidence format: raw serial + JSON receipts + manifest

- **Status:** accepted (P00)
- **Context:** `docs/TESTING.md` requires raw logs, structured receipts,
  artifact hashes and a fail-closed gate. P00-E used a similar shape for
  infrastructure fixtures; P00 needs the same rigor for product boots.
- **Decision:**
  - Every boot writes its **raw serial** to `out/<lane>/serial/<case>.log` and
    the receipt records its SHA-256.
  - `receipts/<case>.json` records the exact QEMU command, image/loader/
    firmware hashes, actual status, timeout flag, per-guest-case verdicts and
    marker counts.
  - `summary.json` aggregates cases and the gate's decisions including
    `failure_reasons`; it is written **after** a gate pass/fail decision.
  - `artifact-hashes.sha256` covers every file in the archive; `verify.sh`
    ships inside it and re-checks manifest + summary independently.
  - `xtask verify <dir>` performs the same checks from outside the archive.
- **Fail-closed rules:** a missing case, an extra/duplicate receipt, a stale
  receipt (commit mismatch), a tampered log (hash mismatch), an unexpected
  classification, a missing required timing or an exceeded budget all make the
  gate exit non-zero. The archive is still uploaded for diagnosis.
- **Consequences:** the reviewer can verify an archive without trusting the
  runner's prose. Negative cases are explicit, testable code
  (`xtask/src/verify.rs`), not a claim.
- **Reconsideration trigger:** if evidence volume grows (many phases), move to
  content-addressed storage for logs while keeping the manifest contract.

