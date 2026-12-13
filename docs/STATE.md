# Project state — P00-E engineering environment

Date: 2026-12-13
Status: READY_FOR_REVIEW (P00-E infrastructure only — C review required; P00 kernel NOT started, no production claims)
Accepted phase: none (M accepts; P00-E awaits C review, then M acceptance)
Accepted source SHA: none
Current authorized phase: P00-E (permanent engineering environment) — executed and genuinely demonstrated
Proposed next phase: P00 Foundation — only after C reviews and M accepts P00-E
Candidate SHA: HEAD of `arena/2aba2455-arenaaios` after this commit (docs-only delta over the tested SHA; diff = this file + docs/BUILD-ENVIRONMENT.md results section + docs/P00-BLOCKED.md note)
Tested SHA: `86e29ab6fe547f5f37f64ce47282305c8a8f3b56` — GitHub Actions run <https://github.com/zeromike12/ArenaAIOS/actions/runs/49084720085> (run #5, conclusion success, job wall 70 s, artifact `p00e-qualification-a1` id 16663193295, 216103 B, not expired). Corroborating full passes on `e7ed7bc` (run 49084205840 attempt 1 = cold provisioning, attempt 2 = cached provisioning).

Evidence (retrieved and inspected this session):
- Annotations via `api.github.com` check-runs API (7 on the tested SHA): `doctor_result=OK`, per-case verdicts with commit + efi/image/serial/firmware sha256, all measured timings, overall=PASS.
- Artifact `p00e-qualification-a1` (downloadable from any unrestricted network): `doctor.log`, `timings.env`, per-case JSON receipts, raw serial + OVMF debugcon + QEMU stderr logs, ESP disk images, `readelf`/`file`/`objdump` outputs, `Cargo.lock.after-build`, `artifact-hashes.sha256` (31 files), `summary.json`.
- Known channel limitation (documented, not hidden): this sandbox's egress allowlist blocks `results-receiver.actions.githubusercontent.com`, `objects.githubusercontent.com` and Azure blob artifact hosts, so artifact bytes and step logs are not downloadable from inside the sandbox; annotations and `api.github.com` are reachable and carry the core results.

Permanent rule (AGENTS.md item 21; also TESTING.md and WORKFLOW.md): an agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. Environment diagnosis must be bounded — run `tools/doctor.sh`, then use the established infrastructure instead of repeatedly searching for alternative toolchain sources. All original testing integrity and acceptance requirements remain in effect; a written workflow without an executed run is not evidence.

Blocker history: `docs/P00-BLOCKED.md` (original sandbox toolchain/emulator evidence) is preserved; it is superseded for provisioning purposes by the approved CI environment (no system packages were installed in this sandbox; QEMU TCG explicitly selected; KVM available on GH runners but not used and not claimed).

Open decisions: license (pending M), reference hardware, backend matrix for later phases, access/push policy for `main` (this session pushed only the platform candidate branch `arena/2aba2455-arenaaios`; no force-push, no merge to `main`).

After C review and M acceptance, C updates accepted state; the P00 agent resumes from the tested SHA using `docs/BUILD-ENVIRONMENT.md` and `docs/TESTING.md`. Do not overwrite an accepted SHA with an unreviewed candidate. Only the current approved task is permitted.
