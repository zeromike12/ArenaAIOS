# Project state — P00-E engineering environment

Date: 2026-12-13
Status: READY_FOR_REVIEW (P00-E infrastructure only — C issued CONDITIONAL ACCEPTANCE with a bounded corrective pass, now executed and re-verified; P00 kernel NOT started, no production claims)
Accepted phase: none (M accepts; P00-E awaits C re-review of the corrective pass, then M acceptance)
Accepted source SHA: none
Current authorized phase: P00-E (permanent engineering environment) — corrective pass executed and genuinely demonstrated
Proposed next phase: P00 Foundation — only after C accepts and M accepts P00-E
Candidate SHA: PR #2 head (`arena/2aba2455-arenaaios`); this commit is docs-only over the corrected-qualification SHA
Corrected tested SHA: `8ac2a5b7b7e707b5a1c4a56f7bd498c420ba754c` (adds the in-job artifact-verification step) — full gate <https://github.com/zeromike12/ArenaAIOS/actions/runs/49147049641> (workflow_dispatch, success, job wall 93 s, includes `Verify shipped artifact` success, artifact `p00e-qualification-a1` id 16689438327, 221737 B) AND quick check <https://github.com/zeromike12/ArenaAIOS/actions/runs/49147036080> (push, success, 39 s, no hang case, manifest 36 entries, artifact `p00e-quick-a1` id 16689228717, 152347 B) AND PR gate <https://github.com/zeromike12/ArenaAIOS/actions/runs/49147042295> (pull_request → main, success, 64 s, artifact id 16689243696). Corroborating corrected-infra runs on `7499bbbd467491ba8a4e1c3ece3e9fc428842d98`: full <https://github.com/zeromike12/ArenaAIOS/actions/runs/49146034715> (69 s, artifact id 16689616529), quick 49146020615 (39 s), PR gate 49146395289 (86 s, merge `5481389a`); one superseded PR run (49146963476) was cancelled by concurrency when a newer push arrived — expected, not a failure. Baseline qualification `86e29ab6fe547f5f37f64ce47282305c8a8f3b56` (run 49084720085) remains valid for the pre-corrective record.

Corrective-pass deltas vs the baseline record (C's six items):
1. Portable triggers — qualification runs on workflow_dispatch, push to main, and pull_request to main (same-repo heads only; fork PRs never execute jobs); quick.yml runs on push to `arena/**` and `main`; no per-branch workflow edits needed; main documented as authoritative; least privilege, concurrency, SHA-pinned actions retained.
2. Hardened verdicts — `infra/classify.sh` requires exact whole-line markers (CR-normalized) plus the exact QEMU exit (33/35/124/63); firmware-only timeouts, rc137 kills, wrong/missing markers → UNEXPECTED; `infra/test-classify.sh` = 29 bounded host-side negative regression tests, run as a CI step before any guest boots; guest execution remains the authoritative mechanism.
3. Fail closed — `tools/summarize.py` exits 1 on incomplete/inconsistent/stale evidence (exact receipt set, classification+exit match, commit identity vs GITHUB_SHA, mandatory hashes, all step return codes, doctor OK, lock_drift=false); artifact upload stays `if: always()`; fresh `rm -rf out` each run; 10 synthetic fail-closed tests executed locally.
4. Build/artifact integrity — `cargo build --locked` everywhere; lock drift fails the job; freestanding ELF + 3 EFIs + `tools/verify-artifact.sh` shipped inside the artifact; `artifact-hashes.sha256` paths resolve from the extracted directory; `tools/verify-artifact.sh <dir> full` independently verifies (sha256sum -c + summary verdict); doctor records exact dpkg versions; no bit-for-bit reproducibility claims (serials stable across runs, PE/ESP hashes vary).
5. Performance — `quick.yml` (39 s, no 30 s hang) for routine branch iteration; full gate unchanged and still runs the hang case.
6. Qualification executed — three green runs on the corrected infrastructure (above); PR #2 opened targeting main, NOT merged (M integrates).

Evidence (retrieved and inspected this session):
- Annotations via `api.github.com` check-runs API: overall=PASS with commit, cache state, manifest entry count (43 full / 36 quick), all measured timings; per-case verdicts with commit + efi/image/serial/firmware sha256; `doctor_result=OK`.
- Artifacts (downloadable from any unrestricted network): `bin/` (fixture-freestanding + success/fail/hang.efi), per-case JSON receipts (classification, expected/actual exit, marker facts, commit), raw serials + OVMF debugcon + QEMU stderr, ESP images, readelf/file/objdump outputs, `Cargo.lock.after-build`, `test-classify.log`, `doctor.log` (incl. exact dpkg versions), `timings.env`, `summary.json`, `verify-artifact.sh`, `artifact-hashes.sha256` (43 entries, OUT-relative).
- Known channel limitation (documented, not hidden): this sandbox's egress allowlist blocks artifact/log download hosts; annotations and `api.github.com` carry the core results; artifact download needs a browser (C verified the baseline archive this way).

Permanent rule (AGENTS.md item 21; also TESTING.md and WORKFLOW.md): an agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. Environment diagnosis must be bounded — run `tools/doctor.sh`, then use the established infrastructure instead of repeatedly searching for alternative toolchain sources. All original testing integrity and acceptance requirements remain in effect; a written workflow without an executed run is not evidence.

Blocker history: `docs/P00-BLOCKED.md` (original sandbox toolchain/emulator evidence) is preserved; it is superseded for provisioning purposes by the approved CI environment (no system packages were installed in this sandbox; QEMU TCG explicitly selected; KVM available on GH runners but not used and not claimed).

Open decisions: license (pending M), reference hardware, backend matrix for later phases, access/push policy for `main` (this session pushed only the platform candidate branch `arena/2aba2455-arenaaios`; no force-push, no merge to `main`).

After C accepts the corrective pass and M accepts P00-E, C updates accepted state; a fresh agent implements P00 from the tested SHA using `docs/BUILD-ENVIRONMENT.md` and `docs/TESTING.md`. Do not overwrite an accepted SHA with an unreviewed candidate. Only the current approved task is permitted.
