# Initial risk register (C)

These are engineering risks, not claims that new code has failed. Each phase owner updates relevant entries with actual evidence, severity, owner and next action. Escalate architecture/security/test changes to C/M.

| ID | Risk | Mitigation / trigger |
|---|---|---|
| R01 | Agents overrun scope or rewrite working modules | Phase prompt excludes adjacent work, one owner, short checkpoints, diff review and no next phase without M. |
| R02 | Long sessions lose context or repeat failed approaches | Repo is the context source; state, ADRs, small commits, explicit handoff; fresh session per phase or at coherent checkpoint. Stop repeated attempts after blocker budget. |
| R03 | Tests consume hours or run stale artifacts | P00 runner, P08 optimization, timings, cached builds, guest batching, hard watchdog, manifests, fixed VM spec. |
| R04 | Emulator behavior differs from hardware | Backend-specific gates, explicit KVM/TCG evidence, small repros, hardware qualification where required. No fallback masquerading as pass. |
| R05 | Kernel corruption, unsafe Rust, ABI bugs | Safety invariants, W^X, guard pages, bounded copies, architectural audits, adversarial tests and independent review. |
| R06 | Scheduler/FPU/SMP hidden state races | Early single-core correctness; context isolation and fault tests, explicit CPU feature policy; SMP stress and concurrency modeling. |
| R07 | Capability system too complex or bypassed | Simple typed rights/lifetime model, explicit transfer, no ambient device access, negative cross-process/workspace tests. |
| R08 | Linux ABI unexpectedly broad | Static to dynamic to GUI; select concrete binary fixtures, differential Linux tests; no Linux kernel import, track syscall/semantic coverage. |
| R09 | Native ecosystem/compiler ports too costly | Use ELF and known compilers, narrow C ABI, proven ports; license tracking, reproducible build recipes. |
| R10 | GPU/display stack bottleneck | GOP -> user compositor -> software Mesa -> one virtual acceleration path -> selected physical GPU. Track actual acceleration, not renderer labels. |
| R11 | Hardware diversity and firmware quirks | One reference physical machine/dedicated disk, PCI/ACPI/USB/NVMe first, explicit support matrix; defer vendor GPU, Wi-Fi and power management until scoped. |
| R12 | Storage loss or update brick | Separate test media, verified flush/error semantics, recovery/rollback, crash/power-cut tests, signed updates. |
| R13 | Security gaps in autonomous agent actions | Per-workspace identities/quotas, brokered credentials, capability grants, audit and human approvals, injection resistance, emergency stop. |
| R14 | AI workloads starve human desktop | Fair scheduler, bounded resources and backpressure; test simultaneous desktops and explicit budgets, reserve human responsiveness. |
| R15 | Performance marketing outruns evidence | Pinned equivalent Linux baseline, comparable security/functionality, p95 and workload benchmarks, report losses too. |
| R16 | Dependency, license and supply chain exposure | M selects license, lock dependencies, review licenses/patches, separate third-party code/data, signed packages, vulnerability tracking. |
| R17 | Agents lack correct tools or access | Doctor reports versions, host capabilities, firmware, disk/memory and acceleration; portable command interface. No credential guesses or destructive setup. |
| R18 | Mainline gets broken / uncontrolled concurrent edits | One writer and one accepted base, small commits, CI/review; explicit pause/revert if gate fails. No concurrent feature ownership or forced push. |
| R19 | Browser and daily-driver scope explodes | Reuse existing browser via compatibility or deliberate port; supported workflows and versioned compatibility catalog; no write-your-own engine. |
| R20 | Local model GPU support is conflated with graphics | Graphics API support does not imply compute acceleration. Provider-neutral agent runtime works with remote models first; separate compute driver/library milestones. |
| R21 | AI agent service leaks secrets or trusts untrusted content | Credentials stay in broker; typed policy evaluated outside model; workspace-bound access; user confirms high-impact actions, audit with redaction. |
| R22 | False completion due to persuasive agent summaries | Actual commit, logs and reproduction; reviewers inspect source and rerun; accepted status belongs to M. No claim based solely on agent report. |
| R23 | Handwritten UEFI ABI/table offsets are wrong or firmware-dependent | C independently audits spec field order, signatures and entry ABI; product boots exercise file/GOP/map/exit calls; keep all unsafe UEFI FFI localized. |
| R24 | Fixed ELF physical address or identity-map assumption fails outside QEMU | P00 reports the exact 2 MiB ET_EXEC placement and UEFI mapping assumption; P01/P02 cannot assume portable mapping without hardware/firmware evidence. |
| R25 | Memory-map buffer too small on fragmented firmware | Current 256 KiB buffer fails closed; collect map-size telemetry and implement a bounded pre-EBS grow/retry before broader firmware support. |
| R26 | Stale or contradictory test evidence yields false green | Require exact case sets, case/image/component/commit hashes, unique whole-line markers, nested plus outer manifests, and actually executed guests. Continue synthetic negative verifier regressions. |

## Open decisions before or during P00

The repository and approved CI runner are established. The license remains M's decision before publication; reference hardware and later backend support remain open. C must independently review UEFI ABI declarations, ELF loading/placement, stack and interrupt entry state, handoff, exit retry, guest evidence and timings. P00 TCG evidence does not establish physical hardware behavior. No broad Linux/hardware compatibility or performance advantage is claimed.
