# ArenaOS OS-Level AI Extensibility Specification ("Arena Caplets")

Status: Architectural contract (approved baseline per `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`; foundations in P06/P08/P13/P15, full Caplet synthesis, verification, hot-load, and rollback pipeline in P30).

## 1. Core thesis and hard privilege boundary

ArenaOS enables autonomous agents and human operators to extend the operating system at runtime — creating new system services, format/artifact converters, semantic UI adapters, workflow automations, protocol bridges, and workspace policy helpers — **without rebooting and without ever modifying Ring 0 kernel code**.

- **Ring 3 Arena Caplets:** Every AI-synthesized or dynamically added OS capability executes as a **capability-isolated Ring 3 service** ("Arena Caplet") managed by the Service Broker inside its own kernel `Job`/`Workspace` with explicit resource budgets and typed IPC interfaces.
- **Zero Ring 0 AI patching:** No agent, model, or Caplet may modify kernel memory, patch kernel code, load dynamic kernel modules, access raw physical memory/MMIO, or bypass kernel capability checks. Ring 0 remains immutable after verified boot (enforced by hardware privilege rings, W^X/NX page tables, and the absence of any dynamic Ring 0 module loader).

## 2. Typed introspection: Arena IDL v1 and live Service Broker

Safe programmatic extensibility requires machine-readable, strongly typed contracts rather than ad-hoc scraping or undocumented binary layouts (`AGENTS.md` #7):

- **Arena IDL v1 (`P13`):**
  - Declarative schema format defining service interfaces, explicit semantic versions, fixed-width scalar types, bounded byte/vector sizes, deterministic error enums, cancellation semantics, and explicit capability handle transfer types and rights.
  - Never exposes Rust private struct layouts as stable ABI; generates deterministic client/server stubs and runtime validators for Rust and C/C++.
- **Live Service Broker (`P08` core, `P15` live introspection, `P30` Caplet lifecycle):**
  - Maintains the authoritative registry of active native services and registered Arena Caplets, their `Arena IDL v1` schemas, version numbers, health states, and capability-routing policies.
  - **Least-privilege introspection:** A workspace or agent querying the Service Broker sees **only** the interfaces and metadata authorized by its workspace policy. Introspection is strictly read-only and never leaks hidden services, secrets, or sibling workspace handles.

## 3. Caplet package and manifest specification

Every Arena Caplet is packaged as an immutable artifact bundle consisting of:

1. **Executable binary:** Verified ELF64 binary compiled with the pinned Native SDK (`P13`), adhering to W^X/NX and native ABI v1.
2. **Declarative manifest (`caplet.manifest`):**
   - **Identity:** `caplet_id`, semantic version, target `arena_idl_version`, SHA-256 content digest of the binary and IDL files.
   - **Exported interfaces:** One or more `Arena IDL v1` interface names and versions this Caplet implements.
   - **Required capabilities (default-deny):** Explicit, narrow list of required IPC service bindings, scoped directory/artifact mounts (`read-only` or `read-write`), and optional network endpoints. Anything not declared is denied by the kernel and Service Broker.
   - **Hard resource budgets:** Maximum memory (`Vmo`/RSS bytes), CPU quota/shares, maximum threads/processes in the Caplet `Job`, maximum capability table slots, IPC queue depth, and optional storage/network rate caps.
   - **Verification suite:** Deterministic positive functional/contract tests and negative boundary tests that exercise the exported IDL interface.

## 4. Sandboxed synthesis, verification, hot-load, and rollback pipeline (`P30`)

Every candidate Caplet — whether written by a human developer or synthesized by an AI agent — MUST pass the same deterministic 7-stage pipeline before serving any live client:

1. **Introspect:** The author/agent queries the Service Broker for authorized `Arena IDL v1` schemas and existing service contracts.
2. **Sandboxed Build:** Source code is compiled inside an ephemeral, network-denied (or strictly pinned-toolchain) build workspace using the pinned Native SDK, producing a reproducible ELF64 binary and manifest.
3. **Automated Contract & Isolation Verification:** A deterministic verification harness spawns the candidate Caplet in a throwaway test workspace granted **only** its declared capabilities and runs:
   - **Positive contract tests:** IDL message encoding/decoding, expected RPC outputs, boundary payload sizes, cancellation, and clean peer-exit handling.
   - **Negative security & isolation tests:** Malformed/truncated IDL payloads, oversized buffers, attempts to open undeclared capabilities or escape scoped mounts, stale/forged handle handling, resource-budget exhaustion (memory/handle/CPU ceilings), and crash recovery.
   - Any failing test, unhandled fault, or resource violation **rejects the candidate automatically** (fail closed).
4. **Manifest Attestation:** Upon 100% pass, the verification harness produces a tamper-evident attestation binding the exact binary SHA-256, manifest hash, IDL schema hash, resource budget, and verification receipt (test count, pass status, raw log digest, monotonic timestamp).
5. **Deterministic Policy & Human Approval Gate:**
   - The policy engine inspects the attested manifest's requested capabilities and service-binding scope.
   - Strictly sandboxed, workspace-local Caplets with zero external network and zero privileged mounts may be admitted under explicit pre-authorized workspace policy.
   - Any elevated request — including writes outside workspace scratch, cross-workspace service exposure, external network access, credential-broker access, or replacing an existing service binding — **requires explicit human approval** via the trusted Host Control Plane UI (outside the model's reach).
6. **Live Hot-Registration (Zero Reboot):**
   - The Service Broker atomically registers the attested Caplet version, launches it inside a fresh, capability-isolated Ring 3 `Job` with hard kernel-enforced resource budgets, verifies its readiness handshake, and activates routing for authorized clients without rebooting the OS or disrupting unrelated workspaces.
   - Existing in-flight clients on a previous version drain cleanly or receive explicit versioned channel transitions.
7. **Health Monitoring, Revocation & Atomic Rollback:**
   - The Service Broker continuously monitors Caplet liveness, crash frequency, IDL protocol conformance, and resource-budget violations.
   - On repeated fault, budget breach, attestation revocation, or human emergency kill-switch, the Service Broker **atomically rolls back** routing to the previous known-good attested version (or cleanly deregisters the service, returning explicit `Unavailable`/`Revoked` errors to clients — never silent fallback or pretend success), terminates the Caplet's `Job`, zeros/reclaims all memory and handles, and records an immutable audit event.

## 5. Security invariants and threat model

- **Zero Ring 0 AI patching:** Enforced structurally by hardware privilege rings, immutable kernel page tables, and zero dynamic kernel code loading.
- **No ambient authority:** A Caplet starts with an empty capability table populated exclusively from its attested, policy-approved manifest. Process IDs and service names are never permissions.
- **Prompt-injection containment:** Untrusted web content, files, or adversarial LLM outputs can propose Caplet source code or manifests, but:
  - Cannot disable or bypass the sandboxed build or verification harness.
  - Cannot forge binary/manifest attestation hashes.
  - Cannot expand capabilities after verification (the Service Broker enforces exact manifest hash matching at launch).
  - Cannot spoof or click through the human Host Control Plane approval UI.
- **Blast-radius containment:** A buggy, hung, or malicious Caplet can exhaust only its own bounded Ring 3 `Job` budget; it cannot panic the kernel, starve Desktop 0, read sibling workspace memory, or persist outside granted storage.
- **Full auditability:** Every introspection query, build digest, verification receipt, human approval/denial, hot-load, upgrade, fault, and rollback is recorded in the OS append-only audit log with monotonic timestamps and principal IDs.

## 6. Verification gates (`P30`)

### Positive verification
- Agent introspects live Service Broker schemas, synthesizes a valid Ring 3 Caplet against `Arena IDL v1`, builds it in a sandboxed workspace, passes automated positive/negative contract verification, obtains attestation and policy/human approval, hot-loads it without OS reboot, serves live requests from an authorized client workspace, upgrades to v2 cleanly, and executes an explicit rollback back to v1 with verified traffic restoration.

### Negative verification (fail-closed)
- **Tampered binary or manifest:** Modifying a single byte of the binary or expanding a capability in the manifest after attestation is rejected at load time.
- **Failed contract/isolation test:** A Caplet that panics on malformed IDL input, exceeds its memory/handle budget, or attempts an undeclared file/service access fails verification and is never registered.
- **Approval bypass / prompt-injection attempt:** An agent or untrusted client attempting to auto-approve an elevated Caplet or invoke an unauthorized Service Broker registration endpoint is denied and audited.
- **Runtime crash & automatic rollback:** Injecting a fatal fault (e.g., invalid pointer dereference or infinite allocation loop) into a live Caplet triggers containment, `Job` termination, memory reclamation, and atomic rollback to the last known-good version (or explicit `Unavailable` error) while Desktop 0 and sibling workspaces remain unaffected.
- **Ring 0 immutability check:** Confirm no Caplet interface, syscall, or Service Broker endpoint exists to write kernel text/data or load Ring 0 code.

## 7. Explicit non-claims

- **Not a kernel driver synthesizer:** Arena Caplets do not generate or hot-load Ring 0 hardware drivers, interrupt handlers, or page-table managers.
- **Not formal verification of arbitrary semantics:** Automated contract and isolation verification proves interface conformance, resource bounds, and capability containment against tested suites — not mathematical perfection of arbitrary user business logic.
- **No silent privilege escalation:** Automated AI extensibility never removes human authority over elevated capabilities, external side effects, or kill-switch revocation.
