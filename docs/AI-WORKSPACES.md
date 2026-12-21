# ArenaOS AI-native product specification (target)

ArenaOS treats autonomous agents as distinct principals, not scripts impersonating the logged-in human. Arena.ai is the provider-neutral agent control and orchestration service layered above the OS, not the kernel. Early kernel and desktop phases implement generic identity, capability, IPC, resource ownership, and `WorkspaceId` multi-desktop compositor primitives (P04–P15); P27–P31 build the multi-agent workspace product and Ring 3 OS extensibility on them. No model implementation is required for earlier milestones.

## Workspace model

A workspace is a scoped session identity (`WorkspaceId`), one or more virtual displays managed natively by the compositor (built in from P11), an application/process group (`Job`), a private filesystem namespace or scoped storage mounts, a hard resource budget, explicit network/credential grants, and durable task metadata. A human session is a separate principal (typically Desktop 0).

- **Cross-personality workspaces under unified policy:** Agents can run **Native**, **Linux**, or **Windows** (`Personality::Native`, `Personality::Linux`, `Personality::WindowsNt`) applications inside their assigned workspaces under identical kernel capability policies, VFS namespace scoping, and resource quotas (see `docs/ARCHITECTURE.md` and `docs/WINDOWS-PERSONALITY.md`).
- **Default-deny isolation:** Agents do not receive root, host desktop input, arbitrary filesystem access, sibling agents' credentials, clipboard leakage, or unrestricted network access simply by being AI. UI focus, input injection, and display capture are strictly scoped to the authorized `WorkspaceId`.
- **Trusted Host Control Plane:** A visible human-owned control plane can observe authorized workspace activity, Tab-switch into any agent desktop for live visual inspection or direct interactive takeover, return control or pause/revoke grants, and invoke an OS-enforced emergency kill switch — without silently granting blanket authority to agents.

## Target native API (conceptual; exact names/ABI later)

- Create/start/pause-request/stop/destroy workspace, query resources, revoke grants and kill process group. Pause semantics may be cooperative initially; do not imply atomic snapshots of arbitrary external state.
- Launch supported Native, Linux, or Windows apps with scoped identity; capture authorized display regions, route input only to that `WorkspaceId`; access semantic UI tree where supported, without promising semantic trees for every legacy app.
- Mount or grant selected files/directories with read/write policy and lifetime; share artifacts across workspaces exclusively by explicit capability grant or immutable copy handoff; cross-agent messaging through scoped IPC endpoints. No ambient home directory.
- Subscribe to typed task/process/window events, report progress/errors; capture logs without leaking secrets. Credentials broker gives scoped service operations, not raw long-lived credentials where avoidable.
- Human approval for high-impact actions (external communication, purchases, destructive writes, permission escalation, or installing elevated Ring 3 Caplets); visible pending/approved/denied event. Authorization is deterministic outside the model; prompts and web content cannot bypass it. Emergency stop/revocation is enforced by OS services.
- Enforce CPU, memory, disk, process, network and API/model budgets; backpressure and fair scheduling. Separate model availability/failure from OS stability. Run with provider adapters and optional local model support once supported compute exists.

## OS-level AI extensibility

When an agent or human needs a new OS-level capability (such as a custom artifact converter, workflow automation service, semantic UI bridge, or policy filter), ArenaOS extends functionality strictly in Ring 3 through **Arena Caplets** discovered and hot-loaded via the live Service Broker and Arena IDL v1 — never by modifying or hot-patching Ring 0 kernel code. See `docs/AI-EXTENSIBILITY.md` and `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`.

## Experience target: concurrent multi-agent creative pipeline

A human operator opens the workspace manager on **Desktop 0** and launches a concurrent multi-agent creative pipeline across isolated virtual desktops:

- **Desktop 0 (Human):** Primary interactive desktop, workspace manager, Host Control Plane, and approval queue — remains responsive under concurrent multi-agent load.
- **Desktop 1 (Blender Agent — Linux personality):** Runs unmodified Linux Blender in an isolated workspace with read-only reference assets and a scoped output directory, producing 3D scene/mesh artifacts.
- **Desktop 2 (Texturing Agent — Native/Linux/Windows personality):** Receives read-only artifact handoff from Desktop 1's output stage, generates/bakes PBR textures within its own bounded storage and compute budget, and publishes verified texture artifacts.
- **Desktop 3 (Unreal / Engine Project Agent — Windows personality):** Imports handed-off mesh and texture artifacts into a scoped project directory using Windows creative/engine tooling, validates scene assembly, and stages exports for human review.

At any moment, the human uses instant **Tab-switching** in the workspace-native compositor to inspect Desktop 1, 2, or 3 live, take over mouse/keyboard directly to adjust a viewport or dialog, hand control back, or revoke/kill a misbehaving agent without disrupting sibling workspaces or Desktop 0. Work survives app or service restart via durable workspace state with explicit recovery semantics. Agents may use a GUI, structured APIs, Arena Caplets, or accessibility interfaces; neither screenshots nor model output are authority.

## Verification

Positive tests for workspace/app lifecycle across Native/Linux/Windows personalities, instant Tab-switching and live human takeover, scoped input, display capture, authorized files, and cross-workspace artifact handoff; negative tests for cross-workspace handles, filesystem traversal, clipboard/screen/injection leaks, spoofed events, stale/revoked permissions, resource exhaustion, and untrusted model instructions. Audit and approval tests, human Desktop 0 responsiveness under simultaneous multi-agent load, crash/restart recovery, and kill-switch tests. Verify isolation at kernel and service boundaries, not only compositor/desktop separation.
