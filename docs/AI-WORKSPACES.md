# ArenaOS AI-native product specification (target)

ArenaOS should treat autonomous agents as distinct principals, not scripts impersonating the logged-in human. Arena.ai is the proposed provider-neutral agent control/runtime service layered above the OS, not the kernel. Early kernel phases implement generic identity, capability, IPC and resource primitives; P29–33 build the product on them. No model implementation required for earlier milestones.

## Workspace model

A workspace is a scoped session identity, virtual display(s), application/process group, private filesystem namespace or scoped storage, resource budget, network/credential grants and durable task metadata. A human session is a separate principal. Agents can run native or Linux-personality apps under the same capability policy. They do not get root, host desktop input, arbitrary file access, other agents' credentials or unrestricted network access simply by being AI. UI focus and display capture are scoped. A visible host control plane can observe authorized activity and intervene, not silently grant blanket authority.

## Target native API (conceptual; exact names/ABI later)

- Create/start/pause-request/stop/destroy workspace, query resources, revoke grants and kill process group. Pause semantics may be cooperative initially; do not imply atomic snapshots of arbitrary external state.
- Launch supported apps with scoped identity; capture authorized display regions, route input only to that workspace; access semantic UI tree where supported, not promise it for every legacy app.
- Mount or grant selected files/directories with read/write policy and lifetime; share artifacts by explicit grant/copy; cross-agent messaging through scoped endpoints. No ambient home directory.
- Subscribe to typed task/process/window events, report progress/errors; capture logs without leaking secrets. Credentials broker gives scoped service operations, not raw long-lived credentials where avoidable.
- Human approval for high-impact actions (external communication, purchases, destructive writes, permission escalation); visible pending/approved/denied event. Authorization is deterministic outside model; prompts and web content cannot bypass it. Emergency stop/revocation enforced by OS services.
- Enforce CPU, memory, disk, process, network and API/model budgets; backpressure and fair scheduling. Separate model availability/failure from OS stability. Run with provider adapters and optional local model support once supported compute exists.

## Experience target

Human opens a workspace manager, creates three agent desktops, grants one read-only reference data, another a project folder and third a limited task. Agents work independently, can be viewed by human, and deliver files through controlled handoff. Human desktop remains responsive. Closing one agent revokes its access and stops its work without disrupting another. Work survives service restart via durable state with explicit recovery semantics. Agents may use a GUI, structured APIs or accessibility interface; neither screenshots nor model output are authority.

## Verification

Positive tests for workspace/app lifecycle, input, capture, authorized files and artifacts; negative tests for cross-workspace handles, filesystem traversal, clipboard/screen/injection leaks, spoofed events, stale/revoked permissions, resource exhaustion and untrusted model instructions. Audit and approval tests, human responsiveness under simultaneous load, restart/recovery and kill-switch tests. Verify isolation at kernel/service boundaries, not only desktop separation.
