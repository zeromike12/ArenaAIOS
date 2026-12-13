# PXX — <single phase or approved slice>

Issued by C; authorized by M: <decision/date>. Repository: <new repo>; accepted base SHA: <sha>. Active owner: <agent/session>. Read AGENTS.md, state, relevant contracts and previous handoff.

## Outcome
One sentence of visible behavior and why needed.

## Allowed scope / exclusions
Concrete modules and interfaces allowed; list adjacent phases explicitly excluded. No unrelated rewrites or dependency changes.

## Implementation sequence
3–6 coherent vertical checkpoints. For each: code, relevant quick/guest check, commit. Record architecture changes as ADRs. Identify unsafe invariants, privilege boundary, error and recovery behavior. No speculative functionality.

## Acceptance matrix
| ID | Expected observable behavior | Required backend | Command / fixture | Evidence |
|---|---|---|---|---|
| PXX-01 | positive | host/guest/hardware | define | receipt/log |
| PXX-02 | negative/isolation | define | define | define |
| PXX-03 | prior regression | define | define | define |

Specify budgets, artifact identities, comparison baseline, prior regressions and unavailable-backend policy. If required evidence is missing, block rather than weaken tests. Explicitly label any non-gate diagnostics.

## Delivery
Commit and tested SHA, status, actual results, diffs, risks/limitations, reproduction, state and handoff. C reviews independently; M accepts. Stop at the gate. If blocked, preserve minimal repro and stop repeated attempts rather than changing scope. No next-phase edits.
