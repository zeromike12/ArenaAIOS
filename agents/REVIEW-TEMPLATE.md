# Independent phase review — C

- Phase, candidate SHA, tested SHA, prior accepted SHA, reviewer environment/backend.
- Scope check: inspect diff and source, check unrelated changes, dependencies/license and architecture decisions. Confirm source identity and no stale image.
- Review contracts and actual implementation, unsafe/FFI/privilege transitions, error paths, cleanup, permissions, negative cases. Identify any claims not backed by source or tests.
- Rerun canonical quick and targeted required guest/hardware checks where environment permits. Compare receipt/logs and expected case list; verify failed/timeout cases can't pass. Explicitly distinguish inspected evidence from independent reruns; do not claim unavailable tests passed. Check timing budgets and regressions.
- Findings: severity, path/line, reproduction, remediation, blocking yes/no. List missing evidence and any unverified claims. Do not accept on summary alone.
- Recommendation: ACCEPT / NEEDS_FIX / BLOCKED, exact candidate and reasons. M makes final acceptance. If repair required, issue narrow prompt. If accepted, update state and next phase brief only after M approves. Fresh engineer for next phase.
