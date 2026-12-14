# ADR-0002 — One validation implementation, run by producer, consumer and tests

- **Status:** accepted (P00)
- **Context:** A boot handoff is a trust boundary. The usual failure mode is
  producer/consumer drift: the loader starts setting a field the kernel does
  not check, or the kernel trusts a pointer the loader never validated.
- **Alternatives:**
  1. Duplicate validation in loader and kernel — rejected: drift is guaranteed
     eventually and no test can prove agreement.
  2. Validate only in the kernel — rejected: a bad handoff would then be
     discovered after `ExitBootServices`, where the loader can no longer print
     firmware diagnostics.
  3. One pure `validate` in the shared `arena-abi` crate, called by the loader
     as a pre-flight, by the kernel at entry, and by host unit tests —
     **chosen**.
- **Decision:** `arena_abi::validate::validate` is the single implementation.
  It is pure (no I/O, no allocation), bounds-checks every dereference, and its
  rejection reasons are stable tokens used verbatim in serial evidence.
  `validate_in_region` exists so host tests can substitute the region holding
  their synthetic descriptor arrays; production always calls `validate`, which
  pins the region to the fixed loader arena.
- **Consequences:** a handoff the kernel would reject never reaches the kernel
  (loader pre-flight, with `reason=preflight:<token>`). Tests cover every
  reason, positive and negative. Adding a field means adding a rule in one
  place plus a test.
- **Reconsideration trigger:** if validation must differ per phase (for example
  because P02 changes the mapping model), extend the shared implementation with
  explicit versioned behaviour instead of branching copies.

