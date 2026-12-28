# Support and limits

- The process supervisor requires its documented native facilities. POSIX group
  supervision does not cover descendants that detach; a dead supervisor alone
  does not certify retirement. Windows uses Job objects and fails if membership
  cannot be established. See [coordination](coordination.md).
- Host reservations are cooperative estimates, not enforced CPU, memory or disk
  limits. Linux cgroup visibility and stable mount topology matter. On macOS the
  shared scheduler admits at most one active job. See
  [coordination](coordination.md#executor-capacity).
- Source adapters report bounded syntax facts. Dynamic Python behavior,
  excluded gitlinks and unsupported adapter capabilities remain outside their
  results. See [architecture](architecture.md).
- Isabelle lexical/session comparisons do not build sessions or establish proof
  or runtime equivalence. Isabelle2026 is the documented native target; other
  installations require independent validation. See [Isabelle](isabelle.md).
- Binary inspection does not authenticate the toolchain or prove a Python
  extension's ABI and allocator boundary. See [build policy](../build_policy/README.md).

Consult the exact revision's CI receipts for tested environments. A local
portable test or an available API is not evidence that every platform was run.
