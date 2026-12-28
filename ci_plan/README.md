
`ci_plan.workspace.run_workspace` executes one Cargo test selection with libtest
capture enabled, compares Cargo's ordered harnesses across the ordinary list,
ignored-only list and execution, and requires each selected library to have a
passing test. Empty conventional binaries and integration targets are allowed
only for an unqualified `--workspace` run; empty doc-test harnesses are allowed.
Custom manifest binary paths that cannot be distinguished from libraries fail
closed. Listed test names, ignored status, passed/failed/ignored/measured counts
and exit status are checked; the filtered-out count is parsed but cannot be
re-derived from a filtered listing. The wrapper rejects unsupported output modes
and does not establish test adequacy. It handles `cargo miri test` with the same
protocol, but that platform-specific path requires a real Miri validation.

`ci_plan.acceptance.validate` checks a full authenticated plan, exact target
receipts, local `origin/main` ancestry and explicitly requested old-path
removals. Its caller must independently authenticate hosted CI results and
refresh `origin/main`; bytes supplied by an untrusted caller are not proof of
CI origin. A scoped or documentation-only plan does not close this gate.

`ci_plan.claim.acquire` and `release` provide a separate POSIX private-directory
CAS claim, not a second resource scheduler. The caller supplies a fresh random
generation for each acquisition. A live or unidentifiable owner remains held
after expiry; replacement requires expiry and confirmed same-host, same-boot
owner death. Claims do not attest descendant-process retirement or protect
against hostile processes under the same account.
