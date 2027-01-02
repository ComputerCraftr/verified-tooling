
`ci_plan.workspace.run_workspace` executes one Cargo test selection with libtest
capture enabled, compares Cargo's ordered harnesses across the ordinary list,
ignored-only list and execution, and requires each selected library to have a
passing test. Empty conventional binaries and integration targets are allowed
only for an unqualified `--workspace` run; empty doc-test harnesses are allowed.
An explicitly identified integration source containing only ignored tests may be
listed in `ignored_only_harnesses`, provided `required_passing_harnesses` names
at least one distinct harness that passes. These exact source identities omit
the executable path, such as `tests/stress.rs` and `unittests src/main.rs`.
Ambiguous identities fail closed. The listed, ignored and execution sections must
still agree, and ignored tests never contribute to the passing count. Both
options default to empty and are accepted by `run_workspace` and
`validate_workspace`.

For separately captured streams, `run_workspace(..., split_streams=True)` binds
Cargo's stderr harness boundaries in order to libtest sections on stdout. The
`validate_workspace_split` entry point accepts three `(stdout, stderr)` pairs
and uses the same inventory and outcome checks. Boundaries on stdout, libtest
records on stderr, and missing, duplicate or extra sections are refused.
`incidental_empty_harnesses` may name exact `unittests` source identities for
empty binaries selected by explicit Cargo flags. Each named harness must exist
uniquely and contain no tests. The aggregate and required owners must still
pass. These options are empty by default.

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

### Scheduling while a macOS lane is queued

`ci_plan.landing.queued_macos_acquisition` gives scheduling advice for one
exact selected macOS lane while its authenticated job is queued with no runner
or steps. The caller authenticates the run and observation and checks for an
existing authenticated local execution. A matching existing execution prevents
a duplicate. An unknown lookup must raise rather than report absence.

This advice is not a cancellation, a hosted verdict, or permission to bypass
branch protection. Landing still requires `assess_landing` and its independently
authenticated cancellation, coverage and branch-rule checks.

### Local landing after runner acquisition failure

Use `ci_plan.landing.assess_landing` only outside the hosted verdict. Supply the
trusted selected plan, original per-job results, complete expanded matrix from
`workflow_targets`, and all server-required check results. Unknown protection
rules block substitution. Supply the expected lane from the authorized source
and workflow configuration, including the tooling gitlink, manifest digest,
environment and complete expected passing test and target IDs.

The trusted host adapter must authenticate run, attempt and job metadata before
reporting `runner_not_acquired`. A cancellation with no runner and no steps
alone cannot establish the cause. The execution resolver must verify the
receipt against an independent trusted digest or signature, parse its actual
coverage and bind host, execution, source and lane to that provenance. Never
construct observed fields from expected values. Unauthenticated JSON is
insufficient. A different hosted run needs a distinct successful job.
Keep the original run, substitutions and local decision together. A returned
decision never changes GitHub status or grants permission to bypass branch rules.

### Required CI verdict

For a fixed, nonempty job set, put one always-run job named `Required CI verdict`
outside the matrix in the canonical workflow. Set its dependencies to every
required producer. Pass the real `toJSON(needs)` through `CI_NEEDS_JSON` and
invoke `python -B -m verified_tooling.ci_plan.verdict --require quality process freebsd`
with the project's exact job IDs. Each producer must verify its own nonempty
execution inventory. Use the existing authenticated selected-plan mode for
conditional jobs. Never reuse this check name inside a called workflow.
Unknown branch requirements must be passed as None to local assessment.
Only after trusted discovery of **all** applicable protection and ruleset checks
can an empty result be paired with `authenticated_names=frozenset()`.

### Consumer quality metadata

Pin the submodule at `verified_tooling` and commit `verified-quality.toml`
containing `version = 1`. Optional fields are `python_version` (for example
`"3.11"`), `import_roots` (repository-relative directories), `extend_select`
(additional Ruff rules), and `follow_untyped` (dependencies whose sources to
analyze). Keep packaging and test settings in pyproject.toml. Remove copied
Ruff, mypy, Pyright, Clippy and Clang presets. CI uses explicit tracked sources.
Run the shared entry point from the consumer root. Native lint still requires
the authenticated compilation plan.

For clangd, point the editor's `--compile-commands-dir` at the actual configured
build directory, resolved against the workspace by the editor. Alternatively
use a thin .clangd with `CompileFlags: {CompilationDatabase: build}` when the
project uses that relative directory. Keep language standards, target flags
and include paths in the actual build. Do not commit generated databases.

### Hosted selection and local execution

Use the shared scope action on a clean full-history checkout. Supply the same
platform job IDs, tooling gitlink if present and any exact additional README
paths to all three phases. Run `select` before the matrix. Run `docs` only
for documentation and keep the commit policy check. The always-run `verdict`
phase rederives selection and checks every direct dependency in
`CI_NEEDS_JSON`. Documentation requires verified text, whitespace checks,
entry page titles and local index file links. Unknown changes retain the full
matrix. A documentation verdict cannot qualify a release.

An independent trusted host can call `ci_plan.landing.progress_macos` with
authenticated scheduler observations, the attempt-bound plan and exact lane.
The lookup must reject unavailable evidence stores. The local executor must
reserve capacity and recheck both the queue and stored receipts under lease
before using its fixed command. Return the checked execution to durable
storage. On a terminal event call again with current authenticated branch
requirements. Only the landing result can support substitution. Hosted
workflows have no authority to start a local machine or write a substitute
status.
