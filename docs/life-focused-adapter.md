# ASimpleLife scalar adapter

The reusable Rust-focused workflow can replace Life's existing Linux
`scalar-fallback` job. Other platform, quality and release jobs remain
independent and keep their current obligations.

At the Life candidate commit, track `.github/ci/rust-focused.json` with schema
`rust-focused-plan-v1`, profile `release`, and the existing scalar job's four
selectors: `hashlife::kernels::`, `hashlife::node::packed_leaf::tests::`,
`eight_distinct_admitted_tiles_use_one_real_h1_wave`, and
`hashlife::tests::correctness`. Its only environment entry is
`ASIMPLELIFE_HASHLIFE_KERNEL` set to `scalar`. The reusable entry constructs
`cargo test --locked --lib --release <selector> -- --nocapture` itself, verifies
that compiled selectors are positive and disjoint, and requires a passing result
for each. No command text or arbitrary environment comes from the plan.

Change the existing `scalar-fallback` job to call the literal
`ComputerCraftr/verified-tooling/.github/workflows/rust-focused.yml@<SHA>` and
pass only `caller-job: scalar-fallback`. `<SHA>` is the complete commit recorded
by the caller's `verified_tooling` gitlink. Update the ref and gitlink together.
The workflow validates the plan against the caller's exact committed bytes.

GitHub's `github.sha` identifies the caller commit. The reusable job separately
uses `job.workflow_repository`, `job.workflow_file_path` and `job.workflow_sha`
to check out the exact donor implementation. The Python preflight binds the
caller workflow's literal ref, tracked plan digest, caller checkout, gitlink and
donor checkout before installing Rust or executing the plan. Both checkouts
must remain unchanged during the job. `job.workflow_*` is available on
GitHub.com but not GitHub Enterprise Server.

An optional `scope` object in the same authenticated plan may declare
`documentation` (boolean), `owners` (`path` and `domain` pairs),
`dependencies` (`consumer` and `dependency` pairs), and `platforms` (a list of
obligation names). The diff selector authenticates both commit objects,
requires an ancestor base, and reports reverse dependency closure. Global,
unowned, unsupported or unavailable changes use the full focused plan.
Declared dependency edges are hints rather than a proof of complete Rust
reachability: every non-documentation change still executes every selector.
Declared platform obligations are reported unchanged and this focused job
never skips other platform jobs.

A project may explicitly opt into `documentation: true` only when it has
established that `README.md` and `docs/**/*.md` are not code or build inputs.
For such changes this job checks the changed regular-file Git blobs as bounded
UTF-8 without NUL bytes and does not launch Rust. That is a text check, not a
link, rendering or semantic documentation check. Missing bases, plan changes,
unknown paths, symlinks and any invalid or unavailable diff use the full plan.
