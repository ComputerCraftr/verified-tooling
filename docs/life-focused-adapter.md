# ASimpleLife scalar adapter

The reusable Rust-focused workflow can replace Life's existing Linux
`scalar-fallback` job. Other platform, quality and release jobs remain
independent and keep their current obligations.

At the Life candidate commit, track `.github/plans/rust-focused.json` with schema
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

## Selection and required verdict

The caller may run `python3 -P -B -m verified_tooling.ci_plan.reusable select`
from the checked-out caller, with the caller root as its only `PYTHONPATH` entry,
`CALLER_JOB` naming the reusable job, and `BASE_SHA` set from the GitHub event.
`GITHUB_SHA`, `GITHUB_REPOSITORY` and `GITHUB_WORKFLOW_REF` identify the caller.
This local selection does not require `job.workflow_*`; it checks the caller's
literal reusable ref against the checked-out tooling gitlink and its committed
plan. The plan must enumerate every relevant job in `jobs` as `{name, kind}`;
there must be a `selection` job, at least one native or platform job, a docs
job when docs selection is enabled, and platform job names matching the scope's
platform obligations. `select` writes `plan` and `plan_sha256` to
`GITHUB_OUTPUT` as well as printing the selected plan. Unavailable bases or
unknown changes select full work.

The stable required verdict belongs in the caller as an `always()` job whose
`needs` lists the selection job and every job in that authenticated plan. Run
`python3 -P -B -m verified_tooling.ci_plan.verdict` with `CALLER_SHA` from
`github.sha`, `CI_SELECTED_PLAN_JSON` and `CI_PLAN_SHA256` from the successful
selection job outputs, and `CI_NEEDS_JSON` from the actual `toJSON(needs)`
context. The evaluator rejects a missing, cancelled, skipped or failed selected
job and requires an explanation for every intentional omission. The caller
must bind those exact contexts and maintain the complete job roster: a JSON
string alone does not prove its own provenance or establish that an omitted
job was declared.

Do not use one workflow-wide cancelling concurrency group for both cheap and
qualification jobs. Give supersedable cheap work a distinct job-level group;
keep selected platform jobs and the stable verdict outside that group. A
single qualification lane must not cancel an earlier selected run: if using
GitHub's `queue: max`, account for its finite 100-pending limit and validate
support in the deployed runner and workflow checker. A skipped, cancelled or
missing selected job remains a failing verdict rather than an implicit pass.
