# Usage and command line

## Choose a checkout

From the tooling checkout root, invoke modules without a prefix:

```sh
python3 -B -m process.process_checks
python3 -B -m quality --baseline quality/baseline.json
```

In a consumer with a pinned `verified_tooling` submodule, run from the consumer
root and prefix module names:

```sh
git submodule update --init --recursive
python3 -B -m verified_tooling.process.process_checks
python3 -B -m verified_tooling.quality --gitlink verified_tooling
```

The consumer controls the reviewed gitlink and its remote. For an offline
checkout, populate the exact commit in the local Git object store first, then
use `git submodule update --init --recursive --no-fetch`. A missing commit or
uninitialized dependency is an error. Modules do not install their own tools.

The examples below use standalone names. For a consumer, add the
`verified_tooling.` module prefix. Set `PYTHONDONTWRITEBYTECODE=1` when the
caller must also prevent bytecode from descendant Python processes.

## Quality and structural checks

```sh
python3 -B -m process.process_checks --full
python3 -B -m quality --baseline quality/baseline.json
python3 -B -m source_ast.python_structure --repo . --revision HEAD
```

`process.process_checks` defaults to required native process controls; `--full`
adds the full Python and build-policy suites. Missing or skipped required
coverage and duplicate test identities fail. See [testing](testing.md) for
compiler and platform requirements.

The `vt-quality` command runs through `python3 -B -m quality`. Run it at
the checkout root with the pinned requirements installed. It verifies selected
bytes against HEAD before and after checking, enforces physical file limits,
checks Python structure, clones and resolved cycles, and requires Ruff, mypy
and Pyright coverage. The JSON receipt identifies the selected inventory and
counts unresolved calls. Native language semantic checks run separately.

Declare each excluded submodule with `--gitlink PATH`. The donor's
`--baseline quality/baseline.json` names the review owner and expiry for
existing complexity and length findings. Each entry binds the path, function,
metric, observed value and function bytes. Remove entries as code is repaired.
Stale, changed and expired entries fail. Consumers start without exceptions.

`source_ast.python_structure` defaults `--repo` to the current directory and
`--revision` to `HEAD`. It reads committed Python files at that revision. Pass
`--exclude-gitlink PATH` once per deliberately excluded gitlink; excluded paths
are reported, not analyzed. Findings, unresolved inventory or missing sources
cause refusal or a nonzero result. See [architecture](architecture.md).

### Migrate Python while native presets are under review

Run `python -B -m verified_tooling.quality --gitlink verified_tooling` from
the consumer. Remove all local Ruff, mypy and Pyright settings. Preserve
packaging and test metadata. A temporary `[pending_native]` table in
`verified-quality.toml` must name an `owner`, a `reason`, and a quoted
`expires` date (YYYY-MM-DD). Under `[pending_native.files]`, map each retained
root filename (`.clang-format`, `.clang-tidy`, `.clangd`) to its reviewed
lowercase SHA-256 over unmodified Git bytes. Missing, extra, nested, changed
or expired entries fail. The Python receipt lists pending hashes. Continue
running native checks separately. Remove the table and local copies before
using the composite native plan. Use a build directory's compile database
for clangd so compiler flags and language mode follow the actual target.

## Git commit policy

```sh
python3 -B -m git_support.commit_policy check OLD_COMMIT NEW_COMMIT
python3 -B -m verified_tooling.git_support.commit_policy check-event
python3 -B -m verified_tooling.git_support.commit_policy install
```

Use `check-event` in GitHub Actions with a full checkout. It verifies the
checkout against `GITHUB_SHA`, uses the push boundary on main and checks
the actual PR head for pull requests to main. Other branches, scheduled
runs and manual runs use `origin/main` as the boundary.

The `check` subcommand takes two commit IDs. `install` is for a consumer with
the gitlink at `verified_tooling`; it installs opt-in hooks in the common Git
directory and refuses conflicting or custom hook locations. The other entry
points are `commit-msg FILE` and `pre-push REMOTE URL`, for hook integration.
Invalid arguments produce a usage error rather than a `--help` page. See
[development](development.md#commit-policy) before changing existing hooks.

## Isabelle

The native tools require Isabelle2026 and external serialization. From the
tooling root:

```sh
python3 -B isabelle_format/check.py --repo /path/to/project --base COMMIT --isabelle /path/to/isabelle
python3 -B isabelle_format/multi_check.py --repo /path/to/project --base COMMIT --isabelle /path/to/isabelle --session-dir proofs --session SESSION
python3 -B isabelle_format/dynamic_fixtures.py --isabelle /path/to/isabelle
```

`--repo` and `--base` are required for the checkers. `--isabelle` defaults to
`isabelle`; the multi-session checker requires at least one `--session-dir` and
`--session` and accepts each repeatedly. From a consumer, prefix each script
path with `verified_tooling/`. The checks fail on missing or untrusted inputs,
unresolved sessions or changed snapshots. Their lexical and session-structure
limits are described in [Isabelle source comparisons](isabelle.md).

## Published source audit

Use `python -IB -m verified_tooling.git_support.source_revision` from an
installed base wheel. Set `--repo` to a full local repository, `--origin` to
the approved public GitHub HTTPS URL and `--anchor` to the earliest approved
ancestor on main. Use an operator-owned cache on the executor. Keep its Git
configuration trusted and credentials out of the environment.

* `current` requires a clean checkout of the published main tip and the
  exact clean `verified_tooling` gitlink. It emits the commit, tree, pin and
  SHA-256 of a canonical Git tree manifest. The digest covers Git identities,
  not a compressed transfer archive.
* `verify COMMIT` reproduces that identity from published history even after
  the checkout advances. It does not authorize uncommitted inputs.
* `--input-env NAME audit` reads the canonical source envelope from the file
  named by the local environment variable, fetches the fixed main ref and
  checks Git object connectivity. `--input-env NAME validate OUTPUT` checks
  the result against the immutable request and inventory. The envelope also
  binds positive integer cpu, memory, disk and timeout limits. The executor
  must enforce its own budget. Neither command executes checkout code.
