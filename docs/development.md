# Development

## Commit policy

For a full checkout with this repository pinned at `verified_tooling`, validate
an existing main branch update with the two full object IDs.

```sh
python3 -B -m verified_tooling.git_support.commit_policy check "$old" "$new"
```

The verifier accepts SHA-1 and SHA-256 repositories. It checks raw first lines,
compares adjacent subjects byte for byte including the old boundary, and
requires each new commit to have exactly the previous commit as its sole
parent. Earlier commits need no reformatting. Use `feat`, `fix`, `perf`,
`refactor`, `test`, `docs`, `build`, `ci` or `chore`, optionally a parenthesized
scope beginning with an ASCII alphanumeric character and continuing with
ASCII letters, digits or `._/-`, then an optional `!`, a colon, one space
and a nonempty description starting with a non-whitespace byte. No folding
of body text into the subject occurs. Ranges exceeding 10,000 new commits,
4 MiB per commit or 64 MiB total including the boundary are refused.

On POSIX, explicitly opt in with
`python3 -B -m verified_tooling.git_support.commit_policy install` at the consumer root.
This installs commit-msg and pre-push in the Git common directory, shared
by linked worktrees. Each worktree needs the initialized gitlink. Custom
hook directories and conflicting hooks are refused. For an existing hook
manager, invoke the same script with `commit-msg "$1"` or `pre-push "$@"`
and forward the complete original pre-push input to each handler.
The commit-msg hook checks syntax only, including initial commits and amendments.
The local push hook checks actual parent edges on updates to refs/heads/main. Keep the range check
mandatory in CI because local hooks can be skipped.

## Strict Python checks

Install the exact versions in `requirements-quality.txt` with
`python3 -B -m pip install --no-compile -r requirements-quality.txt`.
Consumers can include this manifest from their own requirements file and pin
project-specific dependencies separately.
Run `python3 -B -m quality.python_quality` at this repository root or
`python3 -B -m verified_tooling.quality.python_quality .` in a consumer.
Consumers install their own pinned tool versions. The runner reports
the versions used. Python 3.11 or later is required.

The runner reads the index once, rejects linked or unmerged Python files,
parses working bytes and passes the same explicit paths to Ruff format,
Ruff check, strict mypy and strict Pyright. Projects can call
`quality.python_quality.run(root, visit)` to apply local policy to each parsed
module and reuse the file list for test discovery. Keep the checkout stable
for the whole run. The inventory includes local edits and cannot authenticate
a release commit by itself.

Use `mypy.ini`, `pyrightconfig.json` and `ruff.toml` or their corresponding
`pyproject.toml` sections. Strict typing and the E4/E7/E9/F rule groups
are mandatory. Explicit project paths, platform settings and additional
Ruff groups are supported. The runner rejects unreviewed settings that
could suppress diagnostics. Use a separate gate for each pinned gitlink.
