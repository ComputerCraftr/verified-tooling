# Verified Tooling

## Python packages

Use module entry points from the donor root. In a consumer, prefix the
same module with `verified_tooling.` and run from the consumer root.
The `process` package owns native supervision and Python execution,
`git_support` owns snapshots and hook policy, `quality` runs strict Python
checks, and `algorithms` holds the iterative graph engine. Update imports
and the gitlink together. Before upgrading previously installed hooks,
review the hook contents in the common Git directory. Retire only the
unchanged installer scripts invoking the former root script and reinstall
using the command below. Preserve any custom or chained hooks.

Small BSD-3-Clause building blocks for controlled process launches and typed source provenance. The package is self-contained and has no runtime dependencies outside Python's standard library.

`process/python_process.py` supplies `python_argv` modes for source, isolated, remote and intentional controls; environment normalization; `run`, `Popen`, `check_output` and `check_call`; and an optional observer interface. An observer is responsible for its own lifetime, descriptor and process-tree policy. The wrappers do not by themselves prove that descendants have exited. In particular, inherited advisory leases cannot follow a child that closes its descriptors. Windows has no POSIX lease guarantee from this module.

`source_ast/shared_provenance.py` defines the lexical adapter output `Token`, typed tree output `Node`, and `build_provenance`. Adapters supply byte spans into the exact source bytes, a language and versioned adapter identity. The builder checks paths, spans, token overlap, unique tree paths and parent containment, then emits deterministic versioned JSON with the source SHA-256. Token gaps are allowed. Paths in a tree are adapter-assigned and sort deterministically; adapters must define their meaning and ordering. Always use the builder rather than constructing a `Provenance` record directly.

This is a data interface, not a lexer, parser, semantic equivalence checker, authenticated proof receipt, or proof that a supplied tree or token stream is complete or correct. Language-specific Clang, Rust syn, Isabelle/ML and other adapters and domain proofs remain with each consumer. The Python AST adapter below is included here; consumers retain their own source-linked checks and proof gates. The shared token interface does not replace those parsers.

Run the portable conformance controls with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests
```

The proposed consumption model is a Git submodule pinned to a reviewed commit. A recursive checkout can initialize it with `git submodule update --init --recursive`; for offline use, prepopulate the pinned commit in the local Git object store and use `git submodule update --init --recursive --no-fetch`. Consumers must separately choose a remote and pin, review the exact content and licenses, and run their own integration and proof gates. No submodule or remote is configured by this repository.

The source and byte-digest pins for imported code are in [ORIGIN.md](ORIGIN.md). New interface code and tests in this repository are also BSD-3-Clause under [LICENSE](LICENSE).

## Bounded Isabelle lexical control

With Python 3.10 or newer, Git and Isabelle2026 installed, run:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B isabelle_format/check.py \
  --repo /path/to/consumer --base <commit> --isabelle /path/to/isabelle
```

The repository argument must be the Git checkout root. The driver pins the baseline to its full commit ID, inventories tracked `.thy`, `.ML`, `ROOT` and `ROOTS` files, rejects a missing baseline file, and checks that files and the tracked inventory did not change during the run. A newly tracked source is compared with itself for lexer round-trip and reported separately; it has no baseline equivalence claim. Untracked project sources are outside the inventory.

The only admitted gitlink is the root `verified_tooling` checkout, when the staged `.gitmodules` names `https://github.com/ComputerCraftr/verified-tooling.git` exactly. The checked-out dependency must match the staged gitlink, have a clean index and worktree with no untracked or ignored files, and contain no nested gitlinks. Its tracked Isabelle sources are compared with its own pinned commit and reported as a separate dependency scope. Other gitlinks and uninitialized, hidden-index or dirty dependencies are refused. These checks are snapshots; callers must exclude concurrent mutation for the duration of the check.

The native driver invokes Isabelle's `ML_process -l Pure`. The Pure outer lexer compares non-space token kinds, raw text and command spans; the ML lexer compares non-space lexical tokens and preserves comments. This is a **bounded lexical control**: Pure's keyword table is not a session's complete dynamically declared keyword table, and the control does not parse full theories, resolve imports, compare elaborated terms, establish program semantics, or prove equivalence. Consumer-specific syntax adapters and proof gates remain necessary. The portable tests exercise Git inventory and driver plumbing with a mocked native runner; they do not execute or validate Isabelle's lexers.

The source donor targeted Isabelle2026. This control uses Pure only and does not require AFP. Projects that separately build AFP sessions must use an AFP release compatible with their installed Isabelle release and validate their own session dependencies; this tool neither selects nor checks an AFP version. Native execution and other Isabelle versions require independent validation.

### Dynamic Isabelle session prototype

`isabelle_format/Dynamic.scala` separately compares one selected Isabelle session using Isabelle2026's resolved per-theory syntax and native ROOT/ROOTS structure. Supply two immutable session directories, each with `ROOT`, a session name and, optionally, an imported command name that must be recognized:

```sh
isabelle scala isabelle_format/Dynamic.scala OLD_DIR NEW_DIR SESSION [EXPECTED_COMMAND]
```

This is a prototype and is not called by the default lexical checker. It refuses missing, unresolved, duplicate, symlinked or unreferenced local theory files. It assumes the directories and their imported dependencies remain immutable throughout execution, and handles only one selected session per invocation; it does not authenticate the directories against Git, cover multiple session roots, or compare ML sources. The existing Pure/ML checker remains separate. ROOT and ROOTS structures are compared with Isabelle's native parsers with source positions omitted; textual comments are not a structural comparison. Source-level comments and cartouches in theories remain part of the token comparison. Isabelle errors or missing dependencies must be treated as refusal, not equivalence.

The six generated positive and negative fixtures can be run with:

```sh
python3 -B isabelle_format/dynamic_fixtures.py --isabelle /path/to/isabelle
```

The caller must provide external serialization for native Isabelle processes. Fixtures use temporary directories and an isolated Isabelle user home. The fixture driver requires expected diagnostics for each negative, including a missing parent, to avoid treating unrelated compiler failures as success.

### Git-authenticated multi-session comparison (experimental)

`isabelle_format/multi_check.py` prepares old and new source trees from one pinned Git baseline and tracked worktree inventory, checks raw Pure and ML tokens, then uses Isabelle2026's session dependency resolver to compare per-theory dynamic keyword token/spans and native ROOT/ROOTS structures. Supply every owning session and session root explicitly; all tracked theories must resolve exactly once, otherwise it refuses. It refuses source additions/deletions, nonidentical source modes, unresolved imports, session ownership changes, unverified gitlinks and any dynamic theory contained in a dependency gitlink. It assumes concurrent Git and source writers are excluded during execution. The separate checker for verified_tooling is used only for authenticated ML lexing, not as an implicit session owner.

```sh
python3 -B isabelle_format/multi_check.py --repo /path/to/project --base COMMIT --isabelle /path/to/isabelle --session-dir proofs --session FIRST_SESSION --session SECOND_SESSION
```

External host serialization is required around native Isabelle processes. The comparison does not build sessions, evaluate proofs or terms, establish runtime semantics, automatically generate Rust_Import theories, or prove equivalence beyond its checked lexical and session-structure model. Generated or untracked theory dependencies cause refusal; they are not silently treated as authenticated Git sources.

## Python AST adapter

When this repository is checked out as the `verified_tooling` Gitlink, import `parse_source` from `verified_tooling.source_ast.python_source`. The same module also supports direct import as `source_ast.python_source` when the tooling root itself is on `sys.path`:

```python
from verified_tooling.source_ast.python_source import parse_source

syntax, provenance = parse_source("src/example.py", b"answer = 42\n")
```

The adapter accepts UTF-8 Python bytes, including a UTF-8 BOM, and rejects other declared encodings and malformed source. It returns the standard-library `ast.Module` and a `Provenance` record with the exact source hash, the running Python implementation and version, and one record per AST occurrence. Python's AST columns are UTF-8 byte offsets. The adapter converts these to offsets in the original byte stream, including line endings and any BOM. Parent spans expand when needed to contain decorators or other children. Nodes without native positions use their positioned descendants or a zero-width anchor in their parent. Paths and roles describe AST fields and list indices.

The adapter does not emit lexical tokens, does not preserve comments as AST nodes, and does not establish semantic equivalence or prove that a downstream checker has consumed every node. Consumers must retain their own checks, source pins and proof obligations. Python grammar and AST shape depend on the recorded interpreter version.

## Cooperative host lease

`host_lease.acquire` provides one POSIX advisory lease over an **existing** caller-supplied regular lock file. It never creates, replaces or unlinks that lock. Supply a different writable owner-receipt path and a positive finite contention timeout:

```python
from pathlib import Path
from verified_tooling.host_lease import acquire

with acquire(Path("/path/to/existing.lock"), Path("/path/to/owner.json"), wait_seconds=30) as lease:
    exit_code = lease.run(["example-command", "--check"], timeout=120)
```

All participating jobs must use the same lock inode and a receipt reserved for that lock. The acquisition refuses nested leases in the same process, symbolic-link locks, inode replacement and owner-receipt modification. It records the PID, `ps` start string, lock device and inode, independent generation and nonce, and held or released state in a separate atomically replaced JSON receipt. The start string has the precision of the platform's `ps` output and is not a cryptographic identity. The contention timeout bounds waiting for `flock`; publishing the receipt and supervising a child take additional time.

`Lease.run` uses the common process handler to start a new POSIX session. The
caller must run on the acquiring main thread, use default SIGCHLD handling and
own child reaping exclusively. The supervisor pins the group leader with
`waitid(WNOWAIT)` while signalling the group, including when the direct child
exits first. After reaping it sends no further termination signals and requires
a group probe to report ESRCH. If cleanup cannot be established, the supervisor
holds the lock descriptor until its own exit. A new process group, a detached
session and supervisor crashes are outside this guarantee. A killed supervisor
can leave a stale receipt, replaced by the next holder's new generation.

The implementation requires `flock`, `ps` and a supported macOS, Linux or FreeBSD host. Unsupported platforms fail closed. It does not configure, create, or discover a machine-global lock and does not acquire a second lease.

`create_run_scratch(private_root, resource)` supplies a stable host/UID/resource directory, an `owner.json` path within it, and a distinct `mkdtemp` directory for each run. The caller supplies an existing private root owned by its UID with mode 0700. The helper checks the root, resource directory and new run directory for ownership, mode and final-component symlinks, and checks directory identities before and after creation. The hostname is represented by its SHA-256 digest; stability depends on the host keeping its hostname. Run directories are retained for the caller to manage. These checks do not defend against an adversarial process running as the same UID and racing directory operations. They do not create or replace the separate existing host lock.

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

## Process supervision and native CI

Call `process.process_group.run_group(argv, timeout=seconds)` on the main thread.
It returns the direct exit status after retirement. Pass open nonnegative
file descriptors as `stdout` or `stderr`, or inherit the streams by default.
For large captures, use a caller-owned file, close it after return, then
read the result. Pipe sentinels are rejected. Keep scratch and ownership
on `GroupUnverified`, including when cleanup fails during exception handling.

On POSIX, the supervisor requires exclusive reaping, the default SIGCHLD
disposition and waitid with WNOWAIT. It signals only while the leader PID
is pinned, then requires an absent process group after reaping. A descendant
that changes its session or group is outside that guarantee. If a command
can detach, require a separate trustworthy containment mechanism before
deleting its workspace. A dead supervisor alone cannot certify retirement.

On Windows the native backend uses creation-time Job membership and
kill-on-close. It checks active Job members before returning. Hosts that
refuse Job membership must fail before the command can execute.

Run `python3 -B -m process.process_checks` to check native process behavior. Missing
or skipped required suites fail. CI uses native macOS and Windows runners,
a FreeBSD guest and the Linux full suite. The workflow defines the checks.
Consult the run for the exact commit before claiming platform coverage.

## Python static call graph and components

`algorithms.graph_scc.strongly_connected_components` computes strongly connected components in O(V + E) time without recursion; vertices and targets must be nonempty strings declared by the caller. Component ordering follows input iteration order.

`source_ast.python_call_graph.analyze_sources` parses UTF-8 bytes once per source using the shared provenance adapter and records SHA-256 source hashes. `analyze_trees` accepts already-parsed `ast.Module` values without modifying them, but does not authenticate those inputs. `analyze_git` pins one Git commit, reads its tracked Python blobs in one batch, and reports the commit and hashes. Gitlinks are refused unless every excluded path is explicitly supplied in `excluded_gitlinks`; excluded path/OID pairs are reported, and no claim is made about those dependencies. Paths which cannot form a Python import name receive distinct path-based identities.

The graph gives every function, lambda, class body, and module body a path, qualified name and source position. It resolves unambiguous lexical functions, simple aliases and local imports, and some class-qualified methods. Ambiguous, external, shadowed, parameter-based and dynamic calls are reported separately. It is not a complete runtime call graph: Python rebinding, decorators, class mutation, inheritance, import hooks, reflection, dynamic dispatch, control flow and execution order can change calls. In particular, no absent edge or acyclic result proves a runtime property. `CallGraph.adjacency()` contains resolved edges only; consumers must inspect unresolved calls and excluded gitlinks before interpreting components.

## Callable policies

Python 3.12+ projects can use `source_ast.python_clones.analyze(files)` with
a mapping of paths to UTF-8 bytes. To reuse the quality runner's parse,
collect each (data, tree) pair with `quality.python_quality.run(root, collect=...)`
and pass that trusted inventory to `analyze_parsed`. Keep the tree unchanged.
The receipt covers source bytes. It cannot attest arbitrary caller-supplied trees.

`enforce(inventory)` rejects resolved cycles and same-scope duplicate
implementation candidates. The full inventory retains declarations, constant
lambdas and unresolved calls. Scope includes the module and lexical owner.
Positional-only and ordinary local bindings may be renamed. Keyword-visible
arguments, global references, call targets, control flow and literal values
remain significant. Complex scopes fall back to exact AST structure. Adapters
share `clone_policy` records, full-key verification and the iterative SCC
implementation. A match warrants review and establishes no runtime equivalence.

## Structural catalog

`snapshot_git(root, revision, targets=..., excluded_gitlinks=...)` in
`source_ast.git_inventory` pins a Git commit and reads exact regular-file
targets through one bounded `cat-file` batch. It reports every unselected tree
entry and every explicitly excluded gitlink by path, mode and object ID; it does
not authenticate or analyze excluded submodules. Selected symlinks, missing
paths, unknown gitlinks and Git repository/object overrides are refused.
Worktree changes are not part of the committed snapshot.

`source_ast.structural_catalog.catalog` validates source bytes and canonical
`shared_provenance` spans before assessing typed adapter facts. Default limits
are inclusive: 1000 physical file lines, 300 physical function-span lines, 24
adapter-reported fields per owner and cognitive score 25. Any adapter-reported
wildcard is a finding, including in tests. Optional typed-node depth, fanout,
byte-span and repeated child-field-node limits are configurable. An adapter
must declare its fact capabilities; missing capabilities are reported as
unsupported. `ownership`, `ignored`, `test_mutator` and `unresolved` facts are
retained as evidence, not treated as proved semantics. Language adapters own
field extraction, wildcard coverage and the definition and completeness of
cognitive scores. A declared capability is an adapter assertion, not a generic
proof that the parser resolved dynamic behavior.

Run `python -B -m source_ast.python_structure --repo . --revision HEAD` to
audit committed Python sources. Use one `--exclude-gitlink PATH` per pinned
dependency. The command emits JSON for the exact commit and fails on structural
findings, resolved cycles or duplicate implementations. It reads each Python
blob from the shared batch and passes one parse to all three analyses.

The Python score counts nested decisions, else branches and short-circuit runs.
Nested functions are scored separately. It counts explicit annotated class
declarations as fields. Inherited and dynamically installed attributes fall
outside that count. See the [adapter](source_ast/python_structure.py) for the
specific syntax covered and [boundary tests](tests/test_python_structure.py).

### Executor capacity

The host profile sets the shared reservation ceiling. Each admission also checks
the requesting process. Linux uses the online CPU count, process affinity and
the tightest visible cgroup v2 CPU quota (rounded down to whole CPU units).
Available memory is bounded by MemAvailable and the remaining memory.max
headroom at every visible level. A missing controller at a delegated level
adds no new limit. Unresolved membership, hybrid/v1 hierarchies or unavailable
measurements refuse execution. Hidden ancestor limits still need a conservative
host profile. Launch the scheduler inside the intended execution context.
A Docker client cannot inspect future guest constraints from its own cgroup.

An unsplit disk claim must fit independently on the runtime filesystem and
each declared target, cache or prune volume. Nonexistent outputs use the closest
existing ancestor. This assumes mount topology remains stable after admission.
These are scheduling estimates, not enforced per-process quotas.

On a single-slot Mac, when the host is idle, the oldest ticket whose memory
claim fits current headroom after the reserve gets first consideration. Older
tickets that do not fit retain their position. A younger job never displaces
an active job. This exception is limited to host-wide Mac memory pressure.
Per-executor Linux limits cannot establish what another queued worker can use.
