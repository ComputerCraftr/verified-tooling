# Isabelle source comparisons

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

### Dynamic Isabelle session comparison

`isabelle_format/Dynamic.scala` separately compares one selected Isabelle session using Isabelle2026's resolved per-theory syntax and native ROOT/ROOTS structure. Supply two immutable session directories, each with `ROOT`, a session name and, optionally, an imported command name that must be recognized:

```sh
isabelle scala isabelle_format/Dynamic.scala OLD_DIR NEW_DIR SESSION [EXPECTED_COMMAND]
```

This separate comparison is not called by the default lexical checker. It refuses missing, unresolved, duplicate, symlinked or unreferenced local theory files. It assumes the directories and their imported dependencies remain immutable throughout execution, and handles only one selected session per invocation; it does not authenticate the directories against Git, cover multiple session roots, or compare ML sources. The existing Pure/ML checker remains separate. ROOT and ROOTS structures are compared with Isabelle's native parsers with source positions omitted; textual comments are not a structural comparison. Source-level comments and cartouches in theories remain part of the token comparison. Isabelle errors or missing dependencies must be treated as refusal, not equivalence.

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
