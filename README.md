# Verified Tooling

Small BSD-3-Clause building blocks for controlled process launches and typed source provenance. The package is self-contained and has no runtime dependencies outside Python's standard library.

`python_process.py` supplies `python_argv` modes for source, isolated, remote and intentional controls; environment normalization; `run`, `Popen`, `check_output` and `check_call`; and an optional observer interface. An observer is responsible for its own lifetime, descriptor and process-tree policy. The wrappers do not by themselves prove that descendants have exited. In particular, inherited advisory leases cannot follow a child that closes its descriptors. Windows has no POSIX lease guarantee from this module.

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

The repository argument must be the Git checkout root. The driver pins the baseline to its full commit ID, inventories tracked `.thy`, `.ML`, `ROOT` and `ROOTS` files, rejects a missing baseline file, and checks that files and the tracked inventory did not change during the run. A newly tracked source is compared with itself for lexer round-trip and reported separately; it has no baseline equivalence claim. Untracked sources are outside the inventory.

The native driver invokes Isabelle's `ML_process -l Pure`. The Pure outer lexer compares non-space token kinds, raw text and command spans; the ML lexer compares non-space lexical tokens and preserves comments. This is a **bounded lexical control**: Pure's keyword table is not a session's complete dynamically declared keyword table, and the control does not parse full theories, resolve imports, compare elaborated terms, establish program semantics, or prove equivalence. Consumer-specific syntax adapters and proof gates remain necessary. The portable tests exercise Git inventory and driver plumbing with a mocked native runner; they do not execute or validate Isabelle's lexers.

The source donor targeted Isabelle2026. This control uses Pure only and does not require AFP. Projects that separately build AFP sessions must use an AFP release compatible with their installed Isabelle release and validate their own session dependencies; this tool neither selects nor checks an AFP version. Native execution and other Isabelle versions require independent validation.

## Python AST adapter

When this repository is checked out as the `verified_tooling` Gitlink, import `parse_source` from `verified_tooling.source_ast.python_source`. The same module also supports direct import as `source_ast.python_source` when the tooling root itself is on `sys.path`:

```python
from verified_tooling.source_ast.python_source import parse_source

syntax, provenance = parse_source("src/example.py", b"answer = 42\n")
```

The adapter accepts UTF-8 Python bytes, including a UTF-8 BOM, and rejects other declared encodings and malformed source. It returns the standard-library `ast.Module` and a `Provenance` record with the exact source hash, the running Python implementation and version, and one record per AST occurrence. Python's AST columns are UTF-8 byte offsets. The adapter converts these to offsets in the original byte stream, including line endings and any BOM. Parent spans expand when needed to contain decorators or other children. Nodes without native positions use their positioned descendants or a zero-width anchor in their parent. Paths and roles describe AST fields and list indices.

The adapter does not emit lexical tokens, does not preserve comments as AST nodes, and does not establish semantic equivalence or prove that a downstream checker has consumed every node. Consumers must retain their own checks, source pins and proof obligations. Python grammar and AST shape depend on the recorded interpreter version.
