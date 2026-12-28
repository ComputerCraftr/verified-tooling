# Verified Tooling

Small BSD-3-Clause building blocks for controlled process launches and typed source provenance. The package is self-contained and has no runtime dependencies outside Python's standard library.

`python_process.py` supplies `python_argv` modes for source, isolated, remote and intentional controls; environment normalization; `run`, `Popen`, `check_output` and `check_call`; and an optional observer interface. An observer is responsible for its own lifetime, descriptor and process-tree policy. The wrappers do not by themselves prove that descendants have exited. In particular, inherited advisory leases cannot follow a child that closes its descriptors. Windows has no POSIX lease guarantee from this module.

`shared_provenance.py` defines the lexical adapter output `Token`, typed tree output `Node`, and `build_provenance`. Adapters supply byte spans into the exact source bytes, a language and versioned adapter identity. The builder checks paths, spans, token overlap, unique tree paths and parent containment, then emits deterministic versioned JSON with the source SHA-256. Token gaps are allowed. Paths in a tree are adapter-assigned and sort deterministically; adapters must define their meaning and ordering. Always use the builder rather than constructing a `Provenance` record directly.

This is a data interface, not a lexer, parser, semantic equivalence checker, authenticated proof receipt, or proof that a supplied tree or token stream is complete or correct. Language-specific Clang, Rust syn, Python AST, Isabelle/ML and other adapters, their independently verified source links, and domain proofs remain with each consumer. The shared token interface does not replace those parsers.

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
