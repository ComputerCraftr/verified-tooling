# Architecture

## Python packages

Use module entry points from the donor root. In a consumer, prefix the
same module with `verified_tooling.` and run from the consumer root.
The `process` package owns native supervision and Python execution,
`git_support` owns snapshots and hook policy, `quality` runs strict Python
checks, and `algorithms` holds the iterative graph engine. Update imports
and the gitlink together. Before upgrading previously installed hooks,
review the hook contents in the common Git directory. Retire only the
unchanged installer scripts invoking the former root script and reinstall
using the command in [development](development.md#commit-policy). Preserve
any custom or chained hooks.

The base wheel uses the Python standard library. Workflow preflight imports
PyYAML from the `yaml` extra. Native adapters and checks also need the
external tools listed in their guides.

`process/python_process.py` supplies `python_argv` modes for source, isolated, remote and intentional controls; environment normalization; `run`, `Popen`, `check_output` and `check_call`; and an optional observer interface. An observer is responsible for its own lifetime, descriptor and process-tree policy. The wrappers do not by themselves prove that descendants have exited. In particular, inherited advisory leases cannot follow a child that closes its descriptors. Windows has no POSIX lease guarantee from this module.

`source_ast/shared_provenance.py` defines the lexical adapter output `Token`, typed tree output `Node`, and `build_provenance`. Adapters supply byte spans into the exact source bytes, a language and versioned adapter identity. The builder checks paths, spans, token overlap, unique tree paths and parent containment, then emits deterministic versioned JSON with the source SHA-256. Token gaps are allowed. Paths in a tree are adapter-assigned and sort deterministically; adapters must define their meaning and ordering. Always use the builder rather than constructing a `Provenance` record directly.

This is a data interface, not a lexer, parser, semantic equivalence checker, authenticated proof receipt, or proof that a supplied tree or token stream is complete or correct. Language-specific Clang, Rust syn, Isabelle/ML and other adapters and domain proofs remain with each consumer. The Python AST adapter below is included here; consumers retain their own source-linked checks and proof gates. The shared token interface does not replace those parsers.

Run the portable conformance controls with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests
```

The proposed consumption model is a Git submodule pinned to a reviewed commit. A recursive checkout can initialize it with `git submodule update --init --recursive`; for offline use, prepopulate the pinned commit in the local Git object store and use `git submodule update --init --recursive --no-fetch`. Consumers must separately choose a remote and pin, review the exact content and licenses, and run their own integration and proof gates. This repository does not initialize a consumer's gitlink.

The source and byte-digest pins for imported code are in [ORIGIN.md](../ORIGIN.md). New interface code and tests in this repository are also BSD-3-Clause under [LICENSE](../LICENSE).

## Python AST adapter

When this repository is checked out as the `verified_tooling` Gitlink, import `parse_source` from `verified_tooling.source_ast.python_source`. The same module also supports direct import as `source_ast.python_source` when the tooling root itself is on `sys.path`:

```python
from verified_tooling.source_ast.python_source import parse_source

syntax, provenance = parse_source("src/example.py", b"answer = 42\n")
```

The adapter accepts UTF-8 Python bytes, including a UTF-8 BOM, and rejects other declared encodings and malformed source. It returns the standard-library `ast.Module` and a `Provenance` record with the exact source hash, the running Python implementation and version, and one record per AST occurrence. Python's AST columns are UTF-8 byte offsets. The adapter converts these to offsets in the original byte stream, including line endings and any BOM. Parent spans expand when needed to contain decorators or other children. Nodes without native positions use their positioned descendants or a zero-width anchor in their parent. Paths and roles describe AST fields and list indices.

The adapter does not emit lexical tokens, does not preserve comments as AST nodes, and does not establish semantic equivalence or prove that a downstream checker has consumed every node. Consumers must retain their own checks, source pins and proof obligations. Python grammar and AST shape depend on the recorded interpreter version.

## Python static call graph and components

`algorithms.graph_scc.strongly_connected_components` computes strongly connected components in O(V + E) time without recursion; vertices are hashable keys and every edge target must be declared by the caller. Component ordering follows input iteration order.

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
outside that count. See the [adapter](../source_ast/python_structure.py) for the
specific syntax covered and [boundary tests](../tests/test_python_structure.py).

Tracked `.fixture` files require `fixture-policy.toml`, with directory-prefix and
language-suffix rules assigning each file exactly once as a `snippet` or
`negative`. Rules name `rust-include-str` evidence; the existing syn adapter
collects literal inclusion sites from authenticated Rust source, including
supported expression macros. Every fixture must have a matching source-linked
site. Rust snippets containing a syntactically top-level `fn main` are rejected;
parseable negative modules are allowed. These checks do not establish macro name
resolution, test execution or general semantic equivalence, and they do not
prove that a C, Python or Isabelle fragment is not a complete program. Use normal
source suffixes and ordinary quality gates for standalone sources.

The gate uses a temporary Cargo target unless the caller supplies an explicitly
reserved `CARGO_TARGET_DIR`. Fixture files, `.c.in` templates and `.bf` sources
are also subject to the existing physical-line limit. The source inventory comes
from the authenticated Git tree, so removing the manifest does not hide tracked
fixtures.
