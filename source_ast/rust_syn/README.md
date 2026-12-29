# Rust syn callable adapter

Build and test with `cargo test --manifest-path source_ast/rust_syn/Cargo.toml`.
The standalone binary reads up to 8 MiB of UTF-8 Rust source on stdin:

```sh
verified-tooling-rust-clone src/example.rs component-name < src/example.rs
```

For multiple files, `verified-tooling-rust-clone --batch-jsonl` reads one JSON
object per newline-terminated line. Each object must contain exactly `path`,
`scope`, `source` and `mode`; the first three are strings and `mode` is either
`callables`, `effects`, `raw-literals`, `fixture-includes`, `fixture-shape`,
or `test-evidence`. Paths must be distinct, even across scopes. A batch
contains 1–128 records, at most 32 MiB of encoded input, at most 16 MiB per
encoded line excluding its newline and at most 8 MiB of decoded UTF-8 source per record. The batch
emits one JSON object with schema `rust-syn-batch-v1` and a `records` array in
input order; each entry has `path`, `scope`, `mode` and a mode-specific `report`
object; `callables` and `effects` match their corresponding single-file mode. Output is limited to
64 MiB. Empty, malformed, truncated, oversized or duplicate requests fail with
nonzero status and no stdout; analysis of any invalid source fails the whole
batch. Limits include the final newline in input and output. No partial results
are written before validation and analysis complete.

The batch-only `raw-literals` mode emits a `rust-raw-literals-v1` report,
bound to the exact path, byte length and SHA-256. It records byte spans and
decoded sizes for raw Rust, byte and C strings, including literals inside
nested macro, attribute and verbatim token streams. The source must parse with
syn; comments and ordinary quoted strings are not raw literals.

`source_ast.rust_static_literals` validates report identity and supplies
explicit size thresholds and an adjacent `fixtures/*.c.fixture`, `.rs.fixture`
`.thy.fixture` or `.py.fixture` path contract against a caller-authenticated Git inventory.
The caller must authenticate the adapter executable and report, select the
program/theory scope and thresholds, and establish semantic correctness of any
extraction. Literal size alone does not identify a program or theorem, and a
valid path does not prove fixture contents or unchanged generated output.

The optional `--effects` prefix emits `rust-effects-v1`, embedding the callable
report and source-bound effect observations. `source_ast.rust_effects` validates
the schema, callable references and exact UTF-8 spans. Import declarations retain
their lexical target, binding, module, callable and absolute-path spelling; they
are not resolved. Known fully qualified lock, allocator and drop spellings are
only *potential* effects: `std` and `core` can be shadowed and execution is not
established. Other calls and methods, including a receiver's `.lock()`, remain
unknown with their source spelling and receiver. Macros, unmapped nested
callables and block exits are explicit unknowns. Scope exits do not establish
guard ownership, actual `Drop`, release order, control flow, or lock liveness.
An enclosing simple `let` name, lexical scope-end offset and explicit drop
argument are recorded where syntactically present, without asserting that the
binding owns the call's result or that the scope exit executes.
The embedded callable report's unsupported and unresolved counts remain
essential; an empty fact list is never a safety or completeness claim.

It emits one `typed-callables-v1` JSON object. Each callable has the fields of
`source_ast.clone_policy.CallableRecord`; `source_ast.rust_syn_report.parse_report`
validates the report against the exact source bytes and returns typed records. The report includes the SHA-256 and byte length of
the exact source, byte spans, an unsupported-item count and unresolved-call
count. The shared readers require adapter version 5 on every callable. Empty
callable lists carry no producer-version field: they remain readable as
unversioned source reports but cannot authorize cycle, effect-graph or proof
analysis. Version 5 resolves only unambiguous calls between unconditional free
functions in the same inline module and file, with no conflicting binding or
opaque syntax, including explicit generic arguments on those same paths; it does not resolve the type arguments themselves. All
other calls are reported as unresolved. The shared
`local_call_cycles` function finds cycles in these closed internal edges and
returns the separate uncertainty counts; absence of a cycle is not a proof of
absence of recursion. Unresolved expression paths and unknown attribute
contexts, nonprimitive signature paths and generic signatures also bind candidates
to their source file. Their counts are separate
and can overlap with unresolved calls; opaque fallback callables are counted
separately. External modules must be supplied separately, and the caller must
supply a scope key that reflects the actual module ownership. Impl-owner
identity is not resolved across files and remains source-scoped.

Supported lexical bindings are alpha-normalized; macros, nested items and other
unsupported bindings retain exact syntax. Ordered attributes, enclosing scope,
impl qualifiers, literal spellings, members, paths and control syntax remain in
the candidate key. Trait declarations and external modules are reported as
unsupported items. Syn parsing and token comparison do not prove that sources
compile, establish complete name resolution, or imply semantic equivalence.
This callable report does not yet emit the shared structural-catalog node paths
or a complete structural capability set.

For the Life integration boundary and source authority, see
[`LIFE_MIGRATION.md`](LIFE_MIGRATION.md). To run the real binary integration
controls after building, set `VERIFIED_TOOLING_RUST_CLONE_BIN` to the absolute
path of the debug binary and run
`python3 -m unittest discover -s tests -p test_rust_syn_adapter.py -v` from the
repository root. The test compiles a small independent Rust fixture with
`rustc`; missing the environment variable skips those integration controls.

The `fixture-includes` batch mode reports literal `include_str!` sites in Rust
syntax, including bounded nesting through supported expression macros. It does
not resolve macro shadowing or prove execution. `fixture-shape` reports whether
Rust parses as a file and whether a top-level `fn main` is present; parseable
negative importer fixtures remain allowed by the consumer's classification.
Both reports bind the source path, byte length and SHA-256 to the input.


The `test-evidence` mode emits `rust-test-evidence-v1`, bound to the input
path, SHA-256 and byte length. Each named free function and implementation method has a qualified
name and byte span; an `is_test` flag identifies direct `#[test]` functions; recognized test/ignore/should-panic attributes, including
expected panic text, are retained, with ignored and negative-control flags
separate. Direct identifiers, macro-token identifiers and macro paths are
separate lists. Literal `if false` and `while false` bodies and uncalled
nested declarations are excluded. A direct call may traverse an immediate
non-shadowed nested function. Configuration, unresolved macros, deferred
closures, nonliteral conditions and ambiguous nested calls are diagnostics.
Trait bodies and macro-generated items remain unresolved; method dispatch is not inferred.
These are conservative syntactic facts: neither test execution, semantic
reachability, macro expansion nor the truth of a test assertion is established.
Consumers must handle diagnostics and independently authenticate the input
and adapter.
