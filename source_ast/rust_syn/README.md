# Rust syn callable adapter

Build and test with `cargo test --manifest-path source_ast/rust_syn/Cargo.toml`.
The standalone binary reads up to 8 MiB of UTF-8 Rust source on stdin:

```sh
verified-tooling-rust-clone src/example.rs component-name < src/example.rs
```

It emits one `typed-callables-v1` JSON object. Each callable has the fields of
`source_ast.clone_policy.CallableRecord`; `source_ast.rust_syn_report.parse_report`
validates the report against the exact source bytes and returns typed records. The report includes the SHA-256 and byte length of
the exact source, byte spans, an unsupported-item count and unresolved-call
count. Version 4 resolves only unambiguous calls between unconditional free
functions in the same inline module and file, with no conflicting binding or
opaque syntax. All other calls are reported as unresolved. The shared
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
