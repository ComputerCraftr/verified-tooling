# Documentation

Choose a route based on the task:

- [Usage and CLI](cli.md): standalone and pinned-submodule commands, options,
  scheduler input and failure behavior.
- [Architecture](architecture.md): package ownership, Python AST provenance,
  call graphs, callable policies and structural catalog.
- [Process coordination](coordination.md): leases, child supervision, host
  scheduling and capacity limits.
- [Isabelle source comparisons](isabelle.md): lexical checks, dynamic session
  comparison and their boundaries.
- [Native build policy](../build_policy/README.md): release inputs and
  artifact checks for supported Rust and C++ targets.
- [Development](development.md): commit policy, hooks and strict Python checks.
- [Testing](testing.md): conformance commands and platform prerequisites.
- [Provenance](provenance.md): source pins and what receipts authenticate.
- [Support and limits](support.md): explicit coverage and assumptions.

The Rust syntax adapter has its own [guide](../source_ast/rust_syn/README.md)
and the Rust/C++ scheduler clients have a [guide](../clients/README.md).
