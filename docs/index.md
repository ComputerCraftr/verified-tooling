# Documentation

Choose a guide for your task.

- [Usage and CLI](cli.md): standalone and pinned-submodule commands, options,
  failure behavior.
- [Architecture](architecture.md): package ownership, Python AST provenance,
  call graphs, callable policies and structural catalog.
- [Process coordination](coordination.md) covers child supervision and archive validation.
- [Role account API](role-accounts.md) describes identity validation and disposable guest roles.
- [Linux supervision](linux-guardian.md) covers caller preconditions and retirement.
- [Guardian service](guardian-service.md) explains isolation and retirement requirements.
- [Isabelle source comparisons](isabelle.md): lexical checks, dynamic session
  comparison and their boundaries.
- [Native build policy](../build_policy/README.md): release inputs and
  artifact checks for supported Rust and C++ targets.
- [Development](development.md): commit policy, hooks and strict Python checks.
- [Testing](testing.md): conformance commands and platform prerequisites.
- [Provenance](provenance.md): source pins and what receipts authenticate.
- [Support and limits](support.md): explicit coverage and assumptions.

## Integration examples

The [ASimpleLife scalar workflow](life-focused-adapter.md) shows how to bind a
reusable CI job to a pinned submodule and verify every selected result. The
[Rust syntax adapter](../source_ast/rust_syn/README.md) describes its input and
report format.
