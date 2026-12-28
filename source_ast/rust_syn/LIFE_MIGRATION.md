# ASimpleLife consumer boundary

The source authority for the copied lexical-normalization implementation is
ASimpleLife commit `63792215`,
`src/test_support/source_policy/source_policy_duplicates_alpha.rs`; provenance
and license are recorded in `ORIGIN.md`. The current Life policy entry point is
`src/test_support/source_policy/source_shape.rs`. It obtains production target,
module and inherited configuration ownership before calling
`source_policy_duplicates::collect` and `duplicates` in
`src/test_support/source_policy/source_policy_duplicates.rs`. Its separate
`source_policy_ast.rs`, RustIndex, module graph, source-shape and proof import
checks remain authoritative.

This adapter is an independently testable candidate source, not a replacement
for those checks. It has no target graph or cross-file name resolution. It
includes callable records that Life's production/test-only and nontrivial-body
filters exclude, preserves ordered attributes instead of Life's cfg-only key,
and conservatively source-scopes unresolved type and value identities. Its
candidate groups therefore do not have demonstrated parity with Life's current
violations. External modules must be enumerated by the consumer; unsupported
items and unresolved counts must be surfaced and must not be silently treated
as complete coverage.

A future migration must run both implementations over the same pinned source
and target contexts, reconcile every candidate and exclusion, and retain Life's
production filters, ownership and other independent checks until a separately
reviewed parity gate passes. No source-policy suppression or theorem obligation
is retired by this adapter.
