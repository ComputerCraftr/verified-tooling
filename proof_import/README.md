# Source-linked import staging

`rust_syn.callable_provenance` validates an existing syn v4/v5 report against
exact source bytes, refuses unresolved/opaque reports, and creates whole-callable
nodes. The caller must authenticate the syn executable and its provenance. C++
consumers use the `Provenance` emitted by the existing restricted Clang adapter;
the caller authenticates the compiler, flags and source identity. The checked
subset is Rust callable occurrences and Clang function, compound, return and
integer-literal occurrences. No semantics are inferred from a node kind.

`projections.stage` requires independently pinned source path/digest, adapter and
version, a template digest, an exact set of named node requirements and exact
source-slice and generated-term digests. It emits only deterministic Isabelle
`nat list` byte declarations for both the source slice and AST kind, plus a canonical coverage receipt binding the
source, provenance, template, theory and each occurrence. Unrecognized adapters,
facts, omitted or extra selections, and changed bytes fail closed. Consumers must
pin their requirements and template outside the imported output, and must use an
authenticated adapter rather than constructing a `Provenance` by hand.

The receipt has `proofChecked: false`. It is not a proof receipt and cannot
establish Rust/C++ behavior, AST completeness or trusted tool identity. Actual
semantic lowering, source-to-model refinement, required theorem lists, proof
execution and acceptance belong to the consumer. `verify_receipt` compares exact
regenerated staging bytes; it does not verify Isabelle execution.

`tests/fixtures/proof_import/ROOT` provides two native Isabelle fixture theories.
The Python controls run the real syn adapter when `VERIFIED_TOOLING_RUST_CLONE_BIN`
is set and real Clang if available. Run Isabelle separately through the host
scheduler, for example `isabelle build -d tests/fixtures/proof_import Verified_Import_Fixture`.

For a narrow consumer-owned semantic lowering, `bind_semantics` binds exact
pre-pinned lowering bytes and template bytes to a previously staged source
receipt. It checks that receipt still binds the source declaration, records all
three hashes and again sets `proofChecked: false`. This is an identity contract:
it does not authenticate the consumer's lowering or prove it correct. The
consumer must separately check its actual typed AST and require the native proof.
`rust_syn.selected_callable_provenance` admits one explicitly named closed,
alpha-normalized callable while returning counts of unselected unresolved calls
and opaque callables. It never treats those out-of-scope facts as resolved.
