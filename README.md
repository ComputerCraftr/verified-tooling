# Verified Tooling

Shared BSD-3-Clause developer tooling for source-linked verification, formatting, and controlled process execution.

The intended consumers are Git repositories that pin this repository by commit as a submodule. The common tools must be self-contained and must not depend on a sibling checkout. Application-specific proof theories, runtime code, and generated build or proof evidence remain in their owning projects.

The initial implementation and conformance tests are being prepared. Nothing in this repository certifies a consumer's proofs until its actual source-bound validation has passed.
