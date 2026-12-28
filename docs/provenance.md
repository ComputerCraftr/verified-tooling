# Provenance

[ORIGIN.md](../ORIGIN.md) records imported source origins and byte-digest pins.
The repository's [license](../LICENSE) is BSD-3-Clause. A consumer should pin a
reviewed commit and verify its own dependency and license requirements.

The shared provenance interface records a source hash, adapter identity and
caller-supplied token or tree spans. It validates structural consistency; it
does not authenticate an arbitrary caller-provided tree, establish semantic
equivalence or prove downstream coverage. The Python adapter parses source
bytes directly and records the Python implementation and version. See
[architecture](architecture.md) for its encoding and span behavior.

The Git inventory pins one commit and reports excluded paths and gitlinks.
Excluded inputs are not analyzed. Keep checkout and source snapshots stable
while a check runs, and retain separate consumer proofs and acceptance gates.
