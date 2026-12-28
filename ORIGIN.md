# Source provenance

The process module and its original controls were copied byte-for-byte from ASimpleLife commit `6e34043006108edca624bc830241aa24126fd998`, a BSD-3-Clause repository. The imported files have these content pins:

| Imported file | Origin Git blob | SHA-256 |
| --- | --- | --- |
| `process/python_process.py` | `e811edc8630b23e65175adf571b5c1a2ae5bad79` | `63b958f78b134e0524aabed34e2e7b6da72df4fd4b391171202f2a6fa7d24f54` |
| `tests/test_python_process.py` (origin `benchmarks/tests/test_python_process.py`) | `d972fa7204a03669f7034f365909ba8a376b90d6` | `82f8554227654a4891adcaa467a3b03a8f63d0c5efb656b9d073286ad4037cec` |

The matching BSD license file has SHA-256 `822f95aad02210bf50c34d59c796907d79f1d048ed24abb62330e2a28a233f55`. `source_ast/shared_provenance.py`, its controls, and the additional process-observer controls are new work in this repository. No GPL source or implementation was copied. Exact source pins do not establish semantic correctness or substitute for consumer validation.

The Isabelle Pure/ML lexical checker originates in ASimpleLife commit `669725eeaf87a20fbfd585fd1c425ced5d08af68`:

| File | Origin Git blob | Origin SHA-256 |
| --- | --- | --- |
| `isabelle_format/compare.ML` (origin `tools/isabelle_format/compare.ML`) | `41e0148527844eff9d924bf2854972ebb0344e87` | `9578b402d0a990b56c8a6698129904ca2d793f36c0d09f6e9da2bc88e93f71cb` |
| `isabelle_format/check.py` (adapted from `tools/isabelle_format/check.py`) | `abb641c808a24fff2142fab62182240ae9b286f2` | `445582d0a59bfd8b55561521bd93797efb73055b0b4535dfa0a1a802777a870f` |

The ML source is copied byte-for-byte. The Python driver is adapted for an explicit consumer checkout, explicit baseline, portable Isabelle path and tracked-inventory stability checks. The new driver tests mock Isabelle and do not certify the lexer. No AFP content is imported.

`source_ast/python_source.py` and `tests/test_python_source.py` are new BSD-3-Clause work in this repository. They use Python's standard-library AST and encoding APIs; no external parser implementation is copied.

`host_lease/` and `tests/test_host_lease.py` are new BSD-3-Clause work in this repository. The module uses the existing caller-supplied host lock and the shared process wrapper; it does not include a machine-specific lock path.

The Git object reader and commit policy are new BSD-3-Clause implementations.
Their tests create disposable local repositories. No third-party hook source is included.

`isabelle_format/Dynamic.scala` is original BSD-3-Clause work authored for Life's external dynamic-keyword prototype. Its tested source SHA-256 is `b8f4cc74c1fc87fafe0aa0e7eb28387a8e26c9965bdcf0c1059ff8c2ca709ead`; the six native fixture cases were run with Isabelle2026. The adapter calls Isabelle's native `Sessions.parse_root`, `Sessions.parse_roots`, `Resources.build_dependencies`, `Dependencies.get_syntax`, and `Outer_Syntax.parse_spans` APIs. The Python fixture generator and its mocked driver controls are separate new BSD-3-Clause work; they do not themselves validate native Isabelle behavior.

`isabelle_format/Multi.scala` and `isabelle_format/multi_check.py` are original BSD-3-Clause work extending the single-session prototype. They use Isabelle2026 native session dependencies, per-node syntax, and ROOT/ROOTS parsers. The Git snapshot driver uses the existing bounded object reader and lexical controls; no GPL source was imported. Native generated parent/child session controls cover imported keyword recognition, whitespace, command and quote changes, ROOT timeout, parent keyword kind, unowned theory, path escapes, and the Git snapshot wrapper.

The strict Python inventory and tool plan adapt the BSD-3-Clause
ASimpleLife `.github/scripts/python_checks.py` at
`154008e2aaf62e09130b2ccb11506ee9df478180`. The tool versions and baseline
configuration derive from that same revision. The process-group supervisor
was extracted from this repository's host lease.

`algorithms/graph_scc.py` and `source_ast/python_call_graph.py` are independently authored BSD-3-Clause implementations. The Python adapter uses the standard-library AST, the shared `source_ast.python_source` provenance parser, and the repository’s bounded Git object reader; it is a conservative static analysis and not a runtime-completeness proof.

`source_ast/git_inventory.py` and `source_ast/structural_catalog.py` are original BSD-3-Clause work. They use the bounded Git object reader and typed provenance contracts in this repository; no third-party checker was copied.
