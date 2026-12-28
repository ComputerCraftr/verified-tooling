# SPDX-License-Identifier: BSD-3-Clause
"""Restricted whole-callable provenance from the existing real syn report.

The caller authenticates the producer executable. Reports with unresolved or
opaque syntax are refused; no callable semantics are inferred here.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from source_ast.shared_provenance import Provenance
    from source_ast.rust_syn_report import RustSynReport

_prefix = (__package__ or "").rpartition(".")[0]
_syn = importlib.import_module(
    f"{_prefix}.source_ast.rust_syn_report" if _prefix else "source_ast.rust_syn_report"
)
_provenance = importlib.import_module(
    f"{_prefix}.source_ast.shared_provenance"
    if _prefix
    else "source_ast.shared_provenance"
)


def _parse(report_data: bytes, source: bytes) -> RustSynReport:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate Rust report field")
        return result

    json.loads(report_data, object_pairs_hook=unique)
    report: RustSynReport = _syn.parse_report(report_data, source)
    return report


@dataclass(frozen=True)
class ScopedCallable:
    provenance: Provenance
    identity: str
    other_unresolved_calls: int
    other_opaque_callables: int


def selected_callable_provenance(
    report_data: bytes, source: bytes, identity: str
) -> ScopedCallable:
    """Select one closed callable, explicitly reporting out-of-scope unknowns."""
    report = _parse(report_data, source)
    matches = [record for record in report.callables if record.identity == identity]
    if len(matches) != 1 or any(
        (
            report.unsupported_items,
            report.unresolved_value_paths,
            report.unresolved_type_paths,
            report.unresolved_attribute_contexts,
        )
    ):
        raise ValueError("unknown source or callable scope")
    record = matches[0]
    if (
        record.adapter_version not in ("4", "5")
        or record.normalization != "alpha"
        or record.resolved_calls
        or record.unresolved_calls
        or any(":file:# ! [doc = " not in setting for setting in record.configuration)
    ):
        raise ValueError("selected callable has unsupported facts or attributes")
    nodes = (
        _provenance.Node(("root",), "RustSource", "root", 0, len(source)),
        _provenance.Node(
            ("root", "callable[0]"),
            "RustCallable",
            "callable",
            record.start_byte,
            record.end_byte,
        ),
    )
    provenance: Provenance = _provenance.build_provenance(
        report.source_path,
        source,
        language="rust",
        adapter="syn",
        adapter_version=record.adapter_version,
        tokens=(),
        nodes=nodes,
    )
    return ScopedCallable(
        provenance, identity, report.unresolved_calls, report.opaque_callables
    )


def callable_provenance(report_data: bytes, source: bytes) -> Provenance:
    """Bind authenticated syn v4/v5 report callables to original source spans."""
    report = _parse(report_data, source)
    if not report.callables or any(
        (
            report.unsupported_items,
            report.unresolved_calls,
            report.unresolved_value_paths,
            report.unresolved_type_paths,
            report.unresolved_attribute_contexts,
            report.opaque_callables,
        )
    ):
        raise ValueError("Rust report has missing or unresolved facts")
    versions = {record.adapter_version for record in report.callables}
    if versions not in ({"4"}, {"5"}):
        raise ValueError("unsupported or mixed Rust adapter versions")
    records = sorted(
        report.callables,
        key=lambda record: (record.start_byte, record.end_byte, record.identity),
    )
    nodes = [_provenance.Node(("root",), "RustSource", "root", 0, len(source))]
    nodes.extend(
        _provenance.Node(
            ("root", f"callable[{index}]"),
            "RustCallable",
            "callable",
            record.start_byte,
            record.end_byte,
        )
        for index, record in enumerate(records)
    )
    result: Provenance = _provenance.build_provenance(
        report.source_path,
        source,
        language="rust",
        adapter="syn",
        adapter_version=versions.pop(),
        tokens=(),
        nodes=tuple(nodes),
    )
    return result
