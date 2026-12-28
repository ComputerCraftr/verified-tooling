# SPDX-License-Identifier: BSD-3-Clause
"""Validate syn callable reports against the caller's exact source bytes.

This checks the report envelope, source digest, byte spans and internal counts;
it does not prove that the producing adapter emitted a complete or correct AST.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Literal, cast

from .clone_policy import CallableRecord, build_callable


RUST_SYN_ADAPTER_VERSION = "5"


def require_adapter_version(
    records: tuple[CallableRecord, ...], *, allow_empty: bool = False
) -> str | None:
    """Reject stale or mixed producers; an allowed empty report is unversioned."""
    if not records:
        if allow_empty:
            return None
        raise ValueError("empty Rust report has unknown adapter version")
    if any(
        record.language != "rust"
        or record.adapter != "syn"
        or record.adapter_version != RUST_SYN_ADAPTER_VERSION
        for record in records
    ):
        raise ValueError("unsupported or mixed Rust adapter versions")
    return RUST_SYN_ADAPTER_VERSION


@dataclass(frozen=True)
class RustSynReport:
    source_path: str
    source_sha256: str
    source_bytes: int
    callables: tuple[CallableRecord, ...]
    unsupported_items: int
    unresolved_calls: int
    unresolved_value_paths: int
    unresolved_type_paths: int
    unresolved_attribute_contexts: int
    opaque_callables: int

    @property
    def producer_version(self) -> str | None:
        """Empty report envelopes do not contain a producer version."""
        return require_adapter_version(self.callables, allow_empty=True)


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected report object")
    item = cast(dict[str, object], value)
    if set(item) != fields:
        raise ValueError("unexpected or missing report fields")
    return item


def _text(item: dict[str, object], key: str) -> str:
    value = item[key]
    if not isinstance(value, str):
        raise ValueError(f"{key} must be text")
    return value


def _number(item: dict[str, object], key: str) -> int:
    value = item[key]
    if type(value) is not int or value < 0:
        raise ValueError(f"{key} must be a nonnegative integer")
    return value


def _texts(item: dict[str, object], key: str) -> tuple[str, ...]:
    value = item[key]
    if not isinstance(value, list) or any(
        not isinstance(entry, str) for entry in cast(list[object], value)
    ):
        raise ValueError(f"{key} must be a list of strings")
    return tuple(cast(list[str], value))


def _callable(value: object) -> CallableRecord:
    item = _object(
        value,
        {
            "identity",
            "language",
            "adapter",
            "adapter_version",
            "source_path",
            "qualified_name",
            "start_byte",
            "end_byte",
            "scope_key",
            "configuration",
            "signature",
            "body",
            "normalization",
            "resolved_calls",
            "unresolved_calls",
        },
    )
    mode = _text(item, "normalization")
    if mode == "alpha":
        normalization: Literal["alpha", "exact"] = "alpha"
    elif mode == "exact":
        normalization = "exact"
    else:
        raise ValueError("unknown normalization")
    return build_callable(
        identity=_text(item, "identity"),
        language=_text(item, "language"),
        adapter=_text(item, "adapter"),
        adapter_version=_text(item, "adapter_version"),
        source_path=_text(item, "source_path"),
        qualified_name=_text(item, "qualified_name"),
        start_byte=_number(item, "start_byte"),
        end_byte=_number(item, "end_byte"),
        scope_key=_text(item, "scope_key"),
        configuration=_texts(item, "configuration"),
        signature=_text(item, "signature"),
        body=_text(item, "body"),
        normalization=normalization,
        resolved_calls=_texts(item, "resolved_calls"),
        unresolved_calls=_texts(item, "unresolved_calls"),
    )


def parse_report(data: object, source: object) -> RustSynReport:
    """Decode a `typed-callables-v1` report and bind its spans to exact bytes."""
    if not isinstance(data, bytes) or not isinstance(source, bytes):
        raise ValueError("report and source must be bytes")
    raw: object = json.loads(data)
    item = _object(
        raw,
        {
            "schema",
            "source_path",
            "source_sha256",
            "source_bytes",
            "callables",
            "unsupported_items",
            "unresolved_calls",
            "unresolved_value_paths",
            "unresolved_type_paths",
            "unresolved_attribute_contexts",
            "opaque_callables",
        },
    )
    if item["schema"] != "typed-callables-v1":
        raise ValueError("unsupported callable report schema")
    source_path = _text(item, "source_path")
    digest = _text(item, "source_sha256")
    length = _number(item, "source_bytes")
    if length != len(source) or digest != hashlib.sha256(source).hexdigest():
        raise ValueError("source identity mismatch")
    source.decode("utf-8")
    raw_records = item["callables"]
    if not isinstance(raw_records, list):
        raise ValueError("callables must be a list")
    records = tuple(_callable(value) for value in cast(list[object], raw_records))
    require_adapter_version(records, allow_empty=True)
    identities: set[str] = set()
    for record in records:
        if (
            record.identity in identities
            or record.source_path != source_path
            or record.language != "rust"
            or record.adapter != "syn"
        ):
            raise ValueError("invalid callable identity or adapter")
        identities.add(record.identity)
        if record.end_byte > length:
            raise ValueError("callable span exceeds source")
        for boundary in (record.start_byte, record.end_byte):
            if boundary < length and source[boundary] & 0xC0 == 0x80:
                raise ValueError("callable span splits UTF-8")
    unresolved = _number(item, "unresolved_calls")
    opaque = _number(item, "opaque_callables")
    if unresolved != sum(len(record.unresolved_calls) for record in records):
        raise ValueError("unresolved call count mismatch")
    if opaque != sum(record.normalization == "exact" for record in records):
        raise ValueError("opaque callable count mismatch")
    return RustSynReport(
        source_path,
        digest,
        length,
        records,
        _number(item, "unsupported_items"),
        unresolved,
        _number(item, "unresolved_value_paths"),
        _number(item, "unresolved_type_paths"),
        _number(item, "unresolved_attribute_contexts"),
        opaque,
    )


@dataclass(frozen=True)
class RustCallCycles:
    """Resolved same-file cycles and separately reported adapter uncertainty."""

    cycles: tuple[tuple[str, ...], ...]
    unresolved_calls: int
    unsupported_items: int
    unresolved_value_paths: int
    unresolved_type_paths: int
    unresolved_attribute_contexts: int
    opaque_callables: int


def local_call_cycles(report: RustSynReport) -> RustCallCycles:
    """Apply the shared SCC to a closed v5 report; do not infer absent calls.

    Only the pinned producer's resolved edges are considered. The adapter and
    report validation do not prove Rust name resolution or macro expansion.
    An empty report cannot authenticate the producer version and is refused.
    """
    from .clone_policy import call_components

    require_adapter_version(report.callables)
    own = {record.identity: record.resolved_calls for record in report.callables}
    if len(own) != len(report.callables) or any(
        target not in own for targets in own.values() for target in targets
    ):
        raise ValueError("Rust call graph must be closed over report identities")
    components = call_components(report.callables)
    if (
        components.resolved_external_calls
        or components.unresolved_calls != report.unresolved_calls
    ):
        raise ValueError("inconsistent Rust call graph")
    cycles = tuple(
        group
        for group in components.components
        if len(group) > 1 or any(identity in own[identity] for identity in group)
    )
    return RustCallCycles(
        cycles,
        report.unresolved_calls,
        report.unsupported_items,
        report.unresolved_value_paths,
        report.unresolved_type_paths,
        report.unresolved_attribute_contexts,
        report.opaque_callables,
    )
