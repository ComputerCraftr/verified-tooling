# SPDX-License-Identifier: BSD-3-Clause
"""Conservative, adapter-neutral callable candidate grouping.

A group is a structural candidate, not a claim of semantic equivalence. Adapters
own binding resolution and must retain exact syntax whenever normalization is
unsupported. Fingerprints index candidates; full keys are always compared.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import importlib
import json
from pathlib import PurePosixPath
from typing import Literal, Protocol, cast


Normalization = Literal["alpha", "exact"]


@dataclass(frozen=True)
class CallableRecord:
    identity: str
    language: str
    adapter: str
    adapter_version: str
    source_path: str
    qualified_name: str
    start_byte: int
    end_byte: int
    scope_key: str
    configuration: tuple[str, ...]
    signature: str
    body: str
    normalization: Normalization
    resolved_calls: tuple[str, ...]
    unresolved_calls: tuple[str, ...]


@dataclass(frozen=True)
class CandidateGroup:
    fingerprint: str
    records: tuple[CallableRecord, ...]


@dataclass(frozen=True)
class CallComponents:
    components: tuple[tuple[str, ...], ...]
    resolved_external_calls: int
    unresolved_calls: int


class _Graph(Protocol):
    def strongly_connected_components(
        self, adjacency: dict[str, tuple[str, ...]]
    ) -> tuple[tuple[str, ...], ...]: ...


_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
_graph = cast(
    _Graph,
    importlib.import_module(
        f"{_prefix}.algorithms.graph_scc" if _prefix else "algorithms.graph_scc"
    ),
)


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value) and "\0" not in value


def _text_tuple(value: object) -> bool:
    return isinstance(value, tuple) and all(
        _text(item) for item in cast(tuple[object, ...], value)
    )


def build_callable(
    *,
    identity: str,
    language: str,
    adapter: str,
    adapter_version: str,
    source_path: str,
    qualified_name: str,
    start_byte: int,
    end_byte: int,
    scope_key: str,
    configuration: tuple[str, ...],
    signature: str,
    body: str,
    normalization: Normalization,
    resolved_calls: tuple[str, ...] = (),
    unresolved_calls: tuple[str, ...] = (),
) -> CallableRecord:
    """Validate a caller-supplied adapter record; source content is not authenticated."""
    fields = (
        identity,
        language,
        adapter,
        adapter_version,
        source_path,
        qualified_name,
        scope_key,
        signature,
        body,
    )
    if any(not _text(value) for value in fields):
        raise ValueError("callable text fields must be nonempty and contain no NUL")
    path = PurePosixPath(source_path)
    if (
        "\\" in source_path
        or path.is_absolute()
        or str(path) != source_path
        or any(part in ("", ".", "..") for part in source_path.split("/"))
    ):
        raise ValueError("source path must be normalized and relative")
    if (
        type(start_byte) is not int
        or type(end_byte) is not int
        or not 0 <= start_byte <= end_byte
    ):
        raise ValueError("invalid source span")
    if normalization not in ("alpha", "exact"):
        raise ValueError("unsupported normalization status")
    for values in (configuration, resolved_calls, unresolved_calls):
        if not _text_tuple(values):
            raise ValueError(
                "configuration and calls must be tuples of nonempty strings"
            )
    if configuration != tuple(sorted(set(configuration))):
        raise ValueError("configuration must be sorted and unique")
    return CallableRecord(
        identity,
        language,
        adapter,
        adapter_version,
        source_path,
        qualified_name,
        start_byte,
        end_byte,
        scope_key,
        configuration,
        signature,
        body,
        normalization,
        resolved_calls,
        unresolved_calls,
    )


def _validate(record: object) -> None:
    if not isinstance(record, CallableRecord):
        raise ValueError("expected CallableRecord")
    build_callable(**record.__dict__)


def _key(record: CallableRecord) -> tuple[object, ...]:
    return (
        record.language,
        record.adapter,
        record.adapter_version,
        record.scope_key,
        record.configuration,
        record.normalization,
        record.signature,
        record.body,
        record.resolved_calls,
        record.unresolved_calls,
    )


def group_candidates(records: Iterable[CallableRecord]) -> tuple[CandidateGroup, ...]:
    """Group exact canonical records; never infer equality from a hash alone."""
    unique: set[str] = set()
    groups: dict[tuple[str, bytes], list[CallableRecord]] = {}
    for record in records:
        _validate(record)
        if record.identity in unique:
            raise ValueError("duplicate callable identity")
        unique.add(record.identity)
        key = _key(record)
        encoded = json.dumps(key, ensure_ascii=True, separators=(",", ":")).encode(
            "ascii"
        )
        fingerprint = hashlib.sha256(encoded).hexdigest()
        groups.setdefault((fingerprint, encoded), []).append(record)
    return tuple(
        CandidateGroup(
            fingerprint, tuple(sorted(values, key=lambda value: value.identity))
        )
        for (fingerprint, _), values in sorted(groups.items())
        if len(values) > 1
    )


def call_components(records: Iterable[CallableRecord]) -> CallComponents:
    """Use the shared SCC algorithm on known internal edges; retain uncertainty counts."""
    values = tuple(records)
    by_id: dict[str, CallableRecord] = {}
    for record in values:
        _validate(record)
        if record.identity in by_id:
            raise ValueError("duplicate callable identity")
        by_id[record.identity] = record
    adjacency = {
        identity: tuple(target for target in record.resolved_calls if target in by_id)
        for identity, record in sorted(by_id.items())
    }
    external = sum(
        target not in by_id for record in values for target in record.resolved_calls
    )
    unresolved = sum(len(record.unresolved_calls) for record in values)
    return CallComponents(
        _graph.strongly_connected_components(adjacency), external, unresolved
    )
