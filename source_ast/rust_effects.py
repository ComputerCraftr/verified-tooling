# SPDX-License-Identifier: BSD-3-Clause
"""Typed validation of source-bound Rust effect observations.

These are syntactic observations, not name resolution, execution evidence,
lock ordering, or an absence-of-effects proof. Unknowns must be retained.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Literal, cast

from .rust_syn_report import RustSynReport, parse_report

Certainty = Literal["definite", "potential", "unknown"]
Kind = Literal[
    "mutex-lock",
    "mutex-try-lock",
    "allocate",
    "allocate-zeroed",
    "reallocate",
    "deallocate",
    "explicit-drop",
    "unknown-call",
    "unknown-method",
    "macro",
    "scope-exit",
    "unmapped-callable",
]


@dataclass(frozen=True)
class EffectFact:
    callable: str | None
    kind: Kind
    certainty: Certainty
    start_byte: int
    end_byte: int
    syntax: str
    qualified_path: str | None
    receiver: str | None
    method: str | None
    enclosing_binding: str | None
    lexical_scope_end: int | None
    drop_argument: str | None


@dataclass(frozen=True)
class AliasFact:
    module: tuple[str, ...]
    callable: str | None
    certainty: Literal["definite"]
    absolute: bool
    start_byte: int
    end_byte: int
    path: tuple[str, ...]
    binding: str | None
    glob: bool


@dataclass(frozen=True)
class RustEffectReport:
    callables: RustSynReport
    facts: tuple[EffectFact, ...]
    aliases: tuple[AliasFact, ...]


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected object")
    obj = cast(dict[str, object], value)
    if set(obj) != fields:
        raise ValueError("unexpected or missing effect fields")
    return obj


def _optional(value: object) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ValueError("expected optional text")
    return value


def _span(item: dict[str, object], source: bytes) -> tuple[int, int]:
    start, end = item["start_byte"], item["end_byte"]
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 <= start <= end <= len(source)
    ):
        raise ValueError("invalid observation span")
    if any(
        boundary < len(source) and source[boundary] & 0xC0 == 0x80
        for boundary in (start, end)
    ):
        raise ValueError("observation span splits UTF-8")
    try:
        source[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("observation span splits UTF-8") from error
    return start, end


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        not isinstance(part, str) for part in cast(list[object], value)
    ):
        raise ValueError("expected string list")
    return tuple(cast(list[str], value))


def parse_effect_report(data: bytes, source: bytes) -> RustEffectReport:
    """Bind an adapter report to source bytes and enforce its conservative schema."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("duplicate JSON field")
        return values

    raw: object = json.loads(data, object_pairs_hook=unique)
    item = _object(raw, {"schema", "callable_report", "facts", "aliases"})
    if item["schema"] != "rust-effects-v1":
        raise ValueError("unsupported effect schema")
    report = parse_report(json.dumps(item["callable_report"]).encode(), source)
    ids = {record.identity: record for record in report.callables}
    potential = {
        "mutex-lock",
        "mutex-try-lock",
        "allocate",
        "allocate-zeroed",
        "reallocate",
        "deallocate",
        "explicit-drop",
    }
    unknown = {
        "unknown-call",
        "unknown-method",
        "macro",
        "scope-exit",
        "unmapped-callable",
    }
    if not isinstance(item["facts"], list) or not isinstance(item["aliases"], list):
        raise ValueError("expected effect lists")
    facts: list[EffectFact] = []
    for value in cast(list[object], item["facts"]):
        obj = _object(
            value,
            {
                "callable",
                "kind",
                "certainty",
                "start_byte",
                "end_byte",
                "syntax",
                "qualified_path",
                "receiver",
                "method",
                "enclosing_binding",
                "lexical_scope_end",
                "drop_argument",
            },
        )
        owner = _optional(obj["callable"])
        kind, certainty, syntax = obj["kind"], obj["certainty"], obj["syntax"]
        if owner is not None and owner not in ids:
            raise ValueError("unknown callable identity")
        if not isinstance(kind, str) or not (
            (kind in potential and certainty == "potential")
            or (kind in unknown and certainty == "unknown")
        ):
            raise ValueError("invalid effect kind or certainty")
        start, end = _span(obj, source)
        if owner is not None and not (
            ids[owner].start_byte <= start <= end <= ids[owner].end_byte
        ):
            raise ValueError("effect outside owning callable")
        if not isinstance(syntax, str) or syntax.encode() != source[start:end]:
            raise ValueError("effect syntax differs from source")
        scope = obj["lexical_scope_end"]
        if scope is not None and (
            type(scope) is not int
            or not end <= scope <= len(source)
            or (scope < len(source) and source[scope] & 0xC0 == 0x80)
            or (owner is not None and scope > ids[owner].end_byte)
        ):
            raise ValueError("invalid lexical scope boundary")
        certainty_typed: Certainty = (
            "potential" if certainty == "potential" else "unknown"
        )
        facts.append(
            EffectFact(
                owner,
                cast(Kind, kind),
                certainty_typed,
                start,
                end,
                syntax,
                _optional(obj["qualified_path"]),
                _optional(obj["receiver"]),
                _optional(obj["method"]),
                _optional(obj["enclosing_binding"]),
                scope,
                _optional(obj["drop_argument"]),
            )
        )
    aliases: list[AliasFact] = []
    for value in cast(list[object], item["aliases"]):
        obj = _object(
            value,
            {
                "module",
                "callable",
                "certainty",
                "absolute",
                "start_byte",
                "end_byte",
                "path",
                "binding",
                "glob",
            },
        )
        owner = _optional(obj["callable"])
        if owner is not None and owner not in ids:
            raise ValueError("unknown alias callable identity")
        if (
            obj["certainty"] != "definite"
            or type(obj["absolute"]) is not bool
            or type(obj["glob"]) is not bool
        ):
            raise ValueError("invalid alias metadata")
        start, end = _span(obj, source)
        if owner is not None and not (
            ids[owner].start_byte <= start <= end <= ids[owner].end_byte
        ):
            raise ValueError("alias outside owning callable")
        aliases.append(
            AliasFact(
                _strings(obj["module"]),
                owner,
                "definite",
                obj["absolute"],
                start,
                end,
                _strings(obj["path"]),
                _optional(obj["binding"]),
                obj["glob"],
            )
        )
    return RustEffectReport(report, tuple(facts), tuple(aliases))
