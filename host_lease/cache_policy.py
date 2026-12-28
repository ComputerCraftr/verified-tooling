# SPDX-License-Identifier: BSD-3-Clause
"""Deterministic, fail-closed cache admission and reclaim proposals.

This module does not delete or count proposed reclamation as free space.
Identity, complete allocated-byte observations and hold states must come from
fresh authenticated caller sources. The API does not discover caches, bind an
inventory receipt to an identity, reserve space, or perform reclamation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Literal


def _digest(value: str, sizes: tuple[int, ...]) -> None:
    if (
        len(value) not in sizes
        or not re.fullmatch(r"[0-9a-f]+", value)
        or not value.strip("0")
    ):
        raise ValueError("expected exact nonzero identity digest")


def _nonnegative(value: int, name: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {name}")


@dataclass(frozen=True)
class CacheIdentity:
    source: str
    dependencies: str
    toolchain: str
    pins: str
    target: str

    def __post_init__(self) -> None:
        _digest(self.source, (40, 64))
        for value in (self.dependencies, self.toolchain, self.pins):
            _digest(value, (64,))
        if (
            type(self.target) is not str
            or not self.target
            or len(self.target) > 1024
            or "\0" in self.target
        ):
            raise ValueError("invalid exact target identity")


@dataclass(frozen=True)
class Holds:
    """False means independently cleared; True or unknown always preserves."""

    active: bool | None = None
    live: bool | None = None
    unique: bool | None = None
    reusable: bool | None = None
    current: bool | None = None
    pending: bool | None = None

    def __post_init__(self) -> None:
        if any(
            value is not None and type(value) is not bool
            for value in asdict(self).values()
        ):
            raise ValueError("invalid hold observation")

    def clear(self) -> bool:
        return all(value is False for value in asdict(self).values())


@dataclass(frozen=True)
class CacheEntry:
    key: str
    identity: CacheIdentity
    allocated: int
    last_used_ns: int
    holds: Holds

    def __post_init__(self) -> None:
        if type(self.key) is not str or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", self.key
        ):
            raise ValueError("invalid cache key")
        if type(self.identity) is not CacheIdentity or type(self.holds) is not Holds:
            raise ValueError("invalid cache metadata")
        _nonnegative(self.allocated, "allocated bytes")
        _nonnegative(self.last_used_ns, "last use time")


@dataclass(frozen=True)
class Policy:
    cap_bytes: int
    ttl_ns: int
    max_entries: int = 10000

    def __post_init__(self) -> None:
        _nonnegative(self.cap_bytes, "capacity")
        _nonnegative(self.ttl_ns, "TTL")
        if type(self.max_entries) is not int or not 1 <= self.max_entries <= 100000:
            raise ValueError("invalid inventory bound")


@dataclass(frozen=True)
class Admission:
    status: Literal["admitted", "reclaim-required", "over-budget"]
    allocated: int
    requested: int
    cap_bytes: int
    candidates: tuple[str, ...]
    class_sha256: str


def _class_digest(
    entries: tuple[CacheEntry, ...],
    policy: Policy,
    current: CacheIdentity,
    now_ns: int,
    requested: int,
) -> str:
    data = {
        "schema": "verified-cache-policy-v1",
        "entries": [
            asdict(entry) for entry in sorted(entries, key=lambda item: item.key)
        ],
        "policy": asdict(policy),
        "current": asdict(current),
        "now_ns": now_ns,
        "requested": requested,
    }
    return hashlib.sha256(
        json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()


def _select(
    entries: tuple[CacheEntry, ...],
    policy: Policy,
    current: CacheIdentity,
    now_ns: int,
    shortfall: int,
) -> tuple[list[CacheEntry], int]:
    eligible = sorted(
        (
            entry
            for entry in entries
            if entry.identity != current and entry.holds.clear()
        ),
        key=lambda entry: (entry.last_used_ns, entry.key),
    )
    expired = [
        entry for entry in eligible if now_ns - entry.last_used_ns >= policy.ttl_ns
    ]
    selected = list(expired)
    freed = sum(entry.allocated for entry in selected)
    for entry in eligible[len(expired) :]:
        if freed >= shortfall:
            break
        selected.append(entry)
        freed += entry.allocated
    return selected, freed


def plan_admission(
    entries: tuple[CacheEntry, ...],
    policy: Policy,
    current: CacheIdentity,
    *,
    now_ns: int,
    requested: int,
    complete: bool,
) -> Admission:
    """Decide from a complete measured snapshot; candidates are not yet freed.

    Every hold must be explicitly cleared before a noncurrent identity can be
    proposed. Expired entries come first; remaining candidates use LRU order.
    If the measured bytes plus requested bytes exceed the cap, admission is
    refused even when proposals would eventually make room.
    """
    if complete is not True or type(entries) is not tuple:
        raise ValueError("cache inventory is not complete and immutable")
    _nonnegative(now_ns, "observation time")
    _nonnegative(requested, "requested bytes")
    if type(policy) is not Policy or type(current) is not CacheIdentity:
        raise ValueError("invalid cache policy or current identity")
    if len(entries) > policy.max_entries or any(
        type(entry) is not CacheEntry for entry in entries
    ):
        raise ValueError("invalid or oversized cache inventory")
    if len({entry.key for entry in entries}) != len(entries):
        raise ValueError("duplicate cache key")
    if any(entry.last_used_ns > now_ns for entry in entries):
        raise ValueError("cache observation is from the future")
    used = sum(entry.allocated for entry in entries)
    shortfall = max(0, used + requested - policy.cap_bytes)
    selected, freed = _select(entries, policy, current, now_ns, shortfall)
    status: Literal["admitted", "reclaim-required", "over-budget"] = (
        "admitted"
        if shortfall == 0
        else "reclaim-required"
        if freed >= shortfall
        else "over-budget"
    )
    return Admission(
        status,
        used,
        requested,
        policy.cap_bytes,
        tuple(entry.key for entry in selected),
        _class_digest(entries, policy, current, now_ns, requested),
    )
