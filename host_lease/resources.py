# SPDX-License-Identifier: BSD-3-Clause
"""Normalize claims and detect overlapping targets and daemon identities."""

import os
from pathlib import Path
import re
from typing import cast

from .scheduler_lock import SchedulerError


def resources(value: object) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("resources must be a list")
    items = cast(list[object], value)
    if len(items) > 128:
        raise ValueError("too many resource keys")
    normalized: list[str] = []
    for item in items:
        if not isinstance(item, str) or "\0" in item or len(item) > 512:
            raise ValueError("invalid resource key")
        kind, separator, key = item.partition(":")
        if (
            not separator
            or kind not in {"target", "cache", "prune", "daemon"}
            or not key
        ):
            raise ValueError("unknown resource kind or empty key")
        if kind == "daemon":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", key):
                raise ValueError("invalid daemon key")
        else:
            path = Path(key)
            if not path.is_absolute():
                raise ValueError("filesystem resource must be absolute")
            key = str(path.resolve(strict=False))
        normalized.append(f"{kind}:{key}")
    if len(set(normalized)) != len(normalized):
        raise ValueError("duplicate resource key")
    return sorted(normalized)


def stored_resources(value: object) -> list[str]:
    if not isinstance(value, list):
        raise SchedulerError("invalid scheduler resources")
    items = cast(list[object], value)
    if len(items) > 128 or any(not isinstance(item, str) for item in items):
        raise SchedulerError("invalid scheduler resources")
    strings = cast(list[str], items)
    if strings != sorted(set(strings)):
        raise SchedulerError("scheduler resources are not canonical")
    for item in strings:
        kind, separator, key = item.partition(":")
        if not separator or not key or "\0" in key or len(item) > 512:
            raise SchedulerError("invalid scheduler resources")
        if kind == "daemon":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", key):
                raise SchedulerError("invalid scheduler daemon")
        elif (
            kind not in {"target", "cache", "prune"}
            or not os.path.isabs(key)
            or os.path.normpath(key) != key
        ):
            raise SchedulerError("invalid scheduler filesystem resource")
    return strings


def resources_conflict(left: list[str], right: list[str]) -> bool:
    for first in left:
        first_kind, first_key = first.split(":", 1)
        for second in right:
            second_kind, second_key = second.split(":", 1)
            if "daemon" in (first_kind, second_kind):
                if first_kind == second_kind and first_key == second_key:
                    return True
            else:
                a, b = Path(first_key), Path(second_key)
                if a.is_relative_to(b) or b.is_relative_to(a):
                    return True
    return False
