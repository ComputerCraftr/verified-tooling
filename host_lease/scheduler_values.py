# SPDX-License-Identifier: BSD-3-Clause
"""Strict scalar validation shared by scheduler components."""

import math
from typing import cast


def object_fields(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    obj = cast(dict[str, object], value)
    if set(obj) != keys:
        raise ValueError("unexpected or missing scheduler fields")
    return obj


def has_key(value: object, key: str) -> bool:
    if not isinstance(value, dict):
        return False
    return key in cast(dict[object, object], value)


def integer(value: object, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError("scheduler count must be a nonnegative integer")
    return value


def duration(value: object, *, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("duration must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or not 0 < result <= maximum:
        raise ValueError("duration outside scheduler bounds")
    return result
