# SPDX-License-Identifier: BSD-3-Clause
"""Canonical application test evidence, independent of guest provisioning."""

import json


def canonical(payload: object) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def parse_object(data: bytes) -> dict[str, object]:
    if not 0 < len(data) <= 4096:
        raise ValueError("invalid receipt size")
    result: dict[str, object] = json.loads(data.decode("ascii"))
    if type(result) is not dict or canonical(result) != data:
        raise ValueError("expected a single canonical receipt")
    return result


def counts(data: bytes) -> dict[str, object]:
    result = parse_object(data)
    if (
        result.get("postgres_sql") != 1
        or set(result)
        != {"haskell", "vitest", "asset_export", "avatar_worker", "postgres_sql"}
        or any(
            type(value) is not int or not 1 <= value <= 1_000_000
            for value in result.values()
        )
    ):
        raise ValueError("missing or invalid application evidence")
    return result
