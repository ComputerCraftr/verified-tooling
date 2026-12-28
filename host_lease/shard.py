# SPDX-License-Identifier: BSD-3-Clause
"""Stable, explicitly declared scheduler shard identities."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
from typing import cast


def shard_id(value: object) -> str:
    """Hash the canonical source/scope/toolchain/host/platform/features tuple.

    Source, scope and toolchain are caller-authenticated identifiers, not proof
    that the selected work or artifacts have those identities.
    """
    if not isinstance(value, dict):
        raise ValueError("shard must be an object")
    shard = cast(dict[str, object], value)
    if set(shard) != {"source", "scope", "toolchain", "host", "platform", "features"}:
        raise ValueError("invalid shard fields")
    for field in ("source", "scope", "toolchain", "host", "platform"):
        item = shard[field]
        if not isinstance(item, str) or not item or len(item) > 1024 or "\0" in item:
            raise ValueError(f"invalid shard {field}")
    if shard["host"] != socket.gethostname() or shard["platform"] != sys.platform:
        raise ValueError("shard host or platform differs from this process")
    raw = shard["features"]
    if not isinstance(raw, list):
        raise ValueError("features must be a list")
    features = cast(list[object], raw)
    if len(features) > 256 or any(
        not isinstance(item, str) or not item or len(item) > 256 or "\0" in item
        for item in features
    ):
        raise ValueError("invalid shard features")
    strings = cast(list[str], features)
    if len(set(strings)) != len(strings):
        raise ValueError("duplicate shard features")
    canonical = {**shard, "features": sorted(strings)}
    data = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(data.encode("ascii")).hexdigest()
