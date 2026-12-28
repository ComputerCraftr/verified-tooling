# SPDX-License-Identifier: BSD-3-Clause
"""Strict shared scheduler entry validation."""

import re
from typing import cast

from .resources import stored_resources
from .scheduler_lock import SchedulerError
from .scheduler_values import (
    has_key as _has_key,
    integer as _integer,
    object_fields as _object,
)


def _entry(raw: object) -> dict[str, object]:
    entry_keys = {
        "job_id",
        "generation",
        "pid",
        "start",
        "ticket",
        "phase",
        "group",
        "claims",
        "resources",
        "scratch",
    }
    if _has_key(raw, "docker"):
        entry_keys.add("docker")
    if _has_key(raw, "shard"):
        entry_keys.add("shard")
    if _has_key(raw, "resume"):
        entry_keys.add("resume")
    entry = _object(raw, entry_keys)
    if not isinstance(entry["job_id"], str) or not re.fullmatch(
        r"[0-9a-f]{32}", entry["job_id"]
    ):
        raise SchedulerError("invalid scheduler entry")
    if not isinstance(entry["generation"], str) or not re.fullmatch(
        r"[0-9a-f]{32}", entry["generation"]
    ):
        raise SchedulerError("invalid scheduler generation")
    if "shard" in entry and (
        not isinstance(entry["shard"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", entry["shard"])
    ):
        raise SchedulerError("invalid stored shard")
    _integer(entry["pid"], minimum=1)
    _integer(entry["ticket"])
    if entry["phase"] not in {
        "waiting",
        "reserved",
        "launching",
        "running",
        "completed",
        "uncertain",
        "requeue",
        "bridge-uncertain",
    }:
        raise SchedulerError("invalid scheduler phase")
    if entry["phase"] == "requeue" and (
        "shard" not in entry or "resume" not in entry or entry["scratch"] != ""
    ):
        raise SchedulerError("invalid requeue state")
    claims = _object(entry["claims"], {"cpu_units", "memory_bytes", "disk_bytes"})
    for name, value in claims.items():
        _integer(value, minimum=1 if name == "cpu_units" else 0)
    stored_resources(entry["resources"])
    if not isinstance(entry["scratch"], str):
        raise SchedulerError("invalid scheduler scratch")
    return entry


def entries(state: dict[str, object]) -> list[dict[str, object]]:
    result = [_entry(raw) for raw in cast(list[object], state["entries"])]
    if len({entry["job_id"] for entry in result}) != len(result) or len(
        {entry["ticket"] for entry in result}
    ) != len(result):
        raise SchedulerError("duplicate scheduler identity or ticket")
    return result
