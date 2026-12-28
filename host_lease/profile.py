# SPDX-License-Identifier: BSD-3-Clause
"""Expand one host-wide profile for Python, Rust and C++ scheduler clients."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import sys
from typing import cast

from .runtime import private_directory_identity

JOB = "verified-tooling-profile-job-v1"
PROFILE = "verified-tooling-host-profile-v1"


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("duplicate profile field")
    return fields


def _read(path: Path) -> dict[str, object]:
    if not path.is_absolute():
        raise ValueError("host profile path must be absolute")
    directory = private_directory_identity(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > 16384
        ):
            raise ValueError("unsafe host profile")
        data = os.read(fd, 16385)
        current = path.lstat()
        if (
            directory != private_directory_identity(path.parent)
            or not os.path.samestat(info, current)
            or info.st_ctime_ns != current.st_ctime_ns
            or len(data) != info.st_size
        ):
            raise ValueError("host profile changed")
    finally:
        os.close(fd)
    profile: object = json.loads(data, object_pairs_hook=_unique)
    if not isinstance(profile, dict):
        raise ValueError("invalid host profile")
    fields = cast(dict[str, object], profile)
    if fields.pop("schema", None) != PROFILE or set(fields) != {
        "limits",
        "legacy_lock",
    }:
        raise ValueError("invalid host profile fields")
    return fields


def expand(value: object) -> object:
    """Source identity and toolchain are supplied by the authenticated caller."""
    if not isinstance(value, dict):
        return value
    job = cast(dict[str, object], value)
    if job.get("schema") != JOB:
        return job
    required = {
        "schema",
        "profile",
        "source",
        "scope",
        "features",
        "toolchain",
        "request",
        "command",
    }
    optional = {"docker", "resume_token", "requeue_seconds", "retire_scratch"}
    if not required <= set(job) <= required | optional or not isinstance(
        job["profile"], str
    ):
        raise ValueError("invalid profile job fields")
    path = Path(job["profile"])
    profile = _read(path)
    shard = {name: job[name] for name in ("source", "scope", "toolchain", "features")}
    if job.get("retire_scratch", False) is True:
        features = job["features"]
        if (
            not isinstance(features, list)
            or "verified-tooling:retire-scratch-v1" in features
        ):
            raise ValueError("invalid retirement shard features")
        shard["features"] = [*features, "verified-tooling:retire-scratch-v1"]
    shard.update(host=socket.gethostname(), platform=sys.platform)
    result: dict[str, object] = {
        "schema": "verified-tooling-scheduler-request-v2",
        "runtime_root": str(path.parent),
        "limits": profile["limits"],
        "request": job["request"],
        "command": job["command"],
        "shard": shard,
    }
    if profile["legacy_lock"] is not None:
        result["legacy_lock"] = profile["legacy_lock"]
    for name in optional.intersection(job):
        result[name] = job[name]
    return result


def mac_headroom(hardware: str, pressure: str) -> int:
    """Estimate live headroom from Darwin's system-wide percentage.

    Immediately free pages omit reclaimable file cache. Never add those pages
    to this estimate. Capacity limits still bound aggregate reservations.
    """
    physical, level = (int(value) for value in hardware.splitlines())
    label = "System-wide memory free percentage: "
    (report,) = (line for line in pressure.splitlines() if line.startswith(label))
    value = report.removeprefix(label)
    if not value.endswith("%") or not value[:-1].isascii() or not value[:-1].isdigit():
        raise ValueError("invalid Darwin pressure report")
    percent = int(value[:-1])
    if physical <= 0 or percent > 100 or level not in (1, 2, 4):
        raise ValueError("invalid Darwin memory metrics")
    return physical * percent // 100 if level == 1 else 0
