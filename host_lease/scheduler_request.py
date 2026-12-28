# SPDX-License-Identifier: BSD-3-Clause
"""Strict request parsing for the shared scheduler."""

from collections.abc import Callable
from pathlib import Path
import re
import sys
from typing import cast

from .docker_lifecycle import ContainerIdentity
from .shard import shard_id
from .scheduler_values import duration, has_key, integer, object_fields

_REQUEST_SCHEMA = "verified-tooling-scheduler-request-v1"
_FAIR_REQUEST_SCHEMA = "verified-tooling-scheduler-request-v2"


def validate(
    value: object,
    resources: Callable[[object], list[str]],
) -> tuple[
    Path,
    dict[str, object],
    dict[str, object],
    list[str],
    dict[str, object] | None,
    str | None,
]:
    keys = {"schema", "runtime_root", "limits", "request", "command"}
    if has_key(value, "docker"):
        keys.add("docker")
    if has_key(value, "retire_scratch"):
        keys.add("retire_scratch")
    if has_key(value, "shard"):
        keys.add("shard")
    if has_key(value, "resume_token"):
        keys.add("resume_token")
    if has_key(value, "requeue_seconds"):
        keys.add("requeue_seconds")
    if has_key(value, "legacy_lock"):
        keys.add("legacy_lock")
    payload = object_fields(value, keys)
    if payload["schema"] == _FAIR_REQUEST_SCHEMA:
        if "shard" not in payload:
            raise ValueError("fair scheduler request requires a shard")
        fair_id: str | None = shard_id(payload["shard"])
        shard = cast(dict[str, object], payload["shard"])
        features = cast(list[object], shard["features"])
        if ("verified-tooling:retire-scratch-v1" in features) != (
            payload.get("retire_scratch", False) is True
        ):
            raise ValueError("retirement policy differs from shard identity")
        requeue_window = duration(payload.get("requeue_seconds", 60), maximum=300)
        token_value = payload.get("resume_token")
        legacy = payload.get("legacy_lock")
        if legacy is not None and (
            not isinstance(legacy, str) or not Path(legacy).is_absolute()
        ):
            raise ValueError("legacy_lock must be an absolute path or null")
        if token_value is not None and (
            not isinstance(token_value, str)
            or not re.fullmatch(r"[0-9a-f]{64}", token_value)
        ):
            raise ValueError("invalid resume token")
    elif payload["schema"] == _REQUEST_SCHEMA and not (
        {"shard", "resume_token", "requeue_seconds", "legacy_lock"} & set(payload)
    ):
        requeue_window = 0.0
        token_value = None
        legacy = None
        fair_id = None
    else:
        raise ValueError("unknown or malformed scheduler request schema")
    root = payload["runtime_root"]
    if not isinstance(root, str) or not Path(root).is_absolute():
        raise ValueError("runtime_root must be absolute")
    limits = object_fields(
        payload["limits"],
        {
            "max_parallel",
            "cpu_units",
            "memory_bytes",
            "disk_bytes",
            "min_free_memory_bytes",
            "min_free_disk_bytes",
            "max_load_milli",
        },
    )
    for key, number in limits.items():
        integer(number, minimum=1 if key in {"max_parallel", "cpu_units"} else 0)
    if sys.platform == "darwin" and integer(limits["max_parallel"]) != 1:
        raise ValueError("macOS scheduler permits one active job")
    request = dict(
        object_fields(
            payload["request"],
            {
                "cpu_units",
                "memory_bytes",
                "disk_bytes",
                "resources",
                "wait_seconds",
                "timeout_seconds",
            },
        )
    )
    for key in ("cpu_units", "memory_bytes", "disk_bytes"):
        integer(request[key], minimum=1 if key == "cpu_units" else 0)
        if integer(request[key]) > integer(limits[key]):
            raise ValueError(f"request exceeds configured {key}")
    duration(request["wait_seconds"], maximum=3600)
    duration(request["timeout_seconds"], maximum=86400)
    request["resources"] = resources(request["resources"])
    command = payload["command"]
    if not isinstance(command, list):
        raise ValueError("invalid command")
    args = cast(list[object], command)
    if (
        not args
        or len(args) > 256
        or any(not isinstance(arg, str) or not arg or "\0" in arg for arg in args)
    ):
        raise ValueError("invalid command")
    docker: dict[str, object] | None = None
    if "docker" in payload:
        docker = object_fields(payload["docker"], {"context", "engine_id"})
        context, engine = docker["context"], docker["engine_id"]
        if not isinstance(context, str) or not isinstance(engine, str):
            raise ValueError("invalid Docker identity")
        ContainerIdentity(context, engine, "0" * 64, "verified-tooling.scheduler", "0")
        if args[:4] != ["docker", "--context", context, "run"]:
            raise ValueError("Docker mode requires explicit context and docker run")
        for arg in args[4:]:
            assert isinstance(arg, str)
            if arg.startswith(("-l", "--label", "--cidfile")):
                raise ValueError("Docker label and CID are scheduler-owned")
    retire_scratch = payload.get("retire_scratch", False)
    if type(retire_scratch) is not bool:
        raise ValueError("retire_scratch must be boolean")
    request["_retire_scratch"] = retire_scratch
    request["_requeue_seconds"] = requeue_window
    request["_resume_token"] = token_value
    request["_legacy_lock"] = legacy
    return Path(root), limits, request, cast(list[str], args), docker, fair_id
