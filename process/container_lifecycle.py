# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed observations of an explicitly owned Docker container.

Observations alone do not authorize resource release. Callers must persist the
identity before allowing a start and must independently supervise the client.
A stopped container can be restarted by another Docker client; terminal status
is usable only while the caller controls all clients allowed to restart it.
Timeout cleanup may stop only the authenticated, bound run. It never removes containers.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast

from . import python_process as process


@dataclass(frozen=True)
class ContainerIdentity:
    """Exact engine, explicit context, full CID, and unique ownership label."""

    context: str
    engine_id: str
    container_id: str
    label_key: str
    label_value: str

    def __post_init__(self) -> None:
        if not self.context or self.context.startswith("-") or "\x00" in self.context:
            raise ValueError("invalid Docker context")
        if not self.engine_id or len(self.engine_id) > 256 or "\x00" in self.engine_id:
            raise ValueError("invalid Docker engine identity")
        if not re.fullmatch(r"[0-9a-f]{64}", self.container_id):
            raise ValueError("Docker CID must be the complete 64-digit ID")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", self.label_key):
            raise ValueError("invalid Docker label key")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", self.label_value):
            raise ValueError("invalid Docker label value")


def verify_terminal(
    container_id: str,
    labels: Mapping[str, str],
    inspected: str,
    waited: str,
) -> None:
    """Validate a successful terminal observation already bound to its engine."""
    if (
        re.fullmatch(r"[0-9a-f]{64}", container_id) is None
        or not labels
        or any(
            type(key) is not str
            or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", key)
            or type(value) is not str
            or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", value)
            for key, value in labels.items()
        )
        or waited.strip() != "0"
    ):
        raise ValueError("invalid container terminal identity or wait status")

    def unique(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate container inspection key")
            result[key] = value
        return result

    raw: object = json.loads(inspected, object_pairs_hook=unique)
    if not isinstance(raw, list):
        raise ValueError("invalid container inspection")
    entries = cast(list[object], raw)
    if len(entries) != 1 or not isinstance(entries[0], dict):
        raise ValueError("invalid container inspection")
    entry = cast(dict[str, object], entries[0])
    config, state = entry.get("Config"), entry.get("State")
    if not isinstance(config, dict) or not isinstance(state, dict):
        raise ValueError("invalid container configuration or state")
    found = cast(dict[str, object], config).get("Labels")
    state = cast(dict[str, object], state)
    if (
        entry.get("Id") != container_id
        or not isinstance(found, dict)
        or any(
            cast(dict[str, object], found).get(key) != value
            for key, value in labels.items()
        )
        or state.get("Running") is not False
        or state.get("Status") != "exited"
        or type(state.get("ExitCode")) is not int
        or state.get("ExitCode") != 0
        or state.get("OOMKilled") is not False
        or state.get("Error") != ""
    ):
        raise ValueError("container did not exit successfully")


def _inspect(
    identity: ContainerIdentity, data: str
) -> Literal["active", "terminal", "unknown"]:
    raw: object = json.loads(data)
    if not isinstance(raw, list):
        return "unknown"
    objects = cast(list[object], raw)
    if len(objects) != 1 or not isinstance(objects[0], dict):
        return "unknown"
    obj = cast(dict[str, object], objects[0])
    raw_config, raw_state = obj.get("Config"), obj.get("State")
    if not isinstance(raw_config, dict) or not isinstance(raw_state, dict):
        return "unknown"
    config = cast(dict[str, object], raw_config)
    state = cast(dict[str, object], raw_state)
    raw_labels = config.get("Labels")
    if not isinstance(raw_labels, dict):
        return "unknown"
    labels = cast(dict[str, object], raw_labels)
    if (
        obj.get("Id") != identity.container_id
        or labels.get(identity.label_key) != identity.label_value
        or type(state.get("Running")) is not bool
        or not isinstance(state.get("Status"), str)
    ):
        return "unknown"
    return (
        "terminal"
        if not state["Running"] and state["Status"] in {"exited", "dead"}
        else "active"
    )


def observe(
    identity: ContainerIdentity, *, timeout: float = 5
) -> Literal["active", "terminal", "absent", "unknown"]:
    """Check the exact engine before and after inspection; fail closed on errors."""
    if not 0 < timeout <= 60:
        raise ValueError("invalid Docker observation timeout")
    prefix = ["docker", "--context", identity.context]

    def run(*args: str) -> str:
        return process.check_output(
            [*prefix, *args], text=True, stderr=subprocess.DEVNULL, timeout=timeout
        )

    try:
        if run("info", "--format", "{{.ID}}").strip() != identity.engine_id:
            return "unknown"
        listing = run(
            "container",
            "ls",
            "--all",
            "--no-trunc",
            "--quiet",
            "--filter",
            f"id={identity.container_id}",
        ).splitlines()
        if listing == []:
            result: Literal["active", "terminal", "absent", "unknown"] = "absent"
        elif listing == [identity.container_id]:
            result = _inspect(
                identity, run("container", "inspect", identity.container_id)
            )
            if result == "unknown":
                return "unknown"
        else:
            return "unknown"
        if result == "terminal":
            exit_status = run("container", "wait", identity.container_id).strip()
            if not re.fullmatch(r"[0-9]{1,3}", exit_status) or int(exit_status) > 255:
                return "unknown"
        if run("info", "--format", "{{.ID}}").strip() != identity.engine_id:
            return "unknown"
        return result
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown"


def stop_owned(identity: ContainerIdentity, *, expected_label_key: str) -> bool:
    """Stop only the expected labelled run after client retirement; caller rechecks exit."""
    if identity.label_key != expected_label_key or observe(identity) != "active":
        return False
    try:
        output = process.check_output(
            [
                "docker",
                "--context",
                identity.context,
                "container",
                "stop",
                "--timeout",
                "2",
                identity.container_id,
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        return output.strip() == identity.container_id
    except (OSError, subprocess.SubprocessError):
        return False
