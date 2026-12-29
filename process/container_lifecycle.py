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
