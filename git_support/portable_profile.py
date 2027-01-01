# SPDX-License-Identifier: BSD-3-Clause
"""Local profile policy for the fixed portable runner and its source verifier."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .portable_check import templates as templates, verify_selection
from .source_revision import Repository, oid, wire


def validate(
    inputs: dict[str, str], caps: object, attachment: bool, project: Path | None = None
) -> None:
    if set(inputs) != {"origin", "anchor", "selection"}:
        raise ValueError("invalid portable inputs")
    oid(inputs["anchor"])
    verify_selection(inputs["selection"], caps, attachment)
    if project is not None:
        Repository(project, inputs["origin"], inputs["anchor"])


def producer_matches(command: object, variable: str) -> bool:
    return command == templates(variable)[0]["source_argv"]


def eligible(previous: dict[str, Any]) -> bool:
    if previous["capability"] != "portable-check-v1":
        return False
    inputs = previous["inputs"]
    selection: dict[str, object] = json.loads(inputs["selection"])
    return (
        selection.get("inventory_mode") == "source-v2"
        and selection.get("driver") in ("unittest", "cargo")
        and "role" not in selection
        and "attachment" not in previous
    )


def changed(previous: dict[str, Any], contract: dict[str, Any]) -> bool:
    if not contract:
        return False
    expected = release_contract(
        previous,
        {"reviewed_pin": json.loads(contract["inputs"]["selection"])["approved_pin"]},
    )
    if wire(contract) != wire(expected):
        raise ValueError("invalid review response")
    return True


def reviewed_history(previous: dict[str, Any]) -> bool:
    """Limit cross-pin history to the installed public test adapter."""
    if previous["capability"] != "portable-check-v1" or "attachment" in previous:
        return False

    declaration = previous["inputs"]["selection"]
    verify_selection(declaration, previous["caps"], False)
    return eligible(previous)


def portable_scope(
    previous: dict[str, Any],
    successor: dict[str, Any],
    *,
    project: Path | None = None,
    allow_history: bool = False,
) -> None:
    """An inventory renewal cannot add modules, alter budgets or replace a driver."""
    if previous["capability"] != "portable-check-v1":
        return
    if allow_history and "source_mode" not in previous:
        if not reviewed_history(previous) or previous["inputs"] != successor["inputs"]:
            raise ValueError("unapproved history transition")
        previous = previous | {"source_mode": "verified-history"}
    for key in (
        "capability",
        "lane",
        "priority",
        "exclusive",
        "caps",
        "source_mode",
        "attachment",
    ):
        if previous.get(key) != successor.get(key):
            raise ValueError("portable scope changed")
    old = previous["inputs"]
    new = successor["inputs"]
    if old == new:
        return
    if (
        previous.get("attachment") is not None
        or old | {"selection": new["selection"]} != new
    ):
        raise ValueError("portable source policy changed")

    verify_selection(old["selection"], previous["caps"], False)
    verify_selection(new["selection"], previous["caps"], False)
    before = json.loads(old["selection"])
    after = json.loads(new["selection"])
    if before.get("inventory_mode") == "source-v2":
        _verify_ceiling(before, after, old, project)
        return
    if (
        before["driver"] not in ("unittest", "cargo")
        or "inventory_mode" in before
        or after.get("inventory_mode") != "source-v2"
        or before
        != {
            k: v
            for k, v in after.items()
            if k not in {"inventory_mode", "approved_pin", "tooling_origin"}
        }
    ):
        raise ValueError("portable module or anchor scope changed")


def _verify_ceiling(
    before: dict[str, Any],
    after: dict[str, Any],
    inputs: dict[str, str],
    project: Path | None,
) -> None:
    from . import portable_check, source_revision

    if (
        project is None
        or before["driver"] not in ("unittest", "cargo")
        or before["approved_pin"] == after.get("approved_pin")
        or wire(before | {"approved_pin": after.get("approved_pin")}) != wire(after)
    ):
        raise ValueError("portable ceiling scope changed")
    # Treat the prior ceiling as the lower bound for this transition. The
    # shared verifier checks floor <= prior <= successor <= published main.
    try:
        portable_check.verify_tooling_pin(
            source_revision.Repository(project, inputs["origin"], inputs["anchor"]),
            after,
            before["approved_pin"],
        )
    except subprocess.SubprocessError as exc:
        raise ValueError("unverified tooling history") from exc


def release_contract(old: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    expected = old | {"revision": old["revision"] + 1}
    if "reviewed_history" in rules:
        if (
            rules["reviewed_history"] is not True
            or "reviewed_pin" in rules
            or "source_mode" in old
            or not reviewed_history(old)
        ):
            raise ValueError("invalid history predecessor")
        return expected | {"source_mode": "verified-history"}
    if "reviewed_pin" not in rules:
        return expected
    pin = rules["reviewed_pin"]
    if (
        old["capability"] != "portable-check-v1"
        or not isinstance(pin, str)
        or not re.fullmatch("[0-9a-f]{40}", pin)
    ):
        raise ValueError("invalid reviewed ceiling")
    inputs = old["inputs"]
    if old.get("attachment") is not None:
        raise ValueError("private profile cannot renew public tooling")
    selection = json.loads(inputs["selection"])
    if (
        selection.get("inventory_mode") != "source-v2"
        or selection["approved_pin"] == pin
    ):
        raise ValueError("invalid ceiling predecessor")
    updated = json.dumps(
        selection | {"approved_pin": pin}, sort_keys=True, separators=(",", ":")
    )
    return expected | {"inputs": inputs | {"selection": updated}}
