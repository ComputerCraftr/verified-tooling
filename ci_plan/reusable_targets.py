# SPDX-License-Identifier: BSD-3-Clause
"""Authenticate reusable workflow source against the caller's exact Gitlink."""

from __future__ import annotations

import importlib
from pathlib import Path
import re
from typing import Any, cast

from .plan import Identity

_prefix = (__package__ or "").rpartition(".")[0]
_preflight: Any = importlib.import_module(
    f"{_prefix}.git_support.workflow_preflight"
    if _prefix
    else "git_support.workflow_preflight"
)
_inventory: Any = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)


def authenticated_reusable(
    root: Path, identity: Identity, source: bytes, required: set[str]
) -> dict[str, bytes]:
    """Read only pinned clean donor blobs for selected reusable jobs.

    GitHub job conclusions are authenticated separately by the calling system.
    The donor checkout must remain immutable during validation.
    """
    jobs = cast(dict[str, object], _preflight.workflow_document(source)["jobs"])
    selected: dict[str, str] = {}
    links = dict(identity.links)
    for job in required:
        entry = jobs.get(job)
        if not isinstance(entry, dict):
            raise ValueError("missing workflow job")
        fields = cast(dict[str, object], entry)
        uses = fields.get("uses")
        if uses is None:
            continue
        prefix = "ComputerCraftr/verified-tooling/.github/workflows/"
        if not isinstance(uses, str) or not uses.startswith(prefix):
            raise ValueError("unsupported reusable workflow")
        name, separator, pin = uses[len(prefix) :].partition("@")
        if (
            separator != "@"
            or re.fullmatch(r"[A-Za-z0-9_-]+\.ya?ml", name) is None
            or re.fullmatch(r"[0-9a-f]{40}", pin) is None
            or links.get("verified_tooling") != pin
        ):
            raise ValueError("reusable workflow and Gitlink differ")
        selected[job] = f".github/workflows/{name}"
    if not selected:
        return {}
    donor = root / "verified_tooling"
    if donor.is_symlink() or not donor.is_dir():
        raise ValueError("missing or symlinked reusable checkout")
    pin = links["verified_tooling"]
    _preflight.require_clean(donor, pin)
    snapshot = _inventory.snapshot_git(
        donor,
        pin,
        targets=frozenset(selected.values()),
        max_object_bytes=1048576,
        max_total_bytes=2097152,
    )
    data: dict[str, bytes] = {item.entry.path: item.data for item in snapshot.files}
    if snapshot.revision != pin or set(data) != set(selected.values()):
        raise ValueError("reusable workflow snapshot mismatch")
    for path, blob in data.items():
        actual = donor / path
        if (
            actual.resolve(strict=True) != actual
            or not actual.is_file()
            or actual.read_bytes() != blob
        ):
            raise ValueError("reusable workflow checkout differs from Git tree")
    _preflight.require_clean(donor, pin)
    return {job: data[path] for job, path in selected.items()}
