# SPDX-License-Identifier: BSD-3-Clause
"""Opt-in retirement of receipt-only scheduler scratch, without supervising jobs.

The scheduler must first prove its own group retired (and any guest terminal),
then supply its validated entry and receipt under the scheduler transaction.
Unknown contents and uncertain ownership are retained.
"""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
import re
import stat
from typing import cast

from .runtime import private_directory_identity

_MARKER = "retirement-intent.json"
_TREE = "retirement-tree.json"
_SCHEMA = "verified-tooling-scratch-retirement-v1"
_LOGS = frozenset({"stdout.log", "stderr.log"})


def _identity(entry: dict[str, object]) -> dict[str, object]:
    job = entry.get("job_id")
    generation = entry.get("generation")
    if not all(
        isinstance(v, str) and re.fullmatch(r"[0-9a-f]{32}", v)
        for v in (job, generation)
    ):
        raise ValueError("invalid retirement identity")
    return {
        "schema": _SCHEMA,
        "job_id": job,
        "generation": generation,
        "scratch": entry.get("scratch"),
    }


def mark(
    run: Path,
    entry: dict[str, object],
    atomic: Callable[[Path, dict[str, object]], None],
) -> None:
    private_directory_identity(run)
    if str(run) != entry.get("scratch") or (run / _MARKER).exists():
        raise ValueError("unsafe retirement marker")
    atomic(run / _MARKER, _identity(entry))


def attest(
    run: Path,
    entry: dict[str, object],
    atomic: Callable[[Path, dict[str, object]], None],
) -> None:
    """Persist the caller's verified descendant-retirement observation."""
    private_directory_identity(run)
    identity = _identity(entry)
    if (
        str(run) != entry.get("scratch")
        or _record(run / _MARKER) != identity
        or os.path.lexists(run / _TREE)
    ):
        raise ValueError("unsafe descendant attestation")
    atomic(run / _TREE, {**identity, "descendants_retired": True})


def pending(run: Path) -> bool:
    """Treat even an unsafe or dangling marker as a reason to retain state."""
    return os.path.lexists(run / _MARKER)


def _record(path: Path) -> dict[str, object]:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_size > 65536
    ):
        raise ValueError("unsafe retirement record")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if not os.path.samestat(info, opened):
            raise ValueError("retirement record changed")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(65537)
        after = os.fstat(fd)
        visible = path.lstat()
        if (
            len(data) != info.st_size
            or not os.path.samestat(info, after)
            or not os.path.samestat(info, visible)
            or info.st_mtime_ns != after.st_mtime_ns
            or info.st_ctime_ns != after.st_ctime_ns
            or info.st_ctime_ns != visible.st_ctime_ns
        ):
            raise ValueError("retirement record changed")
        raw: object = json.loads(data)
    finally:
        os.close(fd)
    if not isinstance(raw, dict):
        raise ValueError("invalid retirement record")
    return cast(dict[str, object], raw)


def _valid_receipt(receipt: dict[str, object], identity: dict[str, object]) -> bool:
    if receipt.get("schema") != "verified-tooling-scheduler-receipt-v1" or any(
        receipt.get(key) != identity[key] for key in ("job_id", "generation", "scratch")
    ):
        return False
    status, code = receipt.get("status"), receipt.get("exit_code")
    if status == "passed":
        return type(code) is int and code == 0
    if status == "failed":
        return type(code) is int and code != 0
    if status == "interrupted":
        return type(code) is int and code >= 128
    return status in {"timeout", "abandoned"} and code is None


def _compact(run: Path, entry: dict[str, object]) -> Path:
    _identity(entry)
    if (
        not run.is_absolute()
        or not run.name.startswith("run-")
        or str(run) != entry.get("scratch")
    ):
        raise ValueError("unsafe retirement path")
    return run.parent / f"retired-{entry['job_id']}.json"


def _contents(
    run: Path,
    identity: dict[str, object],
    receipt: dict[str, object],
    *,
    complete: bool,
) -> set[str]:
    names = {item.name for item in run.iterdir()}
    if not names <= {_MARKER, _TREE, "receipt.json", *_LOGS} or (
        complete and not {_MARKER, _TREE, "receipt.json"} <= names
    ):
        raise ValueError("retirement contains unknown material")
    if _MARKER in names and _record(run / _MARKER) != identity:
        raise ValueError("retirement marker changed")
    if "receipt.json" in names and _record(run / "receipt.json") != receipt:
        raise ValueError("retirement receipt changed")
    if _TREE in names and _record(run / _TREE) != {
        **identity,
        "descendants_retired": True,
    }:
        raise ValueError("descendant attestation changed")
    for name in names & _LOGS:
        info = (run / name).lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_size != 0
        ):
            raise ValueError("retirement log is nonempty or unsafe")
    return names


def _sync_compact(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _finish(run: Path, identity: dict[str, object], receipt: dict[str, object]) -> None:
    parent_identity = private_directory_identity(run.parent)
    if not os.path.lexists(run):
        return
    run_identity = private_directory_identity(run)
    names = _contents(run, identity, receipt, complete=False)
    if (
        private_directory_identity(run.parent) != parent_identity
        or private_directory_identity(run) != run_identity
    ):
        raise ValueError("retirement directory changed")
    if _contents(run, identity, receipt, complete=False) != names:
        raise ValueError("retirement contents changed")
    for name in sorted(names & _LOGS):
        (run / name).unlink()
    for name in ("receipt.json", _TREE, _MARKER):
        if name in names:
            (run / name).unlink()
    run.rmdir()
    parent = os.open(run.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def resume(run: Path, entry: dict[str, object]) -> bool:
    """Finish a previously published retirement after owner/group validation."""
    try:
        private_directory_identity(run.parent)
        compact = _record(_compact(run, entry))
        identity = _identity(entry)
        receipt = compact.get("receipt")
        if not isinstance(receipt, dict) or compact != {
            **identity,
            "descendants_retired": True,
            "receipt": receipt,
        }:
            return False
        record = cast(dict[str, object], receipt)
        if not _valid_receipt(record, identity):
            return False
        _sync_compact(_compact(run, entry))
        _finish(run, identity, record)
        return True
    except (FileNotFoundError, json.JSONDecodeError):
        return False


def retire(
    run: Path,
    entry: dict[str, object],
    receipt: dict[str, object],
    atomic: Callable[[Path, dict[str, object]], None],
) -> bool:
    """Publish before removing a validated run; caller proves group retirement."""
    try:
        private_directory_identity(run.parent)
        private_directory_identity(run)
        identity = _identity(entry)
        compact = _compact(run, entry)
        if not _valid_receipt(receipt, identity):
            return False
        _contents(run, identity, receipt, complete=True)
        record = {**identity, "descendants_retired": True, "receipt": receipt}
        if os.path.lexists(compact):
            if _record(compact) != record:
                return False
        else:
            atomic(compact, record)
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return False
    _finish(run, identity, receipt)
    return True


def recover(
    run: Path,
    entry: dict[str, object],
    atomic: Callable[[Path, dict[str, object]], None],
) -> bool:
    """Retire a dead owner's marked run after scheduler group validation."""
    try:
        receipt = _record(run / "receipt.json")
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return False
    return retire(run, entry, receipt, atomic)


def completed_attestation(run: Path, entry: dict[str, object]) -> dict[str, object]:
    """Read a terminal local run's durable intent, descendant proof and receipt.

    This does not establish scheduler idleness or exclude same-UID writers.
    """
    private_directory_identity(run)
    identity = _identity(entry)
    if str(run) != entry.get("scratch") or _record(run / _MARKER) != identity:
        raise ValueError("retirement intent mismatch")
    if _record(run / _TREE) != {**identity, "descendants_retired": True}:
        raise ValueError("descendant attestation mismatch")
    receipt = _record(run / "receipt.json")
    if not _valid_receipt(receipt, identity) or "docker" in receipt:
        raise ValueError("unsupported or nonterminal run receipt")
    return receipt
