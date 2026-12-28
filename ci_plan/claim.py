# SPDX-License-Identifier: BSD-3-Clause
"""Private POSIX compare-and-swap claims; no lease on execution resources.

An expired claim is replaceable only after positive same-host, same-boot owner
 death. Unknown identities and remote hosts remain held. This coordinates
cooperating processes, not hostile processes with the same OS account.
"""

from __future__ import annotations

import importlib
import json
import math
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any, cast

_prefix = (__package__ or "").rpartition(".")[0]


def _module(name: str) -> Any:
    return importlib.import_module(f"{_prefix}.{name}" if _prefix else name)


requeue: Any = _module("host_lease.requeue")
runtime: Any = _module("host_lease.runtime")
platforms: Any = _module("host_lease.platforms")
scheduler: Any = _module("host_lease.scheduler")
scheduler_lock: Any = _module("host_lease.scheduler_lock")
scheduler_storage: Any = _module("host_lease.scheduler_storage")
process: Any = _module("process.python_process")


class ClaimBusy(RuntimeError):
    """An existing claim cannot safely be replaced."""


def _name(value: str) -> None:
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", value) is None:
        raise ValueError("invalid claim identity")


def _start(pid: int) -> str:
    text = process.check_output(
        ["ps", "-p", str(pid), "-o", "lstart="],
        text=True,
        timeout=2,
        env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
    )
    value = " ".join(text.split())
    if not value or len(value) > 128:
        raise ValueError("process start unavailable")
    return value


def _dead(record: dict[str, Any], host: str, boot: str) -> bool:
    if record["host"] != host or record["boot"] != boot:
        return False
    try:
        os.kill(record["pid"], 0)
    except ProcessLookupError:
        return True
    except (OSError, OverflowError):
        return False
    try:
        return _start(cast(int, record["pid"])) != cast(str, record["start"])
    except (OSError, ValueError, process.SubprocessError):
        return False


def _load(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists() and not path.is_symlink():
        return {}
    info = path.lstat()
    if (
        path.is_symlink()
        or not path.is_file()
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or (info.st_mode & 0o777) != 0o600
        or info.st_size > 1048576
    ):
        raise ValueError("unsafe claim ledger")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate claim ledger key")
        return result

    raw: object = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(raw, dict):
        raise ValueError("invalid claim ledger")
    parsed = cast(dict[str, object], raw)
    records: dict[str, dict[str, Any]] = {}
    for item, raw_record in parsed.items():
        if not isinstance(raw_record, dict):
            raise ValueError("invalid claim record")
        record = cast(dict[str, Any], raw_record)
        _name(item)
        if set(record) != {
            "owner",
            "generation",
            "pid",
            "start",
            "host",
            "boot",
            "created_ns",
            "expires_ns",
        }:
            raise ValueError("invalid claim record")
        for key in ("owner", "generation", "start", "host", "boot"):
            if (
                not isinstance(record[key], str)
                or not record[key]
                or len(record[key]) > 256
            ):
                raise ValueError("invalid claim record")
        _name(record["owner"])
        if (
            re.fullmatch(r"[0-9a-f]{32}", record["generation"]) is None
            or type(record["pid"]) is not int
            or record["pid"] <= 0
            or type(record["created_ns"]) is not int
            or type(record["expires_ns"]) is not int
            or not 0 < record["created_ns"] < record["expires_ns"]
        ):
            raise ValueError("invalid claim record")
        records[item] = record
    return records


def acquire(
    directory: Path,
    item: str,
    owner: str,
    generation: str,
    *,
    ttl: float,
    wait: float = 5.0,
) -> dict[str, object]:
    """Atomically acquire, retry idempotently, or hold an uncertain claim."""
    _name(item)
    _name(owner)
    if (
        re.fullmatch(r"[0-9a-f]{32}", generation) is None
        or isinstance(ttl, bool)
        or not math.isfinite(ttl)
        or not 0 < ttl <= 86400
        or isinstance(wait, bool)
        or not math.isfinite(wait)
        or not 0 < wait <= 60
    ):
        raise ValueError("invalid claim generation or time")
    if os.name != "posix" or not platforms.supported(sys.platform):
        raise RuntimeError("claims require a supported POSIX host")
    directory = Path(os.path.abspath(directory))
    identity = runtime.private_directory_identity(directory)
    host, boot, pid = socket.gethostname(), requeue.boot_identity(), os.getpid()
    if not host or len(host) > 256:
        raise ValueError("host identity unavailable")
    start = _start(pid)
    with scheduler_lock.transaction(directory, time.monotonic() + wait):
        if runtime.private_directory_identity(directory) != identity:
            raise ValueError("claim directory changed")
        path = directory / "claims.json"
        records = _load(path)
        existing = records.get(item)
        if existing is not None:
            if all(
                existing[k] == v
                for k, v in (
                    ("owner", owner),
                    ("generation", generation),
                    ("host", host),
                    ("boot", boot),
                    ("pid", pid),
                    ("start", start),
                )
            ):
                return dict(existing)
            if time.time_ns() < existing["expires_ns"] or not _dead(
                existing, host, boot
            ):
                raise ClaimBusy("claim remains owned or its owner is uncertain")
            if existing["generation"] == generation:
                raise ClaimBusy("claim generation must not be reused")
        now = time.time_ns()
        record: dict[str, object] = {
            "owner": owner,
            "generation": generation,
            "pid": pid,
            "start": start,
            "host": host,
            "boot": boot,
            "created_ns": now,
            "expires_ns": now + max(1, int(ttl * 1_000_000_000)),
        }
        records[item] = record
        scheduler_storage.atomic(path, cast(dict[str, object], records))
        return record


def _finish(
    directory: Path,
    item: str,
    owner: str,
    generation: str,
    *,
    wait: float,
    renewal: float | None,
    parent_pid: int | None = None,
) -> None:
    """Release only the exact current process and generation; stale releases fail."""
    _name(item)
    _name(owner)
    if (
        re.fullmatch(r"[0-9a-f]{32}", generation) is None
        or isinstance(wait, bool)
        or not math.isfinite(wait)
        or not 0 < wait <= 60
    ):
        raise ValueError("invalid claim generation or wait")
    if os.name != "posix" or not platforms.supported(sys.platform):
        raise RuntimeError("claims require a supported POSIX host")
    directory = Path(os.path.abspath(directory))
    identity = runtime.private_directory_identity(directory)
    host, boot, pid = socket.gethostname(), requeue.boot_identity(), os.getpid()
    if parent_pid is not None:
        if type(parent_pid) is not int or parent_pid <= 1 or parent_pid != os.getppid():
            raise ClaimBusy("receipt receiver lost its claimant")
        pid = parent_pid
    start = _start(pid)
    with scheduler_lock.transaction(directory, time.monotonic() + wait):
        if runtime.private_directory_identity(directory) != identity:
            raise ValueError("claim directory changed")
        path = directory / "claims.json"
        records = _load(path)
        record = records.get(item)
        if record is None:
            if renewal is not None:
                raise ClaimBusy("no live claim")
            return
        if (parent_pid is not None and os.getppid() != pid) or any(
            record[k] != v
            for k, v in (
                ("owner", owner),
                ("generation", generation),
                ("host", host),
                ("boot", boot),
                ("pid", pid),
                ("start", start),
            )
        ):
            raise ClaimBusy("claim owner or generation does not match")
        if renewal is None:
            del records[item]
        else:
            record["expires_ns"] = max(
                record["expires_ns"],
                time.time_ns() + max(1, int(renewal * 1_000_000_000)),
            )
        scheduler_storage.atomic(path, cast(dict[str, object], records))


def release(
    directory: Path, item: str, owner: str, generation: str, *, wait: float = 5.0
) -> None:
    _finish(directory, item, owner, generation, wait=wait, renewal=None)


def renew(
    directory: Path, item: str, owner: str, generation: str, *, ttl: float
) -> None:
    if isinstance(ttl, bool) or not math.isfinite(ttl) or not 0 < ttl <= 86400:
        raise ValueError("invalid heartbeat TTL")
    _finish(directory, item, owner, generation, wait=5.0, renewal=ttl)


def finish_receipt(
    directory: Path,
    item: str,
    owner: str,
    generation: str,
    parent_pid: int | None,
    *,
    committed: bool,
) -> None:
    """Fence intake by the original claimant or its direct child on this host."""
    _finish(
        directory,
        item,
        owner,
        generation,
        wait=5.0,
        renewal=None if committed else 1.0,
        parent_pid=parent_pid,
    )
