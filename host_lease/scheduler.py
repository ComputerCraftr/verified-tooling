# SPDX-License-Identifier: BSD-3-Clause
"""Private resource-aware POSIX admission, separate from the host mutex.

The module reads a `verified-tooling-scheduler-request-v1` JSON object on stdin:
`runtime_root` is an absolute existing private mode-0700 directory; `limits`
contains max_parallel, cpu_units, memory_bytes, disk_bytes,
min_free_memory_bytes, min_free_disk_bytes and max_load_milli; `request`
contains cpu_units, memory_bytes, disk_bytes, resources, wait_seconds and
timeout_seconds; `command` is a nonempty argv. Resource strings are
`target:/absolute/path`, `cache:/absolute/path`, `prune:/absolute/path` or
`daemon:name`. Overlapping filesystem paths conflict; equal daemon names
conflict. All participants must share the same runtime root and limits. A zero
max_load_milli disables the load threshold. macOS allows one active job.

The module emits one `verified-tooling-scheduler-receipt-v1` JSON line on stdout;
child stdout and stderr go to stderr. Python callers may use `run_request`.
Receipts identify job_id, generation, status, exit_code and private scratch;
errors before enrollment instead contain schema, status and error. The CLI exits
zero only for status passed. Claimed capacity is a caller-supplied reservation,
not enforcement of the actual child usage. Live free memory and disk are
separate incremental admission checks. Unsupported probes fail closed.

A dead owner with an absent known group receives an abandoned receipt before
release. A missing launch-group identity, live/unknown owner or surviving group
is retained. Group supervision does not cover a child that changes process
session or group, and a supervisor crash cannot prove such detached processes
retired. PID start strings and random generations are not cryptographic identity.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import importlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Protocol, cast
from uuid import uuid4

from .runtime import create_run_scratch
from .platforms import supported


class _Groups(Protocol):
    GroupUnverified: type[RuntimeError]
    GroupInterrupted: type[InterruptedError]

    def run_group(self, command: list[str], **kwargs: Any) -> int: ...


class _Processes(Protocol):
    def check_output(self, *args: Any, **kwargs: Any) -> str: ...


_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
groups = cast(
    _Groups,
    importlib.import_module(
        f"{_prefix}.process.process_group" if _prefix else "process.process_group"
    ),
)
process = cast(
    _Processes,
    importlib.import_module(
        f"{_prefix}.process.python_process" if _prefix else "process.python_process"
    ),
)
_REQUEST_SCHEMA = "verified-tooling-scheduler-request-v1"
_RECEIPT_SCHEMA = "verified-tooling-scheduler-receipt-v1"
_STATE_SCHEMA = "verified-tooling-scheduler-state-v1"


class SchedulerError(RuntimeError):
    """Admission or evidence could not be established safely."""


class SchedulerCancelled(SchedulerError):
    """A waiting request received an interrupt."""


def _object(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    obj = cast(dict[str, object], value)
    if set(obj) != keys:
        raise ValueError("unexpected or missing scheduler fields")
    return obj


def _integer(value: object, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError("scheduler count must be a nonnegative integer")
    return value


def _duration(value: object, *, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("duration must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or not 0 < result <= maximum:
        raise ValueError("duration outside scheduler bounds")
    return result


def _atomic(path: Path, value: dict[str, object]) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SchedulerError("unsafe scheduler record")
    fd, temporary = tempfile.mkstemp(prefix=".scheduler-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(value, out, sort_keys=True, separators=(",", ":"))
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _ps_env() -> dict[str, str]:
    return {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def _start(pid: int) -> str:
    value = process.check_output(
        ["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=2, env=_ps_env()
    )
    result = " ".join(value.split())
    if not result:
        raise SchedulerError("process start identity unavailable")
    return result


def _start_table() -> dict[int, str]:
    """Read one bounded identity snapshot, rather than launching ps per entry."""
    output = process.check_output(
        ["ps", "-axo", "pid=,lstart="], text=True, timeout=2, env=_ps_env()
    )
    table: dict[int, str] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            raise SchedulerError("malformed process identity snapshot")
        try:
            pid = int(parts[0])
        except ValueError as error:
            raise SchedulerError("malformed process identity snapshot") from error
        if pid <= 0 or pid in table:
            raise SchedulerError("duplicate process identity")
        table[pid] = " ".join(parts[1:])
    if not table:
        raise SchedulerError("empty process identity snapshot")
    return table


_start_cache: dict[int, str] = {}
_start_cache_time = 0.0


def _cached_start_table() -> dict[int, str]:
    # A stale positive match only delays recovery. A failed snapshot is never
    # replaced with per-entry ps calls or treated as proof of death.
    global _start_cache, _start_cache_time
    now = time.monotonic()
    if _start_cache and now - _start_cache_time < 0.5:
        return _start_cache
    table = _start_table()
    _start_cache = table
    _start_cache_time = now
    return table


def _owner_state(entry: dict[str, object], starts: dict[int, str] | None = None) -> str:
    pid = _integer(entry.get("pid"), minimum=1)
    token = entry.get("start")
    if not isinstance(token, str) or not token:
        raise SchedulerError("invalid owner identity")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "dead"
    except (PermissionError, OverflowError):
        return "unknown"
    try:
        actual = _start(pid) if starts is None else starts.get(pid)
        if actual is None:
            return "unknown"
        return "alive" if actual == token else "dead"
    except (OSError, SchedulerError, subprocess.SubprocessError):
        return "unknown"


def _group_absent(entry: dict[str, object]) -> bool:
    pid = _integer(entry.get("group"), minimum=1)
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except (PermissionError, OverflowError):
        return False
    return False


def _available(root: Path) -> tuple[int, int, int, float]:
    cpus = os.cpu_count()
    if cpus is None or cpus <= 0:
        raise SchedulerError("CPU availability unknown")
    try:
        if sys.platform == "linux":
            data = Path("/proc/meminfo").read_text(encoding="ascii")
            matches = re.findall(r"^MemAvailable:\s+([0-9]+)\s+kB$", data, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError("missing or ambiguous MemAvailable")
            memory = int(matches[0]) * 1024
        elif sys.platform == "darwin":
            page_size = os.sysconf("SC_PAGESIZE")
            pages = int(
                process.check_output(
                    ["sysctl", "-n", "vm.page_free_count"], text=True, timeout=2
                ).strip()
            )
            if pages < 0 or page_size <= 0:
                raise ValueError("invalid memory page counters")
            memory = pages * page_size
        elif sys.platform.startswith("freebsd"):
            page_size = int(
                process.check_output(
                    ["sysctl", "-n", "hw.pagesize"], text=True, timeout=2
                ).strip()
            )
            pages = int(
                process.check_output(
                    ["sysctl", "-n", "vm.stats.vm.v_free_count"], text=True, timeout=2
                ).strip()
            )
            if pages < 0 or page_size <= 0:
                raise ValueError("invalid memory page counters")
            memory = pages * page_size
        else:
            raise SchedulerError("measured memory unavailable")
        load = os.getloadavg()[0]
        free = shutil.disk_usage(root).free
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as error:
        raise SchedulerError("measured availability unknown") from error
    if memory < 0 or free < 0 or not math.isfinite(load):
        raise SchedulerError("invalid measured availability")
    return cpus, memory, free, load


def _pin_admission_lock(directory: Path, identity: tuple[int, int]) -> None:
    """Create once and then verify the private admission lock's inode pin."""
    path = directory / "admission.identity"
    encoded = (json.dumps(list(identity), separators=(",", ":")) + "\n").encode("ascii")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or info.st_size > 256
            ):
                raise SchedulerError("unsafe admission identity")
            current = os.read(fd, 257)
        finally:
            os.close(fd)
        if current != encoded:
            raise SchedulerError("admission lock identity changed")
    else:
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise SchedulerError("unsafe admission identity")
            if os.write(fd, encoded) != len(encoded):
                raise SchedulerError("short admission identity write")
            os.fsync(fd)
        finally:
            os.close(fd)
        root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(root)
        finally:
            os.close(root)


@contextmanager
def _transaction(directory: Path, deadline: float) -> Iterator[tuple[int, int]]:
    fcntl = importlib.import_module("fcntl")
    path = directory / "admission.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_nlink != 1
        ):
            raise SchedulerError("unsafe admission lock")
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("admission transaction timed out")
                time.sleep(min(0.02, remaining))
        identity = (opened.st_dev, opened.st_ino)
        _pin_admission_lock(directory, identity)
        visible = path.lstat()
        if (
            not stat.S_ISREG(visible.st_mode)
            or (visible.st_dev, visible.st_ino) != identity
        ):
            raise SchedulerError("admission lock identity changed")
        yield identity
        visible = path.lstat()
        if (visible.st_dev, visible.st_ino) != (opened.st_dev, opened.st_ino):
            raise SchedulerError("admission lock identity changed")
    finally:
        os.close(fd)


def _receipt(
    entry: dict[str, object], status: str, exit_code: int | None
) -> dict[str, object]:
    return {
        "schema": _RECEIPT_SCHEMA,
        "job_id": entry["job_id"],
        "generation": entry["generation"],
        "status": status,
        "exit_code": exit_code,
        "scratch": entry["scratch"],
    }


def _read_state(
    directory: Path, limits: dict[str, object], lock_identity: tuple[int, int]
) -> dict[str, object]:
    path = directory / "state.json"
    if not path.exists() and not path.is_symlink():
        return {
            "schema": _STATE_SCHEMA,
            "limits": limits,
            "next_ticket": 0,
            "entries": [],
            "lock_identity": list(lock_identity),
        }
    if path.is_symlink() or not path.is_file():
        raise SchedulerError("unsafe scheduler state")
    if path.stat().st_size > 16 * 1024 * 1024:
        raise SchedulerError("scheduler state exceeds size bound")
    raw: object = json.loads(path.read_bytes())
    state = _object(
        raw, {"schema", "limits", "next_ticket", "entries", "lock_identity"}
    )
    if (
        state["schema"] != _STATE_SCHEMA
        or state["limits"] != limits
        or state["lock_identity"] != list(lock_identity)
        or not isinstance(state["entries"], list)
    ):
        raise SchedulerError("scheduler state or configured limits differ")
    _integer(state["next_ticket"])
    return state


def _entries(state: dict[str, object]) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    for raw in cast(list[object], state["entries"]):
        entry = _object(
            raw,
            {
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
            },
        )
        if not isinstance(entry["job_id"], str) or not re.fullmatch(
            r"[0-9a-f]{32}", entry["job_id"]
        ):
            raise SchedulerError("invalid scheduler entry")
        if not isinstance(entry["generation"], str) or not re.fullmatch(
            r"[0-9a-f]{32}", entry["generation"]
        ):
            raise SchedulerError("invalid scheduler generation")
        _integer(entry["pid"], minimum=1)
        _integer(entry["ticket"])
        if entry["phase"] not in {
            "waiting",
            "reserved",
            "launching",
            "running",
            "completed",
            "uncertain",
        }:
            raise SchedulerError("invalid scheduler phase")
        claims = _object(entry["claims"], {"cpu_units", "memory_bytes", "disk_bytes"})
        for name, value in claims.items():
            _integer(value, minimum=1 if name == "cpu_units" else 0)
        _stored_resources(entry["resources"])
        if not isinstance(entry["scratch"], str):
            raise SchedulerError("invalid scheduler scratch")
        result.append(entry)
    if len({entry["job_id"] for entry in result}) != len(result) or len(
        {entry["ticket"] for entry in result}
    ) != len(result):
        raise SchedulerError("duplicate scheduler identity or ticket")
    return result


def _recover(directory: Path, state: dict[str, object]) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    entries = _entries(state)
    try:
        starts = _cached_start_table() if entries else {}
    except (OSError, SchedulerError, subprocess.SubprocessError):
        starts = {}
    for entry in entries:
        if _owner_state(entry, starts) != "dead":
            result.append(entry)
            continue
        phase = entry["phase"]
        if phase == "launching" or (
            phase in {"running", "uncertain"}
            and (entry["group"] is None or not _group_absent(entry))
        ):
            result.append(entry)
            continue
        scratch = Path(cast(str, entry["scratch"]))
        if scratch.parent != directory or scratch.is_symlink() or not scratch.is_dir():
            raise SchedulerError("unsafe abandoned scratch")
        receipt = scratch / "receipt.json"
        if receipt.is_symlink():
            raise SchedulerError("unsafe completion receipt")
        if receipt.is_file():
            raw: object = json.loads(receipt.read_bytes())
            if not isinstance(raw, dict):
                raise SchedulerError("completion receipt mismatch")
            receipt_data = cast(dict[str, object], raw)
            status = receipt_data.get("status")
            code = receipt_data.get("exit_code")
            if (
                receipt_data.get("job_id") != entry["job_id"]
                or receipt_data.get("generation") != entry["generation"]
                or receipt_data.get("schema") != _RECEIPT_SCHEMA
                or receipt_data.get("scratch") != entry["scratch"]
                or status
                not in {
                    "passed",
                    "failed",
                    "timeout",
                    "interrupted",
                    "error",
                    "unverified",
                    "abandoned",
                }
                or (code is not None and type(code) is not int)
                or (status == "passed" and (type(code) is not int or code != 0))
                or (status == "failed" and (type(code) is not int or code == 0))
                or (
                    status in {"timeout", "error", "unverified", "abandoned"}
                    and code is not None
                )
                or (status == "interrupted" and (type(code) is not int or code < 128))
            ):
                raise SchedulerError("completion receipt mismatch")
        elif phase == "completed":
            result.append(entry)
            continue
        else:
            _atomic(receipt, _receipt(entry, "abandoned", None))
    state["entries"] = result
    return result


def _resources(value: object) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("resources must be a list")
    items = cast(list[object], value)
    if len(items) > 128:
        raise ValueError("too many resource keys")
    normalized: list[str] = []
    for item in items:
        if not isinstance(item, str) or "\0" in item or len(item) > 512:
            raise ValueError("invalid resource key")
        kind, separator, key = item.partition(":")
        if (
            not separator
            or kind not in {"target", "cache", "prune", "daemon"}
            or not key
        ):
            raise ValueError("unknown resource kind or empty key")
        if kind == "daemon":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", key):
                raise ValueError("invalid daemon key")
        else:
            path = Path(key)
            if not path.is_absolute():
                raise ValueError("filesystem resource must be absolute")
            key = str(path.resolve(strict=False))
        normalized.append(f"{kind}:{key}")
    if len(set(normalized)) != len(normalized):
        raise ValueError("duplicate resource key")
    return sorted(normalized)


def _stored_resources(value: object) -> list[str]:
    if not isinstance(value, list):
        raise SchedulerError("invalid scheduler resources")
    items = cast(list[object], value)
    if len(items) > 128 or any(not isinstance(item, str) for item in items):
        raise SchedulerError("invalid scheduler resources")
    strings = cast(list[str], items)
    if strings != sorted(set(strings)):
        raise SchedulerError("scheduler resources are not canonical")
    for item in strings:
        kind, separator, key = item.partition(":")
        if not separator or not key or "\0" in key or len(item) > 512:
            raise SchedulerError("invalid scheduler resources")
        if kind == "daemon":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", key):
                raise SchedulerError("invalid scheduler daemon")
        elif (
            kind not in {"target", "cache", "prune"}
            or not os.path.isabs(key)
            or os.path.normpath(key) != key
        ):
            raise SchedulerError("invalid scheduler filesystem resource")
    return strings


def _resources_conflict(left: list[str], right: list[str]) -> bool:
    for first in left:
        first_kind, first_key = first.split(":", 1)
        for second in right:
            second_kind, second_key = second.split(":", 1)
            if "daemon" in (first_kind, second_kind):
                if first_kind == second_kind and first_key == second_key:
                    return True
            else:
                a, b = Path(first_key), Path(second_key)
                if a.is_relative_to(b) or b.is_relative_to(a):
                    return True
    return False


def _fits(
    entry: dict[str, object],
    active: list[dict[str, object]],
    limits: dict[str, object],
    directory: Path,
) -> bool:
    if len(active) >= _integer(limits["max_parallel"], minimum=1):
        return False
    keys = cast(list[str], entry["resources"])
    if any(
        _resources_conflict(keys, cast(list[str], item["resources"])) for item in active
    ):
        return False
    claimed = {
        name: _integer(cast(dict[str, object], entry["claims"])[name])
        + sum(
            _integer(cast(dict[str, object], item["claims"])[name]) for item in active
        )
        for name in ("cpu_units", "memory_bytes", "disk_bytes")
    }
    if any(claimed[name] > _integer(limits[name]) for name in claimed):
        return False
    cpus, memory, disk, load = _available(directory)
    incoming = cast(dict[str, object], entry["claims"])
    if (
        claimed["cpu_units"] > cpus
        or memory
        < _integer(incoming["memory_bytes"]) + _integer(limits["min_free_memory_bytes"])
        or disk
        < _integer(incoming["disk_bytes"]) + _integer(limits["min_free_disk_bytes"])
    ):
        return False
    max_load = _integer(limits["max_load_milli"])
    return max_load == 0 or load * 1000 <= max_load


def _validate(
    value: object,
) -> tuple[Path, dict[str, object], dict[str, object], list[str]]:
    payload = _object(value, {"schema", "runtime_root", "limits", "request", "command"})
    if payload["schema"] != _REQUEST_SCHEMA:
        raise ValueError("unknown scheduler request schema")
    root = payload["runtime_root"]
    if not isinstance(root, str) or not Path(root).is_absolute():
        raise ValueError("runtime_root must be absolute")
    limits = _object(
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
        _integer(number, minimum=1 if key in {"max_parallel", "cpu_units"} else 0)
    if sys.platform == "darwin" and _integer(limits["max_parallel"]) != 1:
        raise ValueError("macOS scheduler permits one active job")
    request = dict(
        _object(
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
        _integer(request[key], minimum=1 if key == "cpu_units" else 0)
        if _integer(request[key]) > _integer(limits[key]):
            raise ValueError(f"request exceeds configured {key}")
    _duration(request["wait_seconds"], maximum=3600)
    _duration(request["timeout_seconds"], maximum=86400)
    request["resources"] = _resources(request["resources"])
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
    return Path(root), limits, request, cast(list[str], args)


def run_request(value: object, *, stdout: int | None = None) -> dict[str, object]:
    """Queue, supervise, durably record, then release one resource reservation."""
    if os.name != "posix" or not supported(sys.platform):
        raise SchedulerError("scheduler requires a supported POSIX platform")
    root, limits, request, command = _validate(value)
    paths = create_run_scratch(root, "scheduler")
    directory = paths.resource_dir
    job_id, generation = uuid4().hex, uuid4().hex
    pid, start = os.getpid(), _start(os.getpid())
    deadline = time.monotonic() + _duration(request["wait_seconds"], maximum=3600)
    entry: dict[str, object] = {
        "job_id": job_id,
        "generation": generation,
        "pid": pid,
        "start": start,
        "ticket": 0,
        "phase": "waiting",
        "group": None,
        "claims": {
            name: request[name] for name in ("cpu_units", "memory_bytes", "disk_bytes")
        },
        "resources": sorted(cast(list[str], request["resources"])),
        "scratch": str(paths.run_dir),
    }
    pending: list[int] = []

    def interrupted(signum: int, _frame: object) -> None:
        if not pending:
            pending.append(signum)

    if threading.current_thread() is not threading.main_thread():
        raise SchedulerError("scheduler requires the main thread")
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, interrupted)
    enrolled = False
    spawn_may_exist = False

    def transaction_deadline() -> float:
        # Teardown must get a fresh bounded attempt after the admission deadline.
        return time.monotonic() + 5

    def update(
        phase: str,
        *,
        group: int | None = None,
        receipt: dict[str, object] | None = None,
        remove: bool = False,
    ) -> None:
        with _transaction(directory, transaction_deadline()) as lock_identity:
            state = _read_state(directory, limits, lock_identity)
            entries = _recover(directory, state)
            own = next(
                (
                    item
                    for item in entries
                    if item["job_id"] == job_id and item["generation"] == generation
                ),
                None,
            )
            if own is None:
                raise SchedulerError("scheduler reservation is missing")
            if receipt is not None:
                _atomic(paths.run_dir / "receipt.json", receipt)
            own["phase"] = phase
            if group is not None:
                own["group"] = group
            if remove:
                entries.remove(own)
            state["entries"] = entries
            _atomic(directory / "state.json", state)

    try:
        with _transaction(directory, deadline) as lock_identity:
            state = _read_state(directory, limits, lock_identity)
            entries = _recover(directory, state)
            if len(entries) >= 256:
                raise SchedulerError("scheduler queue is full")
            entry["ticket"] = _integer(state["next_ticket"])
            state["next_ticket"] = _integer(state["next_ticket"]) + 1
            entries.append(entry)
            state["entries"] = entries
            _atomic(directory / "state.json", state)
            enrolled = True
        while True:
            if pending:
                raise SchedulerCancelled(f"waiting interrupted by signal {pending[0]}")
            if time.monotonic() >= deadline:
                raise TimeoutError("scheduler admission timed out")
            with _transaction(directory, deadline) as lock_identity:
                state = _read_state(directory, limits, lock_identity)
                entries = _recover(directory, state)
                own = next(
                    (
                        item
                        for item in entries
                        if item["job_id"] == job_id and item["generation"] == generation
                    ),
                    None,
                )
                if own is None or own["phase"] != "waiting":
                    raise SchedulerError("queued reservation changed")
                waiting = [item for item in entries if item["phase"] == "waiting"]
                active = [item for item in entries if item["phase"] != "waiting"]
                if (
                    waiting
                    and min(_integer(item["ticket"]) for item in waiting)
                    == own["ticket"]
                    and _fits(own, active, limits, directory)
                ):
                    own["phase"] = "reserved"
                    state["entries"] = entries
                    _atomic(directory / "state.json", state)
                    break
                state["entries"] = entries
                _atomic(directory / "state.json", state)
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        if pending:
            raise SchedulerCancelled(
                f"reserved request interrupted by signal {pending[0]}"
            )
        # Persist this state before spawning. An owner death before on_spawn is
        # deliberately unrecoverable: the child group identity may be unknown.
        update("launching")

        def started(group: int) -> None:
            update("running", group=group)

        def check_cancelled() -> None:
            if pending:
                raise groups.GroupInterrupted(pending[0])

        try:
            spawn_may_exist = True
            exit_code = groups.run_group(
                command,
                timeout=_duration(request["timeout_seconds"], maximum=86400),
                on_spawn=started,
                check=check_cancelled,
                stdout=stdout,
            )
            status = "passed" if exit_code == 0 else "failed"
        except groups.GroupInterrupted as error:
            exit_code = 128 + int(getattr(error, "signum"))
            status = "interrupted"
        except TimeoutError:
            exit_code = None
            status = "timeout"
        except groups.GroupUnverified:
            result = _receipt(entry, "unverified", None)
            update("uncertain", receipt=result)
            return result
        except Exception as error:
            result = _receipt(entry, "error", None)
            result["error"] = str(error)[:500]
            update("completed", receipt=result)
            update("completed", remove=True)
            return result
        result = _receipt(entry, status, exit_code)
        update("completed", receipt=result)
        update("completed", remove=True)
        return result
    except BaseException as error:
        if enrolled and not spawn_may_exist:
            status = (
                "interrupted"
                if pending
                else "timeout"
                if isinstance(error, TimeoutError)
                else "error"
            )
            result = _receipt(entry, status, 128 + pending[0] if pending else None)
            result["error"] = str(error)[:500]
            update("completed", receipt=result, remove=True)
            if isinstance(error, Exception):
                return result
        raise
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def main() -> None:
    """Read one bounded JSON request; emit one JSON receipt, child output to stderr."""
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("scheduler request too large")
        value: object = json.loads(raw)
        result = run_request(value, stdout=2)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
        code = result.get("exit_code")
        if result.get("status") == "passed":
            return
        raise SystemExit(code if type(code) is int and 0 < code < 256 else 1)
    except (
        OSError,
        ValueError,
        SchedulerError,
        TimeoutError,
        subprocess.SubprocessError,
    ) as error:
        print(
            json.dumps(
                {"schema": _RECEIPT_SCHEMA, "status": "error", "error": str(error)},
                sort_keys=True,
                separators=(",", ":"),
            ),
            flush=True,
        )
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
