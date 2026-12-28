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
zero only for status passed. Capacity claims are not usage enforcement.
Live free memory and disk are separate incremental admission checks. Unsupported probes fail closed.

A dead owner with an absent known group receives an abandoned receipt before
release. A missing launch-group identity, live/unknown owner or surviving group
is retained. Group supervision does not cover a child that changes process
session or group, and a supervisor crash cannot prove such detached processes
retired. PID start strings and random generations are not cryptographic identity.

Fair v2 optionally accepts `legacy_lock`, an absolute path to an existing
caller-owned lock. Its path and inode are bound to the ledger profile; all
participants must agree. This bridge is for a quiescent cutover only: drain
all unmodified flock callers and prevent new raw contenders before use. A
plain flock can be released by process death while descendants survive, so it
is not safe coexistence with such raw callers. Unknown group retirement stays
reserved in the ledger. An inode change is held for explicit investigation.

Optional `docker` contains exactly `context` and `engine_id`, and the command
must begin `docker --context CONTEXT run`. The scheduler owns the CID file and
unique run label. After timeout or interruption it requests an engine-side stop
only after client retirement and rechecks the bound CID before release.
An unverified or lost CID holds the reservation and scratch;
recovery requires a previously observed matching container on the same engine,
then an independent terminal or absent result after the client group is gone.
The caller must control all clients able to restart an observed stopped
container. A run removed before it is first observed remains held. These
provisions do not cover malicious detached clients or hostile daemon changes.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import cast
from uuid import uuid4

from .runtime import RuntimePaths, create_run_scratch, resource_directory
from . import scratch_retirement
from .scheduler_storage import atomic as _atomic
from .platforms import supported
from .docker_lifecycle import ContainerIdentity, observe, stop_owned
from .profile import expand
from .capacity import available as _available
from .executor import target_headroom
from .commands import process, groups as groups
from .resources import resources, stored_resources, resources_conflict
from . import legacy_bridge
from .requeue import (
    alive as requeue_alive,
    boot_identity,
    create_record,
    valid as valid_requeue,
)
from .scheduler_lock import SchedulerError as SchedulerError
from .scheduler_lock import transaction as _transaction
from .scheduler_request import validate as _validate
from .scheduler_values import (
    duration as _duration,
    integer as _integer,
    object_fields as _object,
    has_key as _has_key,
)


_RECEIPT_SCHEMA = "verified-tooling-scheduler-receipt-v1"
_STATE_SCHEMA = "verified-tooling-scheduler-state-v1"


class SchedulerCancelled(SchedulerError):
    """A waiting request received an interrupt."""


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


def _receipt(
    entry: dict[str, object], status: str, exit_code: int | None
) -> dict[str, object]:
    record: dict[str, object] = {
        "schema": _RECEIPT_SCHEMA,
        "job_id": entry["job_id"],
        "generation": entry["generation"],
        "status": status,
        "exit_code": exit_code,
        "scratch": entry["scratch"],
    }
    if "shard" in entry:
        record["shard_id"] = entry["shard"]
    return record


def _read_state(
    directory: Path,
    limits: dict[str, object],
    lock_identity: tuple[int, int],
    profile: str,
) -> dict[str, object]:
    path = directory / "state.json"
    if not path.exists() and not path.is_symlink():
        return {
            "schema": _STATE_SCHEMA,
            "limits": limits,
            "next_ticket": 0,
            "entries": [],
            "lock_identity": list(lock_identity),
            "profile": profile,
        }
    if path.is_symlink() or not path.is_file():
        raise SchedulerError("unsafe scheduler state")
    if path.stat().st_size > 16 * 1024 * 1024:
        raise SchedulerError("scheduler state exceeds size bound")
    raw: object = json.loads(path.read_bytes())
    state_keys = {"schema", "limits", "next_ticket", "entries", "lock_identity"}
    if _has_key(raw, "profile"):
        state_keys.add("profile")
    state = _object(raw, state_keys)
    stored_profile = state.get("profile", "v1")
    if stored_profile != profile:
        raise SchedulerError("scheduler profile differs; drain and migrate explicitly")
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
        result.append(entry)
    if len({entry["job_id"] for entry in result}) != len(result) or len(
        {entry["ticket"] for entry in result}
    ) != len(result):
        raise SchedulerError("duplicate scheduler identity or ticket")
    return result


def _recover(directory: Path, state: dict[str, object]) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    deferred: list[dict[str, object]] = []
    docker_probed = False
    probed_pending: dict[str, object] | None = None
    entries = _entries(state)
    try:
        starts = _cached_start_table() if entries else {}
    except (OSError, SchedulerError, subprocess.SubprocessError):
        starts = {}
    for entry in entries:
        if entry["phase"] == "bridge-uncertain":
            result.append(entry)
            continue
        if entry["phase"] == "requeue":
            record = _object(entry.get("resume"), {"token_hash", "boot", "expires"})
            if requeue_alive(record, now=time.monotonic(), boot=boot_identity()):
                result.append(entry)
            continue
        if _owner_state(entry, starts) != "dead":
            result.append(entry)
            continue
        phase = entry["phase"]
        docker_result: str | None = None
        if phase == "launching" or (
            phase in {"running", "uncertain"}
            and (entry["group"] is None or not _group_absent(entry))
        ):
            result.append(entry)
            continue
        if "docker" in entry and phase in {
            "launching",
            "running",
            "uncertain",
            "completed",
        }:
            docker = _object(entry["docker"], {"context", "engine_id", "cid", "label"})
            cid = docker["cid"]
            if not all(
                isinstance(docker[k], str)
                for k in ("context", "engine_id", "label", "cid")
            ):
                result.append(entry)
                continue
            if docker_probed:
                deferred.append(entry)
                continue
            docker_probed = True
            try:
                identity = ContainerIdentity(
                    cast(str, docker["context"]),
                    cast(str, docker["engine_id"]),
                    cast(str, cid),
                    "verified-tooling.scheduler",
                    cast(str, docker["label"]),
                )
                docker_result = observe(identity, timeout=1)
                if docker_result not in {"terminal", "absent"}:
                    probed_pending = entry
                    continue
            except (OSError, ValueError):
                probed_pending = entry
                continue
        scratch_value = cast(str, entry["scratch"])
        group_safe = (entry["group"] is not None and _group_absent(entry)) or (
            entry["group"] is None and phase in {"waiting", "reserved"}
        )
        if scratch_value:
            scratch = Path(scratch_value)
            if (
                scratch.parent == directory
                and not group_safe
                and scratch_retirement.pending(scratch)
            ):
                result.append(entry)
                continue
            if (
                scratch.parent == directory
                and group_safe
                and scratch_retirement.resume(scratch, entry)
            ):
                continue
            if (
                scratch.parent != directory
                or scratch.is_symlink()
                or not scratch.is_dir()
            ):
                raise SchedulerError("unsafe abandoned scratch")
            receipt = scratch / "receipt.json"
        else:
            if phase not in {"waiting", "reserved"}:
                raise SchedulerError("missing active scratch")
            receipt = directory / f"receipt-{entry['job_id']}.json"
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
                    "requeue",
                }
                or (code is not None and type(code) is not int)
                or (status == "passed" and (type(code) is not int or code != 0))
                or (status == "failed" and (type(code) is not int or code == 0))
                or (
                    status in {"timeout", "error", "unverified", "abandoned", "requeue"}
                    and code is not None
                )
                or (status == "interrupted" and (type(code) is not int or code < 128))
            ):
                raise SchedulerError("completion receipt mismatch")
            if status == "requeue":
                if phase != "waiting" or scratch_value:
                    raise SchedulerError("requeue receipt does not match waiting state")
                _atomic(
                    directory / f"receipt-{entry['job_id']}-abandoned.json",
                    _receipt(entry, "abandoned", None),
                )
        elif phase == "completed":
            result.append(entry)
            continue
        else:
            _atomic(receipt, _receipt(entry, "abandoned", None))
        if docker_result is not None:
            recorded: object = json.loads(receipt.read_bytes())
            if not isinstance(recorded, dict):
                raise SchedulerError("invalid Docker recovery receipt")
            durable = cast(dict[str, object], recorded)
            durable["docker"] = entry["docker"]
            durable["docker_observation"] = docker_result
            _atomic(receipt, durable)
        if scratch_value and group_safe:
            scratch_retirement.recover(scratch, entry, _atomic)
    result.extend(deferred)
    if probed_pending is not None:
        result.append(probed_pending)
    state["entries"] = result
    return result


def _fits(
    entry: dict[str, object],
    active: list[dict[str, object]],
    limits: dict[str, object],
    directory: Path,
    earlier: tuple[dict[str, object], ...] = (),
) -> bool:
    if earlier and (sys.platform != "darwin" or active):
        return False
    if len(active) >= _integer(limits["max_parallel"], minimum=1):
        return False
    keys = cast(list[str], entry["resources"])
    if any(
        resources_conflict(keys, cast(list[str], item["resources"])) for item in active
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
    # On an idle Mac the measured memory budget is host-wide. An oversized
    # waiter keeps its ticket and priority as soon as it can fit again.
    room = memory - _integer(limits["min_free_memory_bytes"])
    if any(
        _integer(cast(dict[str, object], older["claims"])["memory_bytes"]) <= room
        for older in earlier
    ):
        return False
    disk = target_headroom(keys, disk)
    incoming = cast(dict[str, object], entry["claims"])
    if (
        memory <= 0
        or claimed["cpu_units"] > cpus
        or memory
        < _integer(incoming["memory_bytes"]) + _integer(limits["min_free_memory_bytes"])
        or disk
        < _integer(incoming["disk_bytes"]) + _integer(limits["min_free_disk_bytes"])
    ):
        return False
    max_load = _integer(limits["max_load_milli"])
    return max_load == 0 or load * 1000 <= max_load


def run_request(value: object, *, stdout: int | None = None) -> dict[str, object]:
    """Queue, supervise, durably record, then release one resource reservation."""
    if os.name != "posix" or not supported(sys.platform):
        raise SchedulerError("scheduler requires a supported POSIX platform")
    root, limits, request, command, docker_config, fair_id = _validate(
        expand(value), resources
    )
    legacy_path = request["_legacy_lock"]
    bridge_identity = (
        legacy_bridge.identify(cast(str, legacy_path))
        if legacy_path is not None
        else None
    )
    profile = (
        "v1"
        if fair_id is None
        else "fair-v2:"
        + (
            json.dumps(
                [bridge_identity.path, bridge_identity.device, bridge_identity.inode],
                separators=(",", ":"),
            )
            if bridge_identity is not None
            else "no-bridge"
        )
    )
    bridge_fd: int | None = None
    directory = resource_directory(root, "scheduler")
    paths: RuntimePaths | None = None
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
        "scratch": "",
    }
    if fair_id is not None:
        entry["shard"] = fair_id
    if docker_config is not None:
        entry["docker"] = {**docker_config, "cid": None, "label": generation}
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
        docker_cid: str | None = None,
        admitted_scratch: str | None = None,
    ) -> None:
        with _transaction(directory, transaction_deadline()) as lock_identity:
            state = _read_state(directory, limits, lock_identity, profile)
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
                receipt_path = (
                    paths.run_dir / "receipt.json"
                    if paths is not None
                    else directory / f"receipt-{job_id}.json"
                )
                _atomic(receipt_path, receipt)
            own["phase"] = phase
            if admitted_scratch is not None:
                own["scratch"] = admitted_scratch
                entry["scratch"] = admitted_scratch
            if docker_cid is not None:
                stored = _object(
                    own.get("docker"), {"context", "engine_id", "cid", "label"}
                )
                stored["cid"] = docker_cid
                own["docker"] = stored
                entry["docker"] = stored
            if group is not None:
                entry["group"] = group
                own["group"] = group
            if remove:
                if bridge_identity is not None and bridge_fd is not None:
                    try:
                        legacy_bridge.verify(bridge_fd, bridge_identity)
                    except SchedulerError:
                        own["phase"] = "bridge-uncertain"
                        state["entries"] = entries
                        _atomic(directory / "state.json", state)
                        raise
                entries.remove(own)
            state["entries"] = entries
            _atomic(directory / "state.json", state)
            if remove and bridge_identity is not None and bridge_fd is not None:
                try:
                    legacy_bridge.verify(bridge_fd, bridge_identity)
                except SchedulerError:
                    own["phase"] = "bridge-uncertain"
                    entries.append(own)
                    state["entries"] = entries
                    _atomic(directory / "state.json", state)
                    raise

    try:
        with _transaction(directory, deadline) as lock_identity:
            state = _read_state(directory, limits, lock_identity, profile)
            entries = _recover(directory, state)
            same = next(
                (
                    item
                    for item in entries
                    if fair_id is not None and item.get("shard") == fair_id
                ),
                None,
            )
            supplied = request["_resume_token"]
            if same is not None:
                if supplied is None:
                    duplicate = _receipt(entry, "duplicate", None)
                    duplicate["shard_id"] = fair_id
                    return duplicate
                record = _object(same.get("resume"), {"token_hash", "boot", "expires"})
                old_docker = same.get("docker")
                if old_docker is not None:
                    old_docker = _object(
                        old_docker, {"context", "engine_id", "cid", "label"}
                    )
                docker_matches = (
                    old_docker is None
                    and docker_config is None
                    or isinstance(old_docker, dict)
                    and docker_config is not None
                    and old_docker.get("cid") is None
                    and old_docker.get("context") == docker_config["context"]
                    and old_docker.get("engine_id") == docker_config["engine_id"]
                )
                if (
                    same["phase"] != "requeue"
                    or not valid_requeue(
                        record,
                        cast(str, supplied),
                        now=time.monotonic(),
                        boot=boot_identity(),
                    )
                    or same["claims"] != entry["claims"]
                    or same["resources"] != entry["resources"]
                    or not docker_matches
                ):
                    raise SchedulerError("invalid resume token or changed reservation")
                same["pid"], same["start"], same["phase"] = pid, start, "waiting"
                same["job_id"], same["generation"] = job_id, generation
                if old_docker is not None:
                    old_docker["label"] = generation
                    same["docker"] = old_docker
                entry = same
            else:
                if supplied is not None:
                    raise SchedulerError("resume token has no live ticket")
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
                state = _read_state(directory, limits, lock_identity, profile)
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
                active = [
                    item
                    for item in entries
                    if item["phase"] not in {"waiting", "requeue"}
                ]
                earlier = tuple(
                    item
                    for item in waiting
                    if _integer(item["ticket"]) < _integer(own["ticket"])
                )
                if _fits(own, active, limits, directory, earlier):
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
        if bridge_identity is not None:
            bridge_fd = legacy_bridge.acquire(bridge_identity)
        paths = create_run_scratch(root, "scheduler")
        if paths.resource_dir != directory:
            raise SchedulerError("resource directory changed after admission")
        update("reserved", admitted_scratch=str(paths.run_dir))
        if request["_retire_scratch"]:
            scratch_retirement.mark(paths.run_dir, entry, _atomic)
        if docker_config is not None:
            command = [
                *command[:4],
                "--cidfile",
                str(paths.run_dir / "docker.cid"),
                "--label",
                f"verified-tooling.scheduler={generation}",
                *command[4:],
            ]
        # Persist this state before spawning. An owner death before on_spawn is
        # deliberately unrecoverable: the child group identity may be unknown.
        update("launching")

        def started(group: int) -> None:
            update("running", group=group)

        last_probe = 0.0
        bridge_failed = False
        last_docker_observation: str | None = None

        active_container: ContainerIdentity | None = None

        def check_docker() -> bool:
            nonlocal last_docker_observation, active_container
            active_container = None
            if docker_config is None:
                return True
            last_docker_observation = "invalid-cidfile"
            path = paths.run_dir / "docker.cid"
            try:
                info = path.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_size > 65
                ):
                    return False
                cid = path.read_text(encoding="ascii").strip()
                identity = ContainerIdentity(
                    cast(str, docker_config["context"]),
                    cast(str, docker_config["engine_id"]),
                    cid,
                    "verified-tooling.scheduler",
                    generation,
                )
                stored = cast(dict[str, object], entry["docker"])
                if stored["cid"] is not None and stored["cid"] != cid:
                    last_docker_observation = "cid-changed"
                    return False
                observed = observe(identity, timeout=1)
                last_docker_observation = observed
                if observed in {"active", "terminal"}:
                    if stored["cid"] is None:
                        update("running", docker_cid=cid)
                    if observed == "active":
                        active_container = identity
                    return observed == "terminal"
                return observed == "absent" and stored["cid"] == cid
            except (OSError, ValueError, UnicodeError):
                return False

        def check_cancelled() -> None:
            nonlocal last_probe, bridge_failed
            if pending:
                raise groups.GroupInterrupted(pending[0])
            if bridge_identity is not None and bridge_fd is not None:
                try:
                    legacy_bridge.verify(bridge_fd, bridge_identity)
                except SchedulerError:
                    bridge_failed = True
                    raise
            if docker_config is not None and time.monotonic() - last_probe >= 1:
                last_probe = time.monotonic()
                check_docker()

        def tree_retired() -> None:
            if request["_retire_scratch"] and paths is not None:
                scratch_retirement.attest(paths.run_dir, entry, _atomic)

        try:
            spawn_may_exist = True
            exit_code = groups.run_group(
                command,
                timeout=_duration(request["timeout_seconds"], maximum=86400),
                on_spawn=started,
                on_tree_retired=tree_retired,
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
        except groups.GroupUnverified as error:
            result = _receipt(entry, "unverified", None)
            result["error"] = str(error)[:500]
            result["group"] = entry["group"]
            if docker_config is not None:
                result["docker"] = entry["docker"]
                result["docker_observation"] = last_docker_observation
            update("bridge-uncertain" if bridge_failed else "uncertain", receipt=result)
            return result
        except Exception as error:
            if bridge_failed:
                result = _receipt(entry, "unverified", None)
                result["error"] = str(error)[:500]
                update("bridge-uncertain", receipt=result)
                return result
            if docker_config is not None:
                result = _receipt(entry, "unverified", None)
                result["error"] = str(error)[:500]
                update("uncertain", receipt=result)
                return result
            result = _receipt(entry, "error", None)
            result["error"] = str(error)[:500]
            update("completed", receipt=result)
            update("completed", remove=True)
            return result
        retired = check_docker()
        if status in {"timeout", "interrupted"} and active_container is not None:
            stop_owned(active_container)
            # Re-authenticate even when stop lost its reply or the run exited concurrently.
            retired = check_docker()
        if not retired:
            result = _receipt(entry, "unverified", None)
            result["client_status"] = status
            result["docker"] = entry["docker"]
            result["docker_observation"] = last_docker_observation
            update("uncertain", receipt=result)
            return result
        result = _receipt(entry, status, exit_code)
        if docker_config is not None:
            result["docker"] = entry["docker"]
            result["docker_observation"] = last_docker_observation
        update("completed", receipt=result)
        if request["_retire_scratch"] and paths is not None:
            scratch_retirement.retire(paths.run_dir, entry, result, _atomic)
        update("completed", remove=True)
        return result
    except BaseException as error:
        if (
            enrolled
            and not spawn_may_exist
            and fair_id is not None
            and isinstance(error, TimeoutError)
            and paths is None
            and not pending
        ):
            with _transaction(directory, transaction_deadline()) as lock_identity:
                state = _read_state(directory, limits, lock_identity, profile)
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
                    raise SchedulerError("timed-out ticket changed")
                token = request["_resume_token"]
                if token is None:
                    record, token = create_record(
                        now=time.monotonic(),
                        boot=boot_identity(),
                        duration=cast(float, request["_requeue_seconds"]),
                    )
                else:
                    record = _object(
                        own.get("resume"), {"token_hash", "boot", "expires"}
                    )
                    if not valid_requeue(
                        record,
                        cast(str, token),
                        now=time.monotonic(),
                        boot=boot_identity(),
                    ):
                        raise SchedulerError("resume expired before requeue")
                own["phase"], own["resume"] = "requeue", record
                result = _receipt(entry, "requeue", None)
                result["resume_token"], result["expires_monotonic"] = (
                    token,
                    record["expires"],
                )
                _atomic(directory / f"receipt-{job_id}.json", result)
                state["entries"] = entries
                _atomic(directory / "state.json", state)
                return result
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
        if bridge_fd is not None:
            os.close(bridge_fd)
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
