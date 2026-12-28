# SPDX-License-Identifier: BSD-3-Clause
"""Bound a request by the executing process and every declared filesystem."""

import os
from pathlib import Path
import shutil

from .scheduler_lock import SchedulerError


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None


def _count(token: str) -> int:
    if not token.isascii() or not token.isdecimal():
        raise ValueError("invalid cgroup counter")
    return int(token)


def _cpu_budget(node: Path, cpus: int) -> int:
    line = _read(node / "cpu.max")
    if line is None:
        return cpus
    quota, period = line.split()
    units = _count(period)
    if units == 0:
        raise ValueError("zero CPU period")
    return cpus if quota == "max" else min(cpus, _count(quota) // units)


def _memory_budget(node: Path, memory: int) -> int:
    ceiling = _read(node / "memory.max")
    if ceiling in (None, "max"):
        return memory
    assert ceiling is not None
    current = (node / "memory.current").read_text(encoding="ascii").strip()
    return min(memory, max(0, _count(ceiling) - _count(current)))


def hierarchy(root: Path, membership: str, cpu: int, memory: int) -> tuple[int, int]:
    """v2 controllers can be delegated at different levels. Visit every parent."""
    lines = membership.splitlines()
    if len(lines) != 1 or not lines[0].startswith("0::/"):
        raise ValueError("unresolved or legacy cgroup membership")
    relative = Path(lines[0][4:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("cgroup outside visible hierarchy")
    node = root / relative
    while True:
        if not (node / "cgroup.controllers").is_file():
            raise ValueError("unresolved cgroup hierarchy")
        cpu = _cpu_budget(node, cpu)
        memory = _memory_budget(node, memory)
        if node == root:
            return cpu, memory
        node = node.parent


def linux_limits(cpu: int, memory: int) -> tuple[int, int]:
    affinity = getattr(os, "sched_getaffinity", None)
    if affinity is None:
        raise ValueError("CPU affinity unavailable")
    before = set(affinity(0))
    if not before:
        raise ValueError("empty CPU affinity")
    location = Path("/proc/self/cgroup")
    membership = location.read_text(encoding="utf-8")
    result = hierarchy(
        Path("/sys/fs/cgroup"), membership, min(cpu, len(before)), memory
    )
    if location.read_text(encoding="utf-8") != membership or before != set(affinity(0)):
        raise ValueError("executor changed during capacity probe")
    return result


def _volume(path: Path) -> tuple[int, int]:
    while True:
        try:
            identity = path.stat()
            break
        except FileNotFoundError:
            if path.parent == path or path.is_symlink():
                raise
            path = path.parent
    free = shutil.disk_usage(path).free
    if free < 0 or not os.path.samestat(identity, path.stat()):
        raise SchedulerError("target volume changed during capacity probe")
    return identity.st_dev, free


def target_headroom(keys: list[str], ledger_free: int) -> int:
    """The unsplit disk claim must fit on scratch and every possible output mount."""
    volumes: dict[int, int] = {}
    try:
        for key in keys:
            kind, _, name = key.partition(":")
            if kind != "daemon":
                path = Path(name)
                if path.resolve() != path:
                    raise SchedulerError("target identity changed during admission")
                device, free = _volume(path)
                volumes[device] = min(free, volumes.get(device, free))
    except (OSError, RuntimeError) as error:
        raise SchedulerError("target availability unknown") from error
    return min([ledger_free, *volumes.values()])
