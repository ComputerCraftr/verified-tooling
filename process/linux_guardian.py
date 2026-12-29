# SPDX-License-Identifier: BSD-3-Clause
"""One dedicated Linux guardian per claim. Only trusted local policy calls this API."""

from __future__ import annotations

import math
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
import re
import select
import sys
import time

from . import linux_reaper, process_group, python_process
from .process_group import GroupUnverified as GroupUnverified


@dataclass(frozen=True)
class Claim:
    task: str
    generation: int
    cpu: int
    memory: int
    pids: int
    timeout: int

    def name(self) -> str:
        if not re.fullmatch("[0-9a-f]{64}", self.task) or any(
            type(n) is not int or not 0 < n < 2**63
            for n in (self.generation, self.cpu, self.memory, self.pids, self.timeout)
        ):
            raise ValueError("invalid guardian claim")
        return f"{self.task}-{self.generation}"


@dataclass(frozen=True)
class Fence:
    claim: Claim
    boot: str
    device: int
    inode: int
    guardian_pid: int
    start_ticks: int


def open_pidfd(pid: int) -> int:
    """Pin the selected process or refuse unsupported hosts."""
    if sys.platform != "linux":
        raise GroupUnverified("Linux pidfd required")
    return os.pidfd_open(pid)


def _write(fd: int, name: str, value: str) -> None:
    control = os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        if os.write(control, value.encode("ascii")) != len(value):
            raise GroupUnverified("short cgroup write")
    finally:
        os.close(control)


def _empty(fd: int) -> bool:
    control = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        lines = os.read(control, 4096).splitlines()
    finally:
        os.close(control)
    states = [line for line in lines if line.startswith(b"populated")]
    if states not in ([b"populated 0"], [b"populated 1"]):
        raise GroupUnverified("unknown cgroup state")
    return states == [b"populated 0"]


def _started(pid: int) -> int:
    return int(Path(f"/proc/{pid}/stat").read_bytes().rpartition(b") ")[2].split()[19])


def _fence(fd: int, claim: Claim) -> Fence:
    stat = os.fstat(fd)
    return Fence(
        claim,
        Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        stat.st_dev,
        stat.st_ino,
        os.getpid(),
        _started(os.getpid()),
    )


def no_waitable_children() -> bool:
    """Confirm the kernel has no children or fail closed if waitid is absent."""
    waitid = getattr(os, "waitid", None)
    if not callable(waitid):
        raise GroupUnverified("child retirement check unavailable")
    try:
        waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True
    return False


def _drain(fd: int, deadline: float, *, reap: bool) -> None:
    _write(fd, "cgroup.kill", "1")
    while True:
        if reap:
            linux_reaper.reap_exited_adoptees()
        if _empty(fd):
            if not reap:
                return
            if not linux_reaper.has_children() and no_waitable_children():
                return
        if time.monotonic() >= deadline:
            raise GroupUnverified("job forest retirement unconfirmed")
        time.sleep(0.02)


def _jobs(control_uid: int) -> Path:
    if type(control_uid) is not int or control_uid <= 0 or os.geteuid() != 0:
        raise PermissionError("requires trusted system guardian")
    domain = f"/dispatch-{control_uid}"
    if Path("/proc/self/cgroup").read_text() != f"0::{domain}/control\n":
        raise GroupUnverified("guardian outside control group")
    jobs = Path("/sys/fs/cgroup") / domain[1:] / "jobs"
    for directory in (jobs.parent, jobs):
        info = directory.stat()
        if (
            directory.resolve(strict=True) != directory
            or info.st_uid
            or info.st_mode & 0o022
        ):
            raise GroupUnverified("untrusted delegation")
    return jobs


def reconcile(control_uid: int, saved: Fence) -> None:
    """After confirmed guardian death, stop only its exact residual leaf.

    The replacement cannot attest the lost parent's waits. Leave the leaf and
    debit quarantined even if the kernel now reports zero live tasks.
    """
    path = _jobs(control_uid) / saved.claim.name()
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        here = _fence(fd, saved.claim)
        if (here.boot, here.device, here.inode) != (
            saved.boot,
            saved.device,
            saved.inode,
        ):
            raise GroupUnverified("stale cgroup identity")
        if saved.guardian_pid <= 1 or saved.start_ticks <= 0:
            raise GroupUnverified("invalid guardian identity")
        try:
            owner = open_pidfd(saved.guardian_pid)
        except ProcessLookupError:
            pass
        else:
            try:
                if _started(saved.guardian_pid) != saved.start_ticks:
                    raise GroupUnverified("guardian pid reused")
                raise GroupUnverified("guardian still present")
            finally:
                os.close(owner)
        _drain(fd, time.monotonic() + 3, reap=False)
        raise GroupUnverified("empty orphan leaf; original reaping unverified")
    finally:
        os.close(fd)


def _supervise(
    fd: int,
    command: Sequence[str],
    owner_fd: int,
    timeout: int,
    lease_until: Callable[[], float],
) -> int:
    # The caller supplies a pinned owner pidfd and a nonblocking local view
    # of the last authenticated monotonic lease deadline.
    poll = select.poll()
    poll.register(owner_fd, select.POLLIN)
    limit = time.monotonic() + timeout

    def check() -> None:
        until = lease_until()
        if (
            poll.poll(0)
            or not math.isfinite(until)
            or time.monotonic() >= min(limit, until)
        ):
            raise TimeoutError("guardian owner exited or lease elapsed")

    leader = None
    read, write = os.pipe()
    try:

        def attach(pid: int) -> None:
            nonlocal leader
            leader = open_pidfd(pid)
            # run_group keeps this direct child unreaped throughout on_spawn.
            _write(fd, "cgroup.procs", str(pid))
            if _empty(fd):
                raise GroupUnverified("child placement unconfirmed")
            check()
            if os.write(write, b"G") != 1:
                raise GroupUnverified("launch gate failed")

        return process_group.run_group(
            [*command, str(read)],
            pass_fds=(read,),
            env={"PATH": "/usr/bin:/bin"},
            cwd=Path("/"),
            on_spawn=attach,
            check=check,
            timeout=timeout,
            cleanup_seconds=0.5,
        )
    finally:
        os.close(read)
        os.close(write)
        if leader is not None:
            try:
                pinned = select.poll()
                pinned.register(leader, select.POLLIN)
                if not any(mask & select.POLLHUP for _, mask in pinned.poll(0)):
                    raise GroupUnverified("leader reap unconfirmed")
            finally:
                os.close(leader)


def supervise(
    control_uid: int,
    claim: Claim,
    owner_fd: int,
    lease_until: Callable[[], float],
    job_uid: int,
    job_gid: int,
    cwd: Path,
    argv: Sequence[str],
    persist: Callable[[Fence], None],
    retired: Callable[[Fence], None],
) -> int:
    """Trusted fixed local command only. Persist the fence before opening the gate."""
    path = _jobs(control_uid) / claim.name()
    if (
        any(type(n) is not int or n <= 0 for n in (job_uid, job_gid))
        or job_uid == control_uid
        or not cwd.is_absolute()
        or not argv
        or not Path(argv[0]).is_absolute()
        or os.readlink(f"/proc/self/fd/{owner_fd}") != "anon_inode:[pidfd]"
    ):
        raise ValueError("invalid guardian launch policy")
    if not linux_reaper.acquire():
        raise GroupUnverified("requires a fresh exclusive guardian")
    try:
        path.mkdir(mode=0o700)
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fence = _fence(fd, claim)
            persist(fence)
            # Probe mandatory kill support while the newly created leaf is empty.
            if not _empty(fd):
                raise GroupUnverified("new leaf already populated")
            _write(fd, "cgroup.kill", "1")
            _write(fd, "cpu.max", f"{claim.cpu * 100000} 100000")
            _write(fd, "memory.max", str(claim.memory))
            _write(fd, "memory.swap.max", "0")
            _write(fd, "pids.max", str(claim.pids))
            command = python_process.python_argv(
                "isolated",
                "-S",
                str(Path(__file__).with_name("linux_enter.py")),
                str(job_uid),
                str(job_gid),
                str(cwd),
                *argv,
                executable=sys.executable,
            )
            uncertain = False
            try:
                return _supervise(fd, command, owner_fd, claim.timeout, lease_until)
            except (TimeoutError, process_group.GroupInterrupted):
                raise
            except (OSError, GroupUnverified):
                uncertain = True
                raise
            finally:
                _drain(fd, time.monotonic() + 3, reap=True)
                if uncertain:
                    raise GroupUnverified("guardian could not verify group retirement")
                if _fence(fd, claim) != fence or path.stat().st_ino != fence.inode:
                    raise GroupUnverified("leaf changed during retirement")
                path.rmdir()
                retired(fence)
        finally:
            os.close(fd)
    finally:
        linux_reaper.restore()
