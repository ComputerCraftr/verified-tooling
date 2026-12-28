# SPDX-License-Identifier: BSD-3-Clause
"""Supervise one Windows Job or POSIX process group without taking a host lease.

On POSIX the direct child must remain exclusively reaped here, and SIGCHLD must have its
default disposition. The exited leader remains unreaped until after all group
signals; then the group must report ESRCH before success. New sessions/groups,
supervisor crashes and external reapers are outside this bounded guarantee.
"""

from collections.abc import Callable, Mapping, Sequence
import os
import importlib
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Protocol, cast

from . import linux_reaper


class _ProcessModule(Protocol):
    def Popen(self, *args: Any, **kwargs: Any) -> subprocess.Popen[str]: ...


process = cast(
    _ProcessModule,
    importlib.import_module(
        f"{__package__}.python_process" if __package__ else "python_process"
    ),
)


class GroupUnverified(RuntimeError):
    """The group could not be proven empty; caller must retain owned state."""


class GroupInterrupted(InterruptedError):
    def __init__(self, signum: int) -> None:
        super().__init__(f"child interrupted by signal {signum}")
        self.signum = signum


def _only_pinned_zombie(leader: int) -> bool:
    """Linux killpg(0) sees even a lone WNOWAIT zombie.

    This hint only shortens the grace interval. A successful post-reap ESRCH
    probe remains mandatory. Missing or malformed procfs keeps the normal wait.
    """
    if sys.platform != "linux":
        return False
    pinned = False
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                try:
                    raw = (Path(entry.path) / "stat").read_bytes()
                except ProcessLookupError:
                    continue
                except FileNotFoundError:
                    continue
                # comm is parenthesized and may contain spaces and ')' bytes.
                _, sep, fields = raw.rpartition(b") ")
                if not sep:
                    return False
                state, _, group, *_ = fields.split()
                if int(group) == leader:
                    if int(entry.name) != leader or state != b"Z":
                        return False
                    pinned = True
    except (OSError, ValueError):
        return False
    return pinned


def run_group(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    cleanup_seconds: float = 3.0,
    check: Callable[[], None] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    on_tree_retired: Callable[[], None] | None = None,
    stdout: int | None = None,
    stderr: int | None = None,
) -> int:
    """Run with inherited standard streams and require group quiescence.

    The optional tree callback fires only after an exclusive Linux subreaper
    has verified that no adopted descendants remain. Other platforms omit it.
    """
    import math

    if os.name == "nt":
        prefix = f"{__package__}." if __package__ else ""
        backend = importlib.import_module(prefix + "process_group_windows")
        return cast(
            int,
            backend.run_group(
                command,
                cwd=cwd,
                env=env,
                timeout=timeout,
                cleanup_seconds=cleanup_seconds,
                check=check,
                on_spawn=on_spawn,
                stdout=stdout,
                stderr=stderr,
            ),
        )
    if os.name != "posix" or not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
        raise RuntimeError("supervision requires POSIX waitid(WNOWAIT)")
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("supervision requires the main thread")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise RuntimeError("supervision requires default SIGCHLD")
    if not command or any(
        not isinstance(cast(object, part), str) or not part for part in command
    ):
        raise ValueError("command must contain nonempty strings")
    for stream in (stdout, stderr):
        if stream is not None:
            if type(stream) is not int or stream < 0:
                raise ValueError("expected an open output descriptor")
            os.fstat(stream)
    for value in (timeout, cleanup_seconds):
        if value is not None and (
            isinstance(value, bool) or not math.isfinite(value) or value <= 0
        ):
            raise ValueError("timeout must be positive and finite")
    pending: list[int] = []

    def on_signal(signum: int, _frame: object) -> None:
        if not pending:
            pending.append(signum)

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, on_signal)
    child: subprocess.Popen[str] | None = None
    unsafe = False

    def exited() -> bool:
        nonlocal unsafe
        assert child is not None
        try:
            return (
                os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                is not None
            )
        except (ChildProcessError, OSError) as error:
            unsafe = True
            raise GroupUnverified("child identity or exclusive reaping lost") from error

    def signal_group(signum: int) -> None:
        nonlocal unsafe
        assert child is not None
        exited()
        try:
            os.killpg(child.pid, signum)
        except PermissionError:
            pass
        except OSError as error:
            unsafe = True
            raise GroupUnverified("cannot signal pinned child process group") from error

    def probe(*, pinned: bool) -> bool:
        nonlocal unsafe
        assert child is not None
        if pinned:
            exited()
        try:
            os.killpg(child.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return not pinned
        except OSError as error:
            unsafe = True
            raise GroupUnverified("cannot probe child process group") from error

    def finish(*, stop: bool, signum: int = signal.SIGTERM) -> None:
        nonlocal unsafe
        assert child is not None
        if not stop and not exited():
            raise RuntimeError("group cleanup started before leader exit")
        signal_group(signum)
        deadline = time.monotonic() + cleanup_seconds
        checked_peers = False
        while not exited() or probe(pinned=True):
            if not checked_peers and exited():
                checked_peers = True
                if _only_pinned_zombie(child.pid):
                    break
            if time.monotonic() >= deadline:
                signal_group(signal.SIGKILL)
                deadline = time.monotonic() + cleanup_seconds
                while not exited():
                    if time.monotonic() >= deadline:
                        unsafe = True
                        raise GroupUnverified("child process did not exit")
                    time.sleep(0.05)
                break
            time.sleep(0.05)
        child.wait()
        deadline = time.monotonic() + cleanup_seconds
        while probe(pinned=False):
            if sys.platform == "linux":
                try:
                    linux_reaper.drain(child.pid)
                except OSError as error:
                    raise GroupUnverified(
                        "cannot reap adopted group members"
                    ) from error
                if not probe(pinned=False):
                    break
            if time.monotonic() >= deadline:
                unsafe = True
                raise GroupUnverified("child process group did not disappear")
            time.sleep(0.05)

    changed_reaper = False
    try:
        changed_reaper = linux_reaper.acquire()
        if check is not None:
            check()
        child = process.Popen(
            list(command),
            cwd=cwd,
            env=env,
            start_new_session=True,
            stdout=stdout,
            stderr=stderr,
            text=True,
            encoding="utf-8",
        )
        deadline = None if timeout is None else time.monotonic() + timeout
        try:
            if on_spawn is not None:
                on_spawn(child.pid)
            while True:
                if check is not None:
                    check()
                if pending:
                    raise GroupInterrupted(pending[0])
                if exited():
                    finish(stop=False)
                    if pending:
                        raise GroupInterrupted(pending[0])
                    assert child.returncode is not None
                    return child.returncode
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("supervised child timed out")
                time.sleep(0.05)
        except BaseException as error:
            if not unsafe and child.returncode is None:
                signum = (
                    error.signum
                    if isinstance(error, GroupInterrupted)
                    else signal.SIGTERM
                )
                finish(stop=True, signum=signum)
            raise
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if changed_reaper:
            try:
                try:
                    if (
                        not unsafe
                        and child is not None
                        and child.returncode is not None
                    ):
                        linux_reaper.reap_exited_adoptees()
                finally:
                    linux_reaper.restore()
                if linux_reaper.has_children():
                    raise GroupUnverified("unverified child outside the retired group")
                if (
                    on_tree_retired is not None
                    and not unsafe
                    and child is not None
                    and child.returncode is not None
                ):
                    on_tree_retired()
            except OSError as error:
                raise GroupUnverified("cannot restore child subreaper state") from error
