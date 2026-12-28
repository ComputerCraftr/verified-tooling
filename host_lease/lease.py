# SPDX-License-Identifier: BSD-3-Clause
"""Cooperate on an existing POSIX flock and supervise a pinned process group.

The direct child must remain exclusively reaped by this module and SIGCHLD must
use its default disposition. A waitid(WNOWAIT) zombie pins the leader PID while signals are sent to its
process group. After reaping, an ESRCH group probe is required before release;
no signal is sent after reaping. A group that cannot be checked or stopped
poisons the lease: its descriptor remains held for this process's lifetime. Descendants that create another session or group are not covered, and
a process crash can still release the kernel lock. No arbitrary PID is killed.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
import importlib
import json
import math
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Protocol, cast
from uuid import uuid4


class _ProcessModule(Protocol):
    def Popen(self, *args: Any, **kwargs: Any) -> subprocess.Popen[str]: ...
    def check_output(self, *args: Any, **kwargs: Any) -> str: ...


_prefix = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
process = cast(
    _ProcessModule,
    importlib.import_module(
        f"{_prefix}.python_process" if _prefix else "python_process"
    ),
)


class LeaseChanged(RuntimeError):
    """The lease identity changed or child cleanup could not be established."""


_guard = threading.Lock()
_active = False
_poisoned_fds: list[int] = []


def _positive(value: float, label: str) -> None:
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} must be positive and finite")


def _token() -> str:
    result = process.check_output(
        ["ps", "-p", str(os.getpid()), "-o", "lstart="], text=True, timeout=5
    ).strip()
    if not result:
        raise RuntimeError("process start token unavailable")
    return result


def _write_receipt(path: Path, record: dict[str, object]) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise LeaseChanged("owner receipt is not a regular file")
    fd, temporary = tempfile.mkstemp(prefix=".lease-receipt-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(record, out, sort_keys=True, separators=(",", ":"))
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Lease:
    """An acquired lock; use `run` to supervise a child under this lease."""

    def __init__(
        self, lock_path: Path, receipt_path: Path, fd: int, record: dict[str, object]
    ) -> None:
        self._lock_path = lock_path
        self._receipt_path = receipt_path
        self._fd = fd
        self._record = record
        self._identity = (os.fstat(fd).st_dev, os.fstat(fd).st_ino)
        self._open = True
        self._owner_thread = threading.get_ident()
        self._unsafe = False

    def assert_current(self) -> None:
        if not self._open:
            raise LeaseChanged("lease is no longer held")
        try:
            path_stat = self._lock_path.lstat()
            fd_stat = os.fstat(self._fd)
        except OSError as error:
            raise LeaseChanged("lock path or descriptor disappeared") from error
        if (
            not stat.S_ISREG(path_stat.st_mode)
            or (path_stat.st_dev, path_stat.st_ino) != self._identity
            or (fd_stat.st_dev, fd_stat.st_ino) != self._identity
        ):
            raise LeaseChanged("caller-owned lock inode changed")

    def _verify_receipt(self) -> None:
        if self._receipt_path.is_symlink():
            raise LeaseChanged("owner receipt changed")
        try:
            record: object = json.loads(self._receipt_path.read_bytes())
        except (OSError, ValueError) as error:
            raise LeaseChanged("owner receipt changed") from error
        if record != self._record:
            raise LeaseChanged("owner receipt changed")

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        cleanup_seconds: float = 3.0,
    ) -> int:
        """Reap the leader and require same-group disappearance before release.

        Signals target only the group pinned by the unreaped leader. A group
        still present after reaping is observed but never signalled again.
        An unprovable or non-quiescent group poisons the lease for this process.
        """
        if not command or any(
            not isinstance(part, str) or not part for part in command
        ):
            raise ValueError("command must contain nonempty strings")
        if timeout is not None:
            _positive(timeout, "timeout")
        _positive(cleanup_seconds, "cleanup_seconds")
        if (
            threading.current_thread() is not threading.main_thread()
            or threading.get_ident() != self._owner_thread
        ):
            raise RuntimeError("child supervision requires the acquiring main thread")
        self.assert_current()
        self._verify_receipt()
        pending: list[int] = []

        def on_signal(signum: int, _frame: object) -> None:
            if not pending:
                pending.append(signum)

        previous = {
            sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)
        }
        for sig in previous:
            signal.signal(sig, on_signal)
        child: subprocess.Popen[str] | None = None
        if not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            raise RuntimeError("process-group supervision requires waitid(WNOWAIT)")
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            raise RuntimeError("process-group supervision requires default SIGCHLD")

        def exited() -> bool:
            assert child is not None
            try:
                return (
                    os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    is not None
                )
            except (ChildProcessError, OSError) as error:
                self._unsafe = True
                raise RuntimeError(
                    "child identity or exclusive reaping lost"
                ) from error

        def group_probe() -> bool:
            assert child is not None
            try:
                os.killpg(child.pid, 0)
                return True
            except ProcessLookupError:
                return False
            except PermissionError:
                # This includes an unreaped zombie on macOS. It does not prove
                # the group is empty: an inaccessible live member may remain.
                return True
            except OSError as error:
                self._unsafe = True
                raise RuntimeError("cannot verify child process group") from error

        def signal_group(signum: int) -> None:
            assert child is not None
            exited()  # The unreaped child pins this process-group identity.
            try:
                os.killpg(child.pid, signum)
            except PermissionError:
                # No member can be signalled; the post-reap probe remains
                # mandatory and will fail closed if an inaccessible member lives.
                pass
            except OSError as error:
                self._unsafe = True
                raise RuntimeError(
                    "cannot signal pinned child process group"
                ) from error

        def signalable() -> bool:
            assert child is not None
            exited()
            try:
                os.killpg(child.pid, 0)
                return True
            except PermissionError:
                return False
            except ProcessLookupError:
                return False
            except OSError as error:
                self._unsafe = True
                raise RuntimeError("cannot probe pinned child process group") from error

        def finish_group(*, stop: bool) -> None:
            assert child is not None
            if not stop and not exited():
                raise RuntimeError("group cleanup started before leader exit")
            signal_group(signal.SIGTERM)
            deadline = time.monotonic() + cleanup_seconds
            while not exited() or signalable():
                if time.monotonic() >= deadline:
                    signal_group(signal.SIGKILL)
                    deadline = time.monotonic() + cleanup_seconds
                    while not exited():
                        if time.monotonic() >= deadline:
                            self._unsafe = True
                            raise RuntimeError("child process did not exit")
                        time.sleep(0.05)
                    break
                time.sleep(0.05)
            # The leader was not reaped before the last signal, so its PID and
            # group could not be recycled while they were being signalled.
            child.wait()
            deadline = time.monotonic() + cleanup_seconds
            while group_probe():
                if time.monotonic() >= deadline:
                    self._unsafe = True
                    raise RuntimeError("child process group did not disappear")
                time.sleep(0.05)

        try:
            child = process.Popen(
                list(command),
                cwd=cwd,
                env=env,
                start_new_session=True,
                text=True,
                encoding="utf-8",
            )
            deadline = None if timeout is None else time.monotonic() + timeout
            try:
                while True:
                    self.assert_current()
                    self._verify_receipt()
                    if pending:
                        raise InterruptedError(
                            f"child interrupted by signal {pending[0]}"
                        )
                    if exited():
                        finish_group(stop=False)
                        if pending:
                            raise InterruptedError(
                                f"child interrupted by signal {pending[0]}"
                            )
                        assert child.returncode is not None
                        return child.returncode
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("leased child timed out")
                    time.sleep(0.05)
            except BaseException:
                if not self._unsafe and child.returncode is None:
                    finish_group(stop=True)
                raise
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)


@contextmanager
def acquire(
    lock_path: Path, receipt_path: Path, *, wait_seconds: float
) -> Iterator[Lease]:
    """Acquire the existing lock for a bounded time and publish ownership."""
    global _active
    if os.name != "posix" or sys.platform not in ("darwin", "linux", "freebsd"):
        raise RuntimeError("host lease requires a supported POSIX platform")
    _positive(wait_seconds, "wait_seconds")
    lock_path = Path(os.path.abspath(lock_path))
    receipt_path = Path(os.path.abspath(receipt_path))
    if lock_path == receipt_path or (
        receipt_path.exists() and os.path.samefile(lock_path, receipt_path)
    ):
        raise ValueError("owner receipt must be distinct from the lock")
    with _guard:
        if _active:
            raise RuntimeError("nested host lease acquisition is not allowed")
        _active = True
    fd = -1
    lease: Lease | None = None
    flock = importlib.import_module("fcntl")
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("host lock must be a regular existing file")
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                flock.flock(fd, flock.LOCK_EX | flock.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("host lease acquisition timed out")
                time.sleep(min(0.05, remaining))
        record: dict[str, object] = {
            "schema": "verified-tooling-host-lease-v1",
            "pid": os.getpid(),
            "process_start": _token(),
            "generation": uuid4().hex,
            "nonce": uuid4().hex,
            "lock_device": info.st_dev,
            "lock_inode": info.st_ino,
            "state": "held",
        }
        lease = Lease(lock_path, receipt_path, fd, record)
        lease.assert_current()
        _write_receipt(receipt_path, record)
        try:
            yield lease
        finally:
            if lease._unsafe:
                raise LeaseChanged(
                    "process-group cleanup is unverified; lease remains held"
                )
            lease.assert_current()
            lease._verify_receipt()
            _write_receipt(receipt_path, {**record, "state": "released"})
    finally:
        if lease is not None:
            lease._open = False
        with _guard:
            if lease is not None and lease._unsafe and fd >= 0:
                _poisoned_fds.append(fd)
            else:
                if fd >= 0:
                    os.close(fd)
                _active = False
