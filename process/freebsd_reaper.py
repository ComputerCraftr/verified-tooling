# SPDX-License-Identifier: BSD-3-Clause
"""FreeBSD procctl reaper for a dedicated, single-job supervisor.

Acquire before starting any child. This is not crash-proof containment: when
this supervisor exits, its descendants are reassigned to its own reaper.
Never use this module to authorize protected-lease release.
"""

from collections.abc import Callable
import ctypes
import errno
import os
import importlib
import signal
import sys
import threading

_ACQUIRE = 2
_RELEASE = 3
_STATUS = 4
_KILL = 6
_OWNED = 1
_owner = 0


def supported_platform() -> bool:
    """Identify the operating system only. Acquisition checks actual support."""
    prefix = (__package__ or "").rpartition(".")[0]
    module = importlib.import_module(
        ".".join(filter(None, (prefix, "host_lease.platforms")))
    )
    return bool(module.native_python_os(sys.platform) == "freebsd")


class _Status(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint),
        ("children", ctypes.c_uint),
        ("descendants", ctypes.c_uint),
        ("reaper", ctypes.c_int),
        ("pid", ctypes.c_int),
        ("padding", ctypes.c_uint * 15),
    ]


class _Kill(ctypes.Structure):
    _fields_ = [
        ("sig", ctypes.c_int),
        ("flags", ctypes.c_uint),
        ("subtree", ctypes.c_int),
        ("killed", ctypes.c_uint),
        ("failed_pid", ctypes.c_int),
        ("padding", ctypes.c_uint * 15),
    ]


def _control(operation: int, data: ctypes.Structure | None = None) -> None:
    if not supported_platform():
        raise NotImplementedError("FreeBSD procctl is required")
    libc = ctypes.CDLL(None, use_errno=True)
    procctl = libc.procctl
    procctl.argtypes = (ctypes.c_int, ctypes.c_int64, ctypes.c_int, ctypes.c_void_p)
    procctl.restype = ctypes.c_int
    pointer = None if data is None else ctypes.byref(data)
    if procctl(os.P_PID, os.getpid(), operation, pointer) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _owned() -> None:
    if _owner != os.getpid():
        raise RuntimeError("reaper is not owned by this process")


def acquire() -> None:
    """Acquire only in a childless, single-threaded dedicated process."""
    global _owner
    if not supported_platform():
        raise NotImplementedError("FreeBSD procctl is required")
    if _owner or threading.active_count() != 1:
        raise RuntimeError("reaper requires exclusive single-threaded ownership")
    if not callable(getattr(os, "waitid", None)):
        raise NotImplementedError("non-reaping waitid is required")
    wait: Callable[[int, int, int], object] = vars(os)["waitid"]
    try:
        wait(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        pass
    else:
        raise RuntimeError("reaper requires a childless process")
    _control(_ACQUIRE)
    _owner = os.getpid()


def descendants() -> int:
    """Return the kernel's current owned-descendant count."""
    _owned()
    status = _Status()
    _control(_STATUS, status)
    if not status.flags & _OWNED:
        raise RuntimeError("kernel reaper ownership was lost")
    return int(status.descendants)


def owns_children() -> bool:
    """Only an explicitly acquired and still kernel-owned supervisor can drain."""
    if _owner != os.getpid():
        return False
    descendants()
    return True


def kill() -> None:
    """Signal all current reaper descendants, including changed sessions."""
    _owned()
    if not descendants():
        return
    request = _Kill(sig=signal.SIGKILL, failed_pid=-1)
    try:
        _control(_KILL, request)
    except OSError as error:
        if error.errno != errno.ESRCH:
            raise
        # A waitable zombie remains in procctl's count but cannot be signalled.
        reap()
        if descendants():
            raise
        return
    if request.failed_pid != -1:
        raise RuntimeError("procctl could not signal every descendant")


def reap() -> None:
    """Reap waitable owned children without waiting for live children."""
    _owned()
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if not pid:
            return


def release() -> None:
    """Release only after all descendants have exited and been reaped."""
    global _owner
    _owned()
    if descendants():
        raise RuntimeError("cannot release a nonempty reaper")
    _control(_RELEASE)
    _owner = 0
