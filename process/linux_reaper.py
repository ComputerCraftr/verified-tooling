# SPDX-License-Identifier: BSD-3-Clause
"""Temporary Linux subreaper for an exclusive foreground supervisor.

The caller must have exclusive child ownership. Linux subreaper status applies
to the process, so do not opt a threaded host or one with other children into
adoption. Such hosts still require the original final group-disappearance test.
"""

import ctypes
import os
from pathlib import Path
import sys

_SET_CHILD_SUBREAPER = 36
_GET_CHILD_SUBREAPER = 37


def _control(operation: int, value: int | ctypes.c_void_p) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(operation, value, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def active() -> bool:
    current = ctypes.c_int()
    _control(_GET_CHILD_SUBREAPER, ctypes.cast(ctypes.byref(current), ctypes.c_void_p))
    return bool(current.value)


def has_children() -> bool:
    return bool(
        (Path("/proc/self/task") / str(os.getpid()) / "children").read_bytes().strip()
    )


def acquire() -> bool:
    """Return whether we changed the setting, never reset an inherited policy."""
    if sys.platform != "linux" or active():
        return False
    tasks = Path("/proc/self/task")
    leader = tasks / str(os.getpid())
    if list(tasks.iterdir()) != [leader] or has_children():
        return False
    _control(_SET_CHILD_SUBREAPER, 1)
    return True


def restore() -> None:
    _control(_SET_CHILD_SUBREAPER, 0)


def drain(group: int) -> None:
    """Only owned children in this session's group, after Popen reaped its leader."""
    if group <= 1:
        raise ValueError("expected a private process group")
    while True:
        try:
            pid, _ = os.waitpid(-group, os.WNOHANG)
        except ChildProcessError:
            return
        if not pid:
            return


def reap_exited_adoptees() -> None:
    """Retire only waitable children of our exclusive, formerly childless owner.

    Called after group retirement, while adoption is still enabled. An adopted
    process can have changed sessions before exiting. It cannot be reaped by
    waitpid(-pgid). Never signal such a process or wait for a live child here.
    """
    leader = Path("/proc/self/task") / str(os.getpid())
    for token in (leader / "children").read_bytes().split():
        pid = int(token)
        if pid <= 1:
            raise ChildProcessError("invalid adopted child identity")
        # Exact positive PID, no P_ALL or group signalling. WNOHANG leaves
        # a live child untouched for the final fail-closed children check.
        os.waitpid(pid, os.WNOHANG)
