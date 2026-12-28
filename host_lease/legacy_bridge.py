# SPDX-License-Identifier: BSD-3-Clause
"""Existing-inode flock bridge for a quiescent ledger cutover.

All legacy raw contenders must be drained and remain stopped after cutover.
The bridge is not a crash-safe coexistence protocol with unmodified raw users.
"""

from dataclasses import dataclass
import importlib
import os
from pathlib import Path
import stat

from .scheduler_lock import SchedulerError


@dataclass(frozen=True)
class Identity:
    path: str
    device: int
    inode: int


def _verify(fd: int, identity: Identity) -> None:
    try:
        opened = os.fstat(fd)
        visible = Path(identity.path).lstat()
    except OSError as error:
        raise SchedulerError("legacy mutex unavailable") from error
    if (
        not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(visible.st_mode)
        or opened.st_uid != os.getuid()
        or stat.S_IMODE(opened.st_mode) & 0o600 != 0o600
        or stat.S_IMODE(opened.st_mode) & 0o022 != 0
        or opened.st_nlink != 1
        or (opened.st_dev, opened.st_ino) != (identity.device, identity.inode)
        or (visible.st_dev, visible.st_ino) != (identity.device, identity.inode)
    ):
        raise SchedulerError("legacy mutex identity changed")


def identify(path: str) -> Identity:
    """Pin an already-existing regular lock without creating or replacing it."""
    if not path or not Path(path).is_absolute() or "\x00" in path:
        raise ValueError("legacy mutex must be an absolute path")
    canonical = os.path.abspath(path)
    fd = os.open(canonical, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        identity = Identity(canonical, info.st_dev, info.st_ino)
        _verify(fd, identity)
        return identity
    finally:
        os.close(fd)


def acquire(identity: Identity) -> int:
    """Acquire the exact inode without waiting; the caller owns the descriptor."""
    fd = os.open(identity.path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        _verify(fd, identity)
        fcntl = importlib.import_module("fcntl")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SchedulerError("legacy mutex busy") from error
        _verify(fd, identity)
        return fd
    except BaseException:
        os.close(fd)
        raise


def verify(fd: int, identity: Identity) -> None:
    """Require both the open descriptor and visible path to retain the pin."""
    _verify(fd, identity)
