# SPDX-License-Identifier: BSD-3-Clause
"""Bounded private admission-lock transactions with a durable inode pin."""

from collections.abc import Generator
from contextlib import contextmanager
import importlib
import json
import os
from pathlib import Path
import stat
import time


CACHE_INTENT = "cache-retirement-active.json"


class SchedulerError(RuntimeError):
    """Admission or evidence could not be established safely."""


def require_settled_cache(directory: Path) -> None:
    """Check under the transaction lock before admission, never during release."""
    try:
        (directory / CACHE_INTENT).lstat()
    except FileNotFoundError:
        return
    raise SchedulerError("unresolved cache retirement requires reconciliation")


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
def transaction(
    directory: Path, deadline: float
) -> Generator[tuple[int, int], None, None]:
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
