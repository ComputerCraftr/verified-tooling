# SPDX-License-Identifier: BSD-3-Clause
"""Private, stable host-resource directories and distinct run scratch."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import sys
from .platforms import supported
import tempfile


@dataclass(frozen=True)
class RuntimePaths:
    resource_dir: Path
    owner_receipt: Path
    run_dir: Path


def _private_directory(path: Path) -> tuple[int, int]:
    try:
        visible = path.lstat()
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
        finally:
            os.close(fd)
    except OSError as error:
        raise ValueError(f"unsafe runtime directory: {path}") from error
    if (
        not stat.S_ISDIR(visible.st_mode)
        or not stat.S_ISDIR(opened.st_mode)
        or (visible.st_dev, visible.st_ino) != (opened.st_dev, opened.st_ino)
        or opened.st_uid != os.getuid()
        or stat.S_IMODE(opened.st_mode) != 0o700
    ):
        raise ValueError(f"unsafe runtime directory: {path}")
    return opened.st_dev, opened.st_ino


def create_run_scratch(runtime_root: Path, resource: str) -> RuntimePaths:
    """Create a private run directory under a stable host/UID/resource name.

    The supplied runtime root must already exist, be owned by this user and have
    mode 0700. Run directories are retained for their caller to manage.
    """
    if os.name != "posix" or not supported(sys.platform):
        raise RuntimeError("private runtime requires a supported POSIX platform")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", resource):
        raise ValueError("invalid resource name")
    root = Path(os.path.abspath(runtime_root))
    root_id = _private_directory(root)
    hostname = socket.gethostname()
    if not hostname:
        raise RuntimeError("host identity unavailable")
    host_hash = hashlib.sha256(hostname.encode("utf-8")).hexdigest()
    stable = root / f"host-{host_hash}-uid-{os.getuid()}-{resource}"
    try:
        stable.mkdir(mode=0o700)
    except FileExistsError:
        pass
    stable_id = _private_directory(stable)
    if _private_directory(root) != root_id:
        raise ValueError("runtime root changed")
    run = Path(tempfile.mkdtemp(prefix="run-", dir=stable))
    _private_directory(run)
    if (
        run.parent != stable
        or _private_directory(stable) != stable_id
        or _private_directory(root) != root_id
    ):
        raise ValueError("runtime directory changed")
    return RuntimePaths(stable, stable / "owner.json", run)
