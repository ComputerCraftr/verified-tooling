# SPDX-License-Identifier: BSD-3-Clause
"""Durable scheduler record publication."""

import json
import os
from pathlib import Path
import tempfile

from .scheduler_lock import SchedulerError


def atomic(path: Path, value: dict[str, object]) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SchedulerError("unsafe scheduler record")
    fd, temporary = tempfile.mkstemp(prefix=".scheduler-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(value, out, sort_keys=True, separators=(",", ":"))
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
