# SPDX-License-Identifier: BSD-3-Clause
"""Measure a read-only proof runtime and a root-staged input snapshot."""

from hashlib import sha256
import json
import os
from pathlib import Path
import stat


def _owned(meta: os.stat_result) -> bool:
    return meta.st_uid == 0 and meta.st_gid == 0


def measure(root: Path) -> str:
    """Hash names, modes and contents. Reject aliases and non-ordinary nodes."""
    result = sha256()
    device = root.stat().st_dev

    pending: list[tuple[Path, os.stat_result | None]] = [
        (item, None) for item in reversed(sorted(root.iterdir()))
    ]
    while pending:
        item, recorded = pending.pop()
        if recorded is not None:
            meta = recorded
            content = ""
        else:
            meta = item.lstat()
            if not _owned(meta) or meta.st_dev != device or meta.st_mode & 0o6022:
                raise ValueError("mutable or privileged snapshot node")
            content = ""
            if stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1:
                digest = sha256()
                with item.open("rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        digest.update(chunk)
                content = digest.hexdigest()
            elif stat.S_ISDIR(meta.st_mode):
                pending.append((item, meta))
                pending.extend(
                    (child, None) for child in reversed(sorted(item.iterdir()))
                )
                continue
            else:
                raise ValueError("unsupported snapshot node")
        result.update(
            json.dumps([str(item.relative_to(root)), meta.st_mode, content]).encode()
            + b"\n"
        )

    return result.hexdigest()


def runtime_mount(root: Path, mounts: str) -> None:
    rows = [line.split() for line in mounts.splitlines()]
    selected = [row for row in rows if row[4] == str(root)]
    if (
        len(selected) != 1
        or selected[0][3] != "/"
        or selected[0][-3] != "squashfs"
        or not {"ro", "nodev", "nosuid"} <= set(selected[0][5].split(","))
        or any(row[4].startswith(str(root) + "/") for row in rows)
    ):
        raise ValueError("unsealed runtime mount")


def verify(runtime: Path, inputs: Path, release: str, snapshot: str) -> None:
    runtime_mount(runtime, Path("/proc/self/mountinfo").read_text())
    if (
        not os.access(runtime / "bin/entry", os.X_OK)
        or not all(
            (runtime / name).is_dir() for name in ("work", "input", "proc", "dev")
        )
        or measure(runtime) != release
        or measure(inputs) != snapshot
    ):
        raise ValueError("unapproved runtime or input snapshot")
