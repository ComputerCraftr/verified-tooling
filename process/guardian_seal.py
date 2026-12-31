# SPDX-License-Identifier: BSD-3-Clause
"""Measure a read-only proof runtime and a root-staged input snapshot."""

from hashlib import sha256
from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import time

MAX_NODES = 131072
MAX_BYTES = 12 << 30
MAX_SCAN_NS = 30_000_000_000


def _limit(deadline_ns: int | None) -> int:
    end = time.monotonic_ns() + MAX_SCAN_NS
    return end if deadline_ns is None else min(end, deadline_ns)


def _owned(meta: os.stat_result) -> bool:
    return meta.st_uid == 0 and meta.st_gid == 0


@dataclass
class _Scan:
    end: int
    remaining: int
    nodes: int

    def check(self) -> None:
        if time.monotonic_ns() >= self.end:
            raise TimeoutError("seal scan deadline")

    def children(self, directory: Path) -> list[Path]:
        entries: list[Path] = []
        self.check()
        with os.scandir(directory) as listing:
            for entry in listing:
                self.check()
                self.nodes -= 1
                if self.nodes < 0:
                    raise ValueError("seal node limit")
                entries.append(Path(entry.path))
        return sorted(entries, reverse=True)

    def contents(self, item: Path, meta: os.stat_result) -> str:
        if meta.st_size > self.remaining:
            raise ValueError("seal byte limit")
        digest = sha256()
        with os.fdopen(
            os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as stream:
            if os.fstat(stream.fileno()) != meta:
                raise ValueError("seal file replaced")
            total = 0
            while True:
                self.check()
                chunk = stream.read(min(1 << 20, self.remaining + 1))
                if not chunk:
                    break
                total += len(chunk)
                self.remaining -= len(chunk)
                if self.remaining < 0:
                    raise ValueError("seal byte limit")
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            if (
                total != meta.st_size
                or after.st_ctime_ns != meta.st_ctime_ns
                or not os.path.samestat(after, item.lstat())
            ):
                raise ValueError("seal file changed")
        return digest.hexdigest()


def measure(root: Path, *, deadline_ns: int | None = None) -> str:
    """Hash names, modes and contents. Reject aliases and non-ordinary nodes."""
    return _measure(root, deadline_ns, _owned)


def measure_export(
    root: Path, files: dict[str, tuple[int, bytes]], *, deadline_ns: int | None = None
) -> str:
    """Preview an exporter-owned read-only tree. Never an admission check."""
    uid = os.geteuid()

    def exported(meta: os.stat_result) -> bool:
        return meta.st_uid == uid and not meta.st_mode & 0o222

    info = root.lstat()
    if not uid or not stat.S_ISDIR(info.st_mode) or not exported(info):
        raise ValueError("private read-only export required")
    expected: dict[str, tuple[int, str]] = {}
    for name, (mode, data) in files.items():
        expected[name] = (stat.S_IFREG | mode, sha256(data).hexdigest())
        for parent in Path(name).parents:
            if parent != Path("."):
                expected[str(parent)] = (stat.S_IFDIR | 0o555, "")
    result = _measure(root, deadline_ns, exported, expected)
    if expected:
        raise ValueError("incomplete export")
    return result


def _measure(
    root: Path,
    deadline_ns: int | None,
    owner: Callable[[os.stat_result], bool],
    expected: dict[str, tuple[int, str]] | None = None,
) -> str:
    scan = _Scan(_limit(deadline_ns), MAX_BYTES, MAX_NODES)
    scan.check()
    result = sha256()
    device = root.stat().st_dev
    pending: list[tuple[Path, os.stat_result | None]] = [
        (item, None) for item in scan.children(root)
    ]
    while pending:
        scan.check()
        item, recorded = pending.pop()
        if recorded is not None:
            meta = recorded
            content = ""
        else:
            meta = item.lstat()
            if not owner(meta) or meta.st_dev != device or meta.st_mode & 0o6022:
                raise ValueError("mutable or privileged snapshot node")
            content = ""
            if stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1:
                content = scan.contents(item, meta)
            elif stat.S_ISDIR(meta.st_mode):
                pending.append((item, meta))
                pending.extend((child, None) for child in scan.children(item))
                continue
            else:
                raise ValueError("unsupported snapshot node")
        name = str(item.relative_to(root))
        if expected is not None and expected.pop(name, None) != (meta.st_mode, content):
            raise ValueError("export differs from Git")
        result.update(json.dumps([name, meta.st_mode, content]).encode() + b"\n")

    scan.check()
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


def verify(
    runtime: Path,
    inputs: Path,
    release: str,
    snapshot: str,
    *,
    deadline_ns: int | None = None,
) -> None:
    end = _limit(deadline_ns)
    runtime_mount(runtime, Path("/proc/self/mountinfo").read_text())
    if (
        not os.access(runtime / "bin/entry", os.X_OK)
        or not all(
            (runtime / name).is_dir() for name in ("work", "input", "proc", "dev")
        )
        or measure(runtime, deadline_ns=end) != release
        or measure(inputs, deadline_ns=end) != snapshot
    ):
        raise ValueError("unapproved runtime or input snapshot")
