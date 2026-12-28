#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compare Git-tracked Isabelle sources with a pinned commit using Pure lexers."""

import argparse
from dataclasses import dataclass
import os
import stat
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import python_process as process  # noqa: E402
import git_snapshot  # noqa: E402


class SnapshotChanged(ValueError):
    """A source changed during one bounded acquisition attempt."""


@dataclass(frozen=True)
class Report:
    revision: str
    compared: int
    added: tuple[str, ...]


def _source(name: str) -> bool:
    return name.endswith((".thy", ".ML")) or name.rsplit("/", 1)[-1] in (
        "ROOT",
        "ROOTS",
    )


def _names(raw: bytes) -> list[str]:
    if not raw.endswith(b"\0"):
        raise ValueError("unterminated Git inventory")
    names = [os.fsdecode(part) for part in raw[:-1].split(b"\0")]
    if not names or any(not name for name in names) or len(set(names)) != len(names):
        raise ValueError("empty or duplicate Git inventory")
    return names


def _records(raw: bytes, *, tree: bool) -> dict[str, tuple[str, str]]:
    if not raw:
        return {}
    if not raw.endswith(b"\0"):
        raise ValueError("unterminated Git records")
    records: dict[str, tuple[str, str]] = {}
    for entry in raw[:-1].split(b"\0"):
        metadata, sep, path = entry.partition(b"\t")
        fields = metadata.split(b" ")
        if not sep or len(fields) != 3:
            raise ValueError("invalid Git record")
        mode, middle, last = (part.decode("ascii") for part in fields)
        oid, stage = (last, middle) if tree else (middle, last)
        name = os.fsdecode(path)
        if not name or name in records or (not tree and stage != "0"):
            raise ValueError("duplicate or unmerged Git entry")
        if mode == "160000":
            raise ValueError("gitlink requires separately verified submodule scope")
        if tree and stage not in {"blob", "tree"}:
            raise ValueError("unexpected Git object kind")
        if _source(name):
            if mode not in {"100644", "100755"}:
                raise ValueError("unsafe Isabelle source mode")
            records[name] = (mode, oid)
    return records


def _inventory(root: Path) -> dict[str, tuple[str, str]]:
    return _records(
        process.check_output(["git", "ls-files", "--stage", "-z"], cwd=root), tree=False
    )


def _read_source_once(
    root: Path, name: str, mode: str
) -> tuple[bytes, tuple[int, ...]]:
    parts = Path(name).parts
    if (
        not parts
        or any(x in {"", ".", ".."} for x in parts)
        or not hasattr(os, "O_NOFOLLOW")
    ):
        raise ValueError("unsafe tracked source path")
    opened: list[int] = []

    def identity(st: os.stat_result) -> tuple[int, ...]:
        return (
            st.st_dev,
            st.st_ino,
            st.st_mode,
            st.st_size,
            st.st_mtime_ns,
            st.st_ctime_ns,
        )

    try:
        current = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        opened.append(current)
        for component in parts[:-1]:
            current = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current
            )
            opened.append(current)
        fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current
        )
        opened.append(fd)
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or bool(before.st_mode & 0o111) != (mode == "100755")
            or before.st_size > 16 * 1024 * 1024
        ):
            raise ValueError("unsafe tracked source type, mode or size")
        with os.fdopen(os.dup(fd), "rb") as source:
            data = source.read(16 * 1024 * 1024 + 1)
        after = os.fstat(fd)
        if len(data) > 16 * 1024 * 1024 or identity(before) != identity(after):
            raise SnapshotChanged("source changed while reading")
        return data, identity(after)
    except OSError as exc:
        raise ValueError("unsafe tracked source or inaccessible path") from exc
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def _read_source(root: Path, name: str, mode: str) -> tuple[bytes, tuple[int, ...]]:
    for attempt in range(2):
        try:
            return _read_source_once(root, name, mode)
        except SnapshotChanged:
            if attempt == 1:
                raise
    raise AssertionError("unreachable bounded retry")


def _run_lexer(isabelle: str, root: Path, directory: Path) -> None:
    env = os.environ.copy()
    env["LIFE_ISABELLE_COMPARE"] = str(directory)
    env["USER_HOME"] = str(directory / "home")
    process.run(
        [
            isabelle,
            "ML_process",
            "-l",
            "Pure",
            "-f",
            str(Path(__file__).with_name("compare.ML").resolve()),
        ],
        cwd=root,
        env=env,
        check=True,
        timeout=180,
    )


def check(repo: Path, base: str, isabelle: str) -> Report:
    root = repo.resolve(strict=True)
    if not root.is_dir() or not base or base.startswith("-") or not isabelle:
        raise ValueError("invalid repository, revision or Isabelle executable")
    if process.check_output(
        ["git", "rev-parse", "--show-prefix"], cwd=root, text=True
    ).strip():
        raise ValueError("repository must be the Git checkout root")
    revision = process.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"],
        cwd=root,
        env=os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"},
        text=True,
    ).strip()
    index = _inventory(root)
    paths = sorted(index)
    if not paths:
        raise ValueError("empty Isabelle source inventory")
    env = os.environ.copy()
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    baseline = _records(
        process.check_output(
            ["git", "ls-tree", "-r", "-z", revision], cwd=root, env=env
        ),
        tree=True,
    )
    missing = sorted(set(baseline) - set(index))
    if missing:
        raise ValueError(
            "tracked baseline Isabelle sources missing: " + ", ".join(missing)
        )
    if any(baseline[name][0] != index[name][0] for name in baseline):
        raise ValueError("tracked Isabelle source mode changed")
    old_oids = [baseline[name][1] for name in paths if name in baseline]
    old_blobs = iter(
        git_snapshot.read_objects(
            root,
            old_oids,
            "blob",
            max_object_bytes=16 * 1024 * 1024,
            max_total_bytes=256 * 1024 * 1024,
        )
    )
    added: list[str] = []
    with tempfile.TemporaryDirectory(prefix="isabelle-lexical-control-") as temp:
        directory = Path(temp)
        jobs: list[str] = []
        snapshots: list[tuple[bytes, tuple[int, ...]]] = []
        total_bytes = 0
        for i, name in enumerate(paths):
            new, identity = _read_source(root, name, index[name][0])
            total_bytes += len(new)
            if total_bytes > 256 * 1024 * 1024:
                raise ValueError("Isabelle sources exceed total size limit")
            snapshots.append((new, identity))
            if name in baseline:
                old = next(old_blobs)
            else:
                old = new
                added.append(name)
            (directory / f"{i}.old").write_bytes(old)
            (directory / f"{i}.new").write_bytes(new)
            jobs.append(f"{i} {'ml' if name.endswith('.ML') else 'outer'}")
        (directory / "jobs").write_text("\n".join(jobs) + "\n", encoding="ascii")
        _run_lexer(isabelle, root, directory)
        for name, snapshot in zip(paths, snapshots, strict=True):
            if _read_source(root, name, index[name][0]) != snapshot:
                raise ValueError(f"source changed during comparison: {name}")
    if _inventory(root) != index:
        raise ValueError("tracked Isabelle inventory changed during comparison")
    return Report(revision, len(paths) - len(added), tuple(added))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo", required=True, type=Path, help="consumer Git checkout"
    )
    parser.add_argument("--base", required=True, help="baseline Git commit")
    parser.add_argument("--isabelle", default="isabelle", help="Isabelle executable")
    args = parser.parse_args()
    report = check(args.repo, args.base, args.isabelle)
    print(
        f"Compared {report.compared} tracked Isabelle sources against {report.revision}; checked {len(report.added)} new sources for lexical round-trip."
    )
    for name in report.added:
        print(f"New source (no baseline): {name}")


if __name__ == "__main__":
    main()
