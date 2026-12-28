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
class DependencyReport:
    path: str
    revision: str
    sources: int


@dataclass(frozen=True)
class Report:
    revision: str
    compared: int
    added: tuple[str, ...]
    dependencies: tuple[DependencyReport, ...] = ()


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


def _records(
    raw: bytes, *, tree: bool, allow_gitlink: bool = False, all_files: bool = False
) -> dict[str, tuple[str, str]]:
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
            if not allow_gitlink or name != "verified_tooling":
                raise ValueError("unauthorized gitlink")
            if tree and stage != "commit":
                raise ValueError("invalid gitlink kind")
            records[name] = (mode, oid)
            continue
        if tree and stage not in {"blob", "tree"}:
            raise ValueError("unexpected Git object kind")
        if _source(name) or name == ".gitmodules" or all_files:
            if _source(name) and mode not in {"100644", "100755"}:
                raise ValueError("unsafe Isabelle source mode")
            if mode not in {"100644", "100755", "120000"}:
                raise ValueError("unsupported Git entry mode")
            records[name] = (mode, oid)
    return records


def _inventory(
    root: Path, *, allow_gitlink: bool = False, all_files: bool = False
) -> dict[str, tuple[str, str]]:
    return _records(
        process.check_output(["git", "ls-files", "--stage", "-z"], cwd=root),
        tree=False,
        allow_gitlink=allow_gitlink,
        all_files=all_files,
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


def _dependency_state(
    root: Path, expected: str
) -> tuple[dict[str, tuple[str, str]], list[str]]:
    child = root / "verified_tooling"
    if child.is_symlink() or not child.is_dir() or child.resolve() != child:
        raise ValueError("unsafe verified_tooling checkout")
    env = os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}
    checkout = process.check_output(
        ["git", "rev-parse", "--show-toplevel"], cwd=child, env=env, text=True
    ).strip()
    if Path(checkout).resolve() != child:
        raise ValueError("verified_tooling is not an independent checkout")
    actual = process.check_output(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=child, env=env, text=True
    ).strip()
    if actual != expected:
        raise ValueError("verified_tooling HEAD does not match staged gitlink")
    if process.check_output(
        [
            "git",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignored=matching",
            "--ignore-submodules=none",
        ],
        cwd=child,
        env=env,
    ):
        raise ValueError("verified_tooling is dirty or has untracked files")
    flags = process.check_output(["git", "ls-files", "-v", "-z"], cwd=child, env=env)
    if any(not item.startswith(b"H ") for item in flags.split(b"\0") if item):
        raise ValueError("verified_tooling has hidden or skipped index entries")
    index = _inventory(child, all_files=True)
    tree = _records(
        process.check_output(
            ["git", "ls-tree", "-r", "-z", expected], cwd=child, env=env
        ),
        tree=True,
        all_files=True,
    )
    if index != tree:
        raise ValueError("verified_tooling index differs from pinned tree")
    return index, sorted(name for name in index if _source(name))


def _check_dependency(
    root: Path,
    expected: str,
    modules: bytes,
    mode: str,
    directory: Path,
    jobs: list[str],
) -> tuple[
    DependencyReport,
    tuple[bytes, tuple[int, ...]],
    dict[str, tuple[bytes, tuple[int, ...]]],
]:
    module_snapshot = _read_source(root, ".gitmodules", mode)
    if module_snapshot[0] != modules:
        raise ValueError(".gitmodules differs from staged version")
    config = directory / "gitmodules"
    config.write_bytes(modules)
    raw = process.check_output(
        ["git", "config", "--null", "--file", str(config), "--list"], cwd=root
    )
    entries = [item.partition(b"\n") for item in raw.split(b"\0") if item]
    if len(entries) != 2 or any(not sep for _, sep, _ in entries):
        raise ValueError("unexpected .gitmodules entries")
    pairs = {key: value for key, _, value in entries}
    sections = [
        key[:-5]
        for key, value in pairs.items()
        if key.endswith(b".path") and value == b"verified_tooling"
    ]
    if (
        len(pairs) != 2
        or len(sections) != 1
        or pairs.get(sections[0] + b".url")
        != b"https://github.com/ComputerCraftr/verified-tooling.git"
    ):
        raise ValueError("unauthorized verified_tooling URL or path")
    index, paths = _dependency_state(root, expected)
    child = root / "verified_tooling"
    blobs = git_snapshot.read_objects(
        child,
        [index[name][1] for name in paths],
        "blob",
        max_object_bytes=16 * 1024 * 1024,
        max_total_bytes=256 * 1024 * 1024,
    )
    snapshots: dict[str, tuple[bytes, tuple[int, ...]]] = {}
    for name, blob in zip(paths, blobs, strict=True):
        snap = _read_source(child, name, index[name][0])
        if snap[0] != blob:
            raise ValueError("verified_tooling source differs from pinned blob")
        snapshots[name] = snap
        i = len(jobs)
        (directory / f"{i}.old").write_bytes(blob)
        (directory / f"{i}.new").write_bytes(snap[0])
        jobs.append(f"{i} {'ml' if name.endswith('.ML') else 'outer'}")
    return (
        DependencyReport("verified_tooling", expected, len(paths)),
        module_snapshot,
        snapshots,
    )


def _check_dependency_stable(
    root: Path,
    report: DependencyReport,
    module_snapshot: tuple[bytes, tuple[int, ...]],
    module_mode: str,
    snapshots: dict[str, tuple[bytes, tuple[int, ...]]],
) -> None:
    if _read_source(root, ".gitmodules", module_mode) != module_snapshot:
        raise ValueError(".gitmodules changed during comparison")
    index, paths = _dependency_state(root, report.revision)
    if paths != sorted(snapshots):
        raise ValueError("verified_tooling source inventory changed")
    for name in paths:
        if (
            _read_source(root / "verified_tooling", name, index[name][0])
            != snapshots[name]
        ):
            raise ValueError("verified_tooling source changed during comparison")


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
    index = _inventory(root, allow_gitlink=True)
    paths = sorted(name for name in index if _source(name))
    if not paths:
        raise ValueError("empty Isabelle source inventory")
    env = os.environ.copy()
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    baseline = _records(
        process.check_output(
            ["git", "ls-tree", "-r", "-z", revision], cwd=root, env=env
        ),
        tree=True,
        allow_gitlink=True,
    )
    missing = sorted(name for name in set(baseline) - set(index) if _source(name))
    if missing:
        raise ValueError(
            "tracked baseline Isabelle sources missing: " + ", ".join(missing)
        )
    if any(baseline[name][0] != index[name][0] for name in baseline if _source(name)):
        raise ValueError("tracked Isabelle source mode changed")
    old_oids = [baseline[name][1] for name in paths if name in baseline]
    module_oid = (
        index.get(".gitmodules", ("", ""))[1] if "verified_tooling" in index else ""
    )
    if "verified_tooling" in index and not module_oid:
        raise ValueError("verified_tooling requires staged .gitmodules")
    old_blobs = iter(
        git_snapshot.read_objects(
            root,
            old_oids + ([module_oid] if module_oid else []),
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
        dependency: tuple[DependencyReport, ...] = ()
        dependency_state = None
        if module_oid:
            modules = next(old_blobs)
            report, module_snapshot, child_snapshots = _check_dependency(
                root,
                index["verified_tooling"][1],
                modules,
                index[".gitmodules"][0],
                directory,
                jobs,
            )
            dependency = (report,)
            dependency_state = (module_snapshot, child_snapshots)
        (directory / "jobs").write_text("\n".join(jobs) + "\n", encoding="ascii")
        _run_lexer(isabelle, root, directory)
        for name, snapshot in zip(paths, snapshots, strict=True):
            if _read_source(root, name, index[name][0]) != snapshot:
                raise ValueError(f"source changed during comparison: {name}")
    if _inventory(root, allow_gitlink=True) != index:
        raise ValueError("tracked Isabelle inventory changed during comparison")
    if dependency and dependency_state:
        module_snapshot, child_snapshots = dependency_state
        _check_dependency_stable(
            root,
            dependency[0],
            module_snapshot,
            index[".gitmodules"][0],
            child_snapshots,
        )
        if _inventory(root, allow_gitlink=True) != index:
            raise ValueError("tracked Isabelle inventory changed during comparison")
    return Report(revision, len(paths) - len(added), tuple(added), dependency)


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
    for dependency in report.dependencies:
        print(
            f"Verified dependency {dependency.path} at {dependency.revision}: {dependency.sources} Isabelle sources"
        )


if __name__ == "__main__":
    main()
