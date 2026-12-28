#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Experimental Git-pinned multi-session Isabelle lexical authority.

The caller serializes native Isabelle execution and excludes concurrent writers.
"""

import argparse
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from git_support import git_snapshot  # noqa: E402
from process import python_process as process  # noqa: E402
from isabelle_format import check as common  # noqa: E402


def _run_dynamic(
    isabelle: str,
    root: Path,
    old: Path,
    new: Path,
    dirs: list[str],
    sessions: list[str],
) -> None:
    env = os.environ.copy()
    env["USER_HOME"] = str(old.parent / "dynamic-home")
    process.run(
        [
            isabelle,
            "scala",
            str(Path(__file__).with_name("Multi.scala").resolve()),
            str(old),
            str(new),
            ",".join(dirs),
            ",".join(sessions),
        ],
        cwd=root,
        env=env,
        timeout=240,
        check=True,
    )


def check(
    repo: Path, base: str, isabelle: str, dirs: list[str], sessions: list[str]
) -> str:
    root = repo.resolve(strict=True)
    if not base or base.startswith("-") or not isabelle or not dirs or not sessions:
        raise ValueError("missing base, Isabelle or explicit session selection")
    if any(
        not x
        or "," in x
        or "$" in x
        or "\\" in x
        or x.startswith("~")
        or Path(x).is_absolute()
        or ".." in Path(x).parts
        for x in dirs
    ):
        raise ValueError("invalid session directory")
    if len(set(sessions)) != len(sessions) or any(not x or "," in x for x in sessions):
        raise ValueError("invalid session names")
    if process.check_output(
        ["git", "rev-parse", "--show-prefix"], cwd=root, text=True
    ).strip():
        raise ValueError("repository must be the Git checkout root")
    env = os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}
    revision = process.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"],
        cwd=root,
        env=env,
        text=True,
    ).strip()
    index = common.inventory(root, allow_gitlink=True)
    tree = common.records(
        process.check_output(
            ["git", "ls-tree", "-r", "-z", revision], cwd=root, env=env
        ),
        tree=True,
        allow_gitlink=True,
    )
    paths = sorted(name for name in index if common.source(name))
    if not paths or set(paths) != {name for name in tree if common.source(name)}:
        raise ValueError(
            "dynamic control requires identical tracked source inventories"
        )
    if any(index[name][0] != tree[name][0] for name in paths):
        raise ValueError("tracked source mode changed")
    module_oid = (
        index.get(".gitmodules", ("", ""))[1] if "verified_tooling" in index else ""
    )
    if "verified_tooling" in index and not module_oid:
        raise ValueError("verified_tooling requires staged .gitmodules")
    blobs = iter(
        git_snapshot.read_objects(
            root,
            [tree[name][1] for name in paths] + ([module_oid] if module_oid else []),
            "blob",
            max_object_bytes=16 * 1024 * 1024,
            max_total_bytes=256 * 1024 * 1024,
        )
    )
    with tempfile.TemporaryDirectory(prefix="isabelle-multi-git-") as temp:
        work = Path(temp)
        old = work / "old"
        new = work / "new"
        lexical = work / "lexical"
        old.mkdir()
        new.mkdir()
        lexical.mkdir()
        jobs: list[str] = []
        snapshots: dict[str, tuple[bytes, tuple[int, ...]]] = {}
        total = 0
        for name in paths:
            data, identity = common.read_source(root, name, index[name][0])
            total += len(data)
            if total > 256 * 1024 * 1024:
                raise ValueError("tracked source size limit exceeded")
            snapshots[name] = (data, identity)
            previous = next(blobs)
            for dest, content in ((old, previous), (new, data)):
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            i = len(jobs)
            (lexical / f"{i}.old").write_bytes(previous)
            (lexical / f"{i}.new").write_bytes(data)
            jobs.append(f"{i} {'ml' if name.endswith('.ML') else 'outer'}")
        dependency_state = None
        if module_oid:
            report, modules, child = common.check_dependency(
                root,
                index["verified_tooling"][1],
                next(blobs),
                index[".gitmodules"][0],
                lexical,
                jobs,
            )
            if any(
                name.endswith(".thy") or name.rsplit("/", 1)[-1] in ("ROOT", "ROOTS")
                for name in child
            ):
                raise ValueError(
                    "dynamic dependency theories require explicit session integration"
                )
            dependency_state = (report, modules, child)
        (lexical / "jobs").write_text("\n".join(jobs) + "\n", encoding="ascii")
        common.run_lexer(isabelle, root, lexical)
        _run_dynamic(isabelle, root, old, new, dirs, sessions)
        for name, snapshot in snapshots.items():
            if common.read_source(root, name, index[name][0]) != snapshot:
                raise ValueError(f"source changed during dynamic comparison: {name}")
        if common.inventory(root, allow_gitlink=True) != index:
            raise ValueError("tracked inventory changed during dynamic comparison")
        if dependency_state:
            report, modules, child = dependency_state
            common.check_dependency_stable(
                root, report, modules, index[".gitmodules"][0], child
            )
            if common.inventory(root, allow_gitlink=True) != index:
                raise ValueError("tracked inventory changed during dynamic comparison")
    return revision


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--base", required=True)
    parser.add_argument("--isabelle", default="isabelle")
    parser.add_argument("--session-dir", action="append", required=True)
    parser.add_argument("--session", action="append", required=True)
    args = parser.parse_args()
    revision = check(
        args.repo, args.base, args.isabelle, args.session_dir, args.session
    )
    print(f"Git-authenticated dynamic session comparison passed against {revision}.")


if __name__ == "__main__":
    main()
