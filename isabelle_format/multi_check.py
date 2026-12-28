#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Experimental Git-pinned multi-session Isabelle lexical authority.

The caller serializes native Isabelle execution and excludes concurrent writers.
"""

import argparse
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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

    def verify(tree: Path, old: Path, new: Path) -> None:
        _run_dynamic(isabelle, tree, old, new, dirs, sessions)

    return common.check(root, base, isabelle, dynamic=verify).revision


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
