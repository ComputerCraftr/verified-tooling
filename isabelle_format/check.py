#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compare Git-tracked Isabelle sources with a pinned commit using Pure lexers."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import python_process as process  # noqa: E402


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


def _inventory(root: Path) -> list[str]:
    return sorted(
        _names(
            process.check_output(
                [
                    "git",
                    "ls-files",
                    "-z",
                    "--",
                    "*.thy",
                    "*.ML",
                    "ROOT",
                    "ROOTS",
                    "*/ROOT",
                    "*/ROOTS",
                ],
                cwd=root,
            )
        )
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
        text=True,
    ).strip()
    paths = _inventory(root)
    baseline_raw = process.check_output(
        ["git", "ls-tree", "-r", "-z", "--name-only", revision], cwd=root
    )
    baseline = set(_names(baseline_raw)) if baseline_raw else set()
    missing = sorted(name for name in baseline if _source(name) and name not in paths)
    if missing:
        raise ValueError(
            "tracked baseline Isabelle sources missing: " + ", ".join(missing)
        )
    added: list[str] = []
    with tempfile.TemporaryDirectory(prefix="isabelle-lexical-control-") as temp:
        directory = Path(temp)
        jobs: list[str] = []
        for i, name in enumerate(paths):
            path = root / name
            if (
                path.is_symlink()
                or not path.is_file()
                or not path.resolve().is_relative_to(root)
            ):
                raise ValueError(f"missing or unsafe tracked source: {name}")
            new = path.read_bytes()
            if name in baseline:
                old = process.check_output(
                    ["git", "show", f"{revision}:{name}"], cwd=root
                )
            else:
                old = new
                added.append(name)
            (directory / f"{i}.old").write_bytes(old)
            (directory / f"{i}.new").write_bytes(new)
            jobs.append(f"{i} {'ml' if name.endswith('.ML') else 'outer'}")
        (directory / "jobs").write_text("\n".join(jobs) + "\n", encoding="ascii")
        env = os.environ.copy()
        env["LIFE_ISABELLE_COMPARE"] = temp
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
        for i, name in enumerate(paths):
            path = root / name
            if (
                path.is_symlink()
                or not path.resolve().is_relative_to(root)
                or path.read_bytes() != (directory / f"{i}.new").read_bytes()
            ):
                raise ValueError(f"source changed during comparison: {name}")
    if _inventory(root) != paths:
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
