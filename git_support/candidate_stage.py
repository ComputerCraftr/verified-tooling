# SPDX-License-Identifier: BSD-3-Clause
"""Stage an approved candidate as source only; do not execute candidate code."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import cast

from .candidate import Candidate
from .checkout import git_bytes, require_clean
from .source_revision import Repository, wire


def templates(input_variable: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    return check_templates(input_variable, "candidate_stage")


def check_templates(
    input_variable: str, module: str
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Provide only installed source and worker templates."""
    if module not in {"candidate_stage", "portable_check"}:
        raise ValueError("unknown installed check")
    source = [
        "{runtime}",
        "-IB",
        "-m",
        f"verified_tooling.git_support.{module}",
        "--repo",
        "{project}",
        "--origin",
        "{origin}",
        "--anchor",
        "{anchor}",
        "--selection",
        "{selection}",
    ]
    worker = [*source, "--input-env", input_variable]
    return {"source_argv": source}, {
        "argv": [*worker, "run"],
        "validator": [*worker, "validate", "{output}"],
    }


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Policy:
    candidate: Candidate
    caps: dict[str, int]

    @classmethod
    def parse(cls, repo: Repository, declaration: str) -> Policy:
        value: object = json.loads(declaration)
        if not isinstance(value, dict):
            raise ValueError("invalid candidate stage policy")
        data = cast(dict[str, object], value)
        if (
            set(data) != {"role", "paths", "caps"}
            or wire(data).rstrip() != declaration.encode()
        ):
            raise ValueError("noncanonical candidate stage policy")
        role, paths, limits = data["role"], data["paths"], data["caps"]
        if (
            not isinstance(role, str)
            or not isinstance(paths, list)
            or not isinstance(limits, dict)
        ):
            raise ValueError("invalid candidate stage authority")
        names = cast(list[object], paths)
        caps = cast(dict[str, object], limits)
        if (
            not names
            or not all(isinstance(name, str) for name in names)
            or len(names) != len(set(cast(list[str], names)))
            or any(
                name == "verified_tooling" or name.startswith("verified_tooling/")
                for name in cast(list[str], names)
            )
            or set(caps) != {"cpu", "memory", "disk", "timeout"}
            or any(type(v) is not int or not 0 < v < 2**63 for v in caps.values())
        ):
            raise ValueError("invalid candidate stage scope or limits")
        return cls(
            Candidate(repo, role, tuple(cast(list[str], names))),
            cast(dict[str, int], caps),
        )

    def scope(self) -> str:
        """Bind role, ordered paths and resource limits independently of a ticket."""
        return _digest(
            wire(
                {
                    "role": self.candidate.role,
                    "paths": list(self.candidate.paths),
                    "caps": self.caps,
                }
            )
        )


def scratch_identity(path: Path) -> os.stat_result:
    info = path.lstat()
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError("private leased scratch required")
    return info


def _receipt(policy: Policy, ids: dict[str, str], raw: bytes) -> dict[str, object]:
    return dict(
        schema="candidate-stage-v1",
        source=ids["source"],
        tree=ids["tree"],
        pin=ids["pin"],
        bundle=ids["bundle"],
        base=policy.candidate.repo.anchor,
        role=policy.candidate.role,
        scope_sha256=policy.scope(),
        request_sha256=_digest(raw),
        retired=True,
    )


def execute(
    policy: Policy, raw: bytes, scratch: Path, output: Path | None = None
) -> dict[str, object]:
    """Stage and retire a candidate, optionally compare an independent receipt."""
    owner = scratch_identity(scratch)
    expected: bytes | None = None
    if output is not None:
        if output.parent != scratch or output.resolve(strict=True) != output:
            raise ValueError("receipt must be a local scratch file")
        meta = output.lstat()
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.getuid()
            or meta.st_nlink != 1
            or meta.st_mode & 0o022
            or not 0 < meta.st_size <= 4096
        ):
            raise ValueError("invalid candidate stage receipt")
        expected = output.read_bytes()
    with tempfile.TemporaryDirectory(prefix="candidate-stage-", dir=scratch) as folder:
        stage = Path(folder)
        ids = policy.candidate.stage(raw, stage, policy.caps)
        root = stage / "source"
        require_clean(root, ids["source"])
        tree = git_bytes(root, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
        link = git_bytes(root, "ls-tree", ids["source"], "--", "verified_tooling")
        if tree != ids[
            "tree"
        ] or link != f"160000 commit {ids['pin']}\tverified_tooling\n".encode("ascii"):
            raise ValueError("candidate tree or tooling pin changed")
        if not os.path.samestat(owner, scratch.lstat()):
            raise ValueError("leased scratch changed")
    if os.path.lexists(stage) or not os.path.samestat(owner, scratch.lstat()):
        raise ValueError("candidate scratch retirement unverified")
    result = _receipt(policy, ids, raw)
    if expected is not None and expected != wire(result):
        raise ValueError("candidate stage receipt mismatch")
    return result


def check_parser(description: str | None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--anchor", required=True)
    parser.add_argument("--selection", required=True)
    parser.add_argument("--input-env")
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("current")
    commands.add_parser("verify").add_argument("source")
    commands.add_parser("run")
    commands.add_parser("validate").add_argument("output", type=Path)
    return parser


def main() -> None:
    args = check_parser(__doc__).parse_args()
    policy = Policy.parse(
        Repository(args.repo, args.origin, args.anchor), args.selection
    )
    if args.mode in ("current", "verify"):
        result: object = policy.candidate.produce(getattr(args, "source", None))
    else:
        if not args.input_env or args.input_env not in os.environ:
            raise ValueError("candidate envelope environment missing")
        with Path(os.environ[args.input_env]).open("rb") as stream:
            raw = stream.read(32001)
        result = execute(
            policy,
            raw,
            Path(os.environ["TMPDIR"]),
            getattr(args, "output", None),
        )
    print(wire(result).decode().rstrip())


if __name__ == "__main__":
    main()
