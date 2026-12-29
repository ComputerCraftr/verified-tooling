# SPDX-License-Identifier: BSD-3-Clause
"""Bind an installed proof adapter to an authenticated, source-only candidate."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import cast

from .candidate import Candidate
from .checkout import git_bytes, process, require_clean
from .portable import checkout_detached, digest
from .source_revision import Repository, oid, wire


def templates(input_variable: str) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    source = [
        "{runtime}",
        "-IB",
        "-m",
        "verified_tooling.git_support.proof_job",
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


def _object(data: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(data, dict):
        raise ValueError("expected object")
    result = cast(dict[str, object], data)
    if set(result) != keys:
        raise ValueError("unexpected proof fields")
    return result


def _names(data: object) -> tuple[str, ...]:
    if not isinstance(data, list) or not data:
        raise ValueError("empty proof inventory")
    items = cast(list[object], data)
    if not all(
        isinstance(v, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.']*", v)
        for v in items
    ) or len(set(items)) != len(items):
        raise ValueError("invalid or repeated name")
    return tuple(cast(list[str], items))


def _sha(data: object) -> str:
    if (
        not isinstance(data, str)
        or not re.fullmatch("[0-9a-f]{64}", data)
        or data == "0" * 64
    ):
        raise ValueError("missing evidence digest")
    return data


@dataclass(frozen=True)
class Policy:
    candidate: Candidate
    sessions: tuple[str, ...]
    caps: dict[str, int]
    session_timeout: int
    adapter: str

    @classmethod
    def parse(cls, repo: Repository, declaration: str) -> Policy:
        data = _object(
            json.loads(declaration),
            {"role", "paths", "sessions", "caps", "session_timeout", "adapter"},
        )
        if (
            wire(data).rstrip() != declaration.encode()
            or not isinstance(data["role"], str)
            or not isinstance(data["paths"], list)
        ):
            raise ValueError("malformed proof declaration")
        candidate = Candidate(repo, data["role"], tuple(cast(list[str], data["paths"])))
        caps = _object(data["caps"], {"cpu", "disk", "memory", "timeout"})
        bound = data["session_timeout"]
        if (
            not all(type(v) is int and v > 0 for v in caps.values())
            or type(bound) is not int
            or not 0 < bound <= cast(int, caps["timeout"])
        ):
            raise ValueError("invalid proof limits")
        return cls(
            candidate,
            _names(data["sessions"]),
            cast(dict[str, int], caps),
            bound,
            _sha(data["adapter"]),
        )


def validate_receipt(
    data: object, ids: dict[str, str], sessions: tuple[str, ...]
) -> dict[str, object]:
    report = _object(
        data, {"source", "tree", "pin", "sessions", "dependency_audit_sha256"}
    )
    if any(report[k] != ids[k] for k in ("source", "tree", "pin")):
        raise ValueError("stale proof receipt")
    _sha(report["dependency_audit_sha256"])
    rows = report["sessions"]
    if not isinstance(rows, list) or len(cast(list[object], rows)) != len(sessions):
        raise ValueError("incomplete kernel or AFP receipt")
    for name, item in zip(sessions, cast(list[object], rows), strict=True):
        row = _object(item, {"name", "kernel_sha256", "afp_sha256", "theories"})
        if row["name"] != name:
            raise ValueError("wrong proof session")
        _names(row["theories"])
        _sha(row["kernel_sha256"])
        _sha(row["afp_sha256"])
    return report


def _registered(policy: Policy, ids: dict[str, str], scratch: Path) -> Path:
    """Register only a fully inspected commit in the cache's Git common directory."""
    repo = policy.candidate.repo
    root = scratch / "checkout"
    archive = scratch / "delta.bundle"
    if digest(archive.read_bytes()) != ids["bundle"]:
        raise ValueError("candidate archive changed")
    repo.git("bundle", "unbundle", str(archive))
    repo.git(
        "-c",
        "core.hooksPath=/dev/null",
        "worktree",
        "add",
        "--quiet",
        "--detach",
        str(root),
        ids["source"],
    )
    checkout_detached(
        repo.root / "verified_tooling", root / "verified_tooling", ids["pin"]
    )
    return root


def _invoke(
    policy: Policy, root: Path, request: dict[str, object], mode: str
) -> dict[str, object]:
    # Only a separately installed and hash-approved isolation launcher may start the
    # domain driver. Neither source nor the transport supplies a command or path.
    launcher = policy.candidate.repo.root.parent / "proof" / "launch"
    info = launcher.stat()
    if (
        launcher.resolve(strict=True) != launcher
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or digest(launcher.read_bytes()) != policy.adapter
    ):
        raise ValueError("untrusted proof launcher")
    output: bytes = process.check_output(
        [str(launcher), mode],
        input=wire(request),
        cwd=root.parent,
        env={"PATH": "/usr/bin:/bin", "TMPDIR": str(root.parent)},
        timeout=policy.caps["timeout"],
    )
    if len(output) > 1048576:
        raise ValueError("oversized proof evidence")
    parsed: object = json.loads(output)
    if output != wire(parsed):
        raise ValueError("noncanonical proof receipt")
    return validate_receipt(parsed, cast(dict[str, str], request), policy.sessions)


def execute(
    policy: Policy, raw: bytes, scratch: Path, output: Path | None
) -> dict[str, object]:
    if (
        not scratch.is_absolute()
        or scratch.resolve(strict=True) != scratch
        or scratch.stat().st_uid != os.getuid()
        or scratch.stat().st_mode & 0o077
    ):
        raise ValueError("private leased scratch required")
    repo = policy.candidate.repo
    root = scratch / "checkout"
    if output is None and (root.exists() or root.is_symlink()):
        raise ValueError("checkout already exists")
    marker = scratch / "leased-proof-request"
    identity = wire(
        {"request": digest(raw), "role": policy.candidate.role, "root": str(root)}
    )
    if output is None:
        with marker.open("xb") as stamp:
            stamp.write(identity)
    elif (
        output.parent != scratch
        or marker.is_symlink()
        or marker.read_bytes() != identity
    ):
        raise ValueError("unowned validation scratch")
    keep = False
    try:
        result = _execute(policy, raw, scratch, output)
        keep = output is None
        return result
    finally:
        if not keep and root.is_dir() and not root.is_symlink():
            if (
                marker.is_symlink()
                or marker.read_bytes() != identity
                or not (root / ".git").is_file()
            ):
                raise ValueError("unowned proof checkout")
            # Bind removal to the leased linked tree, never an arbitrary caller path.
            common = git_bytes(
                root, "rev-parse", "--path-format=absolute", "--git-common-dir"
            )
            if common != git_bytes(
                repo.root, "rev-parse", "--path-format=absolute", "--git-common-dir"
            ) or git_bytes(root, "rev-parse", "--show-toplevel").strip() != os.fsencode(
                root
            ):
                raise ValueError("unverified proof worktree")
            repo.git(
                "-c",
                "core.hooksPath=/dev/null",
                "worktree",
                "remove",
                "--force",
                str(root),
            )


def _execute(
    policy: Policy, raw: bytes, scratch: Path, output: Path | None
) -> dict[str, object]:
    repo = policy.candidate.repo
    root = scratch / "checkout"
    if output is None:
        repo.refresh()
        ids = policy.candidate.stage(raw, scratch, policy.caps)
        root = _registered(policy, ids, scratch)
    else:
        ids, _ = policy.candidate.unpack(raw, policy.caps)
    require_clean(root, oid(ids["source"]))
    require_clean(root / "verified_tooling", oid(ids["pin"]))
    if git_bytes(root, "rev-parse", "HEAD^{tree}").decode().strip() != ids["tree"]:
        raise ValueError("changed proof tree")
    request: dict[str, object] = {k: ids[k] for k in ("source", "tree", "pin")}
    request.update(
        root=str(root),
        base=repo.anchor,
        sessions=list(policy.sessions),
        scratch=str(scratch / "proof"),
        timeout=policy.caps["timeout"],
        session_timeout=policy.session_timeout,
        threads=policy.caps["cpu"],
    )
    if output is None:
        (scratch / "proof").mkdir(mode=0o700)
    else:
        request["receipt"] = json.loads(output.read_bytes())
    receipt = _invoke(policy, root, request, "run" if output is None else "validate")
    require_clean(root, ids["source"])
    require_clean(root / "verified_tooling", ids["pin"])
    if output is None:
        return receipt
    if wire(receipt) != output.read_bytes():
        raise ValueError("independent proof validation disagrees")
    return dict(schema="portable-proof-v1", **ids, request=digest(raw), receipt=receipt)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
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
    args = parser.parse_args()
    policy = Policy.parse(
        Repository(args.repo, args.origin, args.anchor), args.selection
    )
    if args.mode in ("current", "verify"):
        result: object = policy.candidate.produce(getattr(args, "source", None))
    else:
        raw = Path(os.environ[args.input_env]).read_bytes()
        result = execute(
            policy, raw, Path(os.environ["TMPDIR"]), getattr(args, "output", None)
        )
    print(wire(result).decode().rstrip())


if __name__ == "__main__":
    main()
