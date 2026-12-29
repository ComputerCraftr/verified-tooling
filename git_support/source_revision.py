# SPDX-License-Identifier: BSD-3-Clause
"""Authenticate immutable published Git inputs without executing checkout code."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
from typing import cast

from .checkout import git_bytes, require_clean


def oid(name: str) -> str:
    if not re.fullmatch("[0-9a-f]{40}", name) or name == "0" * 40:
        raise ValueError("expected full nonzero commit ID")
    return name


@dataclass(frozen=True)
class Repository:
    root: Path
    origin: str
    anchor: str

    def __post_init__(self) -> None:
        oid(self.anchor)
        if not re.fullmatch(
            r"https://github[.]com/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+[.]git", self.origin
        ):
            raise ValueError("expected fixed public repository")
        if (
            self.root.resolve(strict=True) != self.root
            or self.git("remote", "get-url", "origin") != self.origin
        ):
            raise ValueError("unexpected source repository")
        if self.git("rev-parse", "--is-shallow-repository") != "false":
            raise ValueError("full published history required")

    def git(self, *args: str) -> str:
        return git_bytes(self.root, *args).decode("ascii").strip()

    def refresh(self) -> str:
        self.git(
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            self.origin,
            "refs/heads/main:refs/remotes/origin/main",
        )
        return self.git("rev-parse", "--verify", "refs/remotes/origin/main^{commit}")

    def identify(self, source: str) -> dict[str, str]:
        source = oid(source)
        if self.git("rev-parse", "--verify", source + "^{commit}") != source:
            raise ValueError("not a commit")
        self.git("merge-base", "--is-ancestor", self.anchor, source)
        self.git("merge-base", "--is-ancestor", source, "refs/remotes/origin/main")
        tree = oid(self.git("rev-parse", source + "^{tree}"))
        link = self.git("ls-tree", source, "--", "verified_tooling")
        match = re.fullmatch(r"160000 commit ([a-f0-9]{40})\tverified_tooling", link)
        if not match:
            raise ValueError("missing verified_tooling gitlink")
        pin = oid(match[1])
        # Hash the canonical Git object manifest, independent of packing and timestamps.
        inventory = git_bytes(self.root, "ls-tree", "-rz", source)
        digest = hashlib.sha256(
            b"git-source-v1\0" + source.encode() + b"\0" + inventory
        )
        return dict(source=source, tree=tree, pin=pin, bundle=digest.hexdigest())

    def current(self) -> dict[str, str]:
        tip = self.refresh()
        require_clean(self.root, tip)
        identity = self.identify(tip)
        require_clean(self.root / "verified_tooling", identity["pin"])
        return identity

    def check(self, raw: bytes, *, fetch: bool) -> dict[str, str]:
        if not 0 < len(raw) <= 32000:
            raise ValueError("invalid source envelope size")
        data: object = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("invalid source envelope")
        params = cast(dict[str, object], data)
        caps = {"timeout", "memory", "cpu", "disk"}
        if (
            set(params) != caps | {"source", "tree", "pin", "bundle"}
            or json.dumps(params, sort_keys=True, separators=(",", ":")).encode() != raw
            or not isinstance(params["source"], str)
            or any(
                type(params[k]) is not int or cast(int, params[k]) <= 0 for k in caps
            )
        ):
            raise ValueError("invalid canonical source envelope")
        if fetch:
            self.refresh()
        identity = self.identify(params["source"])
        if any(params[k] != v for k, v in identity.items()):
            raise ValueError("source evidence mismatch")
        return identity

    def audit(self, raw: bytes, output: Path | None) -> dict[str, object]:
        identity = self.check(raw, fetch=output is None)
        source = identity["source"]
        if output is None:
            self.git(
                "fsck",
                "--connectivity-only",
                "--no-reflogs",
                "--no-dangling",
                "--no-progress",
                source,
            )
        entries = git_bytes(self.root, "ls-tree", "-rz", source).count(b"\0")
        if not entries:
            raise ValueError("empty tree")
        receipt: dict[str, object] = dict(
            schema="git-connectivity-v1",
            **identity,
            entries=entries,
            request=hashlib.sha256(raw).hexdigest(),
        )
        if output is not None and output.read_bytes() != wire(receipt):
            raise ValueError("mismatched source audit receipt")
        return receipt


def wire(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--anchor", required=True)
    parser.add_argument("--input-env")
    parser.add_argument("--unit-policy")
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("current")
    sub.add_parser("verify").add_argument("source")
    sub.add_parser("audit")
    sub.add_parser("unit")
    sub.add_parser("validate").add_argument("output", type=Path)
    args = parser.parse_args()
    repo = Repository(args.repo, args.origin, args.anchor)
    result: dict[str, object] | dict[str, str]
    if args.mode == "current":
        result = repo.current()
    elif args.mode == "verify":
        result = repo.identify(args.source)
    else:
        if not args.input_env:
            parser.error("audit requires an input environment variable")
        raw = Path(os.environ[args.input_env]).read_bytes()
        if args.unit_policy and args.mode in ("unit", "validate"):
            from .portable import execute

            result = execute(repo, raw, args.unit_policy, getattr(args, "output", None))
        elif args.unit_policy is None and args.mode in ("audit", "validate"):
            result = repo.audit(raw, getattr(args, "output", None))
        else:
            parser.error("capability and command do not match")
    if args.unit_policy and args.mode in ("current", "verify"):
        from .portable import select

        select(repo.root, str(result["source"]), args.unit_policy)
    print(wire(result).decode().rstrip())


if __name__ == "__main__":
    main()
