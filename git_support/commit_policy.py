# SPDX-License-Identifier: BSD-3-Clause
"""Validate only the proposed linear history and its adjacent boundary."""

from collections.abc import Iterable, Sequence
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Protocol, cast


class _GitObjects(Protocol):
    def read_objects(
        self,
        root: Path,
        oids: Sequence[str],
        expected_type: str,
        *,
        max_object_bytes: int,
        max_total_bytes: int,
    ) -> list[bytes]: ...


_prefix = (__package__ or "").rpartition(".")[0]


def _module(name: str) -> object:
    return importlib.import_module(f"{_prefix}.{name}" if _prefix else name)


def _git(root: Path, *args: str) -> bytes:
    runner = getattr(_module("process.python_process"), "check_output")
    return bytes(runner(["git", "--no-replace-objects", *args], cwd=root, timeout=30))


def _messages(root: Path, ids: list[str]) -> list[bytes]:
    return cast(_GitObjects, _module("git_support.git_snapshot")).read_objects(
        root, ids, "commit", max_object_bytes=4 << 20, max_total_bytes=64 << 20
    )


def _valid(line: bytes) -> bool:
    prefix, sep, title = line.partition(b": ")
    if (
        not sep
        or not title
        or title[:1].isspace()
        or any(c in line for c in (b"\0", b"\r", b"\n"))
    ):
        return False
    kind, bracket, scope = prefix.removesuffix(b"!").partition(b"(")
    if kind not in b"feat fix perf refactor test docs build ci chore".split():
        return False
    return (
        not bracket
        or re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9/_.-]*\)", scope) is not None
    )


def _commit(raw: bytes) -> tuple[list[bytes], bytes]:
    headers, sep, message = raw.partition(b"\n\n")
    if not sep or not headers.startswith(b"tree "):
        raise ValueError("invalid raw commit")
    return (
        [line[7:] for line in headers.split(b"\n") if line.startswith(b"parent ")],
        message.partition(b"\n")[0],
    )


def violations(root: Path, before: str, after: str) -> list[str]:
    """Grandfather the old boundary, while comparing its unmodified subject."""
    width = {b"sha1": 40, b"sha256": 64}[
        _git(root, "rev-parse", "--show-object-format").strip()
    ]
    for oid in (before, after):
        if (
            len(oid) != width
            or not re.fullmatch("[0-9a-f]+", oid)
            or oid == "0" * width
        ):
            raise ValueError("expected full nonzero commit object IDs")
    if _git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("full history required")
    raw = _git(
        root,
        "rev-list",
        "--reverse",
        "--topo-order",
        "--max-count=10001",
        f"{before}..{after}",
    )
    introduced = raw.decode("ascii").splitlines()
    if (
        len(introduced) > 10000
        or (introduced and introduced[-1] != after)
        or (not introduced and before != after)
    ):
        raise ValueError("invalid, reversed or oversized range")
    ids = [before, *introduced]
    messages = _messages(root, ids)
    _, previous = _commit(messages[0])
    failures: list[str] = []
    for parent, oid, commit in zip(ids[:-1], introduced, messages[1:], strict=True):
        parents, line = _commit(commit)
        if parents != [parent.encode("ascii")]:
            raise ValueError(f"{oid}: expected one direct parent on main")
        if not _valid(line):
            failures.append(f"{oid[:12]} {line.decode('utf-8', 'backslashreplace')!r}")
        if line == previous:
            failures.append(f"{oid[:12]} duplicates previous subject")
        previous = line
    return failures


def check_push(root: Path, updates: Iterable[bytes]) -> None:
    for line in updates:
        _local, new, remote, old = line.rstrip(b"\n").split(b" ")
        if remote == b"refs/heads/main":
            errors = violations(root, old.decode("ascii"), new.decode("ascii"))
            if errors:
                raise ValueError("\n".join(errors))


def check_message(root: Path, message: bytes) -> None:
    """Check syntax only. At commit-msg time HEAD may be absent or being amended."""
    line = message.partition(b"\n")[0]
    if not _valid(line):
        raise ValueError("expected a Conventional Commit subject")


def install(root: Path, *, standalone: bool = False) -> None:
    """Opt in for a pinned consumer or explicitly for the tooling checkout itself."""
    if (
        _git(root, "config", "--list", "--name-only", "-z")
        .split(b"\0")
        .count(b"core.hookspath")
    ):
        raise ValueError("custom hooks path already configured")
    module = "verified_tooling.git_support.commit_policy"
    if standalone:
        if (root / "git_support/commit_policy.py").resolve() != Path(
            __file__
        ).resolve():
            raise ValueError("self-install requires the tooling checkout")
        module = "git_support.commit_policy"
    elif not (root / "verified_tooling/git_support/commit_policy.py").is_file():
        raise ValueError("initialize verified_tooling first")
    common = Path(
        os.fsdecode(
            _git(
                root, "rev-parse", "--path-format=absolute", "--git-common-dir"
            ).removesuffix(b"\n")
        )
    )
    hooks = common / "hooks"
    if hooks.is_symlink():
        raise ValueError("refusing linked hooks directory")
    hooks.mkdir(exist_ok=True)
    missing: dict[Path, bytes] = {}
    for kind in ("commit-msg", "pre-push"):
        path = hooks / kind
        data = f'#!/bin/sh\nexec python3 -B -m {module} {kind} "$@"\n'.encode()
        if path.is_symlink() or (
            path.exists()
            and (
                not path.is_file()
                or path.read_bytes() != data
                or not os.access(path, os.X_OK)
            )
        ):
            raise ValueError(f"preserve existing hook at {path}")
        if not path.exists():
            missing[path] = data
    for path, data in missing.items():
        with tempfile.NamedTemporaryFile(dir=hooks) as temp:
            temp.write(data)
            temp.flush()
            os.fchmod(temp.fileno(), 0o755)
            os.link(temp.name, path)


def _field(data: object, key: str) -> str:
    if isinstance(data, dict):
        value = cast(dict[str, object], data).get(key)
        if isinstance(value, str) and value:
            return value
    raise ValueError(f"missing event field {key}")


def _pull_request(root: Path, checkout: str, request: object) -> tuple[str | None, str]:
    if not isinstance(request, dict):
        raise ValueError("missing pull request")
    pr = cast(dict[str, object], request)
    base = pr.get("base")
    before = _field(base, "sha")
    after = _field(pr.get("head"), "sha")
    if checkout != after:
        parents, _ = _commit(_messages(root, [checkout])[0])
        if parents != [before.encode(), after.encode()]:
            raise ValueError("checkout does not match pull request parents")
    return (before if _field(base, "ref") == "main" else None), after


def event_range(root: Path, env: dict[str, str]) -> tuple[str, str]:
    """Check the proposed commits, excluding GitHub's synthetic merge."""
    coverage = _module("process.ci_coverage")
    head = str(getattr(coverage, "verified_head")(root, env))
    event = env.get("GITHUB_EVENT_NAME")
    before = None
    if event in ("push", "pull_request"):
        raw: object = json.loads(Path(_field(env, "GITHUB_EVENT_PATH")).read_bytes())
        if not isinstance(raw, dict):
            raise ValueError("expected GitHub event object")
        payload = cast(dict[str, object], raw)
        if event == "pull_request":
            before, head = _pull_request(root, head, payload.get("pull_request"))
        else:
            ref = _field(payload, "ref")
            if _field(payload, "after") != head or ref != env.get("GITHUB_REF"):
                raise ValueError("push does not match checkout or ref")
            if ref == "refs/heads/main":
                before = _field(payload, "before")
    elif event not in ("schedule", "workflow_dispatch"):
        raise ValueError("unsupported GitHub event")
    if before is None:
        before = (
            _git(root, "rev-parse", "--verify", "refs/remotes/origin/main")
            .decode()
            .strip()
        )
    return before, head


def main(args: list[str]) -> None:
    root = Path.cwd()
    match args:
        case ["commit-msg", file]:
            check_message(root, Path(file).read_bytes())
        case ["pre-push", _, _]:
            check_push(root, sys.stdin.buffer)
        case ["install", "--self"]:
            install(root, standalone=True)
        case ["install"]:
            install(root)
        case ["check-event"] | ["check", _, _]:
            old, new = (
                event_range(root, dict(os.environ))
                if len(args) == 1
                else (args[1], args[2])
            )
            errors = violations(root, old, new)
            if errors:
                raise ValueError("\n".join(errors))
        case _:
            raise ValueError(
                "expected install, commit-msg, pre-push, check-event or check OLD NEW"
            )


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
