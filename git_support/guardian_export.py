# SPDX-License-Identifier: BSD-3-Clause
"""Offline Git-to-guardian export. No checkout code, credentials or privileged Git."""

from __future__ import annotations

import importlib
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .candidate import Candidate
from .candidate_stage import scratch_identity
from .checkout import git_bytes, require_clean
from .source_revision import Repository, oid, wire

_prefix = (__package__ or "").rpartition(".")[0]
_inventory = importlib.import_module(
    f"{_prefix}.source_ast.git_inventory" if _prefix else "source_ast.git_inventory"
)
_seal = importlib.import_module(
    f"{_prefix}.process.guardian_seal" if _prefix else "process.guardian_seal"
)
_LINK = "verified_tooling"


@dataclass(frozen=True)
class Authority:
    """Independently reviewed local identity, never taken from the incoming packet."""

    source: str
    tree: str
    base: str
    pin: str
    bundle: str

    def identity(self) -> dict[str, str]:
        if not re.fullmatch("[0-9a-f]{64}", self.bundle) or self.bundle == "0" * 64:
            raise ValueError("invalid bundle digest")
        return dict(
            source=oid(self.source),
            tree=oid(self.tree),
            pin=oid(self.pin),
            bundle=self.bundle,
        )


def _check_time(deadline_ns: int) -> None:
    if type(deadline_ns) is not int or time.monotonic_ns() >= deadline_ns:
        raise TimeoutError("export deadline")


def _clean(repo: Repository) -> str:
    if repo.git("remote", "get-url", "origin") != repo.origin:
        raise ValueError("changed repository origin")
    head = oid(repo.git("rev-parse", "HEAD"))
    require_clean(repo.root, head)
    return head


def regular_files(
    root: Path, source: str, pin: str | None
) -> tuple[str, dict[str, tuple[int, bytes]]]:
    links = frozenset({_LINK}) if pin else frozenset[str]()
    names = git_bytes(root, "ls-tree", "-rz", "--name-only", source).split(b"\0")
    targets = frozenset(n.decode("utf8") for n in names if n) - links
    snapshot = _inventory.snapshot_git(
        root, source, targets=targets, excluded_gitlinks=links
    )
    if snapshot.revision != source or snapshot.excluded_files or not snapshot.files:
        raise ValueError("incomplete export")
    if pin and snapshot.excluded_gitlinks[0].oid != pin:
        raise ValueError("different tooling gitlink")
    files: dict[str, tuple[int, bytes]] = {}
    for f in snapshot.files:
        name: str = f.entry.path
        if any(
            part.casefold() in {"", ".", "..", ".git"} or "\\" in part
            for part in name.split("/")
        ):
            raise ValueError("unsafe snapshot path")
        files[name] = (0o555 if f.entry.mode == "100755" else 0o444, f.data)
    return oid(snapshot.tree), files


def _write(root: Path, files: dict[str, tuple[int, bytes]], deadline_ns: int) -> str:
    dirs = {root}
    for name, (mode, data) in files.items():
        _check_time(deadline_ns)
        target = root / name
        directory = target.parent
        while directory not in dirs:
            dirs.add(directory)
            directory = directory.parent
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
    for path in sorted(dirs, reverse=True):
        path.chmod(0o555)
    digest: str = _seal.measure_export(root, files, deadline_ns=deadline_ns)
    return digest


def export(
    authority: Authority,
    project: Repository | Candidate,
    tooling: Repository,
    raw: bytes,
    caps: dict[str, int],
    scratch: Path,
    *,
    deadline_ns: int,
) -> dict[str, str]:
    """Produce checkout and the six fields consumed by guardian_admission.seal_input."""
    if not os.geteuid():
        raise PermissionError("Git export must be unprivileged")
    _check_time(deadline_ns)
    owner = scratch_identity(scratch)
    repo = project.repo if isinstance(project, Candidate) else project
    if (
        oid(authority.base) != repo.anchor
        or any(scratch.iterdir())
        or any(
            scratch.is_relative_to(r.root) or r.root.is_relative_to(scratch)
            for r in (repo, tooling)
        )
    ):
        raise ValueError("wrong base or unsafe export directory")
    expected = authority.identity()
    if set(caps) != {"cpu", "memory", "disk", "timeout"} or any(
        type(v) is not int or v <= 0 for v in caps.values()
    ):
        raise ValueError("invalid export limits")
    if isinstance(project, Repository) and raw != wire({**expected, **caps}).rstrip():
        raise ValueError("unapproved public source or limits")
    head, tool_head = _clean(repo), _clean(tooling)
    tooling.git("merge-base", "--is-ancestor", tooling.anchor, authority.pin)
    tooling.git(
        "merge-base", "--is-ancestor", authority.pin, "refs/remotes/origin/main"
    )
    with (
        tempfile.TemporaryDirectory(dir=scratch) as tmp,
        tempfile.TemporaryDirectory(dir=scratch) as pending,
    ):
        stage = Path(tmp)
        if isinstance(project, Candidate):
            ids, _ = project.unpack(raw, caps)
            if ids != expected:
                raise ValueError("unapproved candidate")
            ids = project.stage(raw, stage, caps)
            root = stage / "source"
        else:
            ids = repo.check(raw, fetch=False)
            root = repo.root
        if ids != expected:
            raise ValueError("source identity mismatch")
        tree, files = regular_files(root, authority.source, authority.pin)
        if tree != authority.tree:
            raise ValueError("unapproved tree")
        _, tools = regular_files(tooling.root, authority.pin, None)
        files.update((_LINK + "/" + name, entry) for name, entry in tools.items())
        digest = _write(Path(pending), files, deadline_ns)
        if _clean(repo) != head or _clean(tooling) != tool_head:
            raise ValueError("cache changed during export")
        if isinstance(project, Candidate):
            require_clean(root, authority.source)
        _check_time(deadline_ns)
        if not os.path.samestat(owner, scratch_identity(scratch)):
            raise ValueError("export directory changed")
        Path(pending).rename(scratch / "checkout")
    return dict(**expected, base=authority.base, checkout_sha256=digest)
