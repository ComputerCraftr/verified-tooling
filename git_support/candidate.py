# SPDX-License-Identifier: BSD-3-Clause
"""Transport one owner-approved, unpublished linear delta into leased scratch."""

import base64
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import cast

from .checkout import git_bytes, require_clean
from .source_revision import Repository, oid, wire

LIMIT = 20 * 1024


@dataclass(frozen=True)
class Candidate:
    repo: Repository
    role: str
    paths: tuple[str, ...]

    def __post_init__(self) -> None:
        if not re.fullmatch("[a-z][a-z0-9-]{1,63}", self.role):
            raise ValueError("invalid candidate role")
        if not self.paths or any(
            not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_./-]*", p)
            or ".." in p
            or "//" in p
            or "/." in p
            for p in self.paths
        ):
            raise ValueError("invalid approved source scope")

    def _history(self, root: Path, source: str) -> str:
        base = self.repo.anchor
        commits = git_bytes(
            root, "rev-list", "--parents", "--reverse", base + ".." + oid(source)
        )
        parent = base
        if not 1 <= len(commits.splitlines()) <= 64:
            raise ValueError("invalid candidate history length")
        for row in commits.decode("ascii").splitlines():
            commit, previous = row.split()
            if previous != parent:
                raise ValueError("candidate outside approved ancestry")
            changes = git_bytes(
                root, "diff-tree", "--no-renames", "-r", "-z", "--raw", parent, commit
            ).split(b"\0")
            for header, path in zip(changes[:-1:2], changes[1::2], strict=True):
                if header.split()[1] != b"100644" or not self._allows(
                    path.decode("ascii")
                ):
                    raise ValueError("unapproved source path or mode")
            parent = commit
        if parent != source:
            raise ValueError("wrong candidate tip")
        return oid(git_bytes(root, "rev-parse", source + "^{tree}").decode().strip())

    def _allows(self, path: str) -> bool:
        return any(
            path == p or (p.endswith("/") and path.startswith(p)) for p in self.paths
        )

    def produce(self, expected: str | None = None) -> dict[str, str]:
        """Only a separate local approval ref may authorize the clean candidate."""
        ref = "refs/dispatch-approved/" + self.role
        source = oid(self.repo.git("show-ref", "--verify", "--hash", ref))
        if expected is not None and expected != source:
            raise ValueError("candidate approval changed")
        pin = self.repo.identify(self.repo.anchor)["pin"]
        root = self.repo.root
        require_clean(root, source)
        require_clean(root / "verified_tooling", pin)
        tree = self._history(root, source)
        data = git_bytes(
            root,
            "-c",
            "pack.threads=1",
            "bundle",
            "create",
            "--version=2",
            "-",
            "HEAD",
            "^" + self.repo.anchor,
        )
        self._header(data, source)
        if self.repo.git("show-ref", "--verify", "--hash", ref) != source:
            raise ValueError("candidate revoked")
        require_clean(root, source)
        return dict(
            source=source,
            tree=tree,
            pin=pin,
            bundle=sha256(data).hexdigest(),
            attachment=base64.b64encode(data).decode("ascii"),
        )

    def _header(self, data: bytes, source: str) -> None:
        if not 0 < len(data) <= LIMIT:
            raise ValueError("candidate exceeds bundle limit")
        lines = data.partition(b"\n\n")[0].splitlines()
        if (
            len(lines) != 3
            or lines[0] != b"# v2 git bundle"
            or lines[1].split(b" ", 1)[0] != b"-" + self.repo.anchor.encode()
            or lines[2] != (oid(source) + " HEAD").encode()
        ):
            raise ValueError("wrong bundle prerequisite or head")

    def unpack(self, raw: bytes, caps: dict[str, int]) -> tuple[dict[str, str], bytes]:
        """Verify in disposable object storage before any candidate checkout."""
        if len(raw) > 32000 or set(caps) != {"cpu", "memory", "disk", "timeout"}:
            raise ValueError("invalid candidate limits")
        parsed: object = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("invalid candidate object")
        args = cast(dict[str, object], parsed)
        if wire(args).rstrip() != raw or set(args) != {
            "source",
            "tree",
            "pin",
            "bundle",
            "attachment",
            *caps,
        }:
            raise ValueError("invalid candidate envelope")
        if any(
            type(args[k]) is not int or args[k] != v or v <= 0 for k, v in caps.items()
        ):
            raise ValueError("candidate limits changed")
        ids = {k: cast(str, args[k]) for k in ("source", "tree", "pin", "bundle")}
        if (
            not all(isinstance(args[k], str) for k in (*ids, "attachment"))
            or ids["pin"] != self.repo.identify(self.repo.anchor)["pin"]
        ):
            raise ValueError("candidate pin mismatch")
        data = base64.b64decode(cast(str, args["attachment"]), validate=True)
        self._header(data, ids["source"])
        if (
            sha256(data).hexdigest() != ids["bundle"]
            or base64.b64encode(data).decode() != args["attachment"]
        ):
            raise ValueError("candidate digest mismatch")
        return ids, data

    def stage(self, raw: bytes, scratch: Path, caps: dict[str, int]) -> dict[str, str]:
        ids, data = self.unpack(raw, caps)
        root = scratch / "source"
        archive = scratch / "delta.bundle"
        with archive.open("xb") as stream:
            stream.write(data)
        git_bytes(
            self.repo.root,
            "-c",
            "core.hooksPath=/dev/null",
            "clone",
            "-q",
            "--shared",
            "--no-checkout",
            "--no-recurse-submodules",
            "--",
            str(self.repo.root),
            str(root),
        )
        git_bytes(root, "bundle", "verify", str(archive))
        git_bytes(root, "bundle", "unbundle", str(archive))
        source = ids["source"]
        git_bytes(
            root,
            # Traverse actual objects, independent of the cache’s optional commit graph.
            "-c",
            "core.commitGraph=false",
            "fsck",
            "--connectivity-only",
            "--no-reflogs",
            "--no-dangling",
            "--no-progress",
            source,
        )
        if self._history(root, source) != ids["tree"]:
            raise ValueError("candidate tree mismatch")
        git_bytes(
            root, "-c", "core.hooksPath=/dev/null", "checkout", "-q", "--detach", source
        )
        require_clean(root, source)
        return ids
