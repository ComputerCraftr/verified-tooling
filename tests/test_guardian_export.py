# SPDX-License-Identifier: BSD-3-Clause
"""Run the installed export API on real disposable Git objects without a remote."""

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from git_support.candidate import Candidate
from git_support.checkout import git_bytes
from git_support.guardian_export import Authority, export
from git_support.source_revision import Repository, wire
from process import guardian_seal

CAPS = dict(cpu=4, memory=6 << 30, disk=12 << 30, timeout=680)


@unittest.skipUnless(
    os.name == "posix" and os.geteuid() != 0, "unprivileged POSIX exporter"
)
class ExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.area = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        root = self.area / "project"
        pin = root / "verified_tooling"
        pin.mkdir(parents=True)
        for repo in (root, pin):
            git_bytes(repo, "init", "-q", "-b", "main")
            git_bytes(repo, "config", "user.name", "Fixture")
            git_bytes(repo, "config", "user.email", "fixture@example.invalid")
            git_bytes(
                repo,
                "remote",
                "add",
                "origin",
                f"https://github.com/example/{repo.name}.git",
            )
        (pin / "library.py").write_bytes(b"pinned")
        self.tools = self.commit(pin)
        (root / "ROOT").write_bytes(b"base")
        (root / "entry").write_bytes(b"this must never run")
        (root / "entry").chmod(0o755)
        self.repo = self.commit(root)
        self.scratch = self.area / "private"
        self.scratch.mkdir(mode=0o700)
        self.ids = self.repo.identify(self.repo.anchor)
        self.authority = Authority(**self.ids, base=self.repo.anchor)
        self.deadline = time.monotonic_ns() + 30 * 10**9

    def commit(self, root: Path) -> Repository:
        git_bytes(root, "add", "-A")
        git_bytes(root, "commit", "-qm", "fixture")
        git_bytes(root, "update-ref", "refs/remotes/origin/main", "HEAD")
        return Repository(
            root,
            f"https://github.com/example/{root.name}.git",
            git_bytes(root, "rev-parse", "HEAD").decode().strip(),
        )

    def public(self, authority: Authority) -> dict[str, str]:
        return export(
            authority,
            self.repo,
            self.tools,
            wire({**self.ids, **CAPS}).rstrip(),
            CAPS,
            self.scratch,
            deadline_ns=self.deadline,
        )

    def check_tree(self, receipt: dict[str, str], body: bytes) -> None:
        root = self.scratch / "checkout"
        self.assertEqual([root], list(self.scratch.iterdir()))
        self.assertEqual((root / "ROOT").read_bytes(), body)
        self.assertEqual((root / "verified_tooling/library.py").read_bytes(), b"pinned")
        self.assertFalse(list(root.rglob(".git")))
        self.assertEqual((root / "entry").stat().st_mode & 0o777, 0o555)
        self.assertEqual((root / "ROOT").stat().st_mode & 0o777, 0o444)
        with self.assertRaises(PermissionError):
            (root / "ROOT").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            guardian_seal.measure(root)
        with patch.object(guardian_seal, "_owned", return_value=True):
            self.assertEqual(guardian_seal.measure(root), receipt["checkout_sha256"])
        self.assertEqual(
            set(receipt), {"tree", "source", "base", "bundle", "pin", "checkout_sha256"}
        )

    def test_public_snapshot_and_no_replacement(self) -> None:
        result = self.public(self.authority)
        self.check_tree(result, b"base")
        with self.assertRaises(ValueError):
            self.public(self.authority)

    def test_private_candidate_uses_separate_pinned_git_objects(self) -> None:
        root = self.repo.root
        cache = self.area / "worker"
        git_bytes(root, "clone", "--quiet", "--no-local", str(root), str(cache))
        git_bytes(cache, "remote", "set-url", "origin", self.repo.origin)
        worker = Candidate(
            Repository(cache, self.repo.origin, self.repo.anchor), "proof", ("ROOT",)
        )
        (root / "ROOT").write_bytes(b"private")
        git_bytes(root, "commit", "-qam", "delta")
        git_bytes(root, "update-ref", "refs/dispatch-approved/proof", "HEAD")
        candidate = Candidate(self.repo, "proof", ("ROOT",))
        packet = candidate.produce()
        approved = Authority(
            base=self.repo.anchor,
            **{k: v for k, v in packet.items() if k != "attachment"},
        )
        raw = wire({**packet, **CAPS}).rstrip()
        with self.assertRaises(ValueError):
            export(
                replace(approved, tree="a" * 40),
                worker,
                self.tools,
                raw,
                CAPS,
                self.scratch,
                deadline_ns=self.deadline,
            )
        result = export(
            approved,
            worker,
            self.tools,
            raw,
            CAPS,
            self.scratch,
            deadline_ns=self.deadline,
        )
        self.check_tree(result, b"private")

    def test_dirty_inputs_and_mismatched_identity(self) -> None:
        for field in ("source", "tree", "pin", "base", "bundle"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.public(
                    replace(
                        self.authority,
                        **{field: "f" * (64 if field == "bundle" else 40)},
                    )
                )
        for repo in (self.repo, self.tools):
            dirty = repo.root / "extra"
            dirty.touch()
            with self.assertRaises(ValueError):
                self.public(self.authority)
            dirty.unlink()
        self.assertFalse(list(self.scratch.iterdir()))

    def test_link_and_expired_lease_refuse(self) -> None:
        with self.assertRaises(TimeoutError):
            self.deadline = 1
            self.public(self.authority)
        self.deadline = time.monotonic_ns() + 30 * 10**9
        (self.repo.root / "link").symlink_to("ROOT")
        self.repo = self.commit(self.repo.root)
        self.ids = self.repo.identify(self.repo.anchor)
        self.authority = Authority(**self.ids, base=self.repo.anchor)
        with self.assertRaisesRegex(ValueError, "regular Git blob"):
            self.public(self.authority)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_rebound_tooling_origin_rejected(self) -> None:
        git_bytes(self.tools.root, "remote", "set-url", "origin", self.repo.origin)
        with self.assertRaisesRegex(ValueError, "changed repository origin"):
            self.public(self.authority)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_missing_or_extra_or_changed_bytes_fail_sealing(self) -> None:
        root = self.area / "untrusted"
        root.mkdir()
        leaf = root / "file"
        leaf.write_bytes(b"changed")
        leaf.chmod(0o444)
        root.chmod(0o555)
        for expected in (
            {},
            {"file": (0o444, b"expected")},
            {"file": (0o444, b"changed"), "missing": (0o444, b"")},
        ):
            with self.assertRaises(ValueError):
                guardian_seal.measure_export(root, expected)
