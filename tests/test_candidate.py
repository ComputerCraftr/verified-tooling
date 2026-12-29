# SPDX-License-Identifier: BSD-3-Clause
"""Exercise owner-approved candidate transfer through actual Git bundles."""

import base64
from pathlib import Path
import subprocess
import tempfile
import unittest

from git_support.portable import digest
from git_support.candidate import Candidate, LIMIT
from git_support.checkout import git_bytes
from git_support.source_revision import Repository, wire

CAPS = dict(cpu=4, memory=6442450944, disk=12884901888, timeout=680)


class CandidateTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.area = Path(temp.name).resolve()
        self.root = self.area / "producer"
        self.root.mkdir()
        pin = self.root / "verified_tooling"
        pin.mkdir()
        for path in (self.root, pin):
            git_bytes(path, "init", "-q", "-b", "main")
            git_bytes(path, "config", "user.name", "Fixture")
            git_bytes(path, "config", "user.email", "fixture@example.invalid")
        self.origin = "https://github.com/example/source.git"
        git_bytes(self.root, "remote", "add", "origin", self.origin)
        git_bytes(pin, "commit", "--allow-empty", "-qm", "tooling")
        git_bytes(self.root, "add", "verified_tooling")
        git_bytes(self.root, "commit", "-qm", "base")
        self.base = git_bytes(self.root, "rev-parse", "HEAD").decode().strip()
        git_bytes(self.root, "update-ref", "refs/remotes/origin/main", self.base)
        self.cache = self.area / "cache"
        git_bytes(
            self.root, "clone", "-q", "--no-local", str(self.root), str(self.cache)
        )
        git_bytes(self.cache, "remote", "set-url", "origin", self.origin)
        self.owner = self.policy(self.root)
        self.worker = self.policy(self.cache)
        (self.root / "Proof.thy").write_text("theory Proof imports Main begin end\n")
        git_bytes(self.root, "add", "Proof.thy")
        git_bytes(self.root, "commit", "-qm", "candidate")
        self.ref = "refs/dispatch-approved/proof"
        git_bytes(self.root, "update-ref", self.ref, "HEAD")

    def policy(self, path: Path) -> Candidate:
        return Candidate(
            Repository(path, self.origin, self.base), "proof", ("Proof.thy",)
        )

    def test_private_detached_checkout_and_clean_cache(self) -> None:
        ids = self.owner.produce()
        self.assertEqual(ids, self.owner.produce(ids["source"]))
        raw = wire({**ids, **CAPS}).rstrip()
        result = self.worker.stage(raw, self.area, CAPS)
        self.assertEqual(result["tree"], ids["tree"])
        self.assertNotIn("attachment", result)
        self.assertEqual(
            (self.area / "source/Proof.thy").read_bytes(),
            (self.root / "Proof.thy").read_bytes(),
        )
        with self.assertRaises(subprocess.CalledProcessError):
            git_bytes(self.cache, "cat-file", "-e", ids["source"])
        with self.assertRaises(FileExistsError):
            self.worker.stage(raw, self.area, CAPS)

    def test_reject_tamper_before_checkout(self) -> None:
        ids = self.owner.produce()
        for key, bad in (
            ("source", "1" * 40),
            ("tree", "2" * 40),
            ("pin", "3" * 40),
            ("bundle", "4" * 64),
            ("timeout", 681),
            ("argv", "unapproved"),
            ("attachment", base64.b64encode(bytes(LIMIT + 1)).decode()),
        ):
            with (
                self.subTest(key=key),
                tempfile.TemporaryDirectory(dir=self.area) as folder,
            ):
                raw = wire({**ids, **CAPS, key: bad}).rstrip()
                with self.assertRaises(ValueError):
                    self.worker.stage(raw, Path(folder), CAPS)
                self.assertFalse((Path(folder) / "source/Proof.thy").exists())

    def test_reject_unapproved_source_and_dirty_checkout(self) -> None:
        with self.assertRaises(ValueError):
            Repository(self.root, self.origin + "x", self.base)
        with self.assertRaises(ValueError):
            Candidate(self.owner.repo, "proof", ("Other.thy",)).produce()
        with self.assertRaises(ValueError):
            self.owner.produce(self.base)
        (self.root / "Proof.thy").write_text("changed")
        with self.assertRaises(ValueError):
            self.owner.produce()
        git_bytes(self.root, "update-ref", "-d", self.ref)
        with self.assertRaises(subprocess.CalledProcessError):
            self.owner.produce()

    def test_authorized_run_and_revalidation(self) -> None:
        from unittest.mock import patch
        from git_support import proof_job

        launcher = self.area / "proof" / "launch"
        launcher.parent.mkdir()
        launcher.write_bytes(
            (Path(__file__).parent / "fixtures" / "proof_adapter.py").read_bytes()
        )
        launcher.chmod(0o700)
        request = self.owner.produce()
        declaration = (
            wire(
                dict(
                    role="proof",
                    paths=["Proof.thy"],
                    sessions=["Proof"],
                    caps=CAPS,
                    session_timeout=300,
                    adapter=digest(launcher.read_bytes()),
                )
            )
            .decode()
            .rstrip()
        )
        policy = proof_job.Policy.parse(self.worker.repo, declaration)
        git_bytes(
            self.cache,
            "clone",
            "-q",
            str(self.root / "verified_tooling"),
            str(self.cache / "verified_tooling"),
        )
        raw = wire({**request, **CAPS}).rstrip()
        scratch = self.area / "scratch"
        scratch.mkdir(mode=0o700)
        with patch.object(Repository, "refresh", return_value=self.base):
            report = proof_job.execute(policy, raw, scratch, None)
        output = scratch / "receipt"
        output.write_bytes(wire(report))
        result = proof_job.execute(policy, raw, scratch, output)
        self.assertEqual(result["receipt"], report)
        self.assertFalse((scratch / "checkout").exists())
        self.assertNotIn("attachment", result)
        with self.assertRaises(ValueError):
            proof_job.validate_receipt(
                dict(report, sessions=[]), request, policy.sessions
            )
        with self.assertRaises(ValueError):
            proof_job.validate_receipt(
                dict(report, source=self.base), request, policy.sessions
            )
        with self.assertRaises(ValueError):
            proof_job.validate_receipt(report, request, ("Another",))
        with self.assertRaises(ValueError):
            proof_job.Policy.parse(
                self.worker.repo, declaration.replace('"role"', '"argv":"evil","role"')
            )
