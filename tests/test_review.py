# SPDX-License-Identifier: BSD-3-Clause
"""Real Git review bundles and refusal controls in disposable repositories."""

from pathlib import Path
import os
import tempfile
import unittest
import zlib
from unittest.mock import patch

from git_support.candidate import approved_history
from git_support.checkout import git_bytes
from process import python_process as process
from git_support.review import (
    LIMIT,
    OBJECT_LIMIT,
    pack_preflight,
    read_bundle,
    verify_review,
)


def git(root: Path, *args: str) -> str:
    return git_bytes(root, *args).decode().strip()


class ReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.area = Path(temp.name).resolve()
        self.producer = self.area / "producer"
        self.producer.mkdir()
        git(self.producer, "init", "-q", "-b", "main")
        git(self.producer, "config", "user.name", "Fixture")
        git(self.producer, "config", "user.email", "fixture@example.invalid")
        (self.producer / "source.py").write_text("answer = 1\n")
        (self.producer / "other.py").write_text("other = 1\n")
        git(self.producer, "add", ".")
        git(self.producer, "commit", "-qm", "base")
        self.base = git(self.producer, "rev-parse", "HEAD")
        self.owner = self.area / "owner"
        git(self.area, "clone", "-q", "--no-local", str(self.producer), str(self.owner))
        self.bundle = self.area / "source.bundle"

    def unsupported(self) -> bool:
        if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
            return False
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, self.base, "1" * 40, ("source.py",)
            )
        return True

    def candidate(self, content: bytes = b"answer = 2\n") -> tuple[str, str]:
        (self.producer / "source.py").write_bytes(content)
        return self.commit_candidate()

    def commit_candidate(self) -> tuple[str, str]:
        git(self.producer, "add", "source.py")
        git(self.producer, "commit", "-qm", "candidate")
        source = git(self.producer, "rev-parse", "HEAD")
        tree = git(self.producer, "rev-parse", "HEAD^{tree}")
        git(
            self.producer, "bundle", "create", str(self.bundle), "HEAD", "^" + self.base
        )
        return source, tree

    def test_real_bundle_and_owner_remains_unchanged(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate()
        before = git(self.owner, "show-ref")
        verify_review(self.owner, self.bundle, self.base, source, tree, ("source.py",))
        self.assertEqual(git(self.owner, "show-ref"), before)
        self.assertEqual(git(self.owner, "rev-parse", "HEAD"), self.base)
        self.assertEqual((self.owner / "source.py").read_text(), "answer = 1\n")
        self.assertNotEqual(
            process.run(
                ["git", "-C", str(self.owner), "cat-file", "-e", source],
                capture_output=True,
            ).returncode,
            0,
        )

    def test_wrong_identity_scope_and_bad_file(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate()
        for base, tip, expected_tree, paths in (
            ("1" * 40, source, tree, ("source.py",)),
            (self.base, "2" * 40, tree, ("source.py",)),
            (self.base, source, "3" * 40, ("source.py",)),
            (self.base, source, tree, ("other.py",)),
            (self.base, source, tree, ("source.py", "source.py")),
            (self.base, source, tree, ("../source.py",)),
        ):
            with (
                self.subTest(base=base, tip=tip, paths=paths),
                self.assertRaises(ValueError),
            ):
                verify_review(self.owner, self.bundle, base, tip, expected_tree, paths)
        big = self.area / "big.bundle"
        big.write_bytes(b"x" * (LIMIT + 1))
        with self.assertRaises(ValueError):
            read_bundle(big)
        link = self.area / "link.bundle"
        link.symlink_to(self.bundle)
        with self.assertRaises(OSError):
            read_bundle(link)

    def test_binary_delta_is_refused(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate(b"answer = \x00\n")
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("source.py",)
            )

    def test_symlink_delta_is_refused(self) -> None:
        if self.unsupported():
            return
        (self.producer / "source.py").unlink()
        (self.producer / "source.py").symlink_to("other.py")
        source, tree = self.commit_candidate()
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("source.py",)
            )

    def test_executable_requires_exact_file_scope_and_text(self) -> None:
        if self.unsupported():
            return
        directory = self.producer / "deploy"
        directory.mkdir()
        script = directory / "launch"
        script.write_bytes(b"#!/bin/sh\nexit 0\n")
        git(self.producer, "add", "deploy/launch")
        git(self.producer, "update-index", "--chmod=+x", "deploy/launch")
        git(self.producer, "commit", "-qm", "approved executable")
        source = git(self.producer, "rev-parse", "HEAD")
        tree = git(self.producer, "rev-parse", "HEAD^{tree}")
        git(
            self.producer, "bundle", "create", str(self.bundle), "HEAD", "^" + self.base
        )
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("deploy/",)
            )
        verify_review(
            self.owner,
            self.bundle,
            self.base,
            source,
            tree,
            ("deploy/", "deploy/launch"),
        )
        self.assertTrue(
            git(self.producer, "ls-tree", source, "deploy/launch").startswith("100755 ")
        )
        with self.assertRaises(ValueError):
            approved_history(self.producer, self.base, source, ("deploy/launch",))

    def test_executable_binary_is_refused_even_when_named(self) -> None:
        if self.unsupported():
            return
        script = self.producer / "script"
        script.write_bytes(b"#!/bin/sh\n\x00")
        git(self.producer, "add", "script")
        git(self.producer, "update-index", "--chmod=+x", "script")
        git(self.producer, "commit", "-qm", "binary executable")
        source = git(self.producer, "rev-parse", "HEAD")
        tree = git(self.producer, "rev-parse", "HEAD^{tree}")
        git(
            self.producer, "bundle", "create", str(self.bundle), "HEAD", "^" + self.base
        )
        with self.assertRaises(ValueError):
            verify_review(self.owner, self.bundle, self.base, source, tree, ("script",))

    def test_gitlink_is_refused_even_when_named(self) -> None:
        if self.unsupported():
            return
        git(
            self.producer,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{self.base},module",
        )
        git(self.producer, "commit", "-qm", "gitlink")
        source = git(self.producer, "rev-parse", "HEAD")
        tree = git(self.producer, "rev-parse", "HEAD^{tree}")
        git(
            self.producer, "bundle", "create", str(self.bundle), "HEAD", "^" + self.base
        )
        with self.assertRaises(ValueError):
            verify_review(self.owner, self.bundle, self.base, source, tree, ("module",))

    def test_extra_path_is_refused(self) -> None:
        if self.unsupported():
            return
        (self.producer / "other.py").write_text("other = 2\n")
        git(self.producer, "add", "other.py")
        source, tree = self.candidate()
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("source.py",)
            )

    def test_two_commit_prefix_scope(self) -> None:
        if self.unsupported():
            return
        directory = self.producer / "process"
        directory.mkdir()
        (directory / "first.py").write_text("first = 1\n")
        git(self.producer, "add", "process/first.py")
        git(self.producer, "commit", "-qm", "first")
        (directory / "second.py").write_text("second = 2\n")
        git(self.producer, "add", "process/second.py")
        git(self.producer, "commit", "-qm", "second")
        source = git(self.producer, "rev-parse", "HEAD")
        tree = git(self.producer, "rev-parse", "HEAD^{tree}")
        git(
            self.producer, "bundle", "create", str(self.bundle), "HEAD", "^" + self.base
        )
        verify_review(
            self.owner, self.bundle, self.base, source, tree, ("process/", "docs/")
        )
        with self.assertRaises(ValueError):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("process/first.py",)
            )

    def test_unreferenced_packed_object_is_rejected(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate()
        extra = process.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=self.producer,
            input=b"unrelated secret",
            stdout=process.PIPE,
            check=True,
            timeout=30,
        ).stdout
        objects = git_bytes(
            self.producer,
            "rev-list",
            "--objects",
            "--no-object-names",
            source,
            "^" + self.base,
        )
        packed = process.run(
            ["git", "pack-objects", "--stdout"],
            cwd=self.producer,
            input=objects + extra,
            stdout=process.PIPE,
            check=True,
            timeout=30,
        ).stdout
        self.bundle.write_bytes(
            (f"# v2 git bundle\n-{self.base} base\n{source} HEAD\n\n").encode() + packed
        )
        with self.assertRaisesRegex(ValueError, "missing or unrelated"):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("source.py",)
            )

    def test_missing_packed_tree_is_not_hidden_by_owner_objects(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate()
        git(
            self.owner,
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            "--",
            str(self.producer),
            source,
        )
        packed = process.run(
            ["git", "pack-objects", "--stdout"],
            cwd=self.producer,
            input=(source + "\n").encode(),
            stdout=process.PIPE,
            check=True,
            timeout=30,
        ).stdout
        self.bundle.write_bytes(
            (f"# v2 git bundle\n-{self.base} base\n{source} HEAD\n\n").encode() + packed
        )
        with self.assertRaisesRegex(ValueError, "missing or unrelated"):
            verify_review(
                self.owner, self.bundle, self.base, source, tree, ("source.py",)
            )

    def test_extra_heads_and_prerequisites_are_rejected(self) -> None:
        if self.unsupported():
            return
        source, tree = self.candidate()
        original = self.bundle.read_bytes()
        separator = (source + " HEAD\n\n").encode()
        self.assertIn(separator, original)
        for extra in (
            (source + " refs/heads/extra\n").encode(),
            ("-" + self.base + " again\n").encode(),
        ):
            self.bundle.write_bytes(
                original.replace(
                    separator, (source + " HEAD\n").encode() + extra + b"\n"
                )
            )
            with self.assertRaises(ValueError):
                verify_review(
                    self.owner, self.bundle, self.base, source, tree, ("source.py",)
                )

    def test_unsupported_platform_refuses_before_read(self) -> None:
        with patch("git_support.review.os.name", "nt"):
            with self.assertRaisesRegex(ValueError, "unavailable"):
                verify_review(
                    self.owner,
                    self.bundle,
                    self.base,
                    self.base,
                    "1" * 40,
                    ("source.py",),
                )

    def test_preflight_rejects_inflation_and_truncation(self) -> None:
        size = OBJECT_LIMIT + 1
        value = size
        first = 0x30 | (value & 15)
        value >>= 4
        header = bytearray()
        while value:
            header.append(first | 128)
            first = value & 127
            value >>= 7
        header.append(first)
        pack = (
            b"PACK"
            + (2).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + header
            + zlib.compress(bytes(size))
            + bytes(20)
        )
        with self.assertRaises(ValueError):
            pack_preflight(pack)
        with self.assertRaises(ValueError):
            pack_preflight(pack[:20])
        forged = (
            b"PACK"
            + (2).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + bytes([0x31])
            + zlib.compress(bytes(size))
            + bytes(20)
        )
        with self.assertRaises(ValueError):
            pack_preflight(forged)
        excessive = (
            b"PACK" + (2).to_bytes(4, "big") + (513).to_bytes(4, "big") + bytes(20)
        )
        with self.assertRaises(ValueError):
            pack_preflight(excessive)
