# SPDX-License-Identifier: BSD-3-Clause
"""Small actual Git and Cargo-cache fixtures for guest staging."""

import hashlib
from pathlib import Path
from typing import TypedDict
import subprocess
import tempfile
import unittest

from ci_plan.guest import guest_steps, source_identity, stage_checkout
from ci_plan.guest_cache import create_bundle, restore_bundle
from ci_plan.guest_identity import GuestIdentity, dependency_input_digest, lock_digest
from ci_plan.plan import Identity, execute


class InputOptions(TypedDict):
    required: frozenset[str]
    exact: frozenset[str]
    suffixes: tuple[str, ...]
    prefix_suffixes: tuple[tuple[str, str], ...]


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


class GuestAdapterTests(unittest.TestCase):
    def test_actual_checkout_and_dependency_dag(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            git(source, "config", "user.name", "fixture")
            git(source, "config", "user.email", "fixture@example.test")
            (source / "Cargo.lock").write_text("version = 3\n")
            (source / "Cargo.toml").write_text(
                "[package]\nname='test'\nversion='0.1.0'\n"
            )
            git(source, "add", ".")
            git(source, "commit", "-qm", "fixture")
            previous = git(source, "rev-parse", "HEAD")
            git(source, "tag", "old-private-tag")
            git(source, "branch", "private-side")
            git(source, "commit", "--allow-empty", "-qm", "current")
            git(source, "checkout", "--detach", "-q")
            (source / "private-untracked").write_text("secret")
            identity = Identity(
                git(source, "rev-parse", "HEAD"),
                git(source, "rev-parse", "HEAD^{tree}"),
                (),
                "FreeBSD",
                "14",
                "x86_64",
                "x86_64-unknown-freebsd",
                (("rustc", "test"),),
                "release",
                (),
                "binary",
                None,
                str(source),
                "a" * 64,
            )
            with self.assertRaises(ValueError):
                source_identity(source, "a" * 40, frozenset())
            # Untracked files make source authentication fail closed.
            with self.assertRaises(ValueError):
                stage_checkout(source, root / "rejected", identity)
            (source / "private-untracked").unlink()
            git(source, "update-index", "--assume-unchanged", "Cargo.toml")
            with self.assertRaises(ValueError):
                stage_checkout(source, root / "hidden", identity)
            git(source, "update-index", "--no-assume-unchanged", "Cargo.toml")
            bound = source_identity(source, identity.revision, frozenset())
            self.assertEqual(bound.tree, identity.tree)
            stage_checkout(source, root / "staged", identity)
            staged = root / "staged"
            self.assertFalse(git(staged, "for-each-ref"))
            self.assertEqual(git(staged, "rev-list", "--count", "HEAD"), "1")
            self.assertNotEqual(
                subprocess.run(
                    ["git", "-C", str(staged), "cat-file", "-e", previous],
                    capture_output=True,
                ).returncode,
                0,
            )
            self.assertEqual(
                git(root / "staged", "rev-parse", "HEAD"), identity.revision
            )
            self.assertFalse((root / "staged/private-untracked").exists())
            self.assertNotIn(str(source), (root / "staged/.git/config").read_text())
            for file in (root / "staged/.git/logs").rglob("*"):
                if file.is_file():
                    self.assertNotIn(str(source).encode(), file.read_bytes())
            steps = guest_steps(
                identity,
                ("stage",),
                ("restore",),
                (("check", ("test",)),),
                ("publish",),
            )
            result = execute(steps, lambda step: 1 if step.name == "check" else 0)
            self.assertEqual(
                [out.status for out in result],
                ["passed", "passed", "failed", "blocked"],
            )

    def test_dependency_inputs_bind_tracked_source_and_reject_stale(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            git(root, "config", "user.name", "fixture")
            git(root, "config", "user.email", "fixture@example.test")
            (root / "Cargo.lock").write_text("lock")
            (root / "Cargo.toml").write_text("manifest")
            (root / "helper.py").write_text("helper")
            git(root, "add", ".")
            git(root, "commit", "-qm", "fixture")
            identity = source_identity(
                root, git(root, "rev-parse", "HEAD"), frozenset()
            )
            options: InputOptions = dict(
                required=frozenset({"Cargo.lock"}),
                exact=frozenset({"Cargo.lock"}),
                suffixes=(".toml",),
                prefix_suffixes=(("", ".py"),),
            )
            # Empty prefixes are not accepted as an accidental whole-tree rule.
            with self.assertRaises(ValueError):
                dependency_input_digest(root, identity, **options)
            options["prefix_suffixes"] = ()
            first = dependency_input_digest(root, identity, **options)
            self.assertEqual(len(first), 64)
            (root / "Cargo.toml").write_text("changed")
            with self.assertRaises(ValueError):
                dependency_input_digest(root, identity, **options)
            git(root, "add", "Cargo.toml")
            git(root, "commit", "-qm", "changed")
            updated = source_identity(root, git(root, "rev-parse", "HEAD"), frozenset())
            self.assertNotEqual(
                first, dependency_input_digest(root, updated, **options)
            )
            with self.assertRaises(ValueError):
                dependency_input_digest(
                    root,
                    updated,
                    required=frozenset({"missing"}),
                    exact=frozenset(),
                    suffixes=(".toml",),
                )

    def test_stages_gitlink_and_rejects_wrong_pin(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            child = root / "child"
            source = root / "parent"
            for repo in (child, source):
                repo.mkdir()
                subprocess.run(["git", "init", "-q", str(repo)], check=True)
                git(repo, "config", "user.name", "fixture")
                git(repo, "config", "user.email", "fixture@example.test")
            (child / "lib").write_text("tracked dependency")
            git(child, "add", ".")
            git(child, "commit", "-qm", "child")
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(source),
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    "-q",
                    str(child),
                    "vendor/tool",
                ],
                check=True,
            )
            git(source, "commit", "-qam", "parent")
            identity = Identity(
                git(source, "rev-parse", "HEAD"),
                git(source, "rev-parse", "HEAD^{tree}"),
                (("vendor/tool", git(child, "rev-parse", "HEAD")),),
                "FreeBSD",
                "14",
                "x86_64",
                "x86_64-unknown-freebsd",
                (("rustc", "test"),),
                "release",
                (),
                "binary",
                None,
                str(source),
                "a" * 64,
            )
            stage_checkout(source, root / "staged", identity)
            self.assertEqual(
                (root / "staged/vendor/tool/lib").read_text(), "tracked dependency"
            )
            self.assertNotIn(
                str(child), (root / "staged/vendor/tool/.git/config").read_text()
            )
            (source / "vendor/tool/lib").write_text("changed")
            with self.assertRaises(ValueError):
                stage_checkout(source, root / "refused", identity)
            self.assertFalse((root / "refused").exists())

    def test_real_bundle_identity_and_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "build"
            archive = (
                source
                / "cargo/registry/cache/index.crates.io-0123456789abcdef/example-1.0.0.crate"
            )
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"fixture archive")
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            lock = root / "Cargo.lock"
            lock.write_text(
                f'version = 3\n[[package]]\nname = "example"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{checksum}"\n'
            )
            identity = GuestIdentity(
                "FreeBSD",
                "14",
                "x86_64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "python",
                "release",
                "a" * 64,
                lock_digest(lock),
            )
            suffix = "0123456789abcdef"
            folder = source / f"target/release/.fingerprint/example-{suffix}"
            deps = source / "target/release/deps"
            folder.mkdir(parents=True)
            deps.mkdir(parents=True)
            for name in (
                "invoked.timestamp",
                "dep-lib-example",
                "lib-example",
                "lib-example.json",
            ):
                (folder / name).write_text("fingerprint")
            for name in (
                f"libexample-{suffix}.rlib",
                f"libexample-{suffix}.rmeta",
                f"example-{suffix}.d",
            ):
                (deps / name).write_text("dependency")
            (deps / "workspace-executable").write_text("must not copy")
            create_bundle(
                lock, source, root / "compiled", identity, trusted_compiled=True
            )
            with self.assertRaises(ValueError):
                restore_bundle(
                    lock,
                    root / "compiled",
                    root / "untrusted",
                    identity,
                    trusted_compiled=False,
                )
            restore_bundle(
                lock,
                root / "compiled",
                root / "trusted",
                identity,
                trusted_compiled=True,
            )
            self.assertTrue(
                (
                    root / "trusted" / folder.relative_to(source) / "lib-example"
                ).is_file()
            )
            self.assertFalse(
                (root / "trusted/target/release/deps/workspace-executable").exists()
            )
            create_bundle(
                lock, source, root / "bundle", identity, trusted_compiled=False
            )
            restore_bundle(
                lock,
                root / "bundle",
                root / "restored",
                identity,
                trusted_compiled=False,
            )
            self.assertEqual(
                (root / "restored" / archive.relative_to(source)).read_bytes(),
                archive.read_bytes(),
            )
            bad_identity = GuestIdentity(
                "FreeBSD",
                "15",
                "x86_64",
                identity.target,
                "rustc",
                "cargo",
                "cc",
                "python",
                "release",
                "a" * 64,
                identity.lock_sha256,
            )
            with self.assertRaises(ValueError):
                restore_bundle(
                    lock,
                    root / "bundle",
                    root / "wrong",
                    bad_identity,
                    trusted_compiled=False,
                )
            (root / "bundle" / archive.relative_to(source)).write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                restore_bundle(
                    lock,
                    root / "bundle",
                    root / "tampered",
                    identity,
                    trusted_compiled=False,
                )
            self.assertFalse((root / "tampered").exists())


if __name__ == "__main__":
    unittest.main()
