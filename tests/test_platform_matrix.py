# SPDX-License-Identifier: BSD-3-Clause
from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
from typing import Any, cast
import unittest

from ci_plan.guest_cache import REGISTRY
from ci_plan.guest_cache_session import verify_copyback
from ci_plan.guest_identity import GuestIdentity, lock_digest
from ci_plan.matrix_targets import workflow_targets
from ci_plan.platform_matrix import Platform, archive_key, matrix, transfer_archives
from git_support.workflow_preflight import workflow_document


GUEST = Platform("freebsd", "15.1", "3.12", "pkg", "process")


class PlatformTests(unittest.TestCase):
    def test_published_matrix_distinguishes_guest_from_host(self) -> None:
        data = (
            Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
        ).read_bytes()
        jobs = cast(dict[str, Any], workflow_document(data)["jobs"])
        rows = jobs["cross-platform"]["strategy"]["matrix"]["include"]
        self.assertEqual(
            rows,
            matrix(
                (
                    Platform("linux", "host", "3.12", "1.101.0", "full"),
                    Platform("macos", "host", "3.14", "host", "process"),
                    Platform("windows", "host", "3.12", "host", "process"),
                    GUEST,
                )
            ),
        )
        names = workflow_targets(data, {"cross-platform"})["cross-platform"]
        self.assertEqual(len(set(names)), 4)
        self.assertIn("Cross-platform (freebsd 15.1, x86_64)", names)
        self.assertEqual(jobs["verdict"]["needs"], ["cross-platform"])
        with self.assertRaises(ValueError):
            matrix((GUEST, GUEST))
        self.assertEqual(len(matrix((GUEST, replace(GUEST, release="14.4")))), 2)

    def test_only_exact_locked_archives_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            work = root / "work"
            relative = Path(
                "cargo/registry/cache/index.crates.io-0123456789abcdef/a-1.0.0.crate"
            )
            archive = work / relative
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"example")
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            lock = root / "Cargo.lock"
            lock.write_text(
                f'version = 3\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{REGISTRY}"\nchecksum = "{checksum}"\n'
            )
            for name in (
                "cargo/credentials.toml",
                "target/release/tool",
                "src/main.rs",
            ):
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"private")
            guest = GuestIdentity(
                "FreeBSD",
                "15.1-RELEASE-p1",
                "amd64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "python",
                "release",
                "a" * 64,
                lock_digest(lock),
            )
            bundle = root / "cache"
            restored = root / "new"
            digest = "b" * 64
            with self.assertRaises(ValueError):
                transfer_archives(
                    GUEST,
                    guest,
                    lock,
                    work,
                    bundle,
                    scope="main",
                    dependency_sha256=digest,
                    matched_key=None,
                )
            saved = transfer_archives(
                GUEST,
                guest,
                lock,
                work,
                bundle,
                scope="main",
                dependency_sha256=digest,
                matched_key=None,
                trusted_success=True,
            )
            self.assertEqual(saved.files, 1)
            copied = verify_copyback(
                GUEST,
                lock,
                bundle.resolve(),
                scope="main",
                dependency_sha256=digest,
                build_flags_sha256=guest.build_flags_sha256,
                expected_key=saved.key,
            )
            self.assertEqual((copied.files, copied.size), (1, len(b"example")))
            for key_scope in ("validation", "main"):
                key = saved.key if key_scope == "validation" else saved.key[:-1]
                with self.assertRaises(ValueError):
                    verify_copyback(
                        GUEST,
                        lock,
                        bundle.resolve(),
                        scope=key_scope,
                        dependency_sha256=digest,
                        build_flags_sha256=guest.build_flags_sha256,
                        expected_key=key,
                    )
            with self.assertRaises(ValueError):
                verify_copyback(
                    GUEST,
                    lock,
                    bundle.resolve(),
                    scope="main",
                    dependency_sha256="c" * 64,
                    build_flags_sha256=guest.build_flags_sha256,
                    expected_key=saved.key,
                )
            for key in (
                saved.key[:-2],
                archive_key(GUEST, guest, "validation", digest),
                archive_key(GUEST, guest, "main", "c" * 64),
                archive_key(GUEST, replace(guest, rustc="new"), "main", digest),
            ):
                with self.assertRaises(ValueError):
                    transfer_archives(
                        GUEST,
                        guest,
                        lock,
                        bundle,
                        restored,
                        scope="main",
                        dependency_sha256=digest,
                        matched_key=key,
                    )
            with self.assertRaises(ValueError):
                archive_key(replace(GUEST, release="14.4"), guest, "main", digest)
            with self.assertRaises(ValueError):
                transfer_archives(
                    GUEST,
                    guest,
                    lock,
                    bundle,
                    restored,
                    scope="validation",
                    dependency_sha256=digest,
                    matched_key=archive_key(GUEST, guest, "validation", digest),
                )
            self.assertFalse(restored.exists())
            hit = transfer_archives(
                GUEST,
                guest,
                lock,
                bundle,
                restored,
                scope="main",
                dependency_sha256=digest,
                matched_key=saved.key,
            )
            self.assertEqual(hit.size, len(b"example"))
            self.assertEqual(
                [p.relative_to(restored) for p in restored.rglob("*") if p.is_file()],
                [relative],
            )
