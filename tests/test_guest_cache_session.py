# SPDX-License-Identifier: BSD-3-Clause
"""Marker controls for the guest dependency-cache session."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from typing import TypedDict

from ci_plan.guest_cache_session import transfer
from ci_plan.guest_identity import GuestIdentity
from ci_plan.platform_matrix import Platform, archive_key


class Options(TypedDict):
    target: str
    profile: str
    scope: str
    dependency_sha256: str


class SessionTests(unittest.TestCase):
    def test_marker_hit_miss_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            guest = GuestIdentity(
                "FreeBSD",
                "15.1-RELEASE",
                "amd64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "python",
                "release",
                "a" * 64,
                "b" * 64,
            )
            platform = Platform("freebsd", "15.1", "3.12", "pkg", "cross")
            options: Options = dict(
                target=guest.target,
                profile="release",
                scope="main",
                dependency_sha256="a" * 64,
            )
            paths: tuple[Platform, Path, Path, Path, Path, Path] = (
                platform,
                root / "Cargo.lock",
                root / "marker",
                root / "work",
                root / "incoming",
                root / "outgoing",
            )
            with (
                patch("ci_plan.guest_cache_session.observe_guest", return_value=guest),
                patch("ci_plan.guest_cache_session.transfer_archives") as send,
            ):
                expected = archive_key(platform, guest, "main", "a" * 64)
                self.assertEqual(transfer(*paths, mode="identify", **options), expected)
                with self.assertRaises(FileExistsError):
                    transfer(*paths, mode="identify", **options)
                transfer(*paths, mode="restore", **options)
                self.assertEqual(send.call_args.kwargs["matched_key"], expected)
                transfer(*paths, mode="stage", **options)
                self.assertTrue(send.call_args.kwargs["trusted_success"])
                (root / "marker").write_text("stale")
                with self.assertRaises(ValueError):
                    transfer(*paths, mode="restore", **options)
                (root / "marker").unlink()
                with self.assertRaises(ValueError):
                    transfer(*paths, mode="restore", **options)
