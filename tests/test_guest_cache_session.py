# SPDX-License-Identifier: BSD-3-Clause
"""Marker controls for the guest dependency-cache session."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from typing import TypedDict

from ci_plan.guest_cache_session import transfer, verify_incoming
from ci_plan.guest_identity import GuestIdentity
from ci_plan.platform_matrix import Platform, archive_key


class Options(TypedDict):
    target: str
    profile: str
    scope: str
    dependency_sha256: str


class SessionTests(unittest.TestCase):
    def test_incoming_matches_host_hit_and_rejects_links(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            incoming = Path(temp) / "incoming"
            verify_incoming(incoming, cache_hit=False)
            with self.assertRaises(ValueError):
                verify_incoming(incoming, cache_hit=True)
            incoming.mkdir()
            verify_incoming(incoming, cache_hit=True)
            with self.assertRaises(ValueError):
                verify_incoming(incoming, cache_hit=False)
            incoming.rmdir()
            incoming.write_text("not a directory")
            for hit in (False, True):
                with self.assertRaises(ValueError):
                    verify_incoming(incoming, cache_hit=hit)
            incoming.unlink()
            incoming.symlink_to(Path(temp) / "missing", target_is_directory=True)
            for hit in (False, True):
                with self.assertRaises(ValueError):
                    verify_incoming(incoming, cache_hit=hit)
            incoming.unlink()
            incoming.symlink_to(Path(temp), target_is_directory=True)
            with self.assertRaises(ValueError):
                verify_incoming(incoming, cache_hit=True)

    def test_unreadable_path_is_not_a_miss(self) -> None:
        with patch.object(Path, "lstat", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                verify_incoming(Path("incoming"), cache_hit=False)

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
                "3.12.1",
                "release",
                "a" * 64,
                "b" * 64,
            )
            platform = Platform("freebsd", "15.1", "3.12", "pkg", "cross")
            options = Options(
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
