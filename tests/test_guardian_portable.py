# SPDX-License-Identifier: BSD-3-Clause
"""Unprivileged, host-independent guardian parsing and authority checks."""

import os
import socket
import sys
import time
import unittest
from dataclasses import replace
from pathlib import Path

from process import guardian_seal, guardian_service


class PortableGuardianTests(unittest.TestCase):
    def test_sealed_mount_requires_exact_read_only_unsubmounted_root(self) -> None:
        root = Path("/fixture")
        mount = "14 13 7:0 / /fixture ro,nodev,nosuid - squashfs /dev/loop0 ro"
        guardian_seal.runtime_mount(root, mount)
        for bad in (
            mount.replace("ro,nodev,nosuid", "rw,nodev,nosuid"),
            mount.replace("squashfs", "ext4"),
            mount + "\n" + mount.replace("/fixture", "/fixture/submount"),
        ):
            with self.subTest(mount=bad), self.assertRaises(ValueError):
                guardian_seal.runtime_mount(root, bad)

    def test_permit_refuses_changed_owner_request_or_deadline(self) -> None:
        item = guardian_service.Permit(
            "a" * 64,
            1,
            "boot",
            12,
            13,
            "b" * 64,
            time.monotonic_ns() + 10_000_000_000,
            "c" * 64,
            "d" * 64,
        )
        item.check(12, 13, b"b" * 64, "boot")
        for changed in (
            replace(item, owner=14),
            replace(item, request="e" * 64),
            replace(item, deadline_ns=1),
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                changed.check(12, 13, b"b" * 64, "boot")

    @unittest.skipIf(
        not hasattr(os, "geteuid") or os.geteuid() == 0,
        "requires an ordinary POSIX user",
    )
    def test_unprivileged_process_cannot_issue_permit(self) -> None:
        item = guardian_service.Permit(
            "a" * 64,
            1,
            "boot",
            12,
            13,
            "b" * 64,
            time.monotonic_ns() + 10_000_000_000,
            "c" * 64,
            "d" * 64,
        )
        with self.assertRaises(PermissionError):
            guardian_service.publish_authorized(item, renew=False)

    @unittest.skipIf(sys.platform == "linux", "non-Linux refusal control")
    def test_peer_credentials_refuse_non_linux(self) -> None:
        left, right = socket.socketpair()
        with left, right, self.assertRaisesRegex(ValueError, "Linux peer credentials"):
            guardian_service.peer_credentials(left)
