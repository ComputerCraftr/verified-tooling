# SPDX-License-Identifier: BSD-3-Clause
"""Existing inode, permission and unsupported-node controls."""

import os
from pathlib import Path
import tempfile
import unittest

from host_lease import legacy_bridge
from host_lease.scheduler_lock import SchedulerError


class LegacyBridgeTests(unittest.TestCase):
    def test_private_fixture_permissions_links_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "lock"
            lock.write_bytes(b"original")
            lock.chmod(0o644)
            with self.assertRaises(FileNotFoundError):
                legacy_bridge.identify(str(root / "missing"))
            self.assertFalse((root / "missing").exists())
            link = root / "link"
            link.symlink_to(lock)
            with self.assertRaises(OSError):
                legacy_bridge.identify(str(link))
            identity = legacy_bridge.identify(str(lock))
            fd = legacy_bridge.acquire(identity)
            os.close(fd)
            lock.chmod(0o666)
            with self.assertRaises(SchedulerError):
                legacy_bridge.identify(str(lock))
            lock.chmod(0o644)
            os.link(lock, root / "second")
            with self.assertRaises(SchedulerError):
                legacy_bridge.identify(str(lock))
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(SchedulerError):
                legacy_bridge.identify(str(fifo))
            self.assertEqual(lock.read_bytes(), b"original")
