# SPDX-License-Identifier: BSD-3-Clause
"""Resource bounds from delegated Linux controllers and output filesystems."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from host_lease.executor import hierarchy, target_headroom
from host_lease.scheduler_lock import SchedulerError


class CapacityTests(unittest.TestCase):
    def test_delegated_limits_and_parent_charge(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            leaf = root / "worker"
            leaf.mkdir()
            for node in (leaf, root):
                (node / "cgroup.controllers").touch()
            (leaf / "cpu.max").write_text("max 100000")
            (root / "cpu.max").write_text("250000 100000")
            (leaf / "memory.max").write_text("max")
            (root / "memory.max").write_text("300")
            (root / "memory.current").write_text("260")
            self.assertEqual(hierarchy(root, "0::/worker", 8, 400), (2, 40))
            self.assertEqual(hierarchy(root, "0::/worker", 1, 25), (1, 25))
            (leaf / "cpu.max").write_text("40000 100000")
            (root / "memory.current").write_text("315")
            self.assertEqual(hierarchy(root, "0::/worker", 8, 400), (0, 0))
            (leaf / "cpu.max").write_text("broken")
            for name in ("0::/worker", "0::/missing", "0::/../other", "2:cpu:/v1", ""):
                with self.assertRaises(ValueError):
                    hierarchy(root, name, 4, 800)

    def test_distinct_target_mount_limits_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            keys = [f"target:{base}/target", f"cache:{base}/cache", "daemon:vm"]
            with patch("host_lease.executor._volume", side_effect=[(8, 100), (9, 4)]):
                self.assertEqual(target_headroom(keys, 200), 4)
            with patch("host_lease.executor._volume", side_effect=PermissionError):
                with self.assertRaises(SchedulerError):
                    target_headroom(keys, 200)
            (base / "target").symlink_to(base / "other")
            with self.assertRaises(SchedulerError):
                target_headroom(keys, 200)
