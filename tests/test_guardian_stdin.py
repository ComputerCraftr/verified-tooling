# SPDX-License-Identifier: BSD-3-Clause
"""Unprivileged controls for a launcher blocked on an owned pipe."""

import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

from process import process_group


@unittest.skipUnless(os.name == "posix", "requires POSIX pipe and waitid")
class GuardianStdinTests(unittest.TestCase):
    def test_child_waits_for_owned_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "released"
            read, write = os.pipe()
            ready_read, ready_write = os.pipe()
            try:
                code = (
                    "import os,sys,pathlib; os.write(int(sys.argv[1]),b'R'); "
                    "data=os.read(0,1); "
                    "pathlib.Path(sys.argv[2]).write_bytes(data)"
                )

                def release(_pid: int) -> None:
                    self.assertTrue(select.select([ready_read], [], [], 3)[0])
                    self.assertEqual(os.read(ready_read, 1), b"R")
                    self.assertFalse(marker.exists())
                    self.assertEqual(os.write(write, b"G"), 1)

                result = process_group.run_group(
                    [sys.executable, "-IB", "-c", code, str(ready_write), str(marker)],
                    stdin=read,
                    pass_fds=(ready_write,),
                    on_spawn=release,
                    timeout=5,
                )
                self.assertEqual(result, 0)
                self.assertEqual(marker.read_bytes(), b"G")
                os.fstat(read)
            finally:
                for fd in (read, write, ready_read, ready_write):
                    os.close(fd)

    def test_rejected_launch_cleans_child(self) -> None:
        read, write = os.pipe()
        pids: list[int] = []
        try:

            def reject(pid: int) -> None:
                pids.append(pid)
                raise ValueError("authority refused")

            with self.assertRaisesRegex(ValueError, "authority refused"):
                process_group.run_group(
                    [sys.executable, "-IB", "-c", "import os; os.read(0,1)"],
                    stdin=read,
                    on_spawn=reject,
                    timeout=5,
                )
            self.assertEqual(len(pids), 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(pids[0], 0)
        finally:
            os.close(read)
            os.close(write)

    def test_rejects_invalid_descriptors_before_spawn(self) -> None:
        read, write = os.pipe()
        try:
            for fd in (write, -1, True, subprocess.PIPE):
                with self.subTest(fd=fd), self.assertRaises(ValueError):
                    process_group.run_group(
                        [sys.executable, "-IB", "-c", "pass"], stdin=fd
                    )
            with tempfile.TemporaryFile() as stream:
                with self.assertRaises(ValueError):
                    process_group.run_group(
                        [sys.executable, "-IB", "-c", "pass"], stdin=stream.fileno()
                    )
        finally:
            os.close(read)
            os.close(write)
