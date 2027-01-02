# SPDX-License-Identifier: BSD-3-Clause
"""Native procctl controls run only in an isolated throwaway supervisor."""

import ctypes
import os
import unittest
from unittest.mock import patch

from process import freebsd_reaper, python_process


class RefusalTests(unittest.TestCase):
    def test_versioned_platform_and_procctl_id_width(self) -> None:
        with (
            patch("process.freebsd_reaper.sys.platform", "freebsd15"),
            patch("process.freebsd_reaper.ctypes.CDLL") as libc,
            patch("process.freebsd_reaper.os.waitid", side_effect=ChildProcessError),
            patch.object(freebsd_reaper, "_owner", 0),
        ):
            libc.return_value.procctl.return_value = 0
            freebsd_reaper.acquire()
            self.assertIs(libc.return_value.procctl.argtypes[1], ctypes.c_int64)

    def test_unsupported_platform_refuses(self) -> None:
        with patch("process.freebsd_reaper.sys.platform", "not-freebsd"):
            with self.assertRaises(NotImplementedError):
                freebsd_reaper.acquire()

    def test_unowned_operations_refuse(self) -> None:
        with patch.object(freebsd_reaper, "_owner", 0):
            for operation in (
                freebsd_reaper.descendants,
                freebsd_reaper.kill,
                freebsd_reaper.reap,
                freebsd_reaper.release,
            ):
                with self.subTest(operation=operation.__name__):
                    with self.assertRaises(RuntimeError):
                        operation()

    def test_unowned_group_cannot_be_supplied(self) -> None:
        with self.assertRaises(TypeError):
            getattr(freebsd_reaper, "kill")(12345)


@unittest.skipUnless(
    freebsd_reaper.supported_platform(),
    "requires FreeBSD",
)
class NativeTests(unittest.TestCase):
    def run_isolated(self, role: str) -> None:
        result = python_process.run(
            python_process.python_argv(
                "source", "-m", "tests.freebsd_reaper_fixture", role
            ),
            cwd=os.getcwd(),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_changed_session_is_retired(self) -> None:
        self.run_isolated("supervisor")

    def test_existing_child_is_refused(self) -> None:
        self.run_isolated("existing-child")
