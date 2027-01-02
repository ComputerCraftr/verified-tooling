# SPDX-License-Identifier: BSD-3-Clause
"""Native procctl controls run only in an isolated throwaway supervisor."""

import ctypes
import errno
import os
import unittest
from unittest.mock import Mock, patch

from process import freebsd_reaper, process_group, python_process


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

    def test_esrch_requires_reaped_empty_forest(self) -> None:
        for final in (0, 1):
            with (
                patch.object(freebsd_reaper, "_owner", os.getpid()),
                patch.object(freebsd_reaper, "descendants", side_effect=[1, final]),
                patch.object(
                    freebsd_reaper,
                    "_control",
                    side_effect=ProcessLookupError(errno.ESRCH, "vanished"),
                ),
                patch.object(freebsd_reaper, "reap") as reap,
            ):
                if final:
                    with self.assertRaises(ProcessLookupError):
                        freebsd_reaper.kill()
                else:
                    freebsd_reaper.kill()
                reap.assert_called_once_with()
        with (
            patch.object(freebsd_reaper, "_owner", os.getpid()),
            patch.object(freebsd_reaper, "descendants", return_value=1),
            patch.object(
                freebsd_reaper,
                "_control",
                side_effect=PermissionError(errno.EPERM, "denied"),
            ),
            patch.object(freebsd_reaper, "reap") as reap,
            self.assertRaises(PermissionError),
        ):
            freebsd_reaper.kill()
        reap.assert_not_called()

    def test_owned_group_wait_requires_actual_absence(self) -> None:
        group = getattr(process_group, "_Group")(0.01)
        group.child = Mock(pid=4321, returncode=0)
        with (
            patch("sys.platform", "freebsd15"),
            patch.object(freebsd_reaper, "_owner", os.getpid()),
            patch.object(freebsd_reaper, "descendants", return_value=1),
            patch("os.waitpid", side_effect=[(1234, 0), (0, 0)]) as wait,
            patch.object(group, "probe", return_value=False) as probe,
        ):
            group._wait_gone()
            self.assertEqual(wait.call_count, 2)
            wait.assert_called_with(-4321, os.WNOHANG)
            probe.assert_called_once_with(pinned=False)
        with (
            patch("sys.platform", "freebsd15"),
            patch.object(freebsd_reaper, "_owner", 0),
            patch("os.waitpid") as wait,
            patch.object(group, "probe", return_value=True),
            patch("time.monotonic", side_effect=[0, 1]),
            self.assertRaises(process_group.GroupUnverified),
        ):
            group._wait_gone()
        wait.assert_not_called()

    def test_missing_waitid_refused_before_procctl(self) -> None:
        with (
            patch.object(freebsd_reaper, "supported_platform", return_value=True),
            patch.object(freebsd_reaper, "_owner", 0),
            patch.object(os, "waitid", None, create=True),
            patch.object(freebsd_reaper, "_control") as control,
            self.assertRaisesRegex(NotImplementedError, "waitid"),
        ):
            freebsd_reaper.acquire()
        control.assert_not_called()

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
