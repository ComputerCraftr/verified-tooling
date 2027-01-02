# SPDX-License-Identifier: BSD-3-Clause
"""Inert FreeBSD account database and command recorder."""

from contextlib import ExitStack
import stat
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from process.role_accounts import GuestRole, create_guest


class GuestAccounts(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.execute = Mock()
        self.user = SimpleNamespace(
            pw_uid=1002,
            pw_gid=1002,
            pw_name="pkthere-ci",
            pw_shell="/bin/sh",
            pw_dir="/home/pkthere-ci",
        )
        self.group = SimpleNamespace(gr_name="pkthere-ci", gr_gid=1002, gr_mem=[])
        self.db = Mock()
        self.db.getgrall.return_value = []
        self.db.getpwall.return_value = [self.user]
        self.db.getpwnam.side_effect = [KeyError, self.user, self.user]
        self.db.getgrnam.side_effect = [KeyError, self.group]
        self.db.getpwuid.return_value = self.user
        self.db.getgrgid.return_value = self.group
        stack.enter_context(patch.dict("sys.modules", {"pwd": self.db, "grp": self.db}))
        stack.enter_context(patch("sys.platform", "freebsd14"))
        self.uid = stack.enter_context(patch("os.geteuid", return_value=0, create=True))
        stack.enter_context(patch("os.getgrouplist", return_value=[1002], create=True))
        self.exists = stack.enter_context(patch("os.path.lexists", return_value=False))
        self.info = SimpleNamespace(
            st_uid=1002, st_gid=1002, st_mode=stat.S_IFDIR | 0o700
        )
        self.lstat = stack.enter_context(
            patch("pathlib.Path.lstat", return_value=self.info)
        )

    def test_fixed_disabled_login(self) -> None:
        self.assertEqual(create_guest(GuestRole.PKTHERE_CI, self.execute), 1002)
        self.execute.assert_called_once_with(
            (
                "/usr/sbin/pw",
                "useradd",
                "pkthere-ci",
                "-d",
                "/home/pkthere-ci",
                "-m",
                "-M",
                "0700",
                "-s",
                "/bin/sh",
                "-w",
                "no",
            )
        )

    def test_application_role_requires_empty_fixed_skeleton(self) -> None:
        self.user.pw_name = "simpletickets-ci"
        self.user.pw_dir = "/home/simpletickets-ci"
        self.group.gr_name = "simpletickets-ci"
        skeleton = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o555)

        self.lstat.side_effect = [skeleton, self.info]
        with (
            patch("pathlib.Path.resolve", return_value=Path("/var/empty")),
            patch("pathlib.Path.iterdir", return_value=iter(())),
        ):
            self.assertEqual(
                create_guest(GuestRole.SIMPLETICKETS_CI, self.execute), 1002
            )
        self.assertEqual(self.execute.call_args.args[0][-2:], ("-k", "/var/empty"))

    def test_host_and_nonroot_denied(self) -> None:
        with patch("sys.platform", "linux"), self.assertRaises(PermissionError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)
        self.uid.return_value = 1000
        with self.assertRaises(PermissionError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)
        self.execute.assert_not_called()

    def test_no_adoption(self) -> None:
        self.exists.return_value = True
        with self.assertRaises(ValueError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)
        self.exists.return_value = False
        self.db.getpwnam.side_effect = [self.user]
        with self.assertRaises(ValueError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)
        self.execute.assert_not_called()

    def test_refuse_root_result(self) -> None:
        self.user.pw_uid = 0
        with self.assertRaises(ValueError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)

    def test_refuse_extra_members(self) -> None:
        self.group.gr_mem = ["other"]
        with self.assertRaises(ValueError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)

    def test_refuse_public_home(self) -> None:
        self.info.st_mode = stat.S_IFDIR | 0o755
        with self.assertRaises(ValueError):
            create_guest(GuestRole.PKTHERE_CI, self.execute)
