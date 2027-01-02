# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic identities and inert programs only."""

from contextlib import ExitStack
import json
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from process import guardian_service, python_process, void_accounts as operator
from process.role_accounts import Account, Role, SHELL, parse

DATA = b'{"controller":1000,"agy-receipt":771,"nc-proof":772,"nc-verifier":773}'


class AccountTests(unittest.TestCase):
    def test_local_guardian_policy(self) -> None:
        with (
            patch("sys.platform", "linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("os.getresuid", return_value=(0, 0, 0), create=True) as ids,
            patch.object(guardian_service, "trusted"),
            patch.object(guardian_service, "Path") as path,
            patch.object(Account, "verify", autospec=True) as verify,
        ):
            record = path.return_value
            info = SimpleNamespace(st_nlink=1, st_mode=0o600, st_size=17)
            record.stat.return_value = info
            record.read_text.return_value = "1000 772 772 64"
            self.assertEqual(guardian_service.host_policy(), (1000, 772, 772, 64))
            verify.assert_called_once_with(Account(Role.PROOF, 772, 772))
            for bad in (
                "1000 772 774 64",
                "772 772 772 64",
                "1000 0 772 64",
                "1000 772 772 65536",
            ):
                record.read_text.return_value = bad
                with self.assertRaises(ValueError):
                    guardian_service.host_policy()
            info.st_nlink = 2
            with self.assertRaises(PermissionError):
                guardian_service.host_policy()
            ids.return_value = (1, 1, 1)
            with self.assertRaises(PermissionError):
                guardian_service.host_policy()

    def test_persistent_group_must_match_even_before_lookup(self) -> None:
        for role in Role:
            with self.assertRaisesRegex(ValueError, "matching UID and GID"):
                Account(role, 772, 774)

    def test_closed_policy(self) -> None:
        self.assertEqual([a.role for a in parse(DATA)], list(Role))
        for invalid in (True, 0, 99, 1000, 771, 772, 773.0, "773", None):
            with self.assertRaises(ValueError):
                parse(DATA.replace(b"773", json.dumps(invalid).encode()))
        for extra in (
            b'"uid":771',
            b'"controller":1000',
            b'"pkthere":774',
            b'"argv":[]',
        ):
            with self.assertRaises(ValueError):
                parse(DATA[:-1] + b"," + extra + b"}")

    def test_lookup_collisions(self) -> None:
        proof = parse(DATA)[1]
        for existing in (
            "getpwnam",
            "getpwuid",
            "getgrnam",
            "getgrgid",
            "getpwall",
            "getgrall",
        ):
            db = Mock()
            for lookup in ("getpwnam", "getpwuid", "getgrnam", "getgrgid"):
                getattr(db, lookup).side_effect = KeyError
            db.getpwall.return_value = []
            db.getgrall.return_value = []
            hit = getattr(db, existing)
            hit.side_effect = None
            hit.return_value = [SimpleNamespace(pw_gid=772, gr_mem=["nc-proof"])]
            with (
                patch.dict("sys.modules", {"pwd": db, "grp": db}),
                self.assertRaises(ValueError),
            ):
                operator.require_unused(proof)

    def test_guardian_checks_private_group_and_login(self) -> None:
        proof = parse(DATA)[1]
        user = SimpleNamespace(
            pw_name="nc-proof",
            pw_dir="/nonexistent",
            pw_shell=SHELL,
            pw_gid=772,
            pw_uid=772,
        )
        group = SimpleNamespace(gr_name="nc-proof", gr_gid=772, gr_mem=[])
        db = Mock()
        db.getpwuid.return_value = db.getpwnam.return_value = user
        db.getgrgid.return_value = db.getgrnam.return_value = group
        db.getpwall.return_value = [user]
        with (
            patch.dict("sys.modules", {"pwd": db, "grp": db}),
            patch("os.getgrouplist", return_value=[772], create=True) as groups,
        ):
            proof.verify()
            for target, key, changed in (
                (user, "pw_shell", "/bin/sh"),
                (user, "pw_dir", "/"),
                (group, "gr_mem", ["other"]),
                (user, "pw_gid", 0),
            ):
                with patch.object(target, key, changed), self.assertRaises(ValueError):
                    proof.verify()
            groups.return_value = [772, 773]
            with self.assertRaises(ValueError):
                proof.verify()

    def test_fixed_creation_and_status(self) -> None:
        proof = parse(DATA)[1]
        with (
            patch.object(operator, "require_unused"),
            patch.object(python_process, "run") as run,
            patch.object(Account, "verify"),
        ):
            operator.create(proof)
            self.assertEqual(
                run.call_args_list[0].args[0],
                ["/usr/bin/groupadd", "-r", "-g", "772", "nc-proof"],
            )
            self.assertEqual(
                run.call_args.args[0],
                [
                    "/usr/bin/useradd",
                    "-r",
                    "-M",
                    "-N",
                    "-u",
                    "772",
                    "-g",
                    "772",
                    "-d",
                    "/nonexistent",
                    "-s",
                    SHELL,
                    "nc-proof",
                ],
            )
            for status in (b"", b"nc-proof P", b"other L", b"nc-proof NP"):
                run.return_value.stdout = status
                with self.assertRaises(ValueError):
                    operator.verify(proof)
            run.return_value.stdout = b"nc-proof L"
            operator.verify(proof)
            self.assertEqual(
                run.call_args.args[0], ["/usr/bin/passwd", "-S", "nc-proof"]
            )

    def test_private_state_rejects_alias_or_excess_mode(self) -> None:
        path = Mock()
        with patch.object(operator, "trusted"):
            for links, mode in ((2, 0o600), (1, 0o640)):
                path.stat.return_value = SimpleNamespace(
                    st_nlink=links, st_mode=mode, st_size=30
                )
                with self.assertRaises(ValueError):
                    operator.read_private(path)
        path.read_bytes.assert_not_called()

    def test_unsafe_home_refused(self) -> None:
        with (
            patch.object(operator, "HOME") as home,
            patch.object(Account, "verify"),
            patch.object(python_process, "run") as run,
        ):
            run.return_value.stdout = b"agy-receipt L"
            for mode in (stat.S_IFDIR | 0o750, stat.S_IFLNK | 0o700):
                home.lstat.return_value = SimpleNamespace(
                    st_uid=771, st_gid=771, st_mode=mode
                )
                with self.assertRaises(ValueError):
                    operator.verify(parse(DATA)[0])


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory()))
        self.marker = root / "installed"
        self.policy = root / "policy"
        self.policy.write_bytes(DATA)
        stack.enter_context(
            patch.multiple(
                operator, POLICY=self.policy, RECEIPT=self.marker, HOME=root / "home"
            )
        )
        stack.enter_context(patch.object(operator, "trusted"))
        stack.enter_context(
            patch.object(operator, "read_private", side_effect=Path.read_bytes)
        )
        stack.enter_context(patch("os.access", return_value=True))

        def exists(p: object) -> bool:
            return p == self.marker and self.marker.exists()

        stack.enter_context(
            patch(
                "os.path.lexists",
                side_effect=exists,
            )
        )
        self.create = stack.enter_context(patch.object(operator, "create"))
        self.verify = stack.enter_context(patch.object(operator, "verify"))
        self.unused = stack.enter_context(patch.object(operator, "require_unused"))

    def test_plan_apply_and_verify_only_replay(self) -> None:
        operator.provision("plan")
        self.create.assert_not_called()
        self.assertFalse(self.marker.exists())
        operator.provision("apply")
        operator.provision("apply")
        operator.provision("check")
        self.assertEqual(self.create.call_count, 3)
        self.assertEqual(self.verify.call_count, 9)
        self.assertEqual(self.marker.read_bytes(), DATA)
        self.policy.write_bytes(DATA.replace(b"771", b"774"))
        with self.assertRaises(ValueError):
            operator.provision("apply")

    def test_all_roles_checked_before_mutation(self) -> None:
        self.unused.side_effect = [None, None, ValueError]
        with self.assertRaises(ValueError):
            operator.provision("apply")
        self.create.assert_not_called()

    def test_no_receipt_on_failed_postcondition(self) -> None:
        self.verify.side_effect = ValueError
        with self.assertRaises(ValueError):
            operator.provision("apply")
        self.assertFalse(self.marker.exists())
        with self.assertRaises(ValueError):
            operator.provision("check")
