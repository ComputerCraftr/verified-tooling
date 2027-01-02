# SPDX-License-Identifier: BSD-3-Clause
"""Inert controls for the disposable application jail."""

from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from process import (
    freebsd_application as application,
    freebsd_jail,
    freebsd_reaper,
    process_group,
    role_accounts,
)


class ApplicationTests(unittest.TestCase):
    def test_non_freebsd_refuses_before_account_creation(self) -> None:
        with (
            patch.object(freebsd_reaper, "supported_platform", return_value=False),
            patch.object(role_accounts, "create_guest") as create,
        ):
            with self.assertRaises(PermissionError):
                application.run_application(lambda uid, gid: None, timeout=9000)
            create.assert_not_called()

    def test_occupied_mount_is_never_recorded_or_changed(self) -> None:
        target = Path("/var/run/fixture/work")
        attempted: list[tuple[str, Path, str]] = []
        with (
            patch.object(
                freebsd_jail,
                "mount_inventory",
                return_value={str(target): ("/other", "nullfs", frozenset())},
            ),
            patch.object(application, "_control") as control,
        ):
            with self.assertRaises(ValueError):
                getattr(application, "_mount")(
                    "/work", target, attempted, readonly=False
                )
        self.assertEqual(attempted, [])
        control.assert_not_called()

    def test_ruleset_selection_rejects_malformed_inventory(self) -> None:
        with patch.object(
            application, "_control", return_value=Mock(stdout="4\n20000\n")
        ):
            self.assertIn(getattr(application, "_ruleset")(), range(20001, 20100))
        with patch.object(
            application, "_control", return_value=Mock(stdout="4\nunknown\n")
        ):
            with self.assertRaises(ValueError):
                getattr(application, "_ruleset")()

    def test_foreign_jail_is_never_removed(self) -> None:
        with (
            patch.object(
                freebsd_jail, "jail_inventory", return_value={"fixture": "/other"}
            ),
            patch.object(application, "_control") as control,
        ):
            with self.assertRaises(ValueError):
                getattr(application, "_retire")(
                    Path("/fixture"), "fixture", [], False, None, False
                )
        control.assert_not_called()

    @unittest.skipUnless(
        hasattr(os, "mkfifo") and hasattr(os, "O_NOFOLLOW"), "POSIX fixture"
    )
    def test_result_requires_private_regular_owned_file(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(application, "_WORK", Path(tmp)),
        ):
            path = Path(tmp) / "ci-result.json"
            getattr(application, "_absent_result")()
            path.write_bytes(b"fixture\n")
            with self.assertRaises(ValueError):
                getattr(application, "_absent_result")()
            path.chmod(0o600)
            self.assertEqual(
                getattr(application, "_receipt")(os.getuid()), b"fixture\n"
            )
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                getattr(application, "_receipt")(os.getuid())
            path.unlink()
            path.symlink_to("/dev/null")
            with self.assertRaises(OSError):
                getattr(application, "_receipt")(os.getuid())
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                getattr(application, "_receipt")(os.getuid())

    @unittest.skipUnless(os.name == "posix", "POSIX fixture")
    def test_tree_cleanup_never_follows_a_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            work = base / "work"
            work.mkdir()
            other = base / "outside"
            other.write_text("preserve")
            (work / "link").symlink_to(other)
            info = work.lstat()
            with patch.object(freebsd_jail, "mount_inventory", return_value={}):
                getattr(application, "_delete_tree")(
                    work, (info.st_dev, info.st_ino), time.monotonic() + 5
                )
            self.assertFalse(work.exists())
            self.assertEqual(other.read_text(), "preserve")

    def test_residual_preparation_descendants_block_app(self) -> None:
        with (
            patch.object(freebsd_reaper, "reap"),
            patch.object(freebsd_reaper, "descendants", side_effect=[1, 0]),
            patch.object(freebsd_reaper, "kill") as kill,
        ):
            with self.assertRaisesRegex(RuntimeError, "unexpected descendants"):
                getattr(application, "_children_empty")()
            kill.assert_called_once()

    @unittest.skipUnless(hasattr(os, "getuid"), "POSIX fixtures")
    def test_entrypoint_orders_prepare_jail_and_retirement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            home = root / "home"
            home.mkdir(mode=0o700)
            events: list[str] = []
            account = Mock(uid=1234, gid=1235)
            live: dict[str, str] = {}

            def control(argv: tuple[str, ...], *, check: bool = True) -> object:
                if argv[:2] == ("/usr/sbin/jail", "-c"):
                    live[argv[2][5:]] = argv[3][5:]
                return Mock(stdout="", stderr="", returncode=0)

            def parents(jail: Path, relative: str) -> Path:
                path = jail / relative
                path.mkdir(parents=True, exist_ok=True)
                return path

            def prepare(uid: int, gid: int) -> None:
                self.assertEqual((uid, gid), (1234, 1235))
                self.assertEqual(work.stat().st_mode & 0o777, 0o700)
                self.assertFalse(any(work.iterdir()))
                self.assertEqual(events, ["acquire"])
                events.append("prepare")

            def launch(argv: tuple[str, ...], **kwargs: object) -> int:
                self.assertIn("LC_ALL=en_US.UTF-8", argv)
                self.assertIn("LANG=en_US.UTF-8", argv)
                self.assertIn("/usr/share", getattr(application, "_SYSTEM"))
                self.assertEqual(
                    argv[-1],
                    "cd /work && exec /usr/local/bin/python3.12 -B -m ci_freebsd",
                )
                self.assertEqual(kwargs["timeout"], 9000)
                events.append("app")
                return 0

            def retired(*args: object) -> None:
                events.append("retire")

            def disposed(*args: object) -> None:
                events.append("dispose")

            managers = (
                patch.object(application, "_preflight"),
                patch.object(application, "_WORK", work),
                patch.object(application, "host_home", return_value=home),
                patch.object(application, "_parent", return_value=root),
                patch.object(application, "_dir", return_value=(1, 2)),
                patch.object(application, "_no_user_processes"),
                patch.object(application, "_etc"),
                patch.object(application, "_parents", side_effect=parents),
                patch.object(application, "_mount"),
                patch.object(application, "_ruleset", return_value=20000),
                patch.object(application, "_rules"),
                patch.object(application, "_control", side_effect=control),
                patch.object(application, "_receipt", return_value=b"result"),
                patch.object(application, "_retire", side_effect=retired),
                patch.object(application, "_lock_root"),
                patch.object(application, "_delete_tree"),
                patch.object(application, "_dispose_account", side_effect=disposed),
                patch.object(role_accounts, "create_guest", return_value=1234),
                patch.object(role_accounts, "Account", return_value=account),
                patch("pwd.getpwnam", return_value=Mock(pw_gid=1235)),
                patch.object(os, "chown"),
                patch.object(
                    freebsd_jail, "jail_inventory", side_effect=lambda: dict(live)
                ),
                patch.object(
                    freebsd_reaper,
                    "acquire",
                    side_effect=lambda: events.append("acquire"),
                ),
                patch.object(freebsd_reaper, "kill"),
                patch.object(freebsd_reaper, "reap"),
                patch.object(freebsd_reaper, "descendants", return_value=0),
                patch.object(
                    freebsd_reaper,
                    "release",
                    side_effect=lambda: events.append("release"),
                ),
                patch.object(process_group, "run_group", side_effect=launch),
            )
            with ExitStack() as stack:
                for manager in managers:
                    stack.enter_context(manager)
                self.assertEqual(
                    application.run_application(prepare, timeout=9000), b"result"
                )
            self.assertEqual(
                events, ["acquire", "prepare", "app", "retire", "dispose", "release"]
            )
