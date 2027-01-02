# SPDX-License-Identifier: BSD-3-Clause
"""Inert jail lifecycle controls; never invoke mount or jail on this host."""

from pathlib import Path
from contextlib import ExitStack
import os
import platform
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from process import capture, freebsd_jail, freebsd_reaper, process_group


class JailTests(unittest.TestCase):
    def test_fixed_control_preserves_execution_deadline_and_group_failure(self) -> None:
        with patch.object(
            capture, "run_text", return_value=capture.TextResult(0, "", "", 0)
        ) as run:
            getattr(freebsd_jail, "_run")(("/usr/bin/true",))
            self.assertEqual(run.call_args.kwargs["timeout"], 10)
            self.assertEqual(run.call_args.kwargs["cleanup_seconds"], 0.5)
        with patch.object(
            capture, "run_text", side_effect=process_group.GroupUnverified("fixture")
        ):
            with self.assertRaises(process_group.GroupUnverified):
                getattr(freebsd_jail, "_run")(("/usr/bin/true",))

    def test_mount_checks_reuse_each_fresh_inventory(self) -> None:
        root = Path("/var/run/vt-jail-fixture")
        sources = getattr(freebsd_jail, "_SYSTEM")
        entries: dict[str, tuple[str, str, frozenset[str]]] = {}
        attempted: set[str] = set()

        def run(argv: tuple[str, ...]) -> capture.TextResult:
            entries[argv[-1]] = (argv[-2], "nullfs", frozenset({"ro"}))
            return capture.TextResult(0, "", "", 0)

        with (
            patch.object(freebsd_jail, "_run", side_effect=run),
            patch.object(
                freebsd_jail, "_mounts", side_effect=lambda: dict(entries)
            ) as snapshot,
        ):
            getattr(freebsd_jail, "_mount_system")(root, attempted)
            self.assertEqual(snapshot.call_count, len(sources) + 1)
            self.assertEqual(attempted, set(sources))

    def test_unsupported_host_refuses_before_side_effects(self) -> None:
        with (
            patch.object(freebsd_reaper, "supported_platform", return_value=False),
            patch.object(freebsd_reaper, "acquire") as acquire,
        ):
            with self.assertRaises(PermissionError):
                freebsd_jail.canary()
            acquire.assert_not_called()

    @unittest.skipUnless(hasattr(os, "getgrouplist"), "POSIX account fixtures")
    def test_lifecycle_and_failure_remove_only_owned_resources(self) -> None:
        for case in ("success", "unexpected", "deliberate"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "vt-jail-fixture"
                root.mkdir()
                mounts: dict[str, tuple[str, str, frozenset[str]]] = {}
                jails: dict[str, str] = {}
                calls: list[tuple[str, ...]] = []

                def run(
                    argv: tuple[str, ...], *, check: bool = True
                ) -> capture.TextResult:
                    calls.append(argv)
                    if argv[0] == "/sbin/mount_nullfs":
                        mounts[argv[-1]] = (argv[-2], "nullfs", frozenset({"ro"}))
                    elif argv[0] == "/sbin/umount":
                        del mounts[argv[-1]]
                    elif argv[0] == "/usr/sbin/jail" and argv[1] == "-c":
                        for folder in ("usr", "var", "var/db", "home"):
                            self.assertEqual(
                                stat.S_IMODE((root / folder).stat().st_mode), 0o711
                            )
                        for folder in ("tmp", "home/nobody"):
                            self.assertEqual(
                                stat.S_IMODE((root / folder).stat().st_mode), 0o700
                            )
                        jails[argv[2][5:]] = argv[3][5:]
                    elif argv[0] == "/usr/sbin/jail" and argv[1] == "-r":
                        del jails[argv[-1]]
                    elif argv[0] == "/usr/sbin/jexec":
                        if case == "unexpected":
                            raise RuntimeError("fixture failure")
                        if argv[-1] == "/usr/bin/false":
                            return capture.TextResult(1, "", "", 0.0)
                        return capture.TextResult(0, "65534\n", "", 0.0)
                    return capture.TextResult(0, "", "", 0.0)

                parent = SimpleNamespace(st_uid=0, st_mode=0o40755)
                managers = (
                    patch.object(
                        freebsd_reaper,
                        "supported_platform",
                        return_value=True,
                    ),
                    patch.object(platform, "release", return_value="15.1-RELEASE-p1"),
                    patch.object(os, "geteuid", return_value=0),
                    patch(
                        "pwd.getpwnam",
                        return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534),
                    ),
                    patch.object(os, "getgrouplist", return_value=[65534]),
                    patch.object(freebsd_jail, "_check_system"),
                    patch.object(Path, "lstat", return_value=parent),
                    patch.object(Path, "resolve", return_value=Path("/var/run")),
                    patch.object(tempfile, "mkdtemp", return_value=str(root)),
                    patch.object(os, "chown"),
                    patch.object(freebsd_jail, "_run", side_effect=run),
                    patch.object(
                        freebsd_jail, "_mounts", side_effect=lambda: dict(mounts)
                    ),
                    patch.object(
                        freebsd_jail, "_jails", side_effect=lambda: dict(jails)
                    ),
                    patch.object(freebsd_reaper, "acquire"),
                    patch.object(freebsd_reaper, "kill"),
                    patch.object(freebsd_reaper, "reap"),
                    patch.object(freebsd_reaper, "descendants", return_value=0),
                    patch.object(freebsd_reaper, "release"),
                )
                with ExitStack() as stack:
                    entered = [stack.enter_context(manager) for manager in managers]
                    release = entered[-1]
                    if case == "unexpected":
                        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                            freebsd_jail.run_case(expected_failure=False)
                    else:
                        freebsd_jail.run_case(expected_failure=case == "deliberate")
                    release.assert_called_once()
                self.assertFalse(root.exists())
                self.assertFalse(mounts)
                self.assertFalse(jails)
                self.assertIn(("/usr/sbin/jail", "-r", "vt_jail_fixture"), calls)
                create = next(
                    call for call in calls if call[:2] == ("/usr/sbin/jail", "-c")
                )
                self.assertIn("ip4=disable", create)
                self.assertIn("ip6=disable", create)

    def test_entrypoint_runs_both_cases(self) -> None:
        with (
            patch("sys.argv", ["freebsd_jail", "canary"]),
            patch.object(freebsd_jail, "run_case") as once,
        ):
            freebsd_jail.main()
            self.assertEqual(
                [call.kwargs for call in once.call_args_list],
                [{"expected_failure": False}, {"expected_failure": True}],
            )

    def test_cleanup_refuses_foreign_jail_or_mount(self) -> None:
        root = Path("/var/run/vt-jail-fixture")
        with (
            patch.object(
                freebsd_jail, "_jails", return_value={"vt_jail_fixture": "/other"}
            ),
            patch.object(freebsd_jail, "_run") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                getattr(freebsd_jail, "_cleanup")(root, "vt_jail_fixture", set(), False)
            run.assert_not_called()
        target = str(root / "var/db/pkg")
        with (
            patch.object(freebsd_jail, "_jails", return_value={}),
            patch.object(
                freebsd_jail,
                "_mounts",
                return_value={target: ("/foreign", "nullfs", frozenset({"ro"}))},
            ),
            patch.object(freebsd_jail, "_run") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "mount identity changed"):
                getattr(freebsd_jail, "_cleanup")(
                    root, "vt_jail_fixture", {"/var/db/pkg"}, True
                )
            run.assert_not_called()
