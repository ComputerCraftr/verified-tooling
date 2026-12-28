# SPDX-License-Identifier: BSD-3-Clause
"""Exercise failed starts and aborted publication through the supervisor."""

import os
from pathlib import Path
import signal
import tempfile
import unittest

from process import process_group
from process import python_process as process


@unittest.skipUnless(os.name == "posix", "POSIX group semantics")
class GroupLifetimeTests(unittest.TestCase):
    def test_failed_exec_restores_handlers(self) -> None:
        signals = (signal.SIGINT, signal.SIGTERM)
        handlers = [signal.getsignal(s) for s in signals]
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaises(FileNotFoundError):
                process_group.run_group([str(Path(work) / "missing")], cwd=Path(work))
        self.assertEqual([signal.getsignal(s) for s in signals], handlers)

    def test_failed_registration_and_cancellation_reap_before_return(self) -> None:
        class Stop(Exception):
            pass

        for phase in ("register", "check", "success"):
            pids: list[int] = []

            def register(pid: int) -> None:
                pids.append(pid)
                if phase == "register":
                    raise Stop()

            def check() -> None:
                if pids and phase == "check":
                    raise Stop()

            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as work:
                argv = process.python_argv(
                    "source",
                    "-c",
                    "pass" if phase == "success" else "import time;time.sleep(15)",
                )

                def exercise() -> int:
                    return process_group.run_group(
                        argv,
                        cwd=Path(work),
                        timeout=3,
                        cleanup_seconds=0.5,
                        on_spawn=register,
                        check=check,
                    )

                if phase == "success":
                    self.assertEqual(exercise(), 0)
                else:
                    with self.assertRaises(Stop):
                        exercise()
                self.assertEqual(len(pids), 1)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pids[0], os.WNOHANG)
                with self.assertRaises(ProcessLookupError):
                    os.killpg(pids[0], 0)
                self.assertTrue(Path(work).is_dir())
            self.assertFalse(Path(work).exists())

    def test_capture_is_complete_before_scratch_removal(self) -> None:
        for code in (0, 7):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                with (
                    (root / "stdout").open("xb") as out,
                    (root / "stderr").open("xb") as err,
                ):
                    status = process_group.run_group(
                        process.python_argv(
                            "source",
                            "-c",
                            f"import sys;sys.stdout.write('x'*262144);sys.exit({code})",
                        ),
                        cwd=root,
                        stdout=out.fileno(),
                        stderr=err.fileno(),
                        timeout=5,
                        cleanup_seconds=0.5,
                    )
                self.assertEqual(status, code)
                self.assertEqual((root / "stdout").read_bytes(), b"x" * 262144)
                self.assertEqual((root / "stderr").read_bytes(), b"")
            self.assertFalse(root.exists())
        with self.assertRaises(ValueError):
            process_group.run_group(["missing"], stdout=process.PIPE)
