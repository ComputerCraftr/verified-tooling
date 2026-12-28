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


@unittest.skipUnless(
    os.name == "posix" and os.uname().sysname == "Linux", "Linux subreaping"
)
class AdoptionTests(unittest.TestCase):
    def test_lone_supervisor_reaps_before_returning(self) -> None:
        from process import linux_reaper

        before = linux_reaper.active()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            peer = """import os,signal,sys,time
from pathlib import Path
def record(sig,frame):
    Path('adopted').write_text(str(os.getppid()))
signal.signal(signal.SIGTERM,record)
Path('ready').write_text(str(os.getpid()))
while True: time.sleep(.02)
"""
            owner = """import subprocess,sys,time
from pathlib import Path
subprocess.Popen([sys.executable,'-B','-c',sys.argv[1]],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
while not Path('ready').exists(): time.sleep(.01)
"""
            self.assertEqual(
                process_group.run_group(
                    process.python_argv("source", "-c", owner, peer),
                    cwd=root,
                    timeout=5,
                    cleanup_seconds=0.5,
                ),
                0,
            )
            self.assertEqual(int((root / "adopted").read_text()), os.getpid())
            with self.assertRaises(ChildProcessError):
                os.waitpid(int((root / "ready").read_text()), os.WNOHANG)
            self.assertEqual(linux_reaper.active(), before)

    def test_detached_adoptee_blocks_cleanup_without_signalling_it(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            leader = """import subprocess,sys
from pathlib import Path
peer=subprocess.Popen([sys.executable,'-B','-c',sys.argv[1]],start_new_session=True)
Path("child").write_text(str(peer.pid))
"""
            peer = """from pathlib import Path
import time
for _ in range(150):
    if Path("release").exists(): break
    time.sleep(.02)
"""
            try:
                with self.assertRaisesRegex(process_group.GroupUnverified, "outside"):
                    process_group.run_group(
                        process.python_argv("source", "-c", leader, peer),
                        cwd=root,
                        timeout=5,
                    )
            finally:
                (root / "release").touch()
                pid = int((root / "child").read_text())
                self.assertEqual(os.waitpid(pid, 0), (pid, 0))

    def test_exited_new_session_child_is_reaped_before_next_group(self) -> None:
        from process import linux_reaper

        # Leave a confirmed zombie for the outer owner, independent of timing.
        leader = """import os
from pathlib import Path
pid=os.fork()
if pid==0:
    os.setsid()
    os._exit(0)
os.waitid(os.P_PID,pid,os.WEXITED|os.WNOWAIT)
Path('child').write_text(str(pid))
"""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for code in (0, 7):
                self.assertEqual(
                    process_group.run_group(
                        process.python_argv(
                            "source", "-c", leader + f"raise SystemExit({code})"
                        ),
                        cwd=root,
                        timeout=5,
                    ),
                    code,
                )
                with self.assertRaises(ChildProcessError):
                    os.waitpid(int((root / "child").read_text()), os.WNOHANG)
                self.assertFalse(linux_reaper.has_children())
