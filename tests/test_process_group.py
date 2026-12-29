# SPDX-License-Identifier: BSD-3-Clause
"""Process group controls use only temporary files and real child processes."""

import os
from pathlib import Path
import signal
import sys
from host_lease.platforms import supported
import tempfile
import time
import unittest

from process import process_group
from process import python_process as process


@unittest.skipUnless(supported(sys.platform), "POSIX group required")
class ProcessGroupTests(unittest.TestCase):
    def test_exited_leader_is_waitable_twice_before_reap(self) -> None:
        self.assertTrue(hasattr(os, "waitid") and hasattr(os, "WNOWAIT"))
        import subprocess

        with subprocess.Popen(
            process.python_argv("source", "-c", "raise SystemExit(7)"),
            start_new_session=True,
        ) as child:
            for _ in range(2):
                info = process_group.wait_status(child.pid, os.WEXITED | os.WNOWAIT)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual((info.si_pid, info.si_status), (child.pid, 7))
            self.assertEqual(child.wait(), 7)

    def test_direct_exit_code_and_input_validation(self) -> None:
        self.assertEqual(
            process_group.run_group(
                [sys.executable, "-B", "-c", "raise SystemExit(3)"]
            ),
            3,
        )
        with self.assertRaises(ValueError):
            process_group.run_group([])

    def test_closed_descriptor_descendant_is_retired_in_all_exit_modes(self) -> None:
        grandchild = "\n".join(
            (
                "from pathlib import Path",
                "import os,signal,sys,time",
                "assert os.getpgrp() == os.getppid()",
                "def stop(*_):",
                " Path(sys.argv[2]).touch()",
                " time.sleep(.25)",
                " Path(sys.argv[3]).touch()",
                " raise SystemExit(0)",
                "signal.signal(signal.SIGTERM,stop)",
                "signal.signal(signal.SIGINT,stop)",
                "Path(sys.argv[1]).touch()",
                "while True: time.sleep(.02)",
            )
        )
        leader = "\n".join(
            (
                "from pathlib import Path",
                "import signal,subprocess,sys,time",
                "signal.signal(signal.SIGINT,lambda *_: sys.exit(130))",
                "subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],*sys.argv[2:5]],close_fds=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)",
                "while not Path(sys.argv[2]).exists(): time.sleep(.01)",
                "if sys.argv[-1]=='normal': raise SystemExit(7)",
                "while True: time.sleep(.02)",
            )
        )
        worker = "\n".join(
            (
                "from pathlib import Path",
                "import sys; from process import process_group as g",
                "try:",
                " result=g.run_group([sys.executable,'-B','-c',sys.argv[1],*sys.argv[2:]],timeout=1 if sys.argv[-1]=='timeout' else 5,cleanup_seconds=2)",
                " Path(sys.argv[-2]).write_text(str(result))",
                "except g.GroupInterrupted as e: Path(sys.argv[-2]).write_text('signal:'+str(e.signum))",
                "except TimeoutError: Path(sys.argv[-2]).write_text('timeout')",
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for mode in ("normal", "timeout", "signal", "signal_int"):
                with self.subTest(mode=mode):
                    ready, received, finished, result = (
                        root / f"{mode}-{name}"
                        for name in ("ready", "received", "finished", "result")
                    )
                    child = process.Popen(
                        process.python_argv(
                            "source",
                            "-c",
                            worker,
                            leader,
                            grandchild,
                            str(ready),
                            str(received),
                            str(finished),
                            str(result),
                            mode,
                        ),
                        text=True,
                        encoding="utf-8",
                    )
                    try:
                        deadline = time.monotonic() + 5
                        while not ready.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(ready.exists())
                        if mode in ("signal", "signal_int"):
                            os.kill(
                                child.pid,
                                signal.SIGTERM if mode == "signal" else signal.SIGINT,
                            )
                        self.assertEqual(child.wait(timeout=6), 0)
                        self.assertTrue(received.exists())
                        self.assertTrue(finished.exists())
                        expected = {
                            "normal": "7",
                            "timeout": "timeout",
                            "signal": f"signal:{signal.SIGTERM}",
                            "signal_int": f"signal:{signal.SIGINT}",
                        }[mode]
                        self.assertEqual(result.read_text(), expected)
                    finally:
                        if child.poll() is None:
                            child.terminate()
                            child.wait(timeout=5)
