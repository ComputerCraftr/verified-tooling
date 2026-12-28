# SPDX-License-Identifier: BSD-3-Clause
"""Native controls for the Windows Job Object supervisor."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Protocol, cast

import process_group as supervisor


class _RunGroup(Protocol):
    def __call__(
        self,
        command: Sequence[str],
        *,
        timeout: float | None = None,
        check: Callable[[], None] | None = None,
        on_spawn: Callable[[int], None] | None = None,
        stdout: int | None = None,
    ) -> int: ...


run_group = cast(_RunGroup, supervisor.run_group)


class _TestFunction(Protocol):
    argtypes: list[object]
    restype: object

    def __call__(self, *args: object) -> int | None: ...


class _TestKernel(Protocol):
    OpenProcess: _TestFunction
    WaitForSingleObject: _TestFunction
    CloseHandle: _TestFunction


@unittest.skipUnless(sys.platform == "win32", "requires native Windows")
class WindowsJobTests(unittest.TestCase):
    def wait_for(self, path: Path, timeout: float = 10) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(path.is_file(), f"timed out waiting for {path.name}")

    def assert_exited(self, pid: int) -> None:
        # A synchronization-only handle is sufficient; do not terminate by PID.
        load = cast(Callable[..., _TestKernel], getattr(ctypes, "WinDLL"))
        kernel = load("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x00100000, False, pid)
        if handle:
            try:
                self.assertEqual(kernel.WaitForSingleObject(handle, 5000), 0)
            finally:
                kernel.CloseHandle(handle)
        else:
            get_last_error = cast(Callable[[], int], getattr(ctypes, "get_last_error"))
            self.assertEqual(
                get_last_error(),
                87,
                "OpenProcess failed for a reason other than an absent PID",
            )

    def test_exit_status_and_validation(self) -> None:
        self.assertEqual(run_group([sys.executable, "-c", "raise SystemExit(3)"]), 3)
        with self.assertRaises(ValueError):
            run_group([])
        with self.assertRaises(ValueError):
            run_group([sys.executable], timeout=0)
        with self.assertRaises(ValueError):
            run_group([sys.executable], stdout=-1)

    def test_file_descriptor_redirection(self) -> None:
        with tempfile.TemporaryFile(mode="w+b") as output:
            self.assertEqual(
                run_group(
                    [sys.executable, "-c", "print('child output')"],
                    stdout=output.fileno(),
                ),
                0,
            )
            output.seek(0)
            self.assertEqual(output.read().strip(), b"child output")

        outer = (
            "import process_group as g,sys; "
            "raise SystemExit(g.run_group([sys.executable,'-c',\"print('sent to stderr')\"],stdout=2))"
        )
        result = subprocess.run(
            [sys.executable, "-c", outer], capture_output=True, timeout=10
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"sent to stderr", result.stderr)

    def test_closed_descriptor_descendant_is_retired(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "grandchild"
            grandchild = "from pathlib import Path; import os,sys,time; Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
            leader = "import subprocess,sys,time; from pathlib import Path; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2]],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True); p=Path(sys.argv[2]);\nwhile not p.exists(): time.sleep(.01)\nraise SystemExit(7)"
            self.assertEqual(
                run_group(
                    [sys.executable, "-c", leader, grandchild, str(marker)], timeout=10
                ),
                7,
            )
            self.wait_for(marker)
            self.assert_exited(int(marker.read_text()))

    def test_timeout_and_callback_exception_retire_child(self) -> None:
        for mode in ("timeout", "callback"):
            with self.subTest(mode=mode):
                children: list[int] = []
                checks = 0

                def check() -> None:
                    nonlocal checks
                    checks += 1
                    if mode == "callback" and checks > 1:
                        raise RuntimeError("controlled failure")

                with self.assertRaises(
                    TimeoutError if mode == "timeout" else RuntimeError
                ):
                    run_group(
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        timeout=0.3,
                        check=check,
                        on_spawn=children.append,
                    )
                self.assertEqual(len(children), 1)
                self.assert_exited(children[0])

    def test_killing_owner_retires_leader_and_descendant(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "grandchild"
            ready = root / "pids"
            grandchild = "from pathlib import Path; import os,sys,time; Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
            leader = "import os,subprocess,sys,time; from pathlib import Path; p=Path(sys.argv[2]); r=Path(sys.argv[3]); subprocess.Popen([sys.executable,'-c',sys.argv[1],str(p)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True);\nwhile not p.exists() or not p.read_text(): time.sleep(.01)\nt=r.with_suffix('.tmp'); t.write_text(str(os.getpid())+','+p.read_text()); os.replace(t,r); time.sleep(30)"
            worker = "import process_group as g,sys; g.run_group([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3],sys.argv[4]],timeout=30)"
            owner = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    worker,
                    leader,
                    grandchild,
                    str(marker),
                    str(ready),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                self.wait_for(ready)
                pids = [int(value) for value in ready.read_text().split(",")]
                self.assertEqual(len(pids), 2)
                owner.kill()
                owner.wait(timeout=5)
                for pid in pids:
                    self.assert_exited(pid)
            finally:
                if owner.poll() is None:
                    owner.kill()
                    owner.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
