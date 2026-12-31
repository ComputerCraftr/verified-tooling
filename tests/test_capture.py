# SPDX-License-Identifier: BSD-3-Clause
"""Exercise supervised split capture and explicit failure categories."""

import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __name__ == "__main__" and sys.argv[1:] == ["child"]:
    assert Path.cwd().resolve() == Path(os.environ["CAPTURE_ROOT"]).resolve()
    sys.stdout.buffer.write(b"one\r\ntwo\rthree\xff")
    sys.stdout.flush()
    sys.stderr.buffer.write(b"error\r")
    sys.stderr.flush()
    if os.environ["CAPTURE_MODE"] == "wait":
        time.sleep(30)
    raise SystemExit(7)

from process import capture, process_group


class CaptureTests(unittest.TestCase):
    def child(self, mode: str, timeout: float = 5.0) -> capture.TextResult:
        with tempfile.TemporaryDirectory() as tmp:
            return capture.run_text(
                (sys.executable, "-IB", str(Path(__file__).resolve()), "child"),
                cwd=Path(tmp),
                env=os.environ | {"CAPTURE_ROOT": tmp, "CAPTURE_MODE": mode},
                timeout=timeout,
                cleanup_seconds=0.5,
                capture_output=True,
            )

    def test_real_split_output_and_status(self) -> None:
        result = self.child("exit")
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, "one\ntwo\nthree\ufffd")
        self.assertEqual(result.stderr, "error\n")
        self.assertGreater(result.duration, 0)

    def test_real_timeout_preserves_partial_streams(self) -> None:
        with self.assertRaises(capture.CaptureTimeout) as failure:
            self.child("wait", 2.0)
        self.assertEqual(failure.exception.stdout, "one\ntwo\nthree\ufffd")
        self.assertEqual(failure.exception.stderr, "error\n")
        self.assertGreaterEqual(failure.exception.duration, 2.0)

    def test_inheritance_and_supervision_failures(self) -> None:
        with patch.object(process_group, "run_group", return_value=0) as run:
            result = capture.run_text(
                ("worker",),
                cwd=Path.cwd(),
                env={},
                timeout=1,
                cleanup_seconds=0.5,
                capture_output=False,
            )
            run.assert_called_once_with(
                ("worker",),
                cwd=Path.cwd(),
                env={},
                timeout=1,
                cleanup_seconds=0.5,
                stdout=None,
                stderr=None,
            )
            self.assertIsNone(result.stdout)
            self.assertIsNone(result.stderr)
            capture.run_text(
                ("worker",),
                cwd=None,
                env=None,
                timeout=1,
                cleanup_seconds=0.5,
                capture_output=False,
            )
            self.assertIsNone(run.call_args.kwargs["cwd"])
            self.assertIsNone(run.call_args.kwargs["env"])
            for error in (
                process_group.GroupUnverified("uncertain"),
                process_group.GroupInterrupted(2),
            ):
                run.side_effect = error
                with self.assertRaises(type(error)) as failure:
                    self.child("exit")
                self.assertIs(failure.exception, error)

    def test_invalid_limits_do_not_launch(self) -> None:
        with patch.object(process_group, "run_group") as run:
            for value in (0, -1, float("nan"), float("inf"), True):
                with self.assertRaises(ValueError):
                    self.child("exit", value)
            run.assert_not_called()
