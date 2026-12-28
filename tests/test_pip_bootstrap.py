# SPDX-License-Identifier: BSD-3-Clause
"""Pin and no-bytecode bootstrap controls; real wheel is supplied externally."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from process import pip_bootstrap, python_process


class PipBootstrapTests(unittest.TestCase):
    def test_invalid_wheel_is_rejected_before_creating_venv(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            wheel = root / pip_bootstrap.PIP_WHEEL
            wheel.write_bytes(b"not the pinned wheel")
            destination = root / "venv"
            with patch.object(python_process, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    pip_bootstrap.bootstrap(destination, wheel)
            run.assert_not_called()
            self.assertFalse(destination.exists())
            with self.assertRaises(ValueError):
                pip_bootstrap.wheel_bytes(root / "different.whl")

    def test_existing_destination_is_never_modified(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            destination = root / "venv"
            destination.mkdir()
            marker = destination / "keep"
            marker.write_text("safe")
            with patch.object(pip_bootstrap, "wheel_bytes", return_value=b"verified"):
                with self.assertRaisesRegex(ValueError, "new absolute"):
                    pip_bootstrap.bootstrap(destination, root / "wheel")
            self.assertEqual(marker.read_text(), "safe")

    @unittest.skipUnless(
        os.environ.get("VERIFIED_PIP_WHEEL"), "pinned offline wheel not supplied"
    )
    def test_real_offline_venv_has_pinned_pip_without_bytecode(self) -> None:
        wheel = Path(os.environ["VERIFIED_PIP_WHEEL"])
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(
                os.environ,
                {
                    "PIP_COMPILE": "1",
                    "PIP_NO_COMPILE": "0",
                    "PIP_CONFIG_FILE": "/nonexistent",
                },
            ),
        ):
            root = Path(directory).resolve()
            executable = pip_bootstrap.bootstrap(root / "venv", wheel)
            self.assertTrue(executable.is_file())
            self.assertEqual(list((root / "venv").rglob("*.pyc")), [])


if __name__ == "__main__":
    unittest.main()
