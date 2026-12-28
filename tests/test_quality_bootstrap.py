# SPDX-License-Identifier: BSD-3-Clause
"""CI isolated quality bootstrap and mandatory pinned-wheel controls."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from process import pip_bootstrap, process_checks, python_process, quality_bootstrap


class QualityBootstrapTests(unittest.TestCase):
    def test_one_hashed_download_then_reuse_shared_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            requirements = parent / "requirements.txt"
            requirements.write_text("example==1\n")
            with (
                patch.object(python_process, "run") as run,
                patch.object(pip_bootstrap, "bootstrap") as bootstrap,
            ):

                def fake_bootstrap(target: Path, _wheel: Path) -> Path:
                    return target / "bin/python"

                bootstrap.side_effect = fake_bootstrap
                python, wheel = quality_bootstrap.setup(parent, requirements)
            self.assertEqual(run.call_count, 2)
            download, install = (call.args[0] for call in run.call_args_list)
            self.assertIn("--only-binary=:all:", download)
            self.assertIn("--require-hashes", download)
            self.assertIn("--no-deps", download)
            self.assertEqual(download.count("download"), 1)
            manifest = Path(download[download.index("-r") + 1])
            self.assertEqual(
                manifest.read_text(),
                f"pip=={pip_bootstrap.PIP_VERSION} --hash=sha256:{pip_bootstrap.PIP_SHA256}\n",
            )
            self.assertEqual(wheel.name, pip_bootstrap.PIP_WHEEL)
            self.assertEqual(install[0], str(python))
            self.assertIn("--no-compile", install)
            bootstrap.assert_called_once_with(python.parent.parent, wheel)

    def test_github_outputs_and_newline_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env, paths = root / "env", root / "paths"
            env.touch()
            paths.touch()
            quality_bootstrap.github_outputs(
                root / "venv/bin/python", root / "wheel.whl", env, paths
            )
            self.assertIn(f"VERIFIED_PIP_WHEEL={root / 'wheel.whl'}\n", env.read_text())
            self.assertIn(
                f"VERIFIED_CLANG_FORMAT={root / 'venv/bin/clang-format'}\n",
                env.read_text(),
            )
            self.assertEqual(paths.read_text(), f"{root / 'venv/bin'}\n")
            with self.assertRaises(ValueError):
                quality_bootstrap.github_outputs(
                    root / "bad\nname/python", root / "wheel", env, paths
                )

    def test_full_plan_refuses_skipped_real_pip_control(self) -> None:
        case = "test_pip_bootstrap.PipBootstrapTests.test_real_offline_venv_has_pinned_pip_without_bytecode"
        required = {
            "test_python_process.PythonProcessTests.test_pip_environment_policy",
            "test_python_process.PythonProcessTests.test_offline_pip_install_ignores_hostile_compile_environment",
            case,
        }
        skipped = Mock(spec=unittest.TestCase)
        skipped.id.return_value = case
        result = unittest.TestResult()
        result.skipped.append((skipped, "wheel missing"))
        with self.assertRaisesRegex(SystemExit, "did not execute|skipped"):
            process_checks.require_native(["test_pip_bootstrap"], required, result)
        with self.assertRaisesRegex(SystemExit, "pinned pip offline bootstrap"):
            process_checks.require_native(
                ["test_pip_bootstrap"], required - {case}, unittest.TestResult()
            )


if __name__ == "__main__":
    unittest.main()
