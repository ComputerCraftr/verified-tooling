import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile

from process import python_process as process


class PythonProcessTests(unittest.TestCase):
    def test_source_and_isolated_do_not_write_bytecode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "local_probe.py").write_text("value = 1\n")
            script = root / "probe.py"
            script.write_text(
                "import sys\nsys.path.insert(0, sys.argv[1])\nimport local_probe\n"
            )
            for mode in ("source", "isolated"):
                process.run(
                    process.python_argv(mode, str(script), directory),
                    cwd=root,
                    env=dict(os.environ),
                    check=True,
                )
                self.assertFalse((root / "__pycache__").exists())

    def test_native_wrappers_preserve_output_status_and_explicit_environment(
        self,
    ) -> None:
        script = (
            "import os,sys; print(os.environ['PYTHONDONTWRITEBYTECODE']); sys.exit(3)"
        )
        command = process.python_argv("source", "-c", script)
        environment = dict(os.environ)
        environment.pop("PYTHONDONTWRITEBYTECODE", None)
        result = process.run(
            command, env=environment, capture_output=True, text=True, check=False
        )
        self.assertEqual((result.returncode, result.stdout), (3, "1\n"))
        with self.assertRaises(subprocess.CalledProcessError):
            process.check_call(command, env=environment, stdout=process.DEVNULL)
        output = process.check_output(
            process.python_argv("source", "-c", "print(7)"), text=True
        )
        self.assertEqual(output, "7\n")
        with process.Popen(
            process.python_argv("source", "-c", "print(9)"),
            stdout=process.PIPE,
            text=True,
        ) as child:
            self.assertEqual(child.communicate()[0], "9\n")
            self.assertEqual(child.returncode, 0)

    def test_pip_environment_policy(self) -> None:
        original = {
            "PIP_NO_COMPILE": "1",
            "pip_compile": "1",
            "PiP_No_CoMpIlE": "0",
            "pip_config_file": "hostile",
            "pYtHoNdOnTwRiTeByTeCoDe": "0",
            "OTHER": "kept",
        }
        normal = process.python_env(original)
        self.assertNotIn("PIP_NO_COMPILE", normal)
        self.assertNotIn("pip_compile", normal)
        self.assertNotIn("PiP_No_CoMpIlE", normal)
        self.assertNotIn("pip_config_file", normal)
        self.assertNotIn("pYtHoNdOnTwRiTeByTeCoDe", normal)
        self.assertEqual(normal["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertEqual(normal["PIP_CONFIG_FILE"], os.devnull)
        self.assertEqual(normal["OTHER"], "kept")
        self.assertEqual(original["PIP_NO_COMPILE"], "1")
        control = process.python_env(original, mode="pip-regression")
        self.assertEqual(control["PIP_NO_COMPILE"], "1")
        self.assertEqual(control["pip_compile"], "1")
        self.assertEqual(control["pip_config_file"], "hostile")
        command = process.python_argv(
            "source", "-c", "import os; print(os.getenv('PIP_NO_COMPILE'))"
        )
        child = process.run(
            command, env=control, capture_output=True, text=True, check=True
        )
        self.assertEqual(child.stdout, "None\n")
        # A Windows environment block cannot represent two independent
        # values for differently cased spellings of the same variable.
        # Keep the hostile aliases above for the normal sanitizer, but pass
        # one unambiguous value to the intentional passthrough subprocess.
        child_env = dict(os.environ)
        child_env["PIP_NO_COMPILE"] = "1"
        regression = process.run_pip_regression(command, env=child_env)
        self.assertEqual(regression.stdout, "1\n")

    def test_pip_install_is_explicit_and_rejects_compile_overrides(self) -> None:
        command = process.pip_install_argv(
            "--no-index", "fixture.whl", target_python="/tmp/venv-python"
        )
        self.assertEqual(command[1:4], ["-B", "-m", "pip"])
        self.assertEqual(
            command[4:8], ["--python", "/tmp/venv-python", "install", "--no-compile"]
        )
        for value in ("--compile", "--compile=true", "--comp", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                process.pip_install_argv(value)
        with self.assertRaises(ValueError):
            process.pip_install_argv("fixture.whl", target_python="")

    def test_offline_pip_install_ignores_hostile_compile_environment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wheel = root / "fixture_nocompile-0.0.1-py3-none-any.whl"
            dist = "fixture_nocompile-0.0.1.dist-info"
            members = {
                "fixture_nocompile.py": "VALUE = 41\n",
                f"{dist}/METADATA": "Metadata-Version: 2.1\nName: fixture-nocompile\nVersion: 0.0.1\n",
                f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            }
            members[f"{dist}/RECORD"] = "".join(
                f"{name},,\n" for name in (*members, f"{dist}/RECORD")
            )
            with zipfile.ZipFile(wheel, "w") as archive:
                for name, contents in members.items():
                    archive.writestr(name, contents)
            config = root / "hostile-pip.conf"
            config.write_text("[install]\ncompile = true\n", encoding="utf-8")
            target = root / "target"
            control = root / "control"
            venv.EnvBuilder(with_pip=False).create(target)
            venv.EnvBuilder(with_pip=False).create(control)
            python_relative = (
                Path("Scripts/python.exe") if os.name == "nt" else Path("bin/python")
            )
            for environment in (target, control):
                no_pip = process.run(
                    process.python_argv(
                        "isolated",
                        "-c",
                        "import importlib.util; print(importlib.util.find_spec('pip'))",
                        executable=str(environment / python_relative),
                    ),
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(no_pip.stdout, "None\n")
            hostile = dict(os.environ) | {
                "PIP_CONFIG_FILE": str(config),
                "pip_config_file": str(config),
                "PIP_COMPILE": "1",
                "pIp_CoMpIlE": "1",
                "PIP_NO_COMPILE": "0",
                "pIp_No_CoMpIlE": "0",
            }
            common = ["--no-index", "--no-deps", "--no-cache-dir", str(wheel)]
            process.run(
                process.pip_install_argv(
                    *common, target_python=str(target / python_relative)
                ),
                env=hostile,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(len(list(target.rglob("fixture_nocompile.py"))), 1)
            self.assertEqual(list(target.rglob("*.pyc")), [])
            imported = process.run(
                process.python_argv(
                    "source",
                    "-c",
                    "import fixture_nocompile; print(fixture_nocompile.VALUE)",
                    executable=str(target / python_relative),
                ),
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(imported.stdout, "41\n")
            self.assertEqual(list(target.rglob("*.pyc")), [])
            # The deliberate regression path leaves hostile pip configuration intact.
            hostile_control = dict(os.environ) | {
                "PIP_CONFIG_FILE": str(config),
                "PIP_COMPILE": "1",
            }
            old = process.python_argv(
                "source",
                "-m",
                "pip",
                "--python",
                str(control / python_relative),
                "install",
                *common,
            )
            process.run_pip_regression(old, env=hostile_control, timeout=30)
            self.assertTrue(list(control.rglob("*.pyc")))

    def test_invalid_timeout_fails_before_launch(self) -> None:
        for timeout in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                process.run(["this-command-must-not-exist"], timeout=timeout)

    def test_modes_keep_isolation_explicit(self) -> None:
        isolated = process.python_argv("isolated", "-c", "pass")
        source = process.python_argv("source", "-c", "pass")
        self.assertEqual(isolated[0], sys.executable)
        self.assertEqual(isolated[1:3], ["-I", "-B"])
        self.assertEqual(source[0], sys.executable)
        self.assertEqual(source[1], "-B")
        self.assertEqual(process.python_argv("remote", "-c", "pass")[1], "-B")
        self.assertEqual(process.python_argv("control", "-c", "pass")[1], "-c")
        with self.assertRaises(ValueError):
            process.python_env(mode="invalid")  # type: ignore[arg-type]
