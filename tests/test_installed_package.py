# SPDX-License-Identifier: BSD-3-Clause
"""Build an immutable source snapshot and exercise the dependency-free wheel."""

from __future__ import annotations

import email
import fnmatch
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile

from process import python_process as process
from source_ast import git_inventory

ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = (
    ".py",
    ".toml",
    ".ini",
    ".json",
    ".txt",
    ".ML",
    ".scala",
    ".lock",
    ".rs",
    ".clang-format",
    ".clang-tidy",
)


def _expected(files: dict[str, bytes]) -> dict[str, bytes]:
    data = tomllib.loads(files["pyproject.toml"].decode())
    setuptools = data["tool"]["setuptools"]
    packages = setuptools["packages"]
    patterns = setuptools["package-data"]
    expected: dict[str, bytes] = {}
    for package in packages:
        prefix = package.removeprefix("verified_tooling").strip(".").replace(".", "/")
        for path, content in files.items():
            relative = path.removeprefix(prefix + "/") if prefix else path
            if prefix and relative == path:
                continue
            direct_python = "/" not in relative and relative.endswith(".py")
            included_data = any(
                fnmatch.fnmatchcase(relative, pattern)
                for pattern in patterns.get(package, [])
            )
            if direct_python or included_data:
                expected["verified_tooling/" + path] = content
    return expected


def _check_wheel(
    wheel: Path, expected: dict[str, bytes], extras: dict[str, list[str]]
) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate wheel member")
        package = {
            name
            for name in names
            if name.startswith("verified_tooling/") and not name.endswith("/")
        }
        if package != set(expected):
            raise ValueError("wheel package inventory mismatch")
        for name in package:
            if archive.read(name) != expected[name]:
                raise ValueError("wheel differs from authenticated Git source")
        metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata) != 1:
            raise ValueError("missing wheel metadata")
        message = email.message_from_bytes(archive.read(metadata[0]))
        requirements = message.get_all("Requires-Dist") or []
        allowed = {
            f'{requirement}; extra == "{extra}"'
            for extra, values in extras.items()
            for requirement in values
        }
        if len(requirements) != len(allowed) or set(requirements) != allowed:
            raise ValueError("wheel optional dependencies differ")


class InstalledPackageTests(unittest.TestCase):
    def test_offline_pinned_git_wheel_and_isolated_process(self) -> None:
        inventory = git_inventory.snapshot_git(ROOT, "HEAD", suffixes=SUFFIXES)
        files = {item.entry.path: item.data for item in inventory.files}
        expected = _expected(files)
        required = {
            "verified_tooling/process/python_process.py",
            "verified_tooling/process/test_inventory.json",
            "verified_tooling/ruff.toml",
            "verified_tooling/mypy.ini",
            "verified_tooling/pyrightconfig.json",
            "verified_tooling/build_policy/rust_quality.toml",
            "verified_tooling/build_policy/presets/.clang-format",
            "verified_tooling/build_policy/presets/.clang-tidy",
            "verified_tooling/build_policy/presets/clippy.toml",
            "verified_tooling/build_policy/presets/llvm80/.clang-format",
            "verified_tooling/isabelle_format/compare.ML",
            "verified_tooling/isabelle_format/Dynamic.scala",
            "verified_tooling/isabelle_format/Multi.scala",
            "verified_tooling/source_ast/rust_syn/Cargo.toml",
            "verified_tooling/source_ast/rust_syn/Cargo.lock",
            "verified_tooling/source_ast/rust_syn/src/main.rs",
        }
        self.assertLessEqual(required, set(expected))
        extras = tomllib.loads(files["pyproject.toml"].decode())["project"][
            "optional-dependencies"
        ]
        archive = process.check_output(
            [
                "git",
                "--no-replace-objects",
                "archive",
                "--format=tar",
                inventory.revision,
            ],
            cwd=ROOT,
            timeout=60,
        )
        with tempfile.TemporaryDirectory(prefix="vt-installed-") as folder:
            temp = Path(folder).resolve()
            source, wheelhouse, env = temp / "source", temp / "wheels", temp / "venv"
            source.mkdir()
            wheelhouse.mkdir()
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
                tar.extractall(source, filter="data")
            process.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-m",
                    "pip",
                    "wheel",
                    "--no-index",
                    "--no-deps",
                    "--no-build-isolation",
                    "--wheel-dir",
                    str(wheelhouse),
                    str(source),
                ],
                cwd=temp,
                check=True,
                timeout=120,
            )
            (wheel,) = wheelhouse.glob("*.whl")
            _check_wheel(wheel, expected, extras)
            process.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "from process import python_process; assert python_process.python_argv('source','-c','pass')[1]=='-B'",
                ],
                cwd=source,
                check=True,
                timeout=30,
            )
            process.run(
                [sys.executable, "-I", "-B", "-m", "venv", "--without-pip", str(env)],
                cwd=temp,
                check=True,
                timeout=60,
            )
            python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            process.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-m",
                    "pip",
                    "--python",
                    str(python),
                    "install",
                    "--no-index",
                    "--no-deps",
                    "--no-compile",
                    str(wheel),
                ],
                cwd=temp,
                check=True,
                timeout=60,
            )
            script = "import importlib.util,pathlib,sys; from verified_tooling.process import python_process as p; assert pathlib.Path(p.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve()); assert importlib.util.find_spec('yaml') is None; assert p.check_output(p.python_argv('isolated','-c','print(42)'),text=True).strip()=='42'"
            process.run(
                [str(python), "-I", "-B", "-c", script],
                cwd=temp,
                env={"PATH": os.defpath, "HOME": str(temp)},
                check=True,
                timeout=30,
            )
            self.assertFalse(
                any(
                    path.name == "__pycache__" or path.suffix == ".pyc"
                    for path in env.rglob("*")
                )
            )

    def test_modified_or_missing_resource_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            wheel = Path(folder) / "sample.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("verified_tooling/example.py", b"wrong")
            with self.assertRaisesRegex(ValueError, "differs"):
                _check_wheel(wheel, {"verified_tooling/example.py": b"expected"}, {})
            with self.assertRaisesRegex(ValueError, "inventory"):
                _check_wheel(wheel, {"verified_tooling/other.py": b"expected"}, {})
