# SPDX-License-Identifier: BSD-3-Clause
"""Download the pinned pip wheel once and prepare isolated CI quality tools."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

from . import pip_bootstrap, python_process as process


def setup(parent: Path, requirements: Path) -> tuple[Path, Path]:
    """Return the venv Python and checked wheel retained under the runner root."""
    parent = parent.resolve(strict=True)
    requirements = requirements.resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix="verified-quality-", dir=parent)).resolve()
    wheel_dir = root / "wheel"
    wheel_dir.mkdir()
    manifest = root / "pip-requirements.txt"
    manifest.write_text(
        f"pip=={pip_bootstrap.PIP_VERSION} --hash=sha256:{pip_bootstrap.PIP_SHA256}\n",
        encoding="ascii",
    )
    process.run(
        process.python_argv(
            "source",
            "-m",
            "pip",
            "download",
            "--only-binary=:all:",
            "--no-deps",
            "--no-cache-dir",
            "--require-hashes",
            "--dest",
            str(wheel_dir),
            "-r",
            str(manifest),
        ),
        check=True,
        timeout=120,
    )
    wheel = wheel_dir / pip_bootstrap.PIP_WHEEL
    python = pip_bootstrap.bootstrap(root / "venv", wheel)
    process.run(
        process.pip_install_argv(
            "--no-cache-dir", "-r", str(requirements), executable=str(python)
        ),
        check=True,
        timeout=300,
    )
    return python, wheel


def github_outputs(python: Path, wheel: Path, env_path: Path, path_path: Path) -> None:
    """Make the completed private environment available to later Actions steps."""
    values = (str(python.parent), str(wheel))
    if any("\n" in value or "\r" in value for value in values):
        raise ValueError("invalid GitHub output path")
    with env_path.open("a", encoding="utf-8") as output:
        output.write(
            f"VERIFIED_QUALITY_BIN={values[0]}\nVERIFIED_PIP_WHEEL={values[1]}\n"
            f"VERIFIED_CLANG_FORMAT={python.parent / 'clang-format'}\n"
        )
    with path_path.open("a", encoding="utf-8") as output:
        output.write(values[0] + "\n")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    python, wheel = setup(
        Path(os.environ["RUNNER_TEMP"]), root / "requirements-quality.txt"
    )
    github_outputs(
        python, wheel, Path(os.environ["GITHUB_ENV"]), Path(os.environ["GITHUB_PATH"])
    )


if __name__ == "__main__":
    main()
