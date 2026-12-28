# SPDX-License-Identifier: BSD-3-Clause
"""Compile minimal PE imports to exercise the binary parser with real objects.

This no-CRT fixture does not prove an actual MSVC /MT toolchain or its C++
dependencies. The CRT-named DLL is a generated inert parser negative control.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
from typing import Literal, cast

from ..elf import ArtifactError
from ..pe import validate_msvc_executable
from .real_fixtures import build_pe


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clang", required=True)
    parser.add_argument("--lld-link", required=True)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    args = parser.parse_args()
    target = cast(Literal["x86_64", "aarch64"], args.arch)
    with tempfile.TemporaryDirectory() as tmp:
        fixtures = build_pe(Path(tmp), args.clang, args.lld_link, target)
        validate_msvc_executable(fixtures.static, target)
        try:
            validate_msvc_executable(fixtures.dynamic, target)
        except ArtifactError as error:
            if "dynamic VC runtime import" not in str(error):
                raise
        else:
            raise SystemExit("dynamic CRT-name control unexpectedly passed")
    print("real PE parser controls passed")


if __name__ == "__main__":
    main()
