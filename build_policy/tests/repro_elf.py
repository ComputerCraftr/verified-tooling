# SPDX-License-Identifier: BSD-3-Clause
"""Compile a tiny cross-ELF positive and two dynamic negative controls.

This uses no libc and proves only that the artifact parser sees actual ELF
headers; it does not establish musl or static C++ dependency provenance.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
from typing import Literal, cast

from ..elf import ArtifactError, validate_static_musl_executable
from .real_fixtures import build_elf


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clang", required=True)
    parser.add_argument("--lld", required=True)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    args = parser.parse_args()
    target = cast(Literal["x86_64", "aarch64"], args.arch)
    with tempfile.TemporaryDirectory() as tmp:
        fixtures = build_elf(Path(tmp), args.clang, args.lld, target)
        validate_static_musl_executable(fixtures.static, target)
        for path, expected in (
            (fixtures.interpreter, "PT_INTERP"),
            (fixtures.needed, "DT_NEEDED"),
        ):
            try:
                validate_static_musl_executable(path, target)
            except ArtifactError as error:
                if expected not in str(error):
                    raise
            else:
                raise SystemExit(f"{path.name} control unexpectedly passed")
    print("real ELF parser controls passed")


if __name__ == "__main__":
    main()
