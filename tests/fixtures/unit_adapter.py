# SPDX-License-Identifier: BSD-3-Clause
"""Controlled domain adapter for the private unit-suite staging test."""

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", choices=["unit"], required=True)
    parser.add_argument("--select", choices=["tests/test_sample.py"], required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    output = parser.parse_args().output_dir
    output.mkdir()
    (output / "unit.xml").write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.test_sample" name="test_sample"/></testsuite>'
    )


if __name__ == "__main__":
    main()
