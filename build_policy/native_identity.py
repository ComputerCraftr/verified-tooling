# SPDX-License-Identifier: BSD-3-Clause
"""Check the installed FreeBSD compiler package before native conformance."""

from . import rust_quality


def main() -> None:
    compiler: str = rust_quality.process.check_output(
        ["rustc", "--version"], text=True, timeout=15
    )
    version = compiler.split()[1]
    rust_quality.verify_toolchain(rust_quality.Toolchain("native", version))
    print(f"Verified FreeBSD Rust and Clippy package for Rust {version}")


if __name__ == "__main__":
    main()
