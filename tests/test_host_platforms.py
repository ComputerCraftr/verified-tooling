# SPDX-License-Identifier: BSD-3-Clause
"""Identity normalization is not a platform capability assertion."""

import platform
import sys
import unittest
from unittest.mock import patch

from host_lease.platforms import (
    HostIdentity,
    TargetIdentity,
    canonical_abi,
    canonical_arch,
    canonical_os,
    current_host,
    host_identity,
    native_python_os,
    supported,
    target_identity,
)


class PlatformIdentityTests(unittest.TestCase):
    def test_supported_retains_existing_exact_behavior(self) -> None:
        for name in (
            "darwin",
            "linux",
            "freebsd",
            "freebsd13",
            "freebsd15",
            "freebsd١٥",
        ):
            self.assertTrue(supported(name), name)
        for name in ("win32", "Linux", "freebsd15.1", "freebsdjunk", "freebsd-15", ""):
            self.assertFalse(supported(name), name)

    def test_native_python_os_accepts_exact_interpreter_names(self) -> None:
        for name, expected in {
            "linux": "linux",
            "linux2": "linux",
            "linux6.12.1": "linux",
            "freebsd": "freebsd",
            "freebsd14": "freebsd",
            "freebsd14.1": "freebsd",
            "win32": "windows",
            "cygwin": "windows",
            "darwin": "macos",
        }.items():
            self.assertEqual(native_python_os(name), expected, name)

    def test_native_python_os_rejects_labels_targets_and_malformed_names(self) -> None:
        for name in (
            "",
            " Linux",
            "Linux",
            "freeBSD14",
            " darwin",
            "win32 ",
            "linux2\n",
            "linux٢",
            "freebsd14.１",
            "linux.2",
            "linux2.",
            "freebsd14..1",
            "freebsd-14.1",
            "linux2beta",
            "freebsd14.1-RELEASE",
            "darwin24",
            "cygwin64",
            "macos",
            "windows",
            "ubuntu-latest",
            "windows-2025",
            "macos-latest",
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
        ):
            self.assertEqual(native_python_os(name), "unknown", name)
        self.assertEqual(canonical_os("cygwin"), "unknown")
        self.assertEqual(canonical_os("linux2"), "unknown")

    def test_native_and_github_os_aliases(self) -> None:
        examples = {
            "Linux": "linux",
            "linux": "linux",
            "ubuntu-latest": "linux",
            "ubuntu-slim": "linux",
            "ubuntu-24.04": "linux",
            "ubuntu-24.04-arm": "linux",
            "Darwin": "macos",
            "macOS": "macos",
            "macos-latest": "macos",
            "macos-15-intel": "macos",
            "xcode-27": "macos",
            "darwin24.1": "macos",
            "Windows": "windows",
            "win32": "windows",
            "windows-latest": "windows",
            "windows-2025": "windows",
            "windows-2025-vs2026": "windows",
            "windows-11-arm": "windows",
            "windows-11-vs2026-arm": "windows",
            "FreeBSD": "freebsd",
            "freebsd15": "freebsd",
            "freebsd15.1": "freebsd",
            "freebsd-15.1": "freebsd",
        }
        for value, expected in examples.items():
            with self.subTest(value=value):
                self.assertEqual(canonical_os(value), expected)
        for value in (
            "",
            "linuxish",
            "not-windows",
            "freebsd15beta",
            "plan9",
            "macos-future",
        ):
            self.assertEqual(canonical_os(value), "unknown")

    def test_architectures_and_unknown_abi(self) -> None:
        examples = {
            "X64": "x86_64",
            "AMD64": "x86_64",
            "x86_64": "x86_64",
            "X86": "x86",
            "i686": "x86",
            "ARM64": "aarch64",
            "aarch64": "aarch64",
            "ARM": "arm",
            "armv7l": "arm",
            "riscv64": "riscv64",
        }
        for value, expected in examples.items():
            self.assertEqual(canonical_arch(value), expected)
        self.assertEqual(canonical_arch("mips"), "unknown")
        self.assertEqual(canonical_abi(None), "unknown")
        self.assertEqual(canonical_abi("glibc"), "unknown")
        self.assertEqual(canonical_abi("MUSL"), "musl")

    def test_host_versions_do_not_imply_abi_or_capabilities(self) -> None:
        for system, arch, release, expected_os in (
            ("Linux", "x86_64", "6.8.0", "linux"),
            ("Darwin", "arm64", "24.2.0", "macos"),
            ("Windows", "AMD64", "10.0.26100", "windows"),
            ("FreeBSD", "amd64", "15.1-RELEASE", "freebsd"),
        ):
            host = host_identity(system, arch, release)
            self.assertEqual(
                (host.os, host.release, host.abi), (expected_os, release, "unknown")
            )
        self.assertEqual(host_identity("unknown", "unknown").os, "unknown")
        self.assertEqual(host_identity("Linux", "x86_64", abi="musl").abi, "musl")

    def test_target_identity_never_uses_host_as_fallback(self) -> None:
        cases = (
            ("x86_64-unknown-linux-gnu", ("linux", "x86_64", None, "gnu")),
            ("aarch64-unknown-linux-musl", ("linux", "aarch64", None, "musl")),
            ("x86_64-linux-gnu", ("linux", "x86_64", None, "gnu")),
            ("aarch64-apple-darwin24.3.0", ("macos", "aarch64", "24.3.0", "unknown")),
            ("x86_64-pc-windows-msvc", ("windows", "x86_64", None, "msvc")),
            ("x86_64-unknown-freebsd15.1", ("freebsd", "x86_64", "15.1", "unknown")),
            ("armv7-unknown-linux-gnueabihf", ("linux", "arm", None, "gnueabihf")),
            ("mips-unknown-plan9-none", ("unknown", "unknown", None, "unknown")),
        )
        for triple, expected in cases:
            target = target_identity(triple)
            self.assertEqual(
                (target.os, target.arch, target.release, target.abi), expected
            )
            self.assertEqual(target.triple, triple)
        self.assertEqual(
            target_identity("invalid"),
            TargetIdentity("invalid", "unknown", "unknown", None, "unknown"),
        )
        self.assertNotEqual(
            host_identity("Linux", "x86_64", "6.8"),
            target_identity("x86_64-unknown-linux-gnu"),
        )
        with patch("host_lease.platforms.platform.system", side_effect=AssertionError):
            self.assertEqual(target_identity("x86_64-unknown-linux-musl").abi, "musl")
            self.assertEqual(target_identity("unknown").os, "unknown")

    def test_real_host_reads_names_without_inventing_abi(self) -> None:
        actual = current_host()
        self.assertEqual(
            actual,
            HostIdentity(
                canonical_os(platform.system()),
                canonical_arch(platform.machine()),
                platform.release() or None,
                "unknown",
            ),
        )
        if sys.platform in {"linux", "darwin", "win32"} or sys.platform.startswith(
            "freebsd"
        ):
            self.assertNotEqual(actual.os, "unknown")
        self.assertEqual(
            supported(sys.platform),
            sys.platform in {"darwin", "linux", "freebsd"}
            or (
                sys.platform.startswith("freebsd")
                and sys.platform.removeprefix("freebsd").isdecimal()
            ),
        )


if __name__ == "__main__":
    unittest.main()
