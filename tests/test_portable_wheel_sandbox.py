# SPDX-License-Identifier: BSD-3-Clause
"""Exercise isolated Git reads and evidence confinement without running a build."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from git_support import portable_wheel_sandbox as sandbox
from git_support.checkout import require_clean
from git_support.portable import checkout_detached


class WheelBoundaryTests(unittest.TestCase):
    def test_objects_without_cache_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            cache, root = folder / "cache", folder / "source"
            cache.mkdir()

            def git(*args: str) -> str:
                return subprocess.check_output(
                    ["git", "-C", str(cache), *args], text=True
                ).strip()

            git("init", "-q")
            (cache / "file").write_text("first")
            git("add", "file")
            for value in ("first", "second"):
                (cache / "file").write_text(value)
                git(
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-qam",
                    value,
                )
            revision = git("rev-parse", "HEAD")
            base = git("rev-parse", "HEAD^")
            checkout_detached(cache, root, revision)
            sandbox.isolate_objects(root, base)
            cache.rename(folder / "unmounted")
            require_clean(root, revision)
            subprocess.run(
                ["git", "-C", str(root), "merge-base", "--is-ancestor", base, "HEAD"],
                check=True,
            )
            self.assertEqual(
                subprocess.check_output(["git", "-C", str(root), "show", "HEAD:file"]),
                b"second",
            )
            self.assertFalse((root / ".git/objects/info/alternates").exists())

    def test_evidence_path_confined(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            report = base / "report"
            report.write_text("ok")
            self.assertEqual(sandbox.read_capture(base, "report"), "ok")
            (base / "alias").symlink_to(report)
            with self.assertRaises(ValueError):
                sandbox.read_capture(base, "alias")
            (base / "link").hardlink_to(report)
            with self.assertRaises(ValueError):
                sandbox.read_capture(base, "report")

    def test_installed_profile_must_bind_scope(self) -> None:
        from git_support.portable_check import verify_selection
        from git_support.source_revision import wire

        caps = dict(cpu=2, memory=4 << 30, disk=2 << 30, timeout=300)
        profile: dict[str, object] = dict(
            driver="installed-wheels",
            pin="a" * 40,
            caps=caps,
            role="paired",
            paths=["pkg/changed.py"],
            selectors=["tests/test_pair.py"],
            expected_ids=[
                "tests/test_pair.py::test_pair[native]",
                "tests/test_pair.py::test_pair[pure]",
            ],
            property_prefix="example",
            extensions=["_sample"],
            overlay="src/sample",
            helper_sha256="b" * 64,
            python="3.14",
            command_timeout=60,
        )
        declared = wire(profile).decode().strip()
        verify_selection(declared, caps, True)
        with self.assertRaises(ValueError):
            verify_selection(declared, caps, False)
        with self.assertRaises(ValueError):
            verify_selection(declared, caps | {"timeout": 301}, True)
        changes: list[dict[str, object]] = [
            {"overlay": "../outside"},
            {"argv": ["unexpected"]},
            {"helper_sha256": "bad"},
            {"command_timeout": 301},
        ]
        for change in changes:
            with self.assertRaises(ValueError):
                verify_selection(wire(profile | change).decode().strip(), caps, True)
