# SPDX-License-Identifier: BSD-3-Clause
from pathlib import Path
import tempfile
import unittest

from build_policy.manifest_lints import missing_flags


class ManifestLevels(unittest.TestCase):
    def test_real_inheritance_and_mixed_packages(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "Cargo.toml"
            member = root.with_name("other.toml")
            root.write_text(
                '[workspace.lints.rust]\ndead_code="forbid"\n'
                '[workspace.lints.clippy]\nunwrap-used={level="deny", priority=1}\n'
                '[package]\nname="a"\n[lints]\nworkspace=true\n'
            )
            flags = ["-F", "dead_code", "-D", "clippy::unwrap_used", "-D", "warnings"]
            member.write_text('[package]\nname="b"\n[lints]\nworkspace=true\n')
            self.assertEqual(
                missing_flags(root, flags, members=(root, member)), flags[-2:]
            )
            member.write_text(
                '[package]\nname="b"\n[lints.clippy]\nunwrap_used="forbid"\n'
            )
            self.assertEqual(
                missing_flags(root, flags, members=(root, member)),
                flags[:2] + flags[-2:],
            )
            for level in ("deny", "warn", "allow"):
                member.write_text(
                    f'[package]\nname="b"\n[lints.rust]\ndead_code="{level}"\n'
                )
                with self.assertRaisesRegex(ValueError, "weak Cargo level"):
                    missing_flags(root, flags, members=(root, member))
            with self.assertRaises(ValueError):
                missing_flags(root, flags, members=())
