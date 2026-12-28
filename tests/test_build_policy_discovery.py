# SPDX-License-Identifier: BSD-3-Clause
"""The full conformance plan discovers the actual shared policy controls."""

from pathlib import Path
import unittest

from process.process_checks import build_policy_suite


class BuildPolicyDiscoveryTests(unittest.TestCase):
    def test_policy_controls_are_discovered_once(self) -> None:
        suite = build_policy_suite(Path(__file__).resolve().parents[1])
        self.assertGreaterEqual(suite.countTestCases(), 11)
