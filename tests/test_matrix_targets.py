# SPDX-License-Identifier: BSD-3-Clause
"""Literal workflow matrix expansion and ambiguity controls."""

import unittest

from ci_plan.matrix_targets import workflow_targets


WORKFLOW = b"""jobs:
  cross:
    name: Cross (${{ matrix.os }})
    strategy:
      matrix:
        os: [macos, linux, windows]
  kernels:
    name: Kernel (${{ matrix.name }})
    strategy:
      matrix:
        include:
          - {name: AVX2, os: linux, flags: avx2}
          - {name: NEON, os: macos, flags: neon}
  single:
    name: Single
"""


class MatrixTargetsTests(unittest.TestCase):
    def test_all_expanded_names_are_required(self) -> None:
        self.assertEqual(
            workflow_targets(WORKFLOW, {"cross", "kernels", "single"}),
            {
                "cross": ("Cross (macos)", "Cross (linux)", "Cross (windows)"),
                "kernels": ("Kernel (AVX2)", "Kernel (NEON)"),
                "single": ("Single",),
            },
        )

    def test_nested_reusable_workflow_is_refused(self) -> None:
        caller = b"jobs:\n  outer:\n    uses: pinned\n"
        child = b"jobs:\n  nested:\n    uses: another\n"
        with self.assertRaises(ValueError):
            workflow_targets(caller, {"outer"}, reusable={"outer": child})

    def test_ambiguous_or_dynamic_workflows_fail(self) -> None:
        bad = (
            WORKFLOW.replace(b"Cross (${{ matrix.os }})", b"Cross"),
            WORKFLOW.replace(b"matrix.os", b"matrix.missing"),
            WORKFLOW.replace(b"macos, linux, windows", b"macos, linux, linux"),
            WORKFLOW.replace(b"name: Single", b"name: ${{ github.sha }}"),
            b"jobs:\n  single: {name: One, name: Two}\n",
            b"jobs:\n  single: {<<: {name: One}}\n",
        )
        for source in bad:
            with self.subTest(source=source), self.assertRaises(ValueError):
                workflow_targets(source, {"cross", "kernels", "single"})


if __name__ == "__main__":
    unittest.main()
