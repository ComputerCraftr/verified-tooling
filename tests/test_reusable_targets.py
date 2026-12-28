# SPDX-License-Identifier: BSD-3-Clause
"""Pinned reusable source and job receipt controls."""

from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
import unittest

from ci_plan.acceptance import CIRun, TargetReceipt, validate_targets
from ci_plan.matrix_targets import workflow_targets
from ci_plan.plan import Identity
from ci_plan.reusable_targets import authenticated_reusable
from process import python_process as process


class ReusableTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.donor = self.root / "verified_tooling"
        self.donor.mkdir()

        def git(*args: str) -> str:
            return process.check_output(
                ["git", *args], cwd=self.donor, text=True
            ).strip()

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Test")
        path = self.donor / ".github/workflows/rust-focused.yml"
        path.parent.mkdir(parents=True)
        path.write_text("jobs:\n  focused:\n    runs-on: ubuntu-latest\n")
        git("add", "-A")
        git("commit", "-qm", "donor")
        self.pin = git("rev-parse", "HEAD")
        self.workflow = (
            "jobs:\n  scalar:\n    name: Forced scalar fallback\n    uses: ComputerCraftr/verified-tooling/.github/workflows/rust-focused.yml@"
            + self.pin
            + "\n"
        ).encode()
        self.identity = Identity(
            "a" * 40,
            "b" * 40,
            (("verified_tooling", self.pin),),
            "linux",
            "1",
            "x86_64",
            "native",
            (("python", "3"),),
            "release",
            (),
            "test",
            None,
            str(self.root),
            "c" * 64,
        )

    def test_pinned_source_exact_expansion_and_receipts(self) -> None:
        sources = authenticated_reusable(
            self.root, self.identity, self.workflow, {"scalar"}
        )
        expected = workflow_targets(self.workflow, {"scalar"}, reusable=sources)
        self.assertEqual(expected, {"scalar": ("Forced scalar fallback / focused",)})
        evidence = b"authenticated CI job"
        receipt = TargetReceipt(
            "scalar",
            expected["scalar"][0],
            11,
            "success",
            42,
            self.identity.revision,
            "d" * 64,
            hashlib.sha256(evidence).hexdigest(),
            evidence,
        )
        run = CIRun(42, self.identity.revision, (receipt,))
        validate_targets(run, self.identity, "d" * 64, expected)
        for bad in (
            replace(run, targets=()),
            replace(run, targets=(replace(receipt, status="cancelled"),)),
            replace(
                run,
                targets=(replace(receipt, target="Forced scalar fallback / other"),),
            ),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_targets(bad, self.identity, "d" * 64, expected)

    def test_wrong_pin_dirty_donor_and_unbound_suffix_refused(self) -> None:
        with self.assertRaises(ValueError):
            authenticated_reusable(
                self.root,
                replace(self.identity, links=(("verified_tooling", "a" * 40),)),
                self.workflow,
                {"scalar"},
            )
        with self.assertRaises(ValueError):
            workflow_targets(self.workflow, {"scalar"})
        (self.donor / ".github/workflows/rust-focused.yml").write_text("jobs: {}\n")
        with self.assertRaises(ValueError):
            authenticated_reusable(self.root, self.identity, self.workflow, {"scalar"})
