# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic Git, CI and receipt controls for the acceptance validator."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any

from ci_plan import acceptance
from ci_plan.plan import Identity
from process import python_process as process


PLAN_SOURCE = json.dumps(
    {
        "jobs": [
            {"name": "selection", "kind": "selection"},
            {"name": "linux", "kind": "native"},
            {"name": "freebsd", "kind": "platform"},
        ]
    }
).encode()


WORKFLOW = b"jobs:\n  linux:\n    name: Linux\n  freebsd:\n    name: FreeBSD\n"


class AcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.root / "old.py").write_text("x = 1\n")
        self.baseline = self.commit("baseline")
        (self.root / "old.py").unlink()
        (self.root / "new.py").write_text("x = 2\n")
        (self.root / "plan.toml").write_bytes(PLAN_SOURCE)
        (self.root / "workflow.yml").write_bytes(WORKFLOW)
        self.revision = self.commit("candidate")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.git("update-ref", "refs/remotes/origin/main", self.revision)
        self.identity = Identity(
            self.revision,
            self.tree,
            (),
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
            "a" * 64,
        )
        self.source = PLAN_SOURCE
        self.digest = hashlib.sha256(self.source).hexdigest()
        self.selected = json.dumps(
            {
                "schema": "ci-selected-plan-v1",
                "revision": self.revision,
                "plan_sha256": self.digest,
                "mode": "full",
                "jobs": [
                    {
                        "name": "selection",
                        "kind": "selection",
                        "selected": True,
                        "omission": None,
                    },
                    {
                        "name": "linux",
                        "kind": "native",
                        "selected": True,
                        "omission": None,
                    },
                    {
                        "name": "freebsd",
                        "kind": "platform",
                        "selected": True,
                        "omission": None,
                    },
                ],
            }
        )
        self.jobs = {"selection": "success", "linux": "success", "freebsd": "success"}
        payload = b"actual receipt"
        evidence_hash = hashlib.sha256(payload).hexdigest()
        self.predicates = (acceptance.Predicate("proof", evidence_hash),)
        self.receipts = (
            acceptance.Receipt("proof", self.identity, self.digest, "passed", payload),
        )
        self.ci = acceptance.CIRun(
            42,
            self.revision,
            tuple(
                acceptance.TargetReceipt(
                    name,
                    target,
                    job_id,
                    "success",
                    42,
                    self.revision,
                    self.digest,
                    evidence_hash,
                    payload,
                )
                for name, target, job_id in (
                    ("linux", "Linux", 1),
                    ("freebsd", "FreeBSD", 2),
                )
            ),
        )
        self.removals = acceptance.Removals(self.baseline, (), ("old.py",))

    def git(self, *args: str) -> str:
        return process.check_output(["git", *args], cwd=self.root, text=True).strip()

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def check(self, **overrides: Any) -> acceptance.Accepted:
        options: dict[str, Any] = {
            "main_revision": self.revision,
            "plan_path": "plan.toml",
            "plan_source": self.source,
            "workflow_path": "workflow.yml",
            "workflow_source": WORKFLOW,
            "selected_plan": self.selected,
            "ci_results": self.jobs,
            "ci_run": self.ci,
            "predicates": self.predicates,
            "receipts": self.receipts,
            "removals": self.removals,
        }
        options.update(overrides)
        return acceptance.validate(self.root, self.identity, **options)

    def test_valid_receipts_source_ancestry_and_removal(self) -> None:
        result = self.check()
        self.assertEqual(result.removed_paths, ("old.py",))
        self.assertEqual(result.predicates, ("proof",))

    def test_missing_duplicate_and_unrelated_receipts_fail(self) -> None:
        for values in (
            {"predicates": (), "receipts": ()},
            {"predicates": self.predicates * 2, "receipts": self.receipts * 2},
            {"receipts": ()},
            {"receipts": (replace(self.receipts[0], status="failed"),)},
            {"receipts": (replace(self.receipts[0], evidence=b"other"),)},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.check(**values)

    def test_ci_run_and_plan_must_match_all_target_receipts(self) -> None:
        for values in (
            {"ci_run": replace(self.ci, targets=())},
            {"ci_run": replace(self.ci, run_id=0)},
            {"ci_run": replace(self.ci, head_sha="b" * 40)},
            {"ci_run": replace(self.ci, targets=self.ci.targets * 2)},
            {
                "ci_run": replace(
                    self.ci,
                    targets=(self.ci.targets[0], replace(self.ci.targets[1], job_id=1)),
                )
            },
            {
                "ci_run": replace(
                    self.ci,
                    targets=(
                        replace(self.ci.targets[0], target="Other"),
                        self.ci.targets[1],
                    ),
                )
            },
            {"workflow_source": b"jobs: {}"},
            {
                "ci_run": replace(
                    self.ci,
                    targets=(
                        replace(self.ci.targets[0], status="failure"),
                        self.ci.targets[1],
                    ),
                )
            },
            {"ci_results": {"selection": "success", "linux": "success"}},
            {"plan_source": b"changed"},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.check(**values)

    def test_source_tree_pin_and_target_identity_are_checked(self) -> None:
        for identity in (
            replace(self.identity, tree="b" * 40),
            replace(self.identity, links=(("missing-link", "b" * 40),)),
        ):
            receipt = replace(self.receipts[0], identity=identity)
            with (
                self.subTest(identity=identity),
                self.assertRaises((ValueError, process.CalledProcessError)),
            ):
                acceptance.validate(
                    self.root,
                    identity,
                    main_revision=self.revision,
                    plan_path="plan.toml",
                    plan_source=self.source,
                    workflow_path="workflow.yml",
                    workflow_source=WORKFLOW,
                    selected_plan=self.selected,
                    ci_results=self.jobs,
                    ci_run=self.ci,
                    predicates=self.predicates,
                    receipts=(receipt,),
                    removals=self.removals,
                )
        boolean_target = replace(self.ci.targets[0], run_id=True)
        other_target = replace(self.ci.targets[1], run_id=1)
        with self.assertRaisesRegex(ValueError, "CI target"):
            self.check(
                ci_run=replace(
                    self.ci, run_id=1, targets=(boolean_target, other_target)
                )
            )
        wrong = replace(self.ci.targets[0], plan_sha256="b" * 64)
        with self.assertRaisesRegex(ValueError, "CI target"):
            self.check(ci_run=replace(self.ci, targets=(wrong, self.ci.targets[1])))
        reduced = json.loads(self.selected)
        reduced["jobs"] = reduced["jobs"][:2]
        with self.assertRaisesRegex(ValueError, "authenticated plan"):
            self.check(selected_plan=json.dumps(reduced))

    def test_matrix_needs_distinct_real_receipts(self) -> None:
        required: dict[str, tuple[str, ...]] = {"linux": ("Linux (x86)", "Linux (arm)")}
        first = replace(self.ci.targets[0], target="Linux (x86)")
        second = replace(first, target="Linux (arm)", job_id=3)
        acceptance.validate_targets(
            replace(self.ci, targets=(first, second)),
            self.identity,
            self.digest,
            required,
        )
        for targets in (
            (first,),
            (first, replace(second, job_id=first.job_id)),
            (first, replace(second, target="Linux (x86)")),
        ):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                acceptance.validate_targets(
                    replace(self.ci, targets=targets),
                    self.identity,
                    self.digest,
                    required,
                )

    def test_landed_adoption_requires_pin_tree_and_persistent_removal(self) -> None:
        # A Gitlink points at an actual commit, without initializing a submodule.
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{self.baseline},verified_tooling",
        )
        self.git("commit", "-qm", "adopt donor")
        revision = self.git("rev-parse", "HEAD")
        tree = self.git("rev-parse", "HEAD^{tree}")
        identity = replace(
            self.identity,
            revision=revision,
            tree=tree,
            links=(("verified_tooling", self.baseline),),
        )
        current = acceptance.source_snapshot(
            self.root, identity, "plan.toml", PLAN_SOURCE, "workflow.yml", WORKFLOW
        )
        self.git("update-ref", "refs/remotes/origin/main", revision)
        self.assertEqual(
            acceptance.landed_removals(
                self.root, identity, revision, current, self.removals
            ),
            ("old.py",),
        )
        with self.assertRaisesRegex(ValueError, "source tree mismatch"):
            acceptance.landed_removals(
                self.root,
                replace(identity, tree="b" * 40),
                revision,
                current,
                self.removals,
            )
        self.git(
            "update-index", "--cacheinfo", f"160000,{self.revision},verified_tooling"
        )
        self.git("commit", "-qm", "change donor")
        changed = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", changed)
        with self.assertRaisesRegex(ValueError, "Gitlink mismatch"):
            acceptance.landed_removals(
                self.root, identity, changed, current, self.removals
            )
        self.git(
            "update-index", "--cacheinfo", f"160000,{self.baseline},verified_tooling"
        )
        (self.root / "old.py").write_text("restored\n")
        self.git("add", "old.py")
        self.git("commit", "-qm", "restore legacy path")
        restored = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", restored)
        with self.assertRaisesRegex(ValueError, "not removed"):
            acceptance.landed_removals(
                self.root, identity, restored, current, self.removals
            )
        with self.assertRaisesRegex(ValueError, "origin/main does not match"):
            acceptance.landed_removals(
                self.root, identity, revision, current, self.removals
            )

    def test_unmerged_candidate_is_not_ancestry(self) -> None:
        self.git("update-ref", "refs/remotes/origin/main", self.baseline)
        with self.assertRaises(process.CalledProcessError):
            self.check(main_revision=self.baseline)

    def test_origin_main_and_deleted_paths_are_real_git_facts(self) -> None:
        with self.assertRaises(ValueError):
            self.check(main_revision=self.baseline)
        with self.assertRaises(ValueError):
            self.check(removals=acceptance.Removals(self.baseline, (), ("new.py",)))
        with self.assertRaises(ValueError):
            self.check(removals=acceptance.Removals(self.baseline, (), ()))
        (self.root / "old.py").write_text("restored\n")
        restored = self.commit("restore")
        self.git("update-ref", "refs/remotes/origin/main", restored)
        with self.assertRaisesRegex(ValueError, "not removed"):
            self.check(main_revision=restored)


if __name__ == "__main__":
    unittest.main()
