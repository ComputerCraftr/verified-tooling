# SPDX-License-Identifier: BSD-3-Clause
"""Source-only candidate staging through real bounded Git bundles."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import venv
from pathlib import Path

from git_support import candidate_stage
from git_support.source_revision import wire
from tests import test_candidate as fixture_source


class CandidateStageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixture_source.CandidateTests(
            "test_private_detached_checkout_and_clean_cache"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.policy = candidate_stage.Policy.parse(
            self.fixture.worker.repo,
            wire({"role": "proof", "paths": ["Proof.thy"], "caps": fixture_source.CAPS})
            .decode()
            .rstrip(),
        )
        self.request = self.fixture.owner.produce()
        self.raw = wire({**self.request, **fixture_source.CAPS}).rstrip()
        self.scratch = self.fixture.area / "stage-scratch"
        self.scratch.mkdir(mode=0o700)

    def test_source_only_stage_and_independent_revalidation_retire_scratch(
        self,
    ) -> None:
        receipt = candidate_stage.execute(self.policy, self.raw, self.scratch)
        self.assertEqual(receipt["schema"], "candidate-stage-v1")
        self.assertEqual(receipt["source"], self.request["source"])
        self.assertEqual(receipt["tree"], self.request["tree"])
        self.assertEqual(receipt["pin"], self.request["pin"])
        self.assertTrue(receipt["retired"])
        self.assertNotIn("attachment", receipt)
        self.assertEqual(list(self.scratch.iterdir()), [])
        output = self.scratch / "receipt.json"
        output.write_bytes(wire(receipt))
        self.assertEqual(
            candidate_stage.execute(self.policy, self.raw, self.scratch, output),
            receipt,
        )
        self.assertEqual(list(self.scratch.iterdir()), [output])
        changed = receipt | {"tree": "2" * 40}
        output.write_bytes(wire(changed))
        with self.assertRaisesRegex(ValueError, "receipt mismatch"):
            candidate_stage.execute(self.policy, self.raw, self.scratch, output)
        self.assertEqual(list(self.scratch.iterdir()), [output])

    def test_isolated_installed_cli_stages_and_validates_without_execution(
        self,
    ) -> None:
        environment = self.fixture.area / "venv"
        venv.EnvBuilder(with_pip=False).create(environment)
        python = environment / "bin/python"
        site = Path(
            subprocess.check_output(
                [
                    str(python),
                    "-I",
                    "-c",
                    "import sysconfig; print(sysconfig.get_path('purelib'))",
                ],
                text=True,
            ).strip()
        )
        source = Path(__file__).resolve().parents[1]
        package = site / "verified_tooling"
        package.mkdir()
        shutil.copyfile(source / "__init__.py", package / "__init__.py")
        for name in ("git_support", "process"):
            shutil.copytree(
                source / name,
                package / name,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        selection = (
            wire({"role": "proof", "paths": ["Proof.thy"], "caps": fixture_source.CAPS})
            .decode()
            .rstrip()
        )
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.fixture.area),
            "TMPDIR": str(self.scratch),
            "CANDIDATE_INPUT": str(self.scratch / "input"),
        }

        def call(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    str(python),
                    "-IB",
                    "-m",
                    "verified_tooling.git_support.candidate_stage",
                    "--repo",
                    str(repo),
                    "--origin",
                    self.fixture.origin,
                    "--anchor",
                    self.fixture.base,
                    "--selection",
                    selection,
                    "--input-env",
                    "CANDIDATE_INPUT",
                    *args,
                ],
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )

        current = call(self.fixture.root, "current")
        self.assertEqual(current.returncode, 0, current.stderr)
        identity = json.loads(current.stdout)
        check = call(self.fixture.root, "verify", identity["source"])
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(json.loads(check.stdout), identity)
        (self.scratch / "input").write_bytes(
            wire({**identity, **fixture_source.CAPS}).rstrip()
        )
        stage = call(self.fixture.cache, "run")
        self.assertEqual(stage.returncode, 0, stage.stderr)
        receipt = json.loads(stage.stdout)
        self.assertEqual(receipt["source"], identity["source"])
        self.assertTrue(receipt["retired"])
        output = self.scratch / "result"
        output.write_bytes(wire(receipt))
        validation = call(self.fixture.cache, "validate", str(output))
        self.assertEqual(validation.returncode, 0, validation.stderr)
        self.assertEqual(json.loads(validation.stdout), receipt)
        self.assertEqual({p.name for p in self.scratch.iterdir()}, {"input", "result"})
        subprocess.run(
            ["git", "update-ref", self.fixture.ref, self.fixture.base],
            cwd=self.fixture.root,
            check=True,
            capture_output=True,
        )
        self.assertNotEqual(
            call(self.fixture.root, "verify", identity["source"]).returncode, 0
        )
        self.assertNotEqual(call(self.fixture.root, "current").returncode, 0)

    def test_identity_scope_and_private_scratch_refusals(self) -> None:
        for field, value in (
            ("source", "1" * 40),
            ("tree", "2" * 40),
            ("pin", "3" * 40),
            ("bundle", "4" * 64),
            ("timeout", 681),
        ):
            changed = wire(
                {**self.request, **fixture_source.CAPS, field: value}
            ).rstrip()
            with self.subTest(field=field), self.assertRaises((ValueError, OSError)):
                candidate_stage.execute(self.policy, changed, self.scratch)
            self.assertEqual(list(self.scratch.iterdir()), [])
        for paths in (
            [],
            ["../escape"],
            ["Proof.thy", "Proof.thy"],
            ["verified_tooling/"],
        ):
            declaration = (
                wire({"role": "proof", "paths": paths, "caps": fixture_source.CAPS})
                .decode()
                .rstrip()
            )
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                candidate_stage.Policy.parse(self.fixture.worker.repo, declaration)
        with tempfile.TemporaryDirectory(dir=self.fixture.area) as tmp:
            alias = self.fixture.area / "alias"
            alias.symlink_to(tmp, target_is_directory=True)
            with self.assertRaises(ValueError):
                candidate_stage.execute(self.policy, self.raw, alias)
        with self.assertRaises(ValueError):
            candidate_stage.Policy.parse(
                self.fixture.worker.repo,
                json.dumps(
                    {
                        "role": "proof",
                        "paths": ["Proof.thy"],
                        "caps": fixture_source.CAPS,
                    }
                ),
            )
