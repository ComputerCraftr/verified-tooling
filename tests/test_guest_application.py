# SPDX-License-Identifier: BSD-3-Clause
"""Offline controls for the producer and application receipt."""

import io
import os
import sys
import tarfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ci_plan import guest, guest_transport, plan
from ci_plan import guest_application as app
from ci_plan import guest_application_receipt as receipt
from git_support import guardian_export


class ApplicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = plan.Identity(
            "a" * 40,
            "b" * 40,
            (("verified_tooling", "c" * 40),),
            "linux",
            "1",
            "x86_64",
            "guest",
            (("git", "1"),),
            "native",
            (),
            "checkout",
            None,
            "/src",
            "d" * 64,
        )
        self.token = app.binding(self.source)
        self.counts = {
            "asset_export": 1,
            "avatar_worker": 2,
            "haskell": 3,
            "postgres_sql": 1,
            "vitest": 4,
        }
        self.record: dict[str, object] = {
            "source": self.token,
            "tests": self.counts,
            "dependencies": "e" * 64,
            "retired": True,
        }

    def test_tree_source_and_gitlink_are_bound(self) -> None:
        for mutation in (
            replace(self.source, revision="1" * 40),
            replace(self.source, tree="1" * 40),
            replace(self.source, links=(("verified_tooling", "1" * 40),)),
        ):
            self.assertNotEqual(app.binding(mutation), self.token)
        with self.assertRaises(ValueError):
            app.binding(replace(self.source, links=()))

    def test_missing_and_invalid_controls(self) -> None:
        app.verify_receipt(receipt.canonical(self.record), self.token)
        changes: tuple[dict[str, object], ...] = (
            {"source": "0" * 64},
            {"dependencies": "bad"},
            {"retired": 1},
            {"extra": "bad"},
            {"tests": {}},
            {"tests": dict(self.counts, postgres_sql=2)},
            *(
                dict[str, object](tests=dict(self.counts, haskell=value))
                for value in (False, 0, -1, 1.5)
            ),
        )
        for change in changes:
            with self.assertRaises(ValueError):
                app.verify_receipt(receipt.canonical(self.record | change), self.token)
        for raw in (b'{"tests":1,"tests":2}\n', b"{}", b" " * 4097):
            with self.assertRaises(ValueError):
                receipt.parse_object(raw)

    def test_requires_trusted_event_and_exact_return(self) -> None:
        with (
            patch.object(sys, "platform", "linux"),
            patch.dict(
                os.environ,
                {
                    "GITHUB_SHA": self.source.revision,
                    "GITHUB_REPOSITORY": "ComputerCraftr/SimpleTickets",
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "pull_request",
                },
            ),
            patch.object(guest, "source_identity", return_value=self.source),
            patch.object(guest_transport, "stage") as stage,
            patch.object(guest, "authenticate_checkout"),
            patch.object(guest.process, "run") as run,
            patch.object(
                guest.process,
                "check_output",
                return_value=receipt.canonical(self.record),
            ) as obtain,
            patch.object(sys, "argv", ["guest_application", "transfer"]),
        ):
            with self.assertRaises(PermissionError):
                app.main()
            run.assert_not_called()
            os.environ["GITHUB_EVENT_NAME"] = "push"
            app.main()
            stage.assert_called_once()
            self.assertIn(self.token, run.call_args.args[0][-1])
            self.assertIn("ForwardAgent=no", run.call_args.args[0])
            obtain.return_value = receipt.canonical(self.record | {"source": "0" * 64})
            with self.assertRaises(ValueError):
                app.main()
            obtain.reset_mock()
            run.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                app.main()
            obtain.assert_not_called()

    def test_nonroot_materialization(self) -> None:
        with patch.object(guest.process, "run") as run:
            for uid, gid in ((0, 1), (1, 0), (True, 1)):
                with self.assertRaises(PermissionError):
                    app.materialize(b"x", uid, gid)
            run.assert_not_called()
            app.materialize(b"x", 1001, 1002)
            self.assertEqual(run.call_args.kwargs["user"], 1001)
            self.assertEqual(run.call_args.kwargs["group"], 1002)
            self.assertEqual(run.call_args.kwargs["extra_groups"], [])

    def test_reject_preseeded_results_and_export_only_both_reviewed_trees(self) -> None:
        root = Path("/private")
        files = {"ci_freebsd.py": (0o444, b"pass")}
        tools = {"ci_plan/guest_application.py": (0o444, b"pass")}
        with patch.object(
            guardian_export,
            "regular_files",
            side_effect=[(self.source.tree, files.copy()), ("c" * 40, tools)],
        ) as export:
            archive = app.source_archive(root, self.source)
            self.assertEqual(
                export.call_args_list[1].args,
                (root / "verified_tooling", "c" * 40, None),
            )
            with tarfile.open(fileobj=io.BytesIO(archive)) as handle:
                self.assertEqual(
                    handle.getnames(),
                    ["ci_freebsd.py", "verified_tooling/ci_plan/guest_application.py"],
                )
        files["ci-result.json"] = (0o444, b"{}")
        with patch.object(
            guardian_export, "regular_files", return_value=(self.source.tree, files)
        ):
            with self.assertRaises(ValueError):
                app.source_archive(root, self.source)
