# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic controls for the source-bound container action."""

import io
import json
import os
from pathlib import Path
import signal
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from process import container_action as action


class ContainerActionTests(unittest.TestCase):
    def test_fixed_target_build_profiles_and_legacy_modes(self) -> None:
        base = {
            "mode": "target-build",
            "relative": "Dockerfile",
            "tag": "local-tag",
            "scope": "cache",
            "write": "false",
            "target": "frontend-build",
            "build_mode": "",
            "setup": "true",
            "writer": "",
            "repository": "owner/repo",
            "ref": "refs/heads/main",
            "event": "push",
            "runner_temp": "",
        }
        frontend = action.build_options(**base)
        self.assertEqual(frontend["target"], "frontend-build")
        self.assertEqual(frontend["cache_from"], "type=gha,scope=cache-frontend-build")
        self.assertEqual(frontend["build_args"], "")
        self.assertEqual(frontend["load"], "true")
        tools = action.build_options(**(base | {"target": "tools"}))
        self.assertEqual(tools["target"], "tools")
        development = action.build_options(
            **(base | {"target": "runtime", "build_mode": "dev"})
        )
        self.assertEqual(development["build_args"], "BUILD_MODE=dev")
        runtime = action.build_options(
            **(
                base
                | {
                    "target": "runtime",
                    "build_mode": "prod",
                    "setup": "false",
                    "writer": "owner/repo",
                    "write": "true",
                }
            )
        )
        self.assertEqual(runtime["build_args"], "BUILD_MODE=prod")
        self.assertEqual(
            runtime["cache_to"], "type=gha,mode=max,scope=cache-runtime-prod"
        )
        self.assertEqual(runtime["setup"], "false")
        legacy = action.build_options(
            **(
                base
                | {
                    "mode": "build-only",
                    "relative": "docker/alpine/Dockerfile",
                    "target": "",
                    "write": "true",
                }
            )
        )
        self.assertEqual(legacy["cache_to"], "type=gha,mode=max,scope=cache")
        self.assertEqual(legacy["load"], "true")
        isolated = action.build_options(
            **(
                base
                | {
                    "mode": "isolated-user-test",
                    "target": "",
                }
            )
        )
        self.assertEqual(isolated["cache_from"], "")

    def test_scaffold_export_is_fixed_and_fails_on_existing_path(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = {
                "mode": "target-build",
                "relative": "Dockerfile.init",
                "tag": "unused",
                "scope": "cache",
                "write": "false",
                "target": "scaffold",
                "build_mode": "",
                "setup": "true",
                "writer": "",
                "repository": "owner/repo",
                "ref": "refs/heads/main",
                "event": "push",
                "runner_temp": str(Path(folder).resolve()),
            }
            result = action.build_options(**base)
            self.assertEqual(
                result["export"], f"type=local,dest={Path(folder).resolve()}/scaffold"
            )
            self.assertEqual(result["load"], "false")
            self.assertEqual(result["build_tag"], "")
            (Path(folder) / "scaffold").mkdir()
            with self.assertRaises(ValueError):
                action.build_options(**base)

    def test_target_profile_rejects_unapproved_arguments_and_cache_writes(self) -> None:
        base = {
            "mode": "target-build",
            "relative": "Dockerfile",
            "tag": "local-tag",
            "scope": "cache",
            "write": "false",
            "target": "tools",
            "build_mode": "",
            "setup": "true",
            "writer": "",
            "repository": "owner/repo",
            "ref": "refs/heads/main",
            "event": "push",
            "runner_temp": "",
        }
        for changes in (
            {"target": "other"},
            {"build_mode": "dev"},
            {"target": "runtime", "build_mode": "--secret"},
            {"relative": "another/Dockerfile"},
            {"write": "true"},
            {"write": "true", "writer": "another/repo"},
            {"write": "true", "writer": "owner/repo", "ref": "refs/heads/feature"},
            {"write": "true", "writer": "owner/repo", "event": "pull_request"},
            {"setup": "maybe"},
            {"scope": "bad,scope"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                action.build_options(**(base | changes))

    def test_archive_rejects_links_and_traversal(self) -> None:
        for name, kind in (("../outside", "file"), ("link", "link")):
            content = io.BytesIO()
            with tarfile.open(fileobj=content, mode="w") as archive:
                item = tarfile.TarInfo(name)
                if kind == "link":
                    item.type = tarfile.SYMTYPE
                    item.linkname = "elsewhere"
                archive.addfile(item)
            with (
                tempfile.TemporaryDirectory() as folder,
                patch(
                    "process.container_action.process.check_output",
                    return_value=content.getvalue(),
                ),
                self.assertRaises((ValueError, tarfile.TarError)),
            ):
                action.archive_source(Path(folder), "a" * 40, Path(folder))

    def test_invalid_mode_or_cache_write_refused_before_git(self) -> None:
        env = {
            "CI_CONTAINER_MODE": "isolated-user-test",
            "CI_CONTAINER_TAG": "valid-tag",
            "CI_CONTAINER_SCOPE": "valid-scope",
            "CI_CONTAINER_WRITE": "true",
            "CI_CONTAINER_FILE": "docker/Dockerfile",
        }
        with patch.dict(os.environ, env), patch.object(action, "_git") as git:
            with self.assertRaises(ValueError):
                action.prepare()
            git.assert_not_called()

    def test_isolated_run_binds_image_identity_and_retires(self) -> None:
        cid, revision, run_id = "a" * 64, "b" * 40, "c" * 32
        inspected = json.dumps(
            [
                {
                    "Id": cid,
                    "Config": {"Labels": {"verified.ci.run": run_id}},
                    "State": {
                        "Running": False,
                        "Status": "exited",
                        "ExitCode": 0,
                        "OOMKilled": False,
                        "Error": "",
                    },
                }
            ]
        )

        def launch(
            args: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            Path(args[args.index("--cidfile") + 1]).write_text(cid + "\n")
            self.assertIn("sha256:" + "d" * 64, args)
            self.assertIn("CI_TEST_REVISION=" + revision, args)
            self.assertEqual(args[args.index("--network") + 1], "none")
            return subprocess.CompletedProcess(args, 0)

        tooling = "e" * 40
        outputs = [
            "default",
            "engine",
            "sha256:" + "d" * 64,
            revision,
            tooling,
            inspected,
            "0",
            "engine",
            cid,
        ]
        with (
            patch.dict(
                os.environ,
                {
                    "CI_CONTAINER_TAG": "valid",
                    "GITHUB_SHA": revision,
                    "CI_TOOLING_REVISION": tooling,
                    "CI_CONTAINER_IMAGE_ID": "sha256:" + "d" * 64,
                },
            ),
            patch.object(action, "uuid4", return_value=SimpleNamespace(hex=run_id)),
            patch.object(action, "_output", side_effect=outputs),
            patch.object(
                action, "observe", side_effect=["terminal", "terminal", "absent"]
            ),
            patch("process.container_action.process.run", side_effect=launch),
        ):
            action.run_isolated()

    def test_cleanup_refuses_paths_outside_runner_temp(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            with (
                patch.dict(
                    os.environ,
                    {
                        "RUNNER_TEMP": str(root),
                        "CI_CONTAINER_CONTEXT": str(root / "other"),
                    },
                ),
                self.assertRaises(ValueError),
            ):
                action.cleanup()

    def test_changed_built_image_fails_before_launch(self) -> None:
        env = {
            "CI_CONTAINER_TAG": "valid",
            "GITHUB_SHA": "b" * 40,
            "CI_TOOLING_REVISION": "e" * 40,
            "CI_CONTAINER_IMAGE_ID": "sha256:" + "d" * 64,
        }
        with (
            patch.dict(os.environ, env),
            patch.object(
                action,
                "_output",
                side_effect=["default", "engine", "sha256:" + "f" * 64],
            ),
            patch("process.container_action.process.run") as launch,
            self.assertRaisesRegex(ValueError, "image identity"),
        ):
            action.run_isolated()
        launch.assert_not_called()

    def test_unverified_absence_after_removal_fails_closed(self) -> None:
        cid, revision, run_id, tooling = "a" * 64, "b" * 40, "c" * 32, "e" * 40

        def launch(
            args: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            Path(args[args.index("--cidfile") + 1]).write_text(cid + "\n")
            return subprocess.CompletedProcess(args, 0)

        with (
            patch.dict(
                os.environ,
                {
                    "CI_CONTAINER_TAG": "valid",
                    "GITHUB_SHA": revision,
                    "CI_TOOLING_REVISION": tooling,
                    "CI_CONTAINER_IMAGE_ID": "sha256:" + "d" * 64,
                },
            ),
            patch.object(action, "uuid4", return_value=SimpleNamespace(hex=run_id)),
            patch.object(
                action,
                "_output",
                side_effect=[
                    "default",
                    "engine",
                    "sha256:" + "d" * 64,
                    revision,
                    tooling,
                    "inspection",
                    "0",
                    "engine",
                    cid,
                ],
            ),
            patch.object(action, "verify_terminal"),
            patch.object(
                action, "observe", side_effect=["terminal", "terminal", "unknown"]
            ),
            patch("process.container_action.process.run", side_effect=launch),
            self.assertRaisesRegex(ValueError, "absence is unverified"),
        ):
            action.run_isolated()

    def test_termination_stops_only_the_observed_container_and_fails(self) -> None:
        cid, revision, run_id, tooling = "a" * 64, "b" * 40, "c" * 32, "e" * 40

        def launch(
            args: list[str], **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            Path(args[args.index("--cidfile") + 1]).write_text(cid + "\n")
            signal.raise_signal(signal.SIGTERM)
            raise AssertionError("signal did not interrupt client")

        with (
            patch.dict(
                os.environ,
                {
                    "CI_CONTAINER_TAG": "valid",
                    "GITHUB_SHA": revision,
                    "CI_TOOLING_REVISION": tooling,
                    "CI_CONTAINER_IMAGE_ID": "sha256:" + "d" * 64,
                },
            ),
            patch.object(action, "uuid4", return_value=SimpleNamespace(hex=run_id)),
            patch.object(
                action,
                "_output",
                side_effect=[
                    "default",
                    "engine",
                    "sha256:" + "d" * 64,
                    revision,
                    tooling,
                    "inspection",
                    "137",
                    "engine",
                    cid,
                ],
            ),
            patch.object(action, "verify_terminal", side_effect=ValueError("failed")),
            patch.object(
                action,
                "observe",
                side_effect=["active", "terminal", "terminal", "absent"],
            ),
            patch.object(action, "stop_owned", return_value=True) as stop,
            patch("process.container_action.process.run", side_effect=launch),
            self.assertRaises(ValueError),
        ):
            action.run_isolated()
        self.assertEqual(
            stop.call_args.kwargs, {"expected_label_key": "verified.ci.run"}
        )
        self.assertEqual(stop.call_args.args[0].container_id, cid)


if __name__ == "__main__":
    unittest.main()
