# SPDX-License-Identifier: BSD-3-Clause
"""Mocked Compose ownership controls; never invoke a container engine."""

from dataclasses import replace
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast
import tempfile
import time
import unittest
from unittest.mock import patch

from process import compose_lifecycle as compose
from process import process_group


class ComposeTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        docker = root / "docker"
        docker.write_text("fixture")
        docker.chmod(0o700)
        source = root / "compose.yml"
        source.write_text("services: {}\n")
        source.chmod(0o600)
        self.profile = compose.ComposeProfile(
            docker,
            root,
            root,
            "fixture-context",
            "engine-1",
            "vtci-" + "a" * 32,
            (
                compose.BoundFile(
                    source, hashlib.sha256(source.read_bytes()).hexdigest()
                ),
            ),
            environment=(("APP_PORT", "8080"),),
        )
        self.live = False
        self.foreign = False
        self.leave_volume = False
        self.leave_image = False
        self.dangling = False
        self.foreign_tag = False
        self.calls: list[tuple[str, ...]] = []

    def docker(
        self, profile: compose.ComposeProfile, argv: tuple[str, ...], timeout: float
    ) -> str:
        self.calls.append(argv)
        if "info" in argv:
            return "engine-1\n"
        if "down" in argv:
            self.live = False
            return ""
        if "image" in argv and "rm" in argv:
            self.dangling = False
            return ""
        kind = next(
            (
                name
                for name in ("container", "network", "volume", "image")
                if name in argv
            ),
            "",
        )
        if "ls" in argv:
            return self.listing(profile, argv, kind)
        if "inspect" in argv:
            if "{{json .RepoTags}}" in argv:
                return json.dumps(["foreign:latest"] if self.foreign_tag else [])
            return json.dumps(
                {
                    "com.docker.compose.project": "other"
                    if self.foreign
                    else profile.project
                }
            )
        raise AssertionError("unexpected command")

    def listing(
        self, profile: compose.ComposeProfile, argv: tuple[str, ...], kind: str
    ) -> str:
        if kind == "image" and "--format" in argv:
            if f"reference={profile.project}-*" in argv and (
                self.live or self.leave_image
            ):
                return profile.project + "-web:latest\n"
            return ""
        if (
            self.live
            or (kind == "volume" and self.leave_volume)
            or (kind == "image" and self.dangling)
        ):
            return {
                "container": "b" * 64,
                "network": "c" * 64,
                "volume": "fixture_db",
                "image": "sha256:" + "d" * 64,
            }[kind] + "\n"
        return ""

    def test_success_and_failed_body_are_retired_with_bound_receipt(self) -> None:
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(self.profile)
            with session:
                self.assertFalse(self.live)
                self.assertIn("/dev/null", session.prefix())
                self.assertEqual(session.environment()["APP_PORT"], "8080")
                self.live = True
                self.assertEqual(session.observe(), 1)
                self.assertIsNone(session.receipt)
            self.assertFalse(self.live)
            self.assertEqual(
                session.receipt,
                compose.ComposeReceipt(
                    self.profile.project,
                    self.profile.context,
                    self.profile.engine_id,
                    (self.profile.files[0].sha256,),
                    1,
                ),
            )
            self.assertTrue(
                any(
                    "--remove-orphans" in command
                    and "--volumes" in command
                    and "--rmi" in command
                    and "local" in command
                    for command in self.calls
                )
            )
            second = compose.DisposableCompose(self.profile)
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                with second:
                    self.live = True
                    raise RuntimeError("fixture failure")
            self.assertIsNone(second.receipt)
            with self.assertRaises(ValueError):
                second.__enter__()

    def test_start_failure_attempts_cleanup_but_cannot_create_receipt(self) -> None:
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(self.profile)
            with self.assertRaises(TimeoutError):
                with session:
                    self.live = True
                    raise TimeoutError("start fixture")
            self.assertFalse(self.live)
            self.assertIsNone(session.receipt)
            with self.assertRaises(ValueError):
                session.__exit__(None, None, None)

    def test_existing_foreign_or_unretired_resources_refuse_success(self) -> None:
        with patch.object(compose, "_run", side_effect=self.docker):
            self.live = True
            with self.assertRaises(ValueError):
                compose.DisposableCompose(self.profile).__enter__()
            self.assertFalse(any("down" in command for command in self.calls))
            self.live = False
            session = compose.DisposableCompose(self.profile)
            with self.assertRaises(ValueError):
                with session:
                    self.live = True
                    self.foreign = True
            self.assertIsNone(session.receipt)
            self.assertTrue(self.live)
            self.foreign = False
            self.live = False
            self.leave_volume = False
            session = compose.DisposableCompose(self.profile)
            with self.assertRaises(RuntimeError):
                with session:
                    self.live = True
                    self.leave_volume = True
            self.assertIsNone(session.receipt)
            self.leave_volume = False
            self.live = False
            session = compose.DisposableCompose(self.profile)
            with self.assertRaises(RuntimeError):
                with session:
                    self.live = True
                    self.leave_image = True
            self.assertIsNone(session.receipt)

    def test_profile_rejects_scope_injection_and_changed_file(self) -> None:
        self.profile.verify()
        for bad in (
            replace(self.profile, project="ordinary-project"),
            replace(self.profile, context="--host=remote"),
            replace(self.profile, environment=(("DOCKER_HOST", "tcp://example"),)),
            replace(self.profile, environment=(("COMPOSE_FILE", "/other"),)),
            replace(self.profile, observation_timeout=0),
        ):
            with self.subTest(profile=bad), self.assertRaises(ValueError):
                bad.verify()
        self.profile.files[0].path.write_text("changed")
        with self.assertRaises(ValueError):
            self.profile.verify()

    def test_deadline_and_duplicate_labels_fail_closed(self) -> None:
        with patch.object(compose, "_run") as run:
            with self.assertRaises(TimeoutError):
                getattr(compose, "_snapshot")(self.profile, time.monotonic() - 1)
            run.assert_not_called()
        with self.assertRaises(ValueError):
            getattr(compose, "_labels")('{"x":"one","x":"two"}')

    def test_changed_engine_refuses_cleanup(self) -> None:
        def run(
            profile: compose.ComposeProfile, argv: tuple[str, ...], timeout: float
        ) -> str:
            if "info" in argv and self.live:
                return "other-engine\n"
            return self.docker(profile, argv, timeout)

        with patch.object(compose, "_run", side_effect=run):
            session = compose.DisposableCompose(self.profile)
            with self.assertRaisesRegex(ValueError, "engine changed"):
                with session:
                    self.live = True
            self.assertTrue(self.live)
            self.assertFalse(any("down" in command for command in self.calls))
            self.assertIsNone(session.receipt)

    def test_generated_override_is_bound_before_use(self) -> None:
        override = self.profile.home / "ports.yml"
        override.write_text("services: {}\n")
        override.chmod(0o600)
        bound = compose.BoundFile(
            override, hashlib.sha256(override.read_bytes()).hexdigest()
        )
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(self.profile)
            with session:
                session.add_file(bound)
                self.assertEqual(session.prefix()[-2:], ("--file", str(override)))
            self.assertEqual(
                session.receipt.file_sha256 if session.receipt else (),
                (self.profile.files[0].sha256, bound.sha256),
            )

    def test_labelled_dangling_image_is_removed_but_foreign_tag_is_not(self) -> None:
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(self.profile)
            with session:
                self.live = True
                self.dangling = True
            self.assertFalse(self.dangling)
            self.assertTrue(
                any("image" in call and "rm" in call for call in self.calls)
            )
            self.calls.clear()
            session = compose.DisposableCompose(self.profile)
            with self.assertRaisesRegex(ValueError, "foreign tags"):
                with session:
                    self.live = True
                    self.dangling = True
                    self.foreign_tag = True
            self.assertFalse(
                any("image" in call and "rm" in call for call in self.calls)
            )
            self.assertIsNone(session.receipt)

    def test_uncertain_client_refuses_teardown(self) -> None:
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(self.profile)
            with self.assertRaises(process_group.GroupUnverified):
                with session:
                    self.live = True
                    raise process_group.GroupUnverified("fixture")
            self.assertFalse(any("down" in call for call in self.calls))
            self.assertTrue(self.live)
            self.assertIsNone(session.receipt)

    def test_profile_repr_and_receipt_exclude_environment_values(self) -> None:
        secret = "synthetic-private-value"
        profile = replace(self.profile, environment=(("APP_SECRET", secret),))
        self.assertNotIn(secret, repr(profile))
        with patch.object(compose, "_run", side_effect=self.docker):
            session = compose.DisposableCompose(profile)
            with session:
                self.live = True
            self.assertNotIn(secret, repr(session.receipt))

    def test_control_command_uses_bounded_supervisor_and_clean_environment(
        self,
    ) -> None:
        def child(argv: tuple[str, ...], **kwargs: object) -> int:
            self.assertEqual(kwargs["timeout"], 7)
            self.assertEqual(kwargs["cleanup_seconds"], 3)
            environment = cast(dict[str, str], kwargs["env"])
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)
            self.assertEqual(environment["APP_PORT"], "8080")
            os.write(cast(int, kwargs["stdout"]), b"fixture\n")
            return 0

        with (
            patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "synthetic"}),
            patch.object(process_group, "run_group", side_effect=child),
        ):
            self.assertEqual(
                getattr(compose, "_run")(self.profile, ("fixture",), 7), "fixture\n"
            )

        def failed(argv: tuple[str, ...], **kwargs: object) -> int:
            os.write(cast(int, kwargs["stderr"]), b"synthetic-private-value")
            return 1

        with patch.object(process_group, "run_group", side_effect=failed):
            with self.assertRaises(RuntimeError) as error:
                getattr(compose, "_run")(self.profile, ("fixture",), 7)
        self.assertNotIn("synthetic-private-value", str(error.exception))

        def oversized(argv: tuple[str, ...], **kwargs: object) -> int:
            os.write(cast(int, kwargs["stdout"]), b"x" * 65537)
            cast(Callable[[], None], kwargs["check"])()
            return 0

        with patch.object(process_group, "run_group", side_effect=oversized):
            with self.assertRaisesRegex(ValueError, "exceeds bound"):
                getattr(compose, "_run")(self.profile, ("fixture",), 7)
