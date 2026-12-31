# SPDX-License-Identifier: BSD-3-Clause
"""The observer compares protected captures to independent expected scope."""

from dataclasses import replace
from hashlib import sha256
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from git_support import guardian_observer as observer
from git_support import guardian_receipt
from git_support.source_revision import wire


class GuardianObserverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.request = wire(
            dict(
                source="1" * 40,
                tree="2" * 40,
                pin="3" * 40,
                base="4" * 40,
                root="/source",
                scratch="/scratch",
                sessions=["First", "Second"],
                threads=4,
                session_timeout=300,
                timeout=680,
            )
        )
        self.scope = observer.Scope(
            self.request,
            "a" * 64,
            1,
            "b" * 64,
            "c" * 64,
            "d" * 64,
            (
                observer.SessionScope("First", ("First.A", "First.B")),
                observer.SessionScope("Second", ("Second.C",)),
            ),
        )
        sessions = tuple(
            observer.SessionObservation(
                s.name, s.theories, s.theories, 0, 0, 0, "e" * 64, "f" * 64
            )
            for s in self.scope.sessions
        )
        self.capture = observer.Observation(
            sha256(self.request).hexdigest(),
            self.scope.task,
            self.scope.generation,
            self.scope.runtime_sha256,
            self.scope.snapshot_sha256,
            self.scope.dependencies_sha256,
            0,
            sessions,
        )

    def test_records_match_existing_reconstructor(self) -> None:
        result = observer.observe(self.scope, self.capture)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "audit").write_bytes(result.audit)
            (folder / "accepted").write_bytes(result.accepted)
            for index, (kernel, afp) in enumerate(result.sessions):
                (folder / f"{index}.kernel").write_bytes(kernel)
                (folder / f"{index}.afp").write_bytes(afp)
            # Filesystem ownership enforcement is separately exercised by the
            # guardian adapter; this checks exact canonical record parity.
            with patch.object(guardian_receipt.service, "trusted"):
                self.assertEqual(
                    wire(
                        guardian_receipt.reconstruct(json.loads(self.request), folder)
                    ),
                    result.report,
                )
                for name, field in (
                    ("audit", "runtime_sha256"),
                    ("0.kernel", "capture_sha256"),
                ):
                    path = folder / name
                    original = path.read_bytes()
                    document = json.loads(original)
                    for value in (None, "0" * 64):
                        changed = dict(document)
                        if value is None:
                            del changed[field]
                        else:
                            changed[field] = value
                        path.write_bytes(wire(changed))
                        with self.assertRaises(ValueError):
                            guardian_receipt.reconstruct(
                                json.loads(self.request), folder
                            )
                    path.write_bytes(original)

    def test_missing_reordered_failed_and_foreign_capture_rejected(self) -> None:
        first, second = self.capture.sessions
        changes = (
            replace(self.capture, task="9" * 64),
            replace(self.capture, generation=2),
            replace(self.capture, request_sha256="9" * 64),
            replace(self.capture, runtime_sha256="9" * 64),
            replace(self.capture, snapshot_sha256="9" * 64),
            replace(self.capture, dependencies_sha256="9" * 64),
            replace(self.capture, dependency_exit=1),
            replace(self.capture, sessions=(first,)),
            replace(self.capture, sessions=(second, first)),
            replace(
                self.capture,
                sessions=(replace(first, kernel_theories=("First.A",)), second),
            ),
            replace(
                self.capture,
                sessions=(replace(first, afp_theories=("First.B", "First.A")), second),
            ),
            replace(self.capture, sessions=(replace(first, kernel_exit=1), second)),
            replace(self.capture, sessions=(replace(first, afp_exit=1), second)),
            replace(self.capture, sessions=(replace(first, afp_findings=1), second)),
            replace(
                self.capture, sessions=(replace(first, afp_capture_sha256=""), second)
            ),
            replace(
                self.capture,
                sessions=(replace(first, afp_capture_sha256="0" * 64), second),
            ),
        )
        for capture in changes:
            with self.subTest(capture=capture), self.assertRaises(ValueError):
                observer.observe(self.scope, capture)

    def test_capture_changes_accepted_digest(self) -> None:
        original = observer.observe(self.scope, self.capture)
        first, second = self.capture.sessions
        for changed in (
            replace(first, kernel_capture_sha256="1" * 64),
            replace(first, afp_capture_sha256="1" * 64),
        ):
            result = observer.observe(
                self.scope, replace(self.capture, sessions=(changed, second))
            )
            self.assertNotEqual(result.accepted, original.accepted)

    def test_expected_inventory_cannot_be_empty_or_duplicated(self) -> None:
        for theories in ((), ("First.A", "First.A")):
            scope = replace(
                self.scope,
                sessions=(
                    replace(self.scope.sessions[0], theories=theories),
                    self.scope.sessions[1],
                ),
            )
            with self.subTest(theories=theories), self.assertRaises(ValueError):
                observer.observe(scope, self.capture)
