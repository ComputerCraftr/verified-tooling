# SPDX-License-Identifier: BSD-3-Clause
"""Inert boundary controls. They neither run the JVM nor certify an Isabelle build."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from git_support import guardian_native as native
from git_support import guardian_observer as observer
from git_support.source_revision import wire


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


class NativeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = wire(
            [
                "isabelle-dependencies-v1",
                ["Target"],
                [
                    ["Parent", list[str](), "1" * 64, list[object]()],
                    ["Target", ["Parent"], "2" * 64, [["Target.A", ["Parent.B"]]]],
                ],
            ]
        ).rstrip()
        request = wire(
            dict(
                source="1" * 40,
                tree="2" * 40,
                base="3" * 40,
                pin="4" * 40,
                root="/input/checkout",
                scratch="/work",
                sessions=["Target"],
                threads=4,
                session_timeout=300,
                timeout=680,
            )
        )
        self.scope = observer.Scope(
            request,
            "5" * 64,
            7,
            "6" * 64,
            "7" * 64,
            digest(self.graph),
            (observer.SessionScope("Target", ("Target.A",)),),
        )
        self.retirement = digest(request).encode() + b":" + b"8" * 64
        uuid = "4efed636-41ee-4724-a3ac-329a48381f02"
        self.header = wire(
            dict(
                session="Target",
                build_uuid=uuid,
                task=self.scope.task,
                generation=7,
                request=digest(request),
                snapshot=self.scope.snapshot_sha256,
                runtime=self.scope.runtime_sha256,
                retirement_sha256=digest(self.retirement),
            )
        )
        self.rules = ("bad_style_command", "unfinished_proof")
        self.packet: list[object] = [
            "isabelle-target-v1",
            "Target",
            uuid,
            0,
            list(self.rules),
            0,
            0,
            [["Target.A", "a" * 64, "b" * 64, list[object]()]],
        ]

    def collect(self, *frames: bytes) -> native.NativeCapture:
        return native.collect(
            self.scope,
            graph=self.graph,
            dependency_exit=0,
            retirement=self.retirement,
            mandatory=self.rules,
            frames=frames,
        )

    def frame(self) -> bytes:
        return self.header + wire(self.packet).rstrip()

    def test_ordered_capture_binds_actual_bytes(self) -> None:
        frame = self.frame()
        capture = self.collect(frame)
        observed = capture.observation.sessions[0]
        kernel, afp = capture.sessions[0]
        self.assertEqual(kernel, frame)
        self.assertEqual(observed.kernel_capture_sha256, digest(kernel))
        self.assertEqual(observed.afp_capture_sha256, digest(afp))
        self.assertEqual(json.loads(afp)["theories"], self.packet[7])
        self.assertEqual(capture.dependencies, self.graph)
        self.assertTrue(observer.observe(self.scope, capture.observation).accepted)

    def test_replayed_generation_snapshot_and_retirement(self) -> None:
        frame = self.frame()
        original = self.scope
        for changed in (
            replace(original, generation=8),
            replace(original, snapshot_sha256="9" * 64),
            replace(original, runtime_sha256="a" * 64),
        ):
            self.scope = changed
            with self.assertRaises(ValueError):
                self.collect(frame)
        self.scope = original
        self.retirement = self.retirement[:65] + b"f" * 64
        with self.assertRaises(ValueError):
            self.collect(frame)

    def test_cached_missing_duplicate_or_wrong_target(self) -> None:
        frame = self.frame()
        for frames in ((), (frame, frame)):
            with self.assertRaises(ValueError):
                self.collect(*frames)
        mutations: tuple[tuple[int, object], ...] = (
            (1, "Parent"),
            (2, "not-a-uuid"),
            (3, 1),
            (3, False),
            (4, ["unfinished_proof"]),
            (5, 1),
            (6, 1),
            (7, list[object]()),
            (7, [["Parent.B", "a" * 64, "b" * 64, list[object]()]]),
            (
                7,
                [
                    [
                        "Target.A",
                        "a" * 64,
                        "b" * 64,
                        [["unfinished_proof", "error", 0, 1]],
                    ]
                ],
            ),
        )
        for idx, value in mutations:
            old = self.packet[idx]
            self.packet[idx] = value
            with self.subTest(field=idx, value=value), self.assertRaises(ValueError):
                self.collect(self.frame())
            self.packet[idx] = old

    def test_wrong_graph_and_missing_parent(self) -> None:
        self.graph = wire(
            [
                "isabelle-dependencies-v1",
                ["Target"],
                [["Target", ["Parent"], "2" * 64, [["Target.A", ["Parent.B"]]]]],
            ]
        ).rstrip()
        with self.assertRaises(ValueError):
            self.collect(self.frame())
        self.scope = replace(self.scope, dependencies_sha256=digest(self.graph))
        with self.assertRaisesRegex(ValueError, "incomplete session graph"):
            self.collect(self.frame())
