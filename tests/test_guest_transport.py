# SPDX-License-Identifier: BSD-3-Clause
"""Local-only guest transport, source-pin and refusal controls."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_plan import guest, guest_transport as transport, plan


def identity() -> plan.Identity:
    return plan.Identity(
        "a" * 40,
        "b" * 40,
        (("verified_tooling", "c" * 40),),
        "darwin",
        "1",
        "arm64",
        "test",
        (("git", "1"),),
        "source",
        (),
        "checkout",
        None,
        "/source",
        "d" * 64,
    )


class GuestTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.layout = transport.Transport(
            "freebsd",
            "/tmp/asl-ci",
            "/tmp/asl-ci/source",
            "/tmp/asl-ci/source/helper.py",
        )

    def test_cache_commands_and_archive_identity(self) -> None:
        calls: list[list[str]] = []
        transport.send_cache(self.layout, "guest-deps/", calls.append)
        transport.collect(self.layout, "guest-deps/", calls.append)
        self.assertEqual(
            calls[0],
            [
                "rsync",
                "--rsync-path=/usr/local/bin/rsync",
                "-rtp",
                "guest-deps/",
                "freebsd:/tmp/asl-ci/incoming/",
            ],
        )
        self.assertEqual(
            calls[1],
            [
                "ssh",
                "freebsd",
                "/usr/local/bin/python3.12",
                "-B",
                "/tmp/asl-ci/source/helper.py",
                "stage-cache",
            ],
        )
        self.assertEqual(
            calls[2][-2:], ["freebsd:/tmp/asl-ci/outgoing/", "guest-deps/"]
        )
        self.assertEqual(
            transport.archive_key(
                self.layout, lambda _: b"vt-archives-v1-" + b"a" * 64 + b"\n"
            ),
            "vt-archives-v1-" + "a" * 64,
        )
        for value in (b"", b"vt-archives-v1-" + b"A" * 64, b"x" * 1025):

            def capture(_command: list[str]) -> bytes:
                return value

            with self.subTest(value=value), self.assertRaises(ValueError):
                transport.archive_key(self.layout, capture)

    def test_exact_python_profiles(self) -> None:
        layout = transport.Transport(
            "freebsd",
            "/tmp/g",
            "/tmp/g/source",
            "/tmp/g/source/helper.py",
            python="3.13",
        )
        self.assertEqual(
            layout.helper_command("archive-key")[2], "/usr/local/bin/python3.13"
        )
        for value in ("3.11", "3.13;id", "", "3.14"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                transport.Transport(
                    "freebsd",
                    "/tmp/g",
                    "/tmp/g/source",
                    "/tmp/g/source/helper.py",
                    python=value,
                )

    def test_invalid_inputs_never_invoke_transport(self) -> None:
        for peer, root in (
            ("-bad", "/tmp/x"),
            ("server;id", "/tmp/x"),
            ("server", "/tmp/../x"),
            ("server", "/tmp/unsafe name"),
        ):
            with self.subTest(peer=peer, root=root), self.assertRaises(ValueError):
                transport.Transport(
                    peer, root, root + "/source", root + "/source/helper"
                )
        calls: list[list[str]] = []
        for local in ("-bad", "remote:/secret", "../outside", "a\nb"):
            with self.subTest(local=local), self.assertRaises(ValueError):
                transport.send_cache(self.layout, local, calls.append)
        self.assertEqual(calls, [])

    def test_stage_validates_inputs_before_and_after_transport(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / "source"
            source.mkdir()
            calls: list[list[str]] = []
            checks: list[Path] = []

            def fake_stage(
                _source: Path, target: Path, _identity: plan.Identity
            ) -> None:
                (target / ".git").mkdir(parents=True)

            def validate(path: Path) -> None:
                checks.append(path)
                if path != source:
                    pin = json.loads((path / ".git/pin.json").read_bytes())
                    self.assertEqual(pin["revision"], "a" * 40)
                    self.assertEqual((path / ".git/cache-input").read_bytes(), b"scope")

            with (
                patch.object(guest, "stage_checkout", side_effect=fake_stage),
                patch.object(guest, "authenticate_checkout") as authenticate,
            ):
                transport.stage(
                    source,
                    identity(),
                    self.layout,
                    pin_marker="pin.json",
                    markers={"cache-input": b"scope"},
                    validate_inputs=validate,
                    run=calls.append,
                )
                authenticate.assert_called_once_with(source, identity())
            self.assertEqual(checks[0], source)
            self.assertEqual(checks[-1], source)
            self.assertEqual(len(checks), 3)
            self.assertEqual(
                calls[0], ["ssh", "freebsd", "mkdir", "-m", "700", "/tmp/asl-ci"]
            )
            self.assertEqual(calls[1][-1], "freebsd:/tmp/asl-ci/source/")
            with self.assertRaises(ValueError):
                transport.stage(
                    source,
                    identity(),
                    self.layout,
                    pin_marker="../HEAD",
                    markers={},
                    validate_inputs=validate,
                    run=calls.append,
                )

    def test_transport_failure_propagates_and_stops_publication(self) -> None:
        calls: list[list[str]] = []

        def fail(command: list[str]) -> None:
            calls.append(command)
            raise OSError("transport failed")

        with self.assertRaises(OSError):
            transport.collect(self.layout, "guest-deps/", fail)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-1], "stage-cache")
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / "source"
            source.mkdir()

            def fake_stage(
                _source: Path, target: Path, _identity: plan.Identity
            ) -> None:
                (target / ".git").mkdir(parents=True)
                (target / ".git/HEAD").write_text("immutable")

            with patch.object(guest, "stage_checkout", side_effect=fake_stage):
                with self.assertRaises(FileExistsError):
                    transport.stage(
                        source,
                        identity(),
                        self.layout,
                        pin_marker="HEAD",
                        markers={},
                        validate_inputs=lambda _: None,
                        run=calls.append,
                    )
            self.assertEqual(len(calls), 1)

    def test_verify_pin_requires_exact_tree_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".git").mkdir()
            pin = root / ".git/pin.json"
            expected = identity()
            document = json.dumps(
                dict(
                    revision=expected.revision, tree=expected.tree, links=expected.links
                )
            ).encode()
            pin.write_bytes(document)
            with patch.object(guest, "source_identity", return_value=expected):
                self.assertEqual(
                    transport.verify_staged_source(
                        root, "pin.json", frozenset({"verified_tooling"})
                    ),
                    expected,
                )
                pin.write_text(
                    '{"revision":"'
                    + "a" * 40
                    + '","revision":"'
                    + "a" * 40
                    + '","tree":"'
                    + "b" * 40
                    + '","links":[]}'
                )
                with self.assertRaises(ValueError):
                    transport.verify_staged_source(
                        root, "pin.json", frozenset({"verified_tooling"})
                    )
                pin.write_bytes(document.replace(b"b" * 40, b"e" * 40))
                with self.assertRaises(ValueError):
                    transport.verify_staged_source(
                        root, "pin.json", frozenset({"verified_tooling"})
                    )

    def test_report_requires_executable_and_valid_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            wrapper = Path(temporary) / "freebsd"
            wrapper.write_text("#!/bin/sh\n")
            wrapper.chmod(0o700)
            values: list[tuple[str, str]] = []
            transport.report(
                wrapper,
                "true",
                "FreeBSD prepared image exact hit",
                lambda key, line: values.append((key, line)),
            )
            self.assertEqual(
                values[1],
                ("GITHUB_STEP_SUMMARY", "FreeBSD prepared image exact hit: true"),
            )
            with self.assertRaises(ValueError):
                transport.report(wrapper, "maybe", "label", lambda _key, _line: None)
