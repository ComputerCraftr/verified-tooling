# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the native callback boundary with disposable stores and fences."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from process import guardian_build as build
from process import guardian_service as service
from process import linux_guardian as guardian

UUID = "e7461234-de7a-4e63-8163-837383a53db9"


class BuildTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.fences = root / "fences"
        self.log = root / "private/log"
        self.cache = root / "parent/log"
        for path in (self.log, self.fences, self.cache, root / "input"):
            path.mkdir(parents=True)
        (root / "boot").write_text("boot")
        raw = b'{"sessions":["First","Second"]}\n'
        (root / "input/request").write_bytes(raw)
        self.enterContext(
            patch.multiple(service, STATE=root, SLOT=root, BOOT=root / "boot")
        )
        self.enterContext(patch.object(service, "trusted"))
        self.enterContext(patch.object(service, "_authority"))
        self.item = service.Permit(
            "a" * 64,
            7,
            "boot",
            4,
            5,
            sha256(raw).hexdigest(),
            time.monotonic_ns() + 10**10,
            "b" * 64,
            "c" * 64,
        )
        service.publish_authorized(self.item, renew=False)
        self.claim = guardian.Claim(self.item.task, 7, 4, 6 << 30, 64, 680)
        (self.fences / "active").write_bytes(json.dumps(asdict(self.item)).encode())
        self.db = self.log / "First.db"
        (self.cache / "Parent.db").write_text("compatible parent")
        (self.cache / "First.db").write_text(UUID)

        fence = guardian.Fence(self.claim, "boot", 7, 8, 9, 10)
        raw = json.dumps(asdict(fence), sort_keys=True).encode()
        (self.fences / (self.claim.name() + ".fence")).write_bytes(raw)

    def retire(self) -> None:
        raw = (self.fences / (self.claim.name() + ".fence")).read_bytes()
        (self.fences / (self.claim.name() + ".retired")).write_bytes(raw)
        (self.fences / (self.claim.name() + ".exit-zero")).write_text(
            self.item.request + ":" + sha256(raw).hexdigest()
        )

    def read_uuid(self, path: Path, name: str) -> str:
        self.assertEqual((path, name), (self.db, "First"))
        return path.read_text()

    def finish(self, target: build.Target) -> bytes:
        return target.finish(
            build_uuid=UUID,
            read_build_uuid=self.read_uuid,
            kernel_capture=b"observed kernel",
        )

    def test_cached_success_with_matching_uuid_is_not_execution(self) -> None:
        target = build.Target(self.item, "First", self.log)
        self.retire()
        reader = Mock(return_value=UUID)
        self.db.write_bytes((self.cache / "First.db").read_bytes())
        with self.assertRaisesRegex(ValueError, "missing fresh target"):
            target.finish(
                build_uuid=UUID,
                read_build_uuid=reader,
                kernel_capture=b"observed kernel",
            )
        reader.assert_not_called()
        with self.assertRaisesRegex(ValueError, "preexisting"):
            build.Target(self.item, "First", self.log)

    def test_new_target_with_reusable_parent_and_renewal(self) -> None:
        target = build.Target(self.item, "First", self.log)
        target.session_setup("First")
        self.db.write_text(UUID)
        self.retire()
        service.publish_authorized(
            replace(self.item, deadline_ns=self.item.deadline_ns + 10**9), renew=True
        )
        header, raw = self.finish(target).split(b"\n", 1)
        self.assertEqual(raw, b"observed kernel")
        self.assertEqual(json.loads(header)["snapshot"], self.item.snapshot)
        self.assertEqual((self.cache / "Parent.db").read_text(), "compatible parent")
        with self.assertRaises(ValueError):
            self.finish(target)

    def test_setup_without_private_record_never_falls_back(self) -> None:
        target = build.Target(self.item, "First", self.log)
        target.session_setup("First")
        self.retire()
        with self.assertRaises(FileNotFoundError):
            self.finish(target)

    def test_target_and_generation_mismatch(self) -> None:
        with self.assertRaisesRegex(ValueError, "unapproved"):
            build.Target(self.item, "Parent", self.log)
        with self.assertRaisesRegex(ValueError, "authority"):
            build.Target(replace(self.item, generation=8), "First", self.log)
        target = build.Target(self.item, "First", self.log)
        with self.assertRaisesRegex(ValueError, "unexpected"):
            target.session_setup("Second")

    def test_unretired_generation(self) -> None:
        target = build.Target(self.item, "First", self.log)
        target.session_setup("First")
        self.db.write_text(UUID)
        with self.assertRaises(FileNotFoundError):
            self.finish(target)

    def test_wrong_record_after_setup(self) -> None:
        target = build.Target(self.item, "First", self.log)
        target.session_setup("First")
        self.db.write_text("old")
        self.retire()
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            self.finish(target)

    def test_setup_after_retirement_rejected(self) -> None:
        target = build.Target(self.item, "First", self.log)
        self.retire()
        with self.assertRaisesRegex(ValueError, "after retirement"):
            target.session_setup("First")

    def test_replaced_forest_rejected_even_with_matching_exit(self) -> None:
        target = build.Target(self.item, "First", self.log)
        target.session_setup("First")
        self.db.write_text(UUID)
        other = guardian.Fence(self.claim, "boot", 7, 88, 99, 101)
        (self.fences / (self.claim.name() + ".fence")).write_text(
            json.dumps(asdict(other), sort_keys=True)
        )
        self.retire()
        with self.assertRaisesRegex(ValueError, "different execution"):
            self.finish(target)
