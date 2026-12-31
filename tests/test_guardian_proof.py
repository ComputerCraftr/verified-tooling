# SPDX-License-Identifier: BSD-3-Clause
"""Inert records and user-owned files only. Never start the privileged service."""

from dataclasses import asdict, replace
import json
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from git_support import guardian_receipt as adapter
from git_support.source_revision import wire
from process import guardian_seal as seal, guardian_service as service


@unittest.skipUnless(sys.platform == "linux", "Linux guardian only")
class ProofControls(unittest.TestCase):
    def test_runtime_mount(self) -> None:
        mount = "14 13 7:0 / /fixture ro,nodev,nosuid - squashfs /dev/loop0 ro"
        root = Path("/fixture")
        seal.runtime_mount(root, mount)
        for bad in [
            mount.replace("ro,", "rw,"),
            mount.replace("squashfs", "tmpfs"),
            mount + "\n" + mount.replace("/fixture", "/fixture/other"),
            "",
        ]:
            with self.assertRaises(ValueError):
                seal.runtime_mount(root, bad)

    def test_tree_binds_contents_mode_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "entry"
            f.write_bytes(b"a")
            f.chmod(0o500)
            with patch.object(seal, "_owned", return_value=True):
                expected = seal.measure(root)
                f.chmod(0o400)
                self.assertNotEqual(expected, seal.measure(root))
                f.chmod(0o500)
                f.chmod(0o700)
                f.write_bytes(b"b")
                f.chmod(0o500)
                self.assertNotEqual(expected, seal.measure(root))
                (root / "link").symlink_to(f)
                with self.assertRaises(ValueError):
                    seal.measure(root)
                (root / "link").unlink()
                (root / "link").hardlink_to(f)
                with self.assertRaises(ValueError):
                    seal.measure(root)

    def test_replaced_regular_file_refused_before_read(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(seal, "_owned", return_value=True),
        ):
            root = Path(tmp)
            source = root / "entry"
            source.write_bytes(b"aaa")
            source.chmod(0o600)
            original = os.open

            def replace_file(path: Path, flags: int) -> int:
                other = root / "other"
                other.write_bytes(b"bbb")
                other.chmod(0o600)
                os.replace(other, source)
                return original(path, flags)

            with (
                patch.object(os, "open", side_effect=replace_file),
                self.assertRaisesRegex(ValueError, "seal file replaced"),
            ):
                seal.measure(root)

    def test_issuance_and_bound_renewal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fences").mkdir()
            now = time.monotonic_ns()
            item = service.Permit(
                "a" * 64,
                1,
                service.BOOT.read_text().strip(),
                13,
                47,
                "b" * 64,
                now + 10**10,
                "c" * 64,
                "d" * 64,
            )
            with (
                patch.object(service, "STATE", root),
                patch.object(service, "trusted"),
                patch.object(service, "_authority"),
            ):
                service.publish_authorized(item, renew=False)
                with self.assertRaises(FileExistsError):
                    service.publish_authorized(item, renew=False)
                fresh = replace(item, deadline_ns=now + 20 * 10**9)
                service.publish_authorized(fresh, renew=True)
                for changed in (
                    replace(fresh, runtime="e" * 64),
                    replace(fresh, snapshot="e" * 64),
                    replace(fresh, owner=14),
                    replace(fresh, generation=2),
                ):
                    with self.assertRaises(ValueError):
                        service.publish_authorized(
                            replace(changed, deadline_ns=now + 30 * 10**9), renew=True
                        )
                with (
                    patch.object(
                        time, "monotonic_ns", return_value=fresh.deadline_ns + 1
                    ),
                    self.assertRaises(ValueError),
                ):
                    service.publish_authorized(
                        replace(fresh, deadline_ns=now + 40 * 10**9), renew=True
                    )
                self.assertEqual(service.permit(), fresh)

    def test_nonprivileged_issuer_denied(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("requires ordinary user")
        with self.assertRaises(PermissionError):
            service.publish_authorized(
                service.Permit(
                    "a" * 64, 1, "boot", 12, 10, "b" * 64, 1, "c" * 64, "d" * 64
                ),
                renew=False,
            )

    def test_review_needs_matching_retirement(self) -> None:
        item = service.Permit(
            "a" * 64,
            1,
            service.BOOT.read_text().strip(),
            13,
            47,
            "b" * 64,
            time.monotonic_ns() + 10**10,
            "c" * 64,
            "d" * 64,
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(service, "STATE", Path(tmp)),
            patch.object(service, "trusted"),
            patch.object(service, "_authority"),
        ):
            store = Path(tmp) / "fences"
            store.mkdir()
            service.publish_authorized(item, renew=False)
            (store / "active").write_bytes(json.dumps(asdict(item)).encode())
            name = item.task + "-1"
            with self.assertRaises(FileNotFoundError):
                service.accept_review(item, report_sha256="e" * 64, group=1)
            (store / (name + ".exit-zero")).write_bytes(item.request.encode())
            (store / (name + ".fence")).write_bytes(b"old")
            (store / (name + ".retired")).write_bytes(b"new")
            with self.assertRaisesRegex(ValueError, "retirement fence"):
                service.accept_review(item, report_sha256="e" * 64, group=1)
            self.assertFalse((Path(tmp) / "results").exists())

    def test_independent_review(self) -> None:
        ids = dict(source="1" * 40, tree="2" * 40, pin="3" * 40)
        request: dict[str, object] = dict(
            **ids,
            base="4" * 40,
            sessions=["Fixture"],
            root="/fixture",
            scratch="/scratch",
            timeout=680,
            session_timeout=300,
            threads=4,
        )
        key = sha256(wire(request)).hexdigest()
        common = dict(task="a" * 64, generation=2, request=key)
        row = dict(name="Fixture", theories=["Fixture.T"])
        evidence = {
            name: wire(
                dict(**common, kind=name, **row, passed=True, capture_sha256="e" * 64)
            )
            for name in ("kernel", "afp")
        }
        audit = wire(
            dict(
                **common,
                kind="dependencies",
                sessions=["Fixture"],
                passed=True,
                **ids,
                runtime_sha256="a" * 64,
                snapshot_sha256="b" * 64,
                dependencies_sha256="c" * 64,
            )
        )
        report = dict(
            **ids,
            dependency_audit_sha256=sha256(audit).hexdigest(),
            sessions=[
                dict(
                    **row,
                    kernel_sha256=sha256(evidence["kernel"]).hexdigest(),
                    afp_sha256=sha256(evidence["afp"]).hexdigest(),
                )
            ],
        )
        accepted = wire(dict(**common, report=sha256(wire(report)).hexdigest()))
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(service, "STATE", Path(tmp)),
            patch.object(service, "trusted"),
            patch.object(adapter, "_controller"),
        ):
            folder = Path(tmp) / "results" / key

            def submit(raw: bytes) -> None:
                self.assertEqual(raw, wire(request))
                folder.mkdir(parents=True)
                for k, value in evidence.items():
                    (folder / ("0." + k)).write_bytes(value)
                (folder / "audit").write_bytes(audit)
                (folder / "accepted").write_bytes(accepted)

            with patch.object(service, "submit", side_effect=submit) as submitter:
                self.assertEqual(adapter.execute("run", wire(request)), wire(report))
                with self.assertRaises(ValueError):
                    adapter.execute("run", wire(request))
                check = wire(dict(**request, receipt=report))
                self.assertEqual(adapter.execute("validate", check), wire(report))
                with self.assertRaises(ValueError):
                    adapter.execute("validate", wire(dict(**request, receipt={})))
                for name in ("0.afp", "0.kernel", "audit", "accepted"):
                    path = folder / name
                    data = path.read_bytes()
                    path.write_bytes(data.replace(b'"generation":2', b'"generation":3'))
                    with self.assertRaises(ValueError):
                        adapter.execute("validate", check)
                    path.write_bytes(data)
                (folder / "accepted").unlink()
                with self.assertRaises(FileNotFoundError):
                    adapter.execute("validate", check)
                submitter.assert_called_once()

    def test_revocation_fences_exact_generation_across_renewals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "fences"
            store.mkdir()
            first = service.Permit(
                "a" * 64,
                7,
                service.BOOT.read_text().strip(),
                11,
                13,
                "b" * 64,
                time.monotonic_ns() + 10**10,
                "c" * 64,
                "d" * 64,
            )
            later = replace(first, deadline_ns=first.deadline_ns + 10**9)
            with (
                patch.object(service, "STATE", Path(tmp)),
                patch.object(service, "trusted"),
                patch.object(service, "_authority"),
            ):
                service.publish_authorized(first, renew=False)
                service.publish_authorized(later, renew=True)
                for other in (
                    replace(first, generation=8),
                    replace(first, ticks=9),
                    replace(first, request="e" * 64),
                ):
                    with self.assertRaises(PermissionError):
                        service.revoke_authorized(other)
                self.assertEqual(service.permit(), later)
                (store / "active").write_bytes(b"held")
                service.revoke_authorized(first)
                service.revoke_authorized(later)
                with self.assertRaises(PermissionError):
                    service.permit()
                with self.assertRaises(PermissionError):
                    service.publish_authorized(
                        replace(later, deadline_ns=later.deadline_ns + 1), renew=True
                    )
                with self.assertRaises(PermissionError):
                    service.accept_review(later, report_sha256="e" * 64, group=3)
                self.assertEqual((store / "active").read_bytes(), b"held")
                self.assertTrue((store / "permit").is_file())

    def test_bounded_seal_scans(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(seal, "_owned", return_value=True),
        ):
            root = Path(tmp)
            for name in ("a", "b"):
                (root / name).write_bytes(b"aa")
                (root / name).chmod(0o600)
            with (
                patch.object(seal, "MAX_BYTES", 3),
                self.assertRaisesRegex(ValueError, "byte limit"),
            ):
                seal.measure(root)
            with (
                patch.object(seal, "MAX_NODES", 1),
                self.assertRaisesRegex(ValueError, "node limit"),
            ):
                seal.measure(root)
            with (
                patch.object(
                    time, "monotonic_ns", side_effect=[1, 2, 3, 4, 5, 6, 7, 8]
                ),
                self.assertRaises(TimeoutError),
            ):
                seal.measure(root, deadline_ns=7)
            with patch.object(seal, "MAX_SCAN_NS", 0), self.assertRaises(TimeoutError):
                seal.measure(root)
