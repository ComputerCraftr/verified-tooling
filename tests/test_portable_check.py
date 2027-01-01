# SPDX-License-Identifier: BSD-3-Clause
"""Check the signed profile boundary before execution."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from git_support import portable_profile
from git_support.portable_check import (
    request,
    unpack,
    identify,
    verify_tooling_pin,
    verify_selection,
)
from git_support.source_revision import Repository, wire


class PortableProfileTests(unittest.TestCase):
    def test_approved_published_tooling_ancestry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            tooling = root / "verified_tooling"
            tooling.mkdir()

            def git(path: Path, *args: str) -> str:
                return subprocess.check_output(
                    ["git", "-C", str(path), *args], text=True
                ).strip()

            for path, origin in (
                (root, "https://github.com/example/project.git"),
                (tooling, "https://github.com/ComputerCraftr/verified-tooling.git"),
            ):
                git(path, "init", "-q")
                git(path, "remote", "add", "origin", origin)
            commits: list[str] = []
            for index in range(4):
                (tooling / "file").write_text(str(index))
                git(tooling, "add", "file")
                git(
                    tooling,
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-qm",
                    str(index),
                )
                commits.append(git(tooling, "rev-parse", "HEAD"))
            repo = Repository(root, "https://github.com/example/project.git", "a" * 40)
            data: dict[str, object] = dict(
                inventory_mode="source-v2",
                pin=commits[0],
                approved_pin=commits[2],
                tooling_origin="https://github.com/ComputerCraftr/verified-tooling.git",
            )
            sources: list[str] = []
            for pin in commits:
                git(
                    root,
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "160000",
                    pin,
                    "verified_tooling",
                )
                git(
                    root,
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-qm",
                    pin,
                )
                sources.append(git(root, "rev-parse", "HEAD"))
            git(root, "update-ref", "refs/remotes/origin/main", sources[-1])
            repo = Repository(root, repo.origin, sources[0])
            caps = dict(cpu=1, disk=2048, memory=4096, timeout=20)
            profile = data | dict(
                driver="cargo",
                rust="1.90.0",
                features=[],
                selectors={"lib": ["case"]},
                lib_prefix="module::",
                lock_sha256="1" * 64,
                caps=caps,
            )
            declaration = wire(profile).decode().rstrip()
            verify_selection(declaration, caps, False)
            with self.assertRaises(ValueError):
                verify_selection(declaration, caps | {"cpu": 2}, False)
            with self.assertRaises(ValueError):
                verify_selection(
                    wire(profile | dict(role="private", paths=["src/main.rs"]))
                    .decode()
                    .rstrip(),
                    caps,
                    True,
                )
            with patch.object(Repository, "refresh", return_value=commits[3]):
                for index in (1, 2):
                    ids = identify(repo, declaration, sources[index])
                    envelope = request(ids) | caps
                    raw = unpack(wire(envelope).rstrip(), data | {"caps": caps})
                    self.assertEqual(repo.check(raw, fetch=False), ids)
                    self.assertEqual(
                        identify(repo, declaration, sources[index]),
                        repo.identify(sources[index]),
                    )
                with self.assertRaises(subprocess.CalledProcessError):
                    identify(repo, declaration, sources[3])
                verify_tooling_pin(repo, data, commits[1])
                verify_tooling_pin(repo, data, commits[2])
                with self.assertRaises(subprocess.CalledProcessError):
                    verify_tooling_pin(repo, data, commits[3])
            with patch.object(Repository, "refresh", return_value=commits[1]):
                with self.assertRaises(subprocess.CalledProcessError):
                    verify_tooling_pin(repo, data, commits[1])
            wrong_origin = data | {
                "tooling_origin": "https://github.com/example/wrong.git"
            }
            with self.assertRaises(ValueError):
                verify_tooling_pin(repo, wrong_origin, commits[1])

    def test_reject_scope_changes(self) -> None:
        caps = dict(cpu=1, disk=2048, memory=4096, timeout=20)
        options: dict[str, object] = dict(
            driver="unittest",
            modules=["suite.test_ok"],
            python="3.12",
            dependency="sample==1",
            pin="a" * 40,
            caps=caps,
            expected_count=1,
            ids_sha256="1" * 64,
        )
        declaration = wire(options).decode().rstrip()
        verify_selection(declaration, caps, False)
        evolving = options | {
            "inventory_mode": "source-v2",
            "approved_pin": "b" * 40,
            "tooling_origin": "https://github.com/ComputerCraftr/verified-tooling.git",
        }
        verify_selection(wire(evolving).decode().rstrip(), caps, False)
        with self.assertRaises(ValueError):
            verify_selection(
                wire(evolving | {"approved_pin": "bad"}).decode().rstrip(), caps, False
            )
        with self.assertRaises(ValueError):
            verify_selection(declaration, caps | {"cpu": 2}, False)
        with self.assertRaises(ValueError):
            verify_selection(declaration, caps, True)
        for field, value in (
            ("pin", "BAD"),
            ("modules", ["--help"]),
            ("argv", ["run"]),
            ("expected_count", 0),
        ):
            with self.assertRaises(ValueError):
                verify_selection(
                    wire(options | {field: value}).decode().rstrip(), caps, False
                )

    def test_opaque_profile_binding(self) -> None:
        caps = dict(cpu=1, memory=1024, disk=1024, timeout=60)
        ids = dict(source="1" * 40, tree="2" * 40, pin="3" * 40, bundle="4" * 64)
        packet = request(ids) | caps
        for driver in ("unittest", "cargo"):
            data: dict[str, object] = dict(
                driver=driver, inventory_mode="source-v2", caps=caps
            )
            raw = wire(packet).rstrip()
            legacy = wire(ids | caps).rstrip()
            self.assertEqual(unpack(raw, data), legacy)
            self.assertEqual(unpack(legacy, data), legacy)
            edits: tuple[dict[str, object], ...] = (
                dict(subject="b" * 40),
                dict(request="00"),
                dict(request="a" * 2050),
                dict(cpu=True),
                dict(argv=["sh"]),
                dict(env={}),
            )
            for edit in edits:
                with self.assertRaises(ValueError):
                    unpack(wire(packet | edit).rstrip(), data)
            profile = dict(
                capability="portable-check-v1",
                revision=1,
                inputs=dict(
                    selection=wire(data | {"approved_pin": "a" * 40}).decode().rstrip()
                ),
            )
            self.assertTrue(portable_profile.eligible(profile))
            updated = portable_profile.release_contract(
                profile, dict(reviewed_pin="b" * 40)
            )
            self.assertTrue(portable_profile.changed(profile, updated))
            with self.assertRaises(ValueError):
                portable_profile.changed(profile, updated | dict(revision=3))
