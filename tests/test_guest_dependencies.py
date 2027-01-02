# SPDX-License-Identifier: BSD-3-Clause
"""Offline controls for source-bound guest dependency preparation."""

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from ci_plan import guest_dependencies as deps
from process import python_process as process


def lock_document() -> dict[str, object]:
    integrity = "sha512-" + base64.b64encode(b"a" * 64).decode()
    return {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "fixture"},
            "node_modules/parent": {
                "resolved": "https://registry.npmjs.org/parent/-/parent-1.tgz",
                "integrity": integrity,
            },
            "node_modules/parent/node_modules/child": {"inBundle": True},
        },
    }


def git(root: Path, *args: str) -> None:
    process.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        stdout=process.DEVNULL,
        stderr=process.DEVNULL,
        timeout=15,
    )


class GuestDependenciesTests(unittest.TestCase):
    def test_npm_registry_and_bundled_integrity_fail_closed(self) -> None:
        good = lock_document()
        deps.validate_npm_lock(json.dumps(good).encode())
        for broken in (
            b'{"lockfileVersion":3,"lockfileVersion":3,"packages":{}}',
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"": {}, "node_modules/x": {"inBundle": True}},
                }
            ).encode(),
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {},
                        "node_modules/x": {
                            "resolved": "https://evil.example/x",
                            "integrity": "sha512-"
                            + base64.b64encode(b"a" * 64).decode(),
                        },
                    },
                }
            ).encode(),
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {},
                        "node_modules/x": {
                            "resolved": "https://registry.npmjs.org/x",
                            "integrity": "sha512-bad",
                        },
                    },
                }
            ).encode(),
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"": {}, "node_modules/x": {"link": True}},
                }
            ).encode(),
        ):
            with self.subTest(broken=broken[:50]), self.assertRaises(ValueError):
                deps.validate_npm_lock(broken)

    def test_exact_approved_git_blobs_and_clean_source_required(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            root, donor = base / "source", base / "donor"
            root.mkdir()
            donor.mkdir()
            git(root, "init", "-q")
            git(donor, "init", "-q")
            (donor / "file").write_text("trusted\n")
            git(donor, "add", "file")
            git(donor, "commit", "-qm", "fixture")
            git(
                root,
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                str(donor),
                "verified_tooling",
            )
            files = {
                "stack.yaml": b"resolver: fixture\n",
                "stack.yaml.lock": b"snapshots: []\n",
                "package.yaml": b"name: fixture\n",
                "frontend/package.json": b"{}\n",
                "frontend/package-lock.json": json.dumps(lock_document()).encode(),
            }
            (root / "frontend").mkdir()
            for name, content in files.items():
                (root / name).write_bytes(content)
            git(root, "add", ".gitmodules", "verified_tooling", *files)
            git(root, "commit", "-qm", "fixture")
            expected = {
                name: hashlib.sha256(content).hexdigest()
                for name, content in files.items()
            }
            revision, tree, tooling, actual = deps.source_inputs(root, expected)
            self.assertEqual(actual, files)
            self.assertEqual(len(revision), 40)
            self.assertEqual(len(tree), 40)
            self.assertEqual(len(tooling), 40)
            with self.assertRaisesRegex(ValueError, "approved"):
                deps.source_inputs(root, expected | {"stack.yaml": "0" * 64})
            with self.assertRaisesRegex(ValueError, "manifest"):
                deps.source_inputs(root, {"stack.yaml": expected["stack.yaml"]})
            (root / "stack.yaml").write_text("dirty\n")
            with self.assertRaises(ValueError):
                deps.source_inputs(root, expected)

    def test_untrusted_platform_fails_before_process_or_staging(self) -> None:
        with (
            patch("ci_plan.guest_dependencies.platform.system", return_value="Linux"),
            patch("ci_plan.guest_dependencies._stage") as stage,
            self.assertRaises(PermissionError),
        ):
            deps.prepare(Path("/untrusted"), 1, 1, expected_inputs={})
        stage.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "no-follow descriptor controls")
    def test_staged_inputs_reject_changed_file_and_linked_parent(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            files = {
                "stack.yaml": b"stack",
                "stack.yaml.lock": b"lock",
                "package.yaml": b"pkg",
                "frontend/package.json": b"json",
                "frontend/package-lock.json": b"lock",
            }
            for name, data in (files | deps.INERT_PLACEHOLDERS).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            with patch("ci_plan.guest_dependencies._WORK", root):
                deps.verify_staged_inputs(files)
                (root / "stack.yaml").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    deps.verify_staged_inputs(files)
                (root / "stack.yaml").unlink()
                os.mkfifo(root / "stack.yaml")
                with self.assertRaises(ValueError):
                    deps.verify_staged_inputs(files)
                (root / "stack.yaml").unlink()
                (root / "stack.yaml").write_bytes(files["stack.yaml"])
                (root / "app/main.hs").unlink()
                (root / "app").rmdir()
                (root / "app").symlink_to(root / "test", target_is_directory=True)
                with self.assertRaises(OSError):
                    deps.verify_staged_inputs(files)

    @unittest.skipUnless(os.name == "posix", "POSIX account controls")
    def test_unprivileged_tool_environment(self) -> None:
        env = deps.tool_environment()
        self.assertEqual(env["LC_ALL"], "en_US.UTF-8")
        self.assertEqual(env["LANG"], env["LC_ALL"])
        self.assertEqual(env["npm_config_globalconfig"], "/var/empty/guest.npmrc")
        self.assertNotEqual(
            env["npm_config_globalconfig"], env["npm_config_userconfig"]
        )
        with self.assertRaises(ValueError):
            deps.verify_toolchain(env, 0, 77)
        with (
            patch("ci_plan.guest_dependencies._trusted_tool", return_value="a" * 64),
            patch("ci_plan.guest_dependencies._module") as module,
        ):
            command = module.return_value.check_output
            command.return_value = "invalid"
            with self.assertRaisesRegex(ValueError, "Python version"):
                deps.verify_toolchain(env, 77, 78)
            options = command.call_args.kwargs
            self.assertEqual(
                (
                    options["user"],
                    options["group"],
                    options["extra_groups"],
                    options["cwd"],
                ),
                (77, 78, [], "/"),
            )

    @unittest.skipUnless(os.name == "posix", "POSIX account controls")
    def test_fixed_unprivileged_commands_and_environment(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder).resolve()
            role = SimpleNamespace(
                value="simpletickets-ci", home="/home/simpletickets-ci"
            )
            verify = MagicMock()
            accounts = SimpleNamespace(
                GuestRole=SimpleNamespace(SIMPLETICKETS_CI=role),
                Account=MagicMock(return_value=SimpleNamespace(verify=verify)),
            )
            reaper = SimpleNamespace(descendants=lambda: 0, reap=lambda: None)
            group = SimpleNamespace(run_group=MagicMock(return_value=0))
            modules: dict[str, object] = {
                "process.freebsd_reaper": reaper,
                "process.process_group": group,
                "process.role_accounts": accounts,
                "process.freebsd_application": SimpleNamespace(
                    host_home=lambda: Path("/usr/home/simpletickets-ci")
                ),
            }

            def module(name: str) -> object:
                return modules[name]

            expected = {
                name: "a" * 64
                for name in (
                    "stack.yaml",
                    "stack.yaml.lock",
                    "package.yaml",
                    "frontend/package.json",
                    "frontend/package-lock.json",
                )
            }
            with (
                patch("ci_plan.guest_dependencies._SOURCE", source),
                patch(
                    "ci_plan.guest_dependencies._module",
                    side_effect=module,
                ),
                patch(
                    "ci_plan.guest_dependencies.platform.system", return_value="FreeBSD"
                ),
                patch(
                    "ci_plan.guest_dependencies.platform.release",
                    return_value="15.1-RELEASE",
                ),
                patch(
                    "ci_plan.guest_dependencies.platform.machine", return_value="amd64"
                ),
                patch("ci_plan.guest_dependencies.os.geteuid", return_value=0),
                patch("ci_plan.guest_dependencies._private_directory"),
                patch(
                    "ci_plan.guest_dependencies.source_inputs",
                    return_value=("a" * 40, "b" * 40, "c" * 40, {}),
                ),
                patch("ci_plan.guest_dependencies.verify_toolchain", return_value={}),
                patch("ci_plan.guest_dependencies._stage"),
                patch("ci_plan.guest_dependencies.verify_staged_inputs"),
            ):
                digest = deps.prepare(source, 77, 77, expected_inputs=expected)
                self.assertEqual(len(digest), 64)
                verify.assert_called_once_with()
                self.assertEqual(group.run_group.call_count, 2)
                calls = group.run_group.call_args_list
                self.assertIn("--ignore-scripts", calls[0].args[0][-1])
                self.assertIn("--only-dependencies", calls[1].args[0][-1])
                self.assertIn("--fast", calls[1].args[0][-1])
                self.assertNotIn("SSH_AUTH_SOCK", calls[0].kwargs["env"])
                group.run_group.reset_mock()
                with (
                    patch.object(reaper, "descendants", side_effect=[0, 0, 1]),
                    self.assertRaisesRegex(RuntimeError, "retained descendants"),
                ):
                    deps.prepare(source, 77, 77, expected_inputs=expected)
                self.assertEqual(group.run_group.call_count, 1)


if __name__ == "__main__":
    unittest.main()
