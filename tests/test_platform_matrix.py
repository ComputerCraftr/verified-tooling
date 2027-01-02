# SPDX-License-Identifier: BSD-3-Clause
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import tempfile
from typing import Any, cast
import unittest

import yaml

from ci_plan.guest_cache import REGISTRY
from ci_plan.guest_cache_session import verify_copyback
from ci_plan.guest_identity import GuestIdentity, lock_digest
from ci_plan.matrix_targets import workflow_targets
from ci_plan.platform_matrix import Platform, archive_key, matrix, transfer_archives
from git_support.workflow_preflight import workflow_document
from process import python_process as process


GUEST = Platform("freebsd", "15.1", "3.12", "pkg", "process")


class PlatformTests(unittest.TestCase):
    def test_published_matrix_distinguishes_guest_from_host(self) -> None:
        data = (
            Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
        ).read_bytes()
        jobs = cast(dict[str, Any], workflow_document(data)["jobs"])
        rows = jobs["cross-platform"]["strategy"]["matrix"]["include"]
        self.assertEqual(
            rows,
            matrix(
                (
                    Platform("linux", "host", "3.12", "1.101.0", "full"),
                    Platform("macos", "host", "3.14", "host", "process"),
                    Platform("windows", "host", "3.12", "host", "process"),
                    GUEST,
                )
            ),
        )
        names = workflow_targets(data, {"cross-platform"})["cross-platform"]
        self.assertEqual(len(set(names)), 4)
        self.assertIn("Cross-platform (freebsd 15.1, x86_64)", names)
        self.assertEqual(
            jobs["verdict"]["needs"], ["selection", "docs", "cross-platform"]
        )
        with self.assertRaises(ValueError):
            matrix((GUEST, GUEST))
        self.assertEqual(len(matrix((GUEST, replace(GUEST, release="14.5")))), 2)

    def test_action_profile_validation_and_fixed_commands(self) -> None:
        path = (
            Path(__file__).resolve().parents[1] / ".github/actions/freebsd/action.yml"
        )
        action = cast(
            dict[str, Any], yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        )
        inputs = cast(dict[str, Any], action["inputs"])
        self.assertEqual(inputs["python"]["default"], "3.12")
        self.assertEqual(inputs["toolchain"]["default"], "rust")
        steps = cast(dict[str, Any], action["runs"])["steps"]
        script = steps[0]["run"]
        for release, arch, python, expected in (
            ("14.5", "x86_64", "3.12", 0),
            ("14.5", "x86_64", "3.13", 0),
            ("14.4", "x86_64", "3.12", 1),
            ("15.1", "x86_64", "3.12", 0),
            ("15.1", "x86_64", "3.13", 0),
            ("15.1", "x86_64", "3.12;id", 1),
            ("15.2", "x86_64", "3.12", 1),
            ("15.1", "arm64", "3.12", 1),
        ):
            with tempfile.NamedTemporaryFile() as output:
                result = process.run(
                    ["bash", "-c", script],
                    env=os.environ
                    | {
                        "GUEST_RELEASE": release,
                        "GUEST_ARCH": arch,
                        "GUEST_PYTHON": python,
                        "GUEST_TOOLCHAIN": "rust",
                        "CACHE_WRITER_REPOSITORY": "",
                        "GITHUB_OUTPUT": output.name,
                    },
                    capture_output=True,
                )
            self.assertEqual(result.returncode, expected)
        config = steps[1]["with"]
        self.assertIn("${{ inputs.release }}", config["cache-after-prepare-key-suffix"])
        self.assertIn("313-bash", config["cache-after-prepare-key-suffix"])
        self.assertIn("python313 bash", config["prepare"])
        self.assertNotIn("py313-pip", config["prepare"])
        self.assertIn("python312 py312-pip", config["prepare"])
        self.assertNotIn("${{ inputs.python }}", config["prepare"])

    def test_python_cxx_profile_is_bounded_and_has_distinct_prepare(self) -> None:
        path = (
            Path(__file__).resolve().parents[1] / ".github/actions/freebsd/action.yml"
        )
        action = cast(
            dict[str, Any], yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        )
        steps = action["runs"]["steps"]
        for release, arch, python, toolchain, expected in (
            ("15.1", "x86_64", "3.12", "python-cxx", 0),
            ("14.5", "x86_64", "3.12", "python-cxx", 1),
            ("15.1", "x86_64", "3.13", "python-cxx", 1),
            ("15.1", "arm64", "3.12", "python-cxx", 1),
            ("15.1", "x86_64", "3.12", "python-cxx;id", 1),
        ):
            with tempfile.NamedTemporaryFile() as output:
                result = process.run(
                    ["bash", "-c", steps[0]["run"]],
                    env=os.environ
                    | {
                        "GUEST_RELEASE": release,
                        "GUEST_ARCH": arch,
                        "GUEST_PYTHON": python,
                        "GUEST_TOOLCHAIN": toolchain,
                        "CACHE_WRITER_REPOSITORY": "",
                        "GITHUB_OUTPUT": output.name,
                    },
                    capture_output=True,
                )
            self.assertEqual(result.returncode, expected)
        config = steps[1]["with"]
        key = config["cache-after-prepare-key-suffix"]
        self.assertIn("inputs.toolchain == 'python-cxx' && 'python-cxx' || 'rust'", key)
        for toolchain in ("rust", "python-cxx"):
            rendered = key
            for expression, value in {
                "${{ inputs.release }}": "15.1",
                "${{ inputs.arch }}": "x86_64",
                "${{ inputs.toolchain == 'python-cxx' && 'python-cxx' || 'rust' }}": toolchain,
                "${{ inputs.toolchain == 'haskell-node-postgres' && '-haskell-quarterly-ghc9103-stack3111-node26-pg19-v1' || '' }}": "",
                "${{ inputs.python == '3.13' && '313-bash' || '312' }}": "312",
                "${{ github.ref == 'refs/heads/main' && 'main' || 'validation' }}": "main",
            }.items():
                rendered = rendered.replace(expression, value)
            self.assertEqual(
                rendered, f"freebsd-15.1-x86_64-{toolchain}-git-rsync-py312-v4-main"
            )
        self.assertIn("inputs.toolchain == 'rust' && 'rust' || ''", config["prepare"])
        self.assertIn(
            "inputs.toolchain == 'python-cxx' && 'command -v clang++' || ':'",
            config["prepare"],
        )
        self.assertNotIn("${{ inputs.toolchain }}", config["prepare"])
        # Exercise the rendered fixed commands without a guest or package changes.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "packages"
            for name, body in (
                ("pkg", 'printf "%s\\n" "$*" >> "$TEST_LOG"'),
                ("python3.12", "exit 0"),
                ("clang++", "exit 0"),
            ):
                executable = root / name
                executable.write_text("#!/bin/sh\n" + body + "\n")
                executable.chmod(0o700)
            script = config["prepare"]
            replacements = {
                "${{ inputs.toolchain == 'rust' && 'rust' || '' }}": "",
                "${{ inputs.toolchain == 'haskell-node-postgres' && 'yes' || 'no' }}": "no",
                "${{ inputs.python == '3.13' && 'python313 bash' || 'python312 py312-pip' }}": "python312 py312-pip",
                "${{ inputs.toolchain == 'python-cxx' && 'command -v clang++' || ':' }}": "command -v clang++",
                "${{ inputs.python == '3.13' && '3.13' || '3.12' }}": "3.12",
                "${{ inputs.python == '3.13' && '13' || '12' }}": "12",
            }
            for expression, value in replacements.items():
                script = script.replace(expression, value)
            script = script.replace("/usr/local/bin/", str(root) + "/")
            result = process.run(
                ["bash", "-c", script],
                env={"PATH": f"{root}:/usr/bin:/bin", "TEST_LOG": str(log)},
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                log.read_text().splitlines(),
                ["install -y git rsync python312 py312-pip", "clean -ay"],
            )

    def test_haskell_node_postgres_profile_and_fixed_prepare(self) -> None:
        path = (
            Path(__file__).resolve().parents[1] / ".github/actions/freebsd/action.yml"
        )
        action = cast(
            dict[str, Any], yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        )
        steps = action["runs"]["steps"]
        for release, arch, python, toolchain, expected in (
            ("15.1", "x86_64", "3.12", "haskell-node-postgres", 0),
            ("14.5", "x86_64", "3.12", "haskell-node-postgres", 1),
            ("15.1", "arm64", "3.12", "haskell-node-postgres", 1),
            ("15.1", "x86_64", "3.13", "haskell-node-postgres", 1),
            ("15.1", "x86_64", "3.12", "haskell-node-postgres;id", 1),
        ):
            with tempfile.NamedTemporaryFile() as output:
                result = process.run(
                    ["bash", "-c", steps[0]["run"]],
                    env=os.environ
                    | {
                        "GUEST_RELEASE": release,
                        "GUEST_ARCH": arch,
                        "GUEST_PYTHON": python,
                        "GUEST_TOOLCHAIN": toolchain,
                        "CACHE_WRITER_REPOSITORY": "",
                        "GITHUB_OUTPUT": output.name,
                    },
                    capture_output=True,
                )
            self.assertEqual(result.returncode, expected)
        config = steps[1]["with"]
        self.assertIn(
            "haskell-quarterly-ghc9103-stack3111-node26-pg19-v1",
            config["cache-after-prepare-key-suffix"],
        )
        self.assertNotIn("${{ inputs.toolchain }}", config["prepare"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log = root / "packages"
            commands = {
                "pkg": 'printf "%s\\n" "$*" >> "$TEST_LOG"; '
                'if [ "$1" = info ] && [ "$3" = "${MISSING_PACKAGE:-}" ]; then exit 1; fi',
                "python3.12": "exit 0",
                "ghc-9.10.3": "echo 9.10.3",
                "ghc-pkg-9.10.3": "echo 9.10.3",
                "runghc-9.10.3": "exit 0",
                "stack": 'echo "$STACK_VERSION"',
                "node": "echo v26.1.0",
                "pg_config": 'echo "PostgreSQL 19.0"',
                "npm": "echo 12.0.0",
            }
            for name, body in commands.items():
                executable = root / name
                executable.write_text("#!/bin/sh\n" + body + "\n")
                executable.chmod(0o700)
            script = config["prepare"]
            replacements = {
                "${{ inputs.toolchain == 'rust' && 'rust' || '' }}": "",
                "${{ inputs.toolchain == 'haskell-node-postgres' && 'yes' || 'no' }}": "yes",
                "${{ inputs.python == '3.13' && 'python313 bash' || 'python312 py312-pip' }}": "python312 py312-pip",
                "${{ inputs.toolchain == 'python-cxx' && 'command -v clang++' || ':' }}": ":",
                "${{ inputs.python == '3.13' && '3.13' || '3.12' }}": "3.12",
                "${{ inputs.python == '3.13' && '13' || '12' }}": "12",
            }
            for expression, value in replacements.items():
                script = script.replace(expression, value)
            script = script.replace("/usr/local/bin/", str(root) + "/")
            for stack_version, expected in (("3.11.1", 0), ("3.11.0", 1)):
                result = process.run(
                    ["bash", "-c", script],
                    env={
                        "PATH": f"{root}:/usr/bin:/bin",
                        "TEST_LOG": str(log),
                        "STACK_VERSION": stack_version,
                    },
                    capture_output=True,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                verify = (
                    config["run"]
                    .replace(
                        "${{ inputs.toolchain == 'haskell-node-postgres' && 'yes' || 'no' }}",
                        "yes",
                    )
                    .replace("/usr/local/bin/", str(root) + "/")
                )
                checked = process.run(
                    ["bash", "-c", verify],
                    env={
                        "PATH": f"{root}:/usr/bin:/bin",
                        "TEST_LOG": str(log),
                        "STACK_VERSION": stack_version,
                    },
                    capture_output=True,
                )
                self.assertEqual(checked.returncode, expected, checked.stderr)
            missing = process.run(
                ["bash", "-c", verify],
                env={
                    "PATH": f"{root}:/usr/bin:/bin",
                    "TEST_LOG": str(log),
                    "STACK_VERSION": "3.11.1",
                    "MISSING_PACKAGE": "postgresql19-server",
                },
                capture_output=True,
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn(
                "install -y git rsync python312 py312-pip ghc910 hs-stack node26 npm-node26 postgresql19-server postgresql19-client pkgconf gmake libffi gmp ca_root_nss",
                log.read_text(),
            )

    def test_prepared_cache_writer_requires_reviewed_repository(self) -> None:
        path = (
            Path(__file__).resolve().parents[1] / ".github/actions/freebsd/action.yml"
        )
        action = cast(
            dict[str, Any], yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        )
        steps = action["runs"]["steps"]
        self.assertEqual(action["inputs"]["cache-writer-repository"]["default"], "")
        self.assertEqual(
            steps[1]["with"]["cache-after-prepare"],
            "${{ steps.profile.outputs.cache-write == 'true' }}",
        )
        self.assertEqual(
            steps[1]["with"]["disable-cache"],
            "${{ steps.profile.outputs.cache-write != 'true' }}",
        )
        for trusted, repository, event, ref, status, expected in (
            ("", "Org/Life", "push", "refs/heads/main", 0, "false"),
            ("Org/Life", "Org/Life", "push", "refs/heads/main", 0, "true"),
            (
                "Org/Life",
                "Org/Life",
                "push",
                "refs/heads/codex/validate-marked-default",
                0,
                "true",
            ),
            ("Org/Life", "Fork/Life", "push", "refs/heads/main", 0, "false"),
            ("Org/Life", "Org/Life", "pull_request", "refs/heads/main", 0, "false"),
            ("Org/Life", "Org/Life", "push", "refs/heads/topic", 0, "false"),
            ("Org/Life;id", "Org/Life;id", "push", "refs/heads/main", 1, ""),
        ):
            with (
                self.subTest(
                    trusted=trusted, repository=repository, event=event, ref=ref
                ),
                tempfile.NamedTemporaryFile() as output,
            ):
                result = process.run(
                    ["bash", "-c", steps[0]["run"]],
                    env=os.environ
                    | {
                        "GUEST_RELEASE": "15.1",
                        "GUEST_ARCH": "x86_64",
                        "GUEST_PYTHON": "3.12",
                        "GUEST_TOOLCHAIN": "rust",
                        "CACHE_WRITER_REPOSITORY": trusted,
                        "GITHUB_REPOSITORY": repository,
                        "GITHUB_EVENT_NAME": event,
                        "GITHUB_REF": ref,
                        "GITHUB_OUTPUT": output.name,
                    },
                    capture_output=True,
                )
                self.assertEqual(result.returncode, status)
                self.assertEqual(
                    Path(output.name).read_text(),
                    f"cache-write={expected}\n" if expected else "",
                )

    def test_only_exact_locked_archives_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            work = root / "work"
            relative = Path(
                "cargo/registry/cache/index.crates.io-0123456789abcdef/a-1.0.0.crate"
            )
            archive = work / relative
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"example")
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            lock = root / "Cargo.lock"
            lock.write_text(
                f'version = 3\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{REGISTRY}"\nchecksum = "{checksum}"\n'
            )
            for name in (
                "cargo/credentials.toml",
                "target/release/tool",
                "src/main.rs",
            ):
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"private")
            guest = GuestIdentity(
                "FreeBSD",
                "15.1-RELEASE-p1",
                "amd64",
                "x86_64-unknown-freebsd",
                "rustc",
                "cargo",
                "cc",
                "3.12.9 (fixture)",
                "release",
                "a" * 64,
                lock_digest(lock),
            )
            bundle = root / "cache"
            restored = root / "new"
            digest = "b" * 64
            with self.assertRaises(ValueError):
                transfer_archives(
                    GUEST,
                    guest,
                    lock,
                    work,
                    bundle,
                    scope="main",
                    dependency_sha256=digest,
                    matched_key=None,
                )
            saved = transfer_archives(
                GUEST,
                guest,
                lock,
                work,
                bundle,
                scope="main",
                dependency_sha256=digest,
                matched_key=None,
                trusted_success=True,
            )
            self.assertEqual(saved.files, 1)
            copied = verify_copyback(
                GUEST,
                lock,
                bundle.resolve(),
                scope="main",
                dependency_sha256=digest,
                build_flags_sha256=guest.build_flags_sha256,
                expected_key=saved.key,
            )
            self.assertEqual((copied.files, copied.size), (1, len(b"example")))
            for key_scope in ("validation", "main"):
                key = saved.key if key_scope == "validation" else saved.key[:-1]
                with self.assertRaises(ValueError):
                    verify_copyback(
                        GUEST,
                        lock,
                        bundle.resolve(),
                        scope=key_scope,
                        dependency_sha256=digest,
                        build_flags_sha256=guest.build_flags_sha256,
                        expected_key=key,
                    )
            with self.assertRaises(ValueError):
                verify_copyback(
                    GUEST,
                    lock,
                    bundle.resolve(),
                    scope="main",
                    dependency_sha256="c" * 64,
                    build_flags_sha256=guest.build_flags_sha256,
                    expected_key=saved.key,
                )
            for key in (
                saved.key[:-2],
                archive_key(GUEST, guest, "validation", digest),
                archive_key(GUEST, guest, "main", "c" * 64),
                archive_key(GUEST, replace(guest, rustc="new"), "main", digest),
            ):
                with self.assertRaises(ValueError):
                    transfer_archives(
                        GUEST,
                        guest,
                        lock,
                        bundle,
                        restored,
                        scope="main",
                        dependency_sha256=digest,
                        matched_key=key,
                    )
            with self.assertRaises(ValueError):
                archive_key(replace(GUEST, release="14.5"), guest, "main", digest)
            with self.assertRaises(ValueError):
                archive_key(replace(GUEST, python="3.13"), guest, "main", digest)
            self.assertNotEqual(
                archive_key(GUEST, guest, "main", digest),
                archive_key(
                    replace(GUEST, python="3.13"),
                    replace(guest, python="3.13.2 (fixture)"),
                    "main",
                    digest,
                ),
            )
            with self.assertRaises(ValueError):
                transfer_archives(
                    GUEST,
                    guest,
                    lock,
                    bundle,
                    restored,
                    scope="validation",
                    dependency_sha256=digest,
                    matched_key=archive_key(GUEST, guest, "validation", digest),
                )
            self.assertFalse(restored.exists())
            hit = transfer_archives(
                GUEST,
                guest,
                lock,
                bundle,
                restored,
                scope="main",
                dependency_sha256=digest,
                matched_key=saved.key,
            )
            self.assertEqual(hit.size, len(b"example"))
            self.assertEqual(
                [p.relative_to(restored) for p in restored.rglob("*") if p.is_file()],
                [relative],
            )
