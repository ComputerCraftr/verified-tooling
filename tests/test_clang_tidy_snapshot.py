# SPDX-License-Identifier: BSD-3-Clause
"""Real compiler/tidy snapshot controls use only disposable repositories."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from typing import TypedDict

from build_policy.clang_tidy import check_snapshot, selection_digest
from process import python_process as process


class Options(TypedDict):
    revision: str
    excluded_gitlinks: frozenset[str]
    translation_units: tuple[str, ...]
    headers: tuple[str, ...]
    compile_database: Path
    expected_database_sha256: str
    expected_selection_sha256: str
    expected_compiler_sha256: str
    expected_tidy_sha256: str
    expected_preset_sha256: str
    clang: Path
    clang_tidy: Path
    compiler_version: str
    tidy_version: str
    target: str
    external_dependencies: dict[Path, str]


class ClangTidySnapshotTests(unittest.TestCase):
    def test_real_context_coverage_and_fail_closed_controls(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-tidy-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.cpp"
            header = root / "api.h"
            source.write_text('#include "api.h"\nint compute_value() { return 0; }\n')
            header.write_text("int compute_value();\n")
            (root / "unused.h").write_text("int unused_value();\n")
            process.run(["git", "add", "."], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "fixture"], cwd=root, check=True, timeout=10
            )
            db = base / "commands.json"
            record = {
                "directory": str(root),
                "file": str(source),
                "arguments": [
                    str(clang),
                    "--target=aarch64-unknown-linux-gnu",
                    "-std=c++20",
                    "-nostdinc",
                    "-nostdinc++",
                    "-I.",
                    "-c",
                    str(source),
                ],
            }
            db.write_text(json.dumps([record]))
            revision = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
            ).strip()
            options = Options(
                revision=revision,
                excluded_gitlinks=frozenset[str](),
                translation_units=("code.cpp",),
                headers=("api.h",),
                compile_database=db,
                expected_database_sha256=hashlib.sha256(db.read_bytes()).hexdigest(),
                expected_selection_sha256=selection_digest(
                    revision,
                    "aarch64-unknown-linux-gnu",
                    ("code.cpp",),
                    ("api.h",),
                    frozenset(),
                ),
                clang=clang,
                clang_tidy=binary,
                expected_compiler_sha256=hashlib.sha256(clang.read_bytes()).hexdigest(),
                expected_tidy_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                expected_preset_sha256=hashlib.sha256(
                    (
                        Path(__file__).resolve().parents[1]
                        / "build_policy/presets/.clang-tidy"
                    ).read_bytes()
                ).hexdigest(),
                compiler_version=cv,
                tidy_version=tv,
                target="aarch64-unknown-linux-gnu",
                external_dependencies=dict[Path, str](),
            )
            untrusted = options.copy()
            untrusted["expected_compiler_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "native tools"):
                check_snapshot(root, **untrusted)
            receipt = check_snapshot(root, **options)
            self.assertEqual(len(receipt.jobs), 2)
            self.assertEqual(
                {job["subject"] for job in receipt.jobs}, {"code.cpp", "api.h"}
            )
            self.assertTrue(all(job["status"] == 0 for job in receipt.jobs))
            self.assertEqual(len(receipt.compilation_database_sha256), 64)
            self.assertEqual(len(receipt.enabled_checks_sha256), 64)
            variant = {
                **record,
                "arguments": [
                    str(clang),
                    "--target=aarch64-unknown-linux-gnu",
                    "-std=c++20",
                    "-nostdinc",
                    "-nostdinc++",
                    "-I.",
                    "-DVARIANT=1",
                    "-c",
                    str(source),
                ],
            }
            db.write_text(json.dumps([record, variant]))
            with self.assertRaisesRegex(ValueError, "independent authority"):
                check_snapshot(root, **options)
            options["expected_database_sha256"] = hashlib.sha256(
                db.read_bytes()
            ).hexdigest()
            self.assertEqual(len(check_snapshot(root, **options).jobs), 4)
            db.write_text(json.dumps([record]))
            options["expected_database_sha256"] = hashlib.sha256(
                db.read_bytes()
            ).hexdigest()
            missing = options.copy()
            missing["headers"] = ()
            with self.assertRaisesRegex(ValueError, "selection differs"):
                check_snapshot(root, **missing)
            missing["expected_selection_sha256"] = selection_digest(
                revision,
                missing["target"],
                missing["translation_units"],
                missing["headers"],
                missing["excluded_gitlinks"],
            )
            with self.assertRaisesRegex(ValueError, "unlisted"):
                check_snapshot(root, **missing)
            unowned = options.copy()
            unowned["headers"] = ("api.h", "unused.h")
            unowned["expected_selection_sha256"] = selection_digest(
                revision,
                unowned["target"],
                unowned["translation_units"],
                unowned["headers"],
                unowned["excluded_gitlinks"],
            )
            with self.assertRaisesRegex(ValueError, "unowned"):
                check_snapshot(root, **unowned)
            wrong = options.copy()
            wrong["target"] = "x86_64-unknown-linux-gnu"
            wrong["expected_selection_sha256"] = selection_digest(
                revision,
                wrong["target"],
                wrong["translation_units"],
                wrong["headers"],
                wrong["excluded_gitlinks"],
            )
            with self.assertRaisesRegex(ValueError, "target"):
                check_snapshot(root, **wrong)
            disabled = {
                **record,
                "arguments": [*variant["arguments"], "-Wno-everything"],
            }
            db.write_text(json.dumps([disabled]))
            options["expected_database_sha256"] = hashlib.sha256(
                db.read_bytes()
            ).hexdigest()
            with self.assertRaisesRegex(ValueError, "unsupported"):
                check_snapshot(root, **options)
            db.write_text(json.dumps([record, record]))
            options["expected_database_sha256"] = hashlib.sha256(
                db.read_bytes()
            ).hexdigest()
            with self.assertRaisesRegex(ValueError, "duplicate"):
                check_snapshot(root, **options)
            db.write_text(json.dumps([record]))
            options["expected_database_sha256"] = hashlib.sha256(
                db.read_bytes()
            ).hexdigest()
            header.write_text(
                '#if __INCLUDE_LEVEL__ == 0\n#include "unused.h"\n#endif\nint compute_value();\n'
            )
            process.run(["git", "add", "api.h"], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "header-only-dependency"],
                cwd=root,
                check=True,
                timeout=10,
            )
            options["revision"] = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
            ).strip()
            options["expected_selection_sha256"] = selection_digest(
                options["revision"],
                options["target"],
                options["translation_units"],
                options["headers"],
                options["excluded_gitlinks"],
            )
            with self.assertRaisesRegex(ValueError, "unlisted"):
                check_snapshot(root, **options)

            def commit_fixture(label: str) -> None:
                process.run(["git", "add", "-A"], cwd=root, check=True, timeout=10)
                process.run(
                    ["git", "commit", "-qm", label], cwd=root, check=True, timeout=10
                )
                options["revision"] = process.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
                ).strip()
                options["expected_selection_sha256"] = selection_digest(
                    options["revision"],
                    options["target"],
                    options["translation_units"],
                    options["headers"],
                    options["excluded_gitlinks"],
                )

            source.write_text(
                '// clang-format off\n#include "api.h"\nint compute_value() { return 0; }\n'
            )
            commit_fixture("suppressed")
            with self.assertRaisesRegex(ValueError, "suppression"):
                check_snapshot(root, **options)
            source.write_text('#include "api.h"\nint compute_value() { return 0; }\n')
            (root / ".gitignore").write_text("api.h\n")
            commit_fixture("ignored-tracked-header")
            with self.assertRaisesRegex(ValueError, "ignored"):
                check_snapshot(root, **options)
            (root / ".gitignore").unlink()
            (root / ".clang-format-ignore").write_text("api.h\n")
            commit_fixture("format-ignore")
            with self.assertRaisesRegex(ValueError, "ignore files"):
                check_snapshot(root, **options)
            (root / ".clang-format-ignore").unlink()
            (root / ".clang-format").write_text("DisableFormat: true\n")
            commit_fixture("disable-format")
            with self.assertRaisesRegex(ValueError, "disabling"):
                check_snapshot(root, **options)
            header.write_text("int changed();\n")
            with self.assertRaises(ValueError):
                check_snapshot(root, **options)
            self.assertTrue(source.exists())

    def test_real_namespace_and_complexity_threshold(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-tidy-rules-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.cpp"
            db = base / "commands.json"
            db.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c++20",
                                "-nostdinc",
                                "-nostdinc++",
                                "-c",
                                str(source),
                            ],
                        }
                    ]
                )
            )
            options = Options(
                revision="0" * 40,
                excluded_gitlinks=frozenset[str](),
                translation_units=("code.cpp",),
                headers=(),
                compile_database=db,
                expected_database_sha256=hashlib.sha256(db.read_bytes()).hexdigest(),
                expected_selection_sha256="0" * 64,
                clang=clang,
                clang_tidy=binary,
                expected_compiler_sha256=hashlib.sha256(clang.read_bytes()).hexdigest(),
                expected_tidy_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                expected_preset_sha256=hashlib.sha256(
                    (
                        Path(__file__).resolve().parents[1]
                        / "build_policy/presets/.clang-tidy"
                    ).read_bytes()
                ).hexdigest(),
                compiler_version=cv,
                tidy_version=tv,
                target="aarch64-unknown-linux-gnu",
                external_dependencies=dict[Path, str](),
            )
            cases = (
                (
                    "named",
                    "namespace examples { int value; }\nusing examples::value;\nint read_value() { return value; }\n",
                    None,
                ),
                (
                    "directive",
                    "namespace examples { int value; }\nusing namespace examples;\nint read_value() { return value; }\n",
                    "google-build-using-namespace",
                ),
                (
                    "25",
                    "void test_function(int value) {\n"
                    + "if (value > 0) { --value; }\n" * 25
                    + "}\n",
                    None,
                ),
                (
                    "26",
                    "void test_function(int value) {\n"
                    + "if (value > 0) { --value; }\n" * 26
                    + "}\n",
                    "readability-function-cognitive-complexity",
                ),
            )
            for label, contents, diagnostic in cases:
                with self.subTest(case=label):
                    source.write_text(contents)
                    process.run(
                        ["git", "add", "code.cpp"], cwd=root, check=True, timeout=10
                    )
                    process.run(
                        ["git", "commit", "-qm", label],
                        cwd=root,
                        check=True,
                        timeout=10,
                    )
                    options["revision"] = process.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
                    ).strip()
                    options["expected_selection_sha256"] = selection_digest(
                        options["revision"],
                        options["target"],
                        options["translation_units"],
                        options["headers"],
                        options["excluded_gitlinks"],
                    )
                    if diagnostic is None:
                        self.assertEqual(len(check_snapshot(root, **options).jobs), 1)
                    else:
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            check_snapshot(root, **options)

    def test_quality_entry_runs_real_selected_plan(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        from contextlib import redirect_stdout
        from io import StringIO
        from quality.entry import run

        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-quality-tidy-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.cpp"
            source.write_text("int compute_value() { return 0; }\n")
            second_source = root / "other.cpp"
            second_source.write_text("int other_value() { return 0; }\n")
            (root / "sample.py").write_text("VALUE: int = 1\n")
            (root / "mypy.ini").write_text("[mypy]\nstrict = True\n")
            (root / "pyrightconfig.json").write_text('{"typeCheckingMode":"strict"}\n')
            (root / "ruff.toml").write_text(
                "[lint]\nselect = ['E4', 'E7', 'E9', 'F']\n"
            )
            process.run(["git", "add", "."], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "fixture"], cwd=root, check=True, timeout=10
            )
            database = base / "compile_commands.json"
            database.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c++20",
                                "-nostdinc",
                                "-nostdinc++",
                                "-c",
                                str(source),
                            ],
                        },
                        {
                            "directory": str(root),
                            "file": str(second_source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c++20",
                                "-nostdinc",
                                "-nostdinc++",
                                "-c",
                                str(second_source),
                            ],
                        },
                    ]
                )
            )
            revision = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
            ).strip()
            plan = base / "plan.json"
            plan.write_text(
                json.dumps(
                    {
                        "revision": revision,
                        "selection_sha256": selection_digest(
                            revision,
                            "aarch64-unknown-linux-gnu",
                            ("code.cpp", "other.cpp"),
                            (),
                            frozenset(),
                        ),
                        "compile_database_sha256": hashlib.sha256(
                            database.read_bytes()
                        ).hexdigest(),
                        "translation_units": ["code.cpp", "other.cpp"],
                        "headers": [],
                        "compile_database": str(database),
                        "clang": str(clang),
                        "clang_tidy": str(binary),
                        "compiler_sha256": hashlib.sha256(
                            clang.read_bytes()
                        ).hexdigest(),
                        "tidy_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                        "preset_sha256": hashlib.sha256(
                            (
                                Path(__file__).resolve().parents[1]
                                / "build_policy/presets/.clang-tidy"
                            ).read_bytes()
                        ).hexdigest(),
                        "compiler_version": cv,
                        "tidy_version": tv,
                        "target": "aarch64-unknown-linux-gnu",
                        "external_dependencies": {},
                    }
                )
            )
            plan_sha = hashlib.sha256(plan.read_bytes()).hexdigest()
            output = StringIO()
            with redirect_stdout(output):
                run(root, clang_plan=plan, clang_plan_sha256=plan_sha)
            report = json.loads(output.getvalue().splitlines()[-1])
            self.assertEqual(report["clang"]["jobs"][0]["subject"], "code.cpp")
            self.assertEqual(report["clang"]["jobs"][0]["status"], 0)

            from build_policy.clang_tidy_quality import run as run_plan

            plan_data = json.loads(plan.read_text())
            commands = json.loads(database.read_text())
            commands[0]["arguments"].insert(-2, "-DVALID_FLAG=1")
            database.write_text(json.dumps(commands))
            plan_data["compile_database_sha256"] = hashlib.sha256(
                database.read_bytes()
            ).hexdigest()
            plan.write_text(json.dumps(plan_data))
            with self.assertRaisesRegex(ValueError, "independent authority"):
                run_plan(root, revision, frozenset(), plan, plan_sha)
            commands.pop()
            database.write_text(json.dumps(commands))
            plan_data["compile_database_sha256"] = hashlib.sha256(
                database.read_bytes()
            ).hexdigest()
            plan_data["translation_units"] = ["code.cpp"]
            plan_data["selection_sha256"] = selection_digest(
                revision, "aarch64-unknown-linux-gnu", ("code.cpp",), (), frozenset()
            )
            plan.write_text(json.dumps(plan_data))
            with self.assertRaisesRegex(ValueError, "independent authority"):
                run_plan(root, revision, frozenset(), plan, plan_sha)

    def test_external_dependency_requires_exact_authority(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-tidy-deps-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.cpp"
            source.write_text(
                '#include "external.h"\nint call_external() { return external_value(); }\n'
            )
            external = base / "external.h"
            external.write_text("int external_value();\n")
            process.run(["git", "add", "."], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "fixture"], cwd=root, check=True, timeout=10
            )
            revision = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
            ).strip()
            db = base / "commands.json"
            db.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c++20",
                                "-nostdinc",
                                "-nostdinc++",
                                "-I" + str(base),
                                "-c",
                                str(source),
                            ],
                        }
                    ]
                )
            )
            options = Options(
                revision=revision,
                excluded_gitlinks=frozenset[str](),
                translation_units=("code.cpp",),
                headers=(),
                compile_database=db,
                expected_database_sha256=hashlib.sha256(db.read_bytes()).hexdigest(),
                expected_selection_sha256=selection_digest(
                    revision,
                    "aarch64-unknown-linux-gnu",
                    ("code.cpp",),
                    (),
                    frozenset(),
                ),
                clang=clang,
                clang_tidy=binary,
                expected_compiler_sha256=hashlib.sha256(clang.read_bytes()).hexdigest(),
                expected_tidy_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                expected_preset_sha256=hashlib.sha256(
                    (
                        Path(__file__).resolve().parents[1]
                        / "build_policy/presets/.clang-tidy"
                    ).read_bytes()
                ).hexdigest(),
                compiler_version=cv,
                tidy_version=tv,
                target="aarch64-unknown-linux-gnu",
                external_dependencies=dict[Path, str](),
            )
            with self.assertRaisesRegex(ValueError, "unlisted"):
                check_snapshot(root, **options)
            options["external_dependencies"] = {
                external: hashlib.sha256(external.read_bytes()).hexdigest()
            }
            self.assertEqual(len(check_snapshot(root, **options).jobs), 1)
            external.write_text("int changed_value();\n")
            with self.assertRaisesRegex(ValueError, "changed"):
                check_snapshot(root, **options)

    def test_real_c_translation_unit_and_header(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-tidy-c-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.c"
            source.write_text(
                '#include "api.h"\nint compute_value(void) { return 0; }\n'
            )
            (root / "api.h").write_text("int compute_value(void);\n")
            process.run(["git", "add", "."], cwd=root, check=True, timeout=10)
            process.run(
                ["git", "commit", "-qm", "fixture"], cwd=root, check=True, timeout=10
            )
            revision = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
            ).strip()
            database = base / "compile_commands.json"
            database.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c17",
                                "-nostdinc",
                                "-I.",
                                "-c",
                                str(source),
                            ],
                        }
                    ]
                )
            )
            result = check_snapshot(
                root,
                revision=revision,
                excluded_gitlinks=frozenset(),
                translation_units=("code.c",),
                headers=("api.h",),
                compile_database=database,
                expected_database_sha256=hashlib.sha256(
                    database.read_bytes()
                ).hexdigest(),
                expected_selection_sha256=selection_digest(
                    revision,
                    "aarch64-unknown-linux-gnu",
                    ("code.c",),
                    ("api.h",),
                    frozenset(),
                ),
                clang=clang,
                clang_tidy=binary,
                expected_compiler_sha256=hashlib.sha256(clang.read_bytes()).hexdigest(),
                expected_tidy_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                expected_preset_sha256=hashlib.sha256(
                    (
                        Path(__file__).resolve().parents[1]
                        / "build_policy/presets/.clang-tidy"
                    ).read_bytes()
                ).hexdigest(),
                compiler_version=cv,
                tidy_version=tv,
                target="aarch64-unknown-linux-gnu",
                external_dependencies={},
            )
            self.assertEqual(
                {job["subject"] for job in result.jobs}, {"code.c", "api.h"}
            )

    def test_real_include_cleaner_rejects_unused_guarded_header(self) -> None:
        compiler, tidy = (
            os.environ.get("VERIFIED_CLANG"),
            os.environ.get("VERIFIED_CLANG_TIDY"),
        )
        if not compiler or not tidy:
            self.skipTest("set VERIFIED_CLANG and VERIFIED_CLANG_TIDY")
        clang, binary = (
            Path(compiler).resolve(strict=True),
            Path(tidy).resolve(strict=True),
        )
        cv = process.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).strip()
        tv = process.check_output(
            [str(binary), "--version"], text=True, timeout=10
        ).strip()
        with tempfile.TemporaryDirectory(prefix="vt-tidy-include-") as temp:
            base = Path(temp).resolve()
            root = base / "source"
            root.mkdir()
            for argv in (
                ["init", "-q"],
                ["config", "user.name", "Fixture"],
                ["config", "user.email", "fixture@example.test"],
            ):
                process.run(["git", *argv], cwd=root, check=True, timeout=10)
            source = root / "code.cpp"
            header = root / "unrelated.h"
            header.write_text(
                "#ifndef TEST_UNRELATED_H\n#define TEST_UNRELATED_H\nint unrelated_value();\n#endif\n"
            )
            database = base / "commands.json"
            database.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": str(source),
                            "arguments": [
                                str(clang),
                                "--target=aarch64-unknown-linux-gnu",
                                "-std=c++20",
                                "-nostdinc",
                                "-nostdinc++",
                                "-I.",
                                "-c",
                                str(source),
                            ],
                        }
                    ]
                )
            )
            for label, body in (
                ("used", "return unrelated_value();"),
                ("unused", "return 0;"),
            ):
                with self.subTest(case=label):
                    source.write_text(
                        '#include "unrelated.h"\nint compute_value() { ' + body + " }\n"
                    )
                    process.run(["git", "add", "."], cwd=root, check=True, timeout=10)
                    process.run(
                        ["git", "commit", "-qm", label],
                        cwd=root,
                        check=True,
                        timeout=10,
                    )
                    revision = process.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10
                    ).strip()
                    options = Options(
                        revision=revision,
                        excluded_gitlinks=frozenset[str](),
                        translation_units=("code.cpp",),
                        headers=("unrelated.h",),
                        compile_database=database,
                        expected_database_sha256=hashlib.sha256(
                            database.read_bytes()
                        ).hexdigest(),
                        expected_selection_sha256=selection_digest(
                            revision,
                            "aarch64-unknown-linux-gnu",
                            ("code.cpp",),
                            ("unrelated.h",),
                            frozenset(),
                        ),
                        clang=clang,
                        clang_tidy=binary,
                        expected_compiler_sha256=hashlib.sha256(
                            clang.read_bytes()
                        ).hexdigest(),
                        expected_tidy_sha256=hashlib.sha256(
                            binary.read_bytes()
                        ).hexdigest(),
                        expected_preset_sha256=hashlib.sha256(
                            (
                                Path(__file__).resolve().parents[1]
                                / "build_policy/presets/.clang-tidy"
                            ).read_bytes()
                        ).hexdigest(),
                        compiler_version=cv,
                        tidy_version=tv,
                        target="aarch64-unknown-linux-gnu",
                        external_dependencies=dict[Path, str](),
                    )
                    if label == "used":
                        self.assertEqual(len(check_snapshot(root, **options).jobs), 2)
                    else:
                        with self.assertRaisesRegex(ValueError, "misc-include-cleaner"):
                            check_snapshot(root, **options)
