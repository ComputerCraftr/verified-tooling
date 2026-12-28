# SPDX-License-Identifier: BSD-3-Clause
"""Boundary and explicit-scope controls for typed structural facts."""

from pathlib import Path
import tempfile
import unittest

from process import python_process as process
from source_ast.git_inventory import snapshot_git
from source_ast.shared_provenance import Node, build_provenance
from source_ast.structural_catalog import AdapterFact, Limits, catalog, physical_lines


class StructuralCatalogTests(unittest.TestCase):
    def test_physical_line_endings_and_boundaries(self) -> None:
        for data, count in [
            (b"", 0),
            (b"x", 1),
            (b"x\n", 1),
            (b"x\r\ny\rz\n", 3),
            ("α\rβ".encode(), 2),
            (b"x\vY", 1),
        ]:
            self.assertEqual(physical_lines(data), count)
        for count in (999, 1000, 1001):
            data = b"# x\n" * count
            provenance = build_provenance(
                "boundary.py",
                data,
                language="test",
                adapter="test",
                adapter_version="1",
                tokens=(),
                nodes=(Node(("root",), "root", "root", 0, len(data)),),
            )
            result = catalog(data, provenance)
            self.assertEqual(
                any(f.metric == "file_lines" for f in result.findings), count > 1000
            )
        data = b"# x\n" * 1000
        provenance = build_provenance(
            "boundary.py",
            data,
            language="test",
            adapter="test",
            adapter_version="1",
            tokens=(),
            nodes=(Node(("root",), "root", "root", 0, len(data)),),
        )
        result = catalog(data, provenance, limits=Limits(inclusive=False))
        self.assertTrue(any(f.metric == "file_lines" for f in result.findings))

    def test_wildcard_in_tests_and_python_scope_gaps(self) -> None:
        data = b"from example import *\n"
        provenance = build_provenance(
            "test_subject.py",
            data,
            language="test",
            adapter="test",
            adapter_version="1",
            tokens=(),
            nodes=(Node(("root",), "root", "root", 0, len(data)),),
        )
        result = catalog(
            data,
            provenance,
            facts=(AdapterFact("wildcard", ("root",), "import *"),),
            capabilities=frozenset({"wildcard"}),
        )
        self.assertEqual([f.metric for f in result.findings], ["wildcard"])
        self.assertIn("field", result.unsupported)

    def test_limits_facts_and_anchored_authentication(self) -> None:
        source = b"x\n" * 301
        provenance = build_provenance(
            "x.py",
            source,
            language="example",
            adapter="test",
            adapter_version="1",
            tokens=(),
            nodes=(
                Node(("root",), "root", "root", 0, len(source)),
                Node(("root", "body[0]"), "function", "body[0]", 0, len(source)),
            ),
        )
        path = ("root", "body[0]")
        facts = (
            AdapterFact("function", path, "f"),
            AdapterFact("cognitive", path, "metric-v1", 26),
            *(AdapterFact("field", path, str(i)) for i in range(25)),
        )
        result = catalog(
            source,
            provenance,
            facts=facts,
            capabilities=frozenset({"function", "cognitive", "field"}),
        )
        self.assertEqual(
            {f.metric for f in result.findings},
            {"function_lines", "cognitive", "fields"},
        )
        self.assertEqual(result.unsupported, ("wildcard",))
        with self.assertRaises(ValueError):
            catalog(source + b"x", provenance)
        with self.assertRaises(ValueError):
            catalog(
                source,
                provenance,
                facts=facts + (facts[0],),
                capabilities=frozenset({"function", "cognitive", "field"}),
            )
        with self.assertRaises(ValueError):
            catalog(
                source,
                provenance,
                facts=(AdapterFact("wildcard", ("root", "missing"), "*"),),
                capabilities=frozenset({"wildcard"}),
            )

    def test_inclusive_function_fields_and_cognitive_boundaries(self) -> None:
        cases: list[tuple[int, int, int, set[str]]] = [
            (300, 24, 25, set()),
            (301, 25, 26, {"function_lines", "fields", "cognitive"}),
        ]
        for line_count, fields, score, expected in cases:
            source = b"x\n" * line_count
            provenance = build_provenance(
                "x",
                source,
                language="test",
                adapter="test",
                adapter_version="1",
                tokens=(),
                nodes=(Node(("root",), "root", "root", 0, len(source)),),
            )
            facts = (
                AdapterFact("function", ("root",), "f"),
                AdapterFact("cognitive", ("root",), "metric-v1", score),
                *(AdapterFact("field", ("root",), str(i)) for i in range(fields)),
            )
            result = catalog(
                source,
                provenance,
                facts=facts,
                capabilities=frozenset({"function", "field", "cognitive"}),
            )
            self.assertEqual({finding.metric for finding in result.findings}, expected)

    def test_opt_in_typed_depth_fanout_field_and_span_limits(self) -> None:
        data = b"abc"
        provenance = build_provenance(
            "fixture",
            data,
            language="test",
            adapter="test",
            adapter_version="1",
            tokens=(),
            nodes=(
                Node(("root",), "root", "root", 0, 3),
                Node(("root", "items[0]"), "item", "items[0]", 0, 2),
                Node(("root", "items[0]", "value"), "value", "value", 1, 2),
                Node(("root", "items[1]"), "item", "items[1]", 2, 3),
            ),
        )
        result = catalog(
            data,
            provenance,
            limits=Limits(depth=1, fanout=1, span_bytes=2, typed_field_nodes=1),
        )
        self.assertEqual(
            {finding.metric for finding in result.findings},
            {"depth", "fanout", "span_bytes", "typed_field_nodes"},
        )

    def test_git_targets_and_exclusions_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            process.run(["git", "init", "-q", str(root)], check=True)
            process.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=root,
                check=True,
            )
            process.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            (root / "α file.py").write_bytes(b"x = 1\n")
            (root / "ignored.txt").write_bytes(b"ignored\n")
            (root / "link.py").symlink_to("α file.py")
            process.run(["git", "add", "."], cwd=root, check=True)
            process.run(["git", "commit", "-qm", "fixture"], cwd=root, check=True)
            (root / "α file.py").write_bytes(b"dirty\n")
            result = snapshot_git(root, "HEAD", targets=frozenset({"α file.py"}))
            self.assertEqual(result.files[0].data, b"x = 1\n")
            self.assertEqual(
                {entry.path for entry in result.excluded_files},
                {"ignored.txt", "link.py"},
            )
            with self.assertRaises(ValueError):
                snapshot_git(root, "HEAD", targets=frozenset({"link.py"}))
            with self.assertRaises(ValueError):
                snapshot_git(root, "HEAD", targets=frozenset({"missing.py"}))
            commit = process.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            process.run(
                [
                    "git",
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"160000,{commit},vendor",
                ],
                cwd=root,
                check=True,
            )
            process.run(["git", "commit", "-qm", "gitlink"], cwd=root, check=True)
            with self.assertRaises(ValueError):
                snapshot_git(root, "HEAD", targets=frozenset({"α file.py"}))
            result = snapshot_git(
                root,
                "HEAD",
                targets=frozenset({"α file.py"}),
                excluded_gitlinks=frozenset({"vendor"}),
            )
            self.assertEqual(
                [(x.path, x.oid) for x in result.excluded_gitlinks],
                [("vendor", commit)],
            )
