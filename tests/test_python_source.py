# SPDX-License-Identifier: BSD-3-Clause
"""Controls for the Python AST source adapter."""

import ast
import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

from process import python_process as process
from source_ast.python_source import parse_source


class PythonSourceTests(unittest.TestCase):
    def test_utf8_byte_spans_and_deterministic_tree(self) -> None:
        source = "π = 'é'\nresult = π + 1\n".encode()
        tree, provenance = parse_source("src/example.py", source)
        self.assertIsInstance(tree, ast.Module)
        nodes = {node.path: node for node in provenance.nodes}
        first = nodes[("root", "body[0]", "targets[0]")]
        later = nodes[("root", "body[1]", "value", "left")]
        self.assertEqual(source[first.start : first.end], "π".encode())
        self.assertEqual(source[later.start : later.end], "π".encode())
        self.assertEqual(provenance.source_sha256, hashlib.sha256(source).hexdigest())
        self.assertEqual(provenance.tokens, ())
        self.assertEqual(
            provenance.json_bytes(),
            parse_source("src/example.py", source)[1].json_bytes(),
        )
        self.assertNotEqual(
            provenance.json_bytes(),
            parse_source("src/example.py", source.replace(b"1", b"2"))[1].json_bytes(),
        )

    def test_decorators_multiline_crlf_and_missing_locations(self) -> None:
        source = (
            "@déco\r\ndef f(α):\r\n    return (\r\n        α + 2\r\n    )\r\n".encode()
        )
        tree, provenance = parse_source("nested/a.py", source)
        self.assertIsInstance(tree.body[0], ast.FunctionDef)
        nodes = {node.path: node for node in provenance.nodes}
        function = nodes[("root", "body[0]")]
        decorator = nodes[("root", "body[0]", "decorator_list[0]")]
        self.assertEqual(source[decorator.start : decorator.end], "déco".encode())
        self.assertLessEqual(function.start, decorator.start)
        self.assertGreaterEqual(function.end, decorator.end)
        add = next(node for node in provenance.nodes if node.kind == "Add")
        self.assertEqual(add.start, add.end)
        self.assertGreaterEqual(add.start, function.start)
        self.assertLessEqual(add.end, function.end)

    def test_utf8_bom_and_cr_line_endings(self) -> None:
        source = b"\xef\xbb\xbf" + "π=1\ry=π\r".encode()
        _tree, provenance = parse_source("bom.py", source)
        nodes = {node.path: node for node in provenance.nodes}
        name = nodes[("root", "body[0]", "targets[0]")]
        self.assertEqual((name.start, source[name.start : name.end]), (3, "π".encode()))
        self.assertEqual(
            (nodes[("root",)].start, nodes[("root",)].end), (0, len(source))
        )

    def test_invalid_source_and_invalid_name_refused(self) -> None:
        for name, source, error in (
            ("x.py", b"\xff", (UnicodeDecodeError, SyntaxError)),
            ("x.py", b"def broken(:\n", (SyntaxError,)),
            ("x.py", b"# coding: latin-1\nx=1\n", (ValueError,)),
            ("../outside.py", b"x=1\n", (ValueError,)),
        ):
            with self.subTest(name=name, source=source), self.assertRaises(error):
                parse_source(name, source)

    def test_gitlink_package_import(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "verified_tooling"
            package.mkdir()
            source_ast = package / "source_ast"
            source_ast.mkdir()
            for name in ("__init__.py", "shared_provenance.py", "python_source.py"):
                shutil.copyfile(root / "source_ast" / name, source_ast / name)
            code = (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from verified_tooling.source_ast.python_source import parse_source; "
                "tree, p = parse_source('x.py', b'x=1'); "
                "print(type(tree).__name__, p.adapter)"
            )
            result = process.run(
                process.python_argv("isolated", "-c", code, directory),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(result.stdout.strip(), "Module python-stdlib-ast")
            self.assertFalse((package / "__pycache__").exists())


if __name__ == "__main__":
    unittest.main()
