# SPDX-License-Identifier: BSD-3-Clause
"""Typed callable guard for local teardown implementations."""

import hashlib
import unittest
from source_ast.teardown_guard import ExceptionEntry, duplicates
from quality.entry import parse_selection
from source_ast.git_inventory import GitEntry, GitFile
from source_ast.python_clones import analyze


class TeardownGuardTests(unittest.TestCase):
    def test_cross_module_teardown_fails_integrated_selection(self) -> None:
        a = b"import shutil\ndef first(path):\n    shutil.rmtree(path)\n"
        b = b"import shutil\ndef second(path):\n    shutil.rmtree(path)\n"
        files = tuple(
            GitFile(
                GitEntry(name, "100644", "a" * 40),
                hashlib.sha256(data).hexdigest(),
                data,
            )
            for name, data in (("a.py", a), ("b.py", b))
        )
        with self.assertRaisesRegex(ValueError, "duplicate local teardown"):
            parse_selection(files, set(), None)
        inventory = analyze({"a.py": a, "b.py": b})
        groups = duplicates(inventory)
        self.assertEqual(len(groups), 1)
        exception = ExceptionEntry(
            groups[0][0],
            hashlib.sha256(a).hexdigest(),
            "reviewed independent fixture adapter",
        )
        self.assertEqual(duplicates(inventory, (exception,)), ())
        with self.assertRaises(ValueError):
            duplicates(inventory, (ExceptionEntry(groups[0][0], "0" * 64, "stale"),))
        parse_selection(files, set(), None, (exception,))

    def test_non_teardown_and_nonidentical_teardown_are_not_candidates(self) -> None:
        files = {
            "a.py": b"def f(p):\n    print(p)\n",
            "b.py": b"def g(p):\n    print(p)\n",
            "c.py": b"def f(p):\n    p.unlink()\n",
            "d.py": b"def g(p):\n    p.rmdir()\n",
        }
        self.assertEqual(duplicates(analyze(files)), ())
