# SPDX-License-Identifier: BSD-3-Clause
import unittest

from source_ast.clone_policy import group_candidates
from source_ast.python_clones import analyze


class PythonCloneTests(unittest.TestCase):
    def test_local_bindings_preserve_global_and_keyword_targets(self) -> None:
        inventory = analyze(
            {
                "a.py": b"""def left(x, /):
    temporary = x + other
    return temporary * 3
def right(y, /):
    total = y + other
    return total * 3
def literal(x, /):
    temporary = x + other
    return temporary * 4
def reversed(x, /):
    temporary = other + x
    return temporary * 3
def changed_global(x, /):
    temporary = x + different
    return temporary * 3
def keyword(x):
    return x
def keyword2(y):
    return y
"""
            }
        )
        groups = group_candidates(inventory.records)
        self.assertEqual(
            [{r.qualified_name for r in g.records} for g in groups], [{"left", "right"}]
        )

    def test_source_identity_and_nonlocal_fallback(self) -> None:
        data = """# π
def outer(x):
    def inner():
        nonlocal x
        return external(x)
    return inner()
other = lambda x: other(x)
""".replace("\n", "\r\n").encode("utf-8-sig")
        inventory = analyze({"a.py": data, "other.py": data})
        self.assertFalse(group_candidates(inventory.records))
        self.assertEqual(len(inventory.records), 6)
        for record in inventory.records:
            raw = data[record.start_byte : record.end_byte]
            if record.qualified_name.endswith(".inner"):
                self.assertTrue(raw.startswith(b"def inner()"))
                self.assertEqual(record.normalization, "exact")
                self.assertEqual(record.unresolved_calls, ("external",))
            elif record.qualified_name.endswith("<lambda>"):
                self.assertEqual(raw, b"lambda x: other(x)")
                self.assertEqual(record.resolved_calls, (record.identity,))
            else:
                self.assertEqual(record.normalization, "exact")
                self.assertEqual(len(record.resolved_calls), 1)

    def test_calls_scopes_and_comprehensions(self) -> None:
        inventory = analyze(
            {
                "a.py": b"""def first(x):
    return helper(x)
def second(x):
    return other_helper(x)
def iterate(x):
    return [v for v in x]
def shadow(x):
    return [x for x in x]
class A:
    def f(self):
        return 42
class B:
    def f(self):
        return 42
"""
            }
        )
        self.assertFalse(group_candidates(inventory.records))
        self.assertEqual(
            [r.normalization for r in inventory.records[2:4]], ["exact", "exact"]
        )

    def test_same_parse_for_quality_cycles_and_implementation_candidates(self) -> None:
        import ast
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from quality import python_quality
        from source_ast.python_clones import analyze_parsed

        parsed: dict[str, tuple[bytes, ast.Module]] = {}

        def collect(name: str, data: bytes, tree: ast.Module) -> None:
            parsed[name] = data, tree

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_bytes(b"""def api(x): ...
def alt(x): ...
a = lambda: ""
b = lambda: ""
def answer(x):
    return x + 1
def repeat(x):
    return x + 1
""")
            python_quality.parse_inventory(root, ["a.py"], collect=collect)
        with patch.object(ast, "parse", side_effect=AssertionError("second parse")):
            inventory = analyze_parsed(parsed)
        self.assertEqual(len(group_candidates(inventory.records)), 3)
        groups = group_candidates(inventory.implementations())
        self.assertEqual(len(groups), 1)
        self.assertEqual(
            {r.qualified_name for r in groups[0].records}, {"answer", "repeat"}
        )

    def test_policy_rejects_alias_cycle_and_ignores_only_trivial_pairs(self) -> None:
        from source_ast.python_clones import enforce

        enforce(analyze({"m.py": b"def f(): ...\ndef g(): ...\n"}))
        with self.assertRaisesRegex(ValueError, "recursive Python"):
            enforce(
                analyze(
                    {
                        "m.py": b"def f(): return alias()\ndef g(): return f()\nalias = g\n"
                    }
                )
            )
        with self.assertRaisesRegex(ValueError, "duplicate Python"):
            enforce(analyze({"m.py": b"def f(): return 9\ndef g(): return 9\n"}))
