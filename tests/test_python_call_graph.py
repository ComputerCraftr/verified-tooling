# SPDX-License-Identifier: BSD-3-Clause
"""Conservative lexical graph controls, not runtime-completeness claims."""

import ast
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from process import python_process as process
from git_support import git_snapshot
from algorithms.graph_scc import strongly_connected_components
from source_ast.python_call_graph import analyze_git, analyze_sources, analyze_trees


class PythonCallGraphTests(unittest.TestCase):
    def test_deep_alias_walk_and_cycle_refusal(self) -> None:
        links = "".join(f"a{i} = a{i - 1}\n" for i in range(1, 1501))
        for first, expected in [("a0 = f", 1), ("a0 = a1500", 0)]:
            text = f"def f(): return a1500()\n{first}\n{links}"
            graph = analyze_sources({"chain.py": text.encode()})
            self.assertEqual(len(graph.edges), expected)
            self.assertEqual(len(graph.unresolved), 1 - expected)

    def test_direct_mutual_alias_import_methods_and_lambdas(self) -> None:
        files = {
            "pkg/a.py": b"""from pkg.b import partner as imported

def alpha():
    beta()
    alias()
    imported()
    callback()
    C.method()
    unknown()

def beta():
    alpha()

alias = beta
callback = lambda: alpha()

class C:
    def method():
        alpha()
""",
            "pkg/b.py": b"""def partner():
    return None
""",
        }
        graph = analyze_sources(files)
        by_name = {
            node.qualified_name: node.identity
            for node in graph.nodes
            if node.kind != "module"
        }
        edges = {(edge.caller, edge.callee) for edge in graph.edges}
        for caller, callee in [
            ("alpha", "beta"),
            ("beta", "alpha"),
            ("alpha", "partner"),
            ("alpha", "<lambda>"),
            ("alpha", "C.method"),
            ("C.method", "alpha"),
            ("<lambda>", "alpha"),
        ]:
            self.assertIn((by_name[caller], by_name[callee]), edges)
        self.assertEqual([call.expression for call in graph.unresolved], ["unknown"])
        groups = [
            set(group) for group in strongly_connected_components(graph.adjacency())
        ]
        self.assertTrue(
            any({by_name["alpha"], by_name["beta"]} <= group for group in groups)
        )
        self.assertEqual(len(graph.source_sha256), 2)

    def test_shadowing_dynamic_methods_and_scope_boundaries_are_explicit(self) -> None:
        source = b"""def target(): pass

def outer(target):
    target()
    [target() for target in items]
    try: pass
    except Exception as target: target()
    return lambda: target()

class Parent:
    def run(self): self.other()
    def other(self): pass

def target(): pass
"""
        graph = analyze_sources({"example.py": source})
        expressions = [call.expression for call in graph.unresolved]
        self.assertEqual(expressions.count("target"), 4)
        self.assertIn("self.other", expressions)
        self.assertFalse(graph.edges)

    def test_relative_imports_lexical_nesting_and_reused_tree(self) -> None:
        files = {
            "pkg/a.py": b"""from .b import work as imported

def outer():
    def inner(): imported()
    inner()
""",
            "pkg/b.py": b"def work(): pass\n",
        }
        trees = {name: ast.parse(data) for name, data in files.items()}
        before = {
            name: ast.dump(tree, include_attributes=True)
            for name, tree in trees.items()
        }
        graph = analyze_trees(trees)
        self.assertEqual(
            before,
            {
                name: ast.dump(tree, include_attributes=True)
                for name, tree in trees.items()
            },
        )
        self.assertEqual(len(graph.edges), 2)
        self.assertFalse(graph.unresolved)
        self.assertEqual(graph.source_sha256, ())
        with self.assertRaises(ValueError):
            analyze_trees(
                {
                    "pkg/a.py": ast.Module(body=[], type_ignores=[]),
                    "pkg/a/__init__.py": ast.Module(body=[], type_ignores=[]),
                }
            )

    def test_class_annotation_comprehension_and_walrus_scopes(self) -> None:
        source = b"""def choose(): pass

def target(): pass

class C:
    def choose(): pass
    def annotated(value: choose()): pass
    values = [x for x in choose()]

def runner():
    [(target := replacement) for x in items]
    target()
"""
        graph = analyze_sources({"scope.py": source})
        symbols = {node.qualified_name: node.identity for node in graph.nodes}
        self.assertIn(
            (symbols["C"], symbols["C.choose"]),
            {(edge.caller, edge.callee) for edge in graph.edges},
        )
        self.assertNotIn(
            (symbols["C"], symbols["choose"]),
            {(edge.caller, edge.callee) for edge in graph.edges},
        )
        self.assertIn("target", [call.expression for call in graph.unresolved])

    def test_invalid_relative_import_does_not_resolve_local_module(self) -> None:
        graph = analyze_sources(
            {
                "a.py": b"from . import b\ndef run(): b.work()\n",
                "b.py": b"def work(): pass\n",
            }
        )
        self.assertFalse(graph.edges)
        self.assertEqual(len(graph.unresolved), 1)

    def test_rebinding_decorators_and_method_mutations_are_unresolved(self) -> None:
        source = b"""def original(): pass
alias = original
alias = another

def decorate(fn): return fn
@decorate
def decorated(): pass

class C:
    def method(): pass

C.method = replacement

def run():
    alias()
    decorated()
    C.method()
"""
        graph = analyze_sources({"rebinding.py": source})
        unresolved = {item.expression for item in graph.unresolved}
        self.assertTrue({"alias", "decorated", "C.method"} <= unresolved)
        self.assertFalse(
            any(edge.callee.endswith("C.method@10:4") for edge in graph.edges)
        )

    def test_imported_module_alias_and_class_do_not_fall_back_to_global(self) -> None:
        graph = analyze_sources(
            {
                "main.py": b"import target as alias\nclass Empty: pass\ndef missing(): pass\ndef run():\n    alias.call()\n    Empty.missing()\n",
                "target.py": b"def call(): pass\n",
            }
        )
        self.assertEqual(len(graph.edges), 1)
        self.assertEqual(
            [item.expression for item in graph.unresolved], ["Empty.missing"]
        )

    @unittest.skipIf(
        __import__("sys").version_info < (3, 12),
        "type parameter syntax requires Python 3.12",
    )
    def test_generic_type_parameters_and_aliases_do_not_resolve_globals(self) -> None:
        source = b"""def T(): pass

def f[T]():
    T()

class C[T]:
    def run(self): T()

type alias[T] = T()

def use(): alias()
"""
        graph = analyze_sources({"generic.py": source})
        self.assertEqual([item.expression for item in graph.unresolved].count("T"), 3)
        self.assertIn("alias", [item.expression for item in graph.unresolved])
        self.assertFalse(graph.edges)

    def test_global_and_nonlocal_declarations_refuse_stale_bindings(self) -> None:
        source = b"""def target(): pass
def mutate():
    global target
    target = None
def outer():
    def local(): pass
    def mutate_local():
        nonlocal local
        local = None
    local()
def run(): target()
"""
        graph = analyze_sources({"scope.py": source})
        self.assertEqual(
            {item.expression for item in graph.unresolved}, {"local", "target"}
        )
        self.assertFalse(graph.edges)

    def test_nonimportable_script_paths_still_have_distinct_identities(self) -> None:
        graph = analyze_sources(
            {
                ".github/scripts/check.py": b"def run(): run()\n",
                "tools/check.py": b"def run(): pass\n",
            }
        )
        self.assertEqual(len(graph.source_sha256), 2)
        self.assertEqual(len(graph.edges), 1)
        self.assertEqual(graph.edges[0].caller, graph.edges[0].callee)

    def test_gitlink_exclusion_is_explicit_and_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            process.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "main.py").write_text("def run(): pass\n")
            process.run(["git", "-C", str(repo), "add", "main.py"], check=True)
            process.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@example.test",
                    "commit",
                    "-qm",
                    "first",
                ],
                check=True,
            )
            oid = process.check_output(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
            ).strip()
            process.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"160000,{oid},verified_tooling",
                ],
                check=True,
            )
            process.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@example.test",
                    "commit",
                    "-qm",
                    "link",
                ],
                check=True,
            )
            with self.assertRaisesRegex(ValueError, "gitlink"):
                analyze_git(repo, "HEAD")
            graph = analyze_git(
                repo, "HEAD", excluded_gitlinks=frozenset({"verified_tooling"})
            )
            self.assertEqual(graph.excluded_gitlinks, (("verified_tooling", oid),))
            with self.assertRaisesRegex(ValueError, "not present"):
                analyze_git(
                    repo,
                    "HEAD",
                    excluded_gitlinks=frozenset({"verified_tooling", "absent"}),
                )

    def test_pinned_git_inventory_is_batched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            process.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "module.py").write_text("def call(): call()\n")
            process.run(["git", "-C", str(repo), "add", "module.py"], check=True)
            process.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@example.test",
                    "commit",
                    "-qm",
                    "fixture",
                ],
                check=True,
            )
            (repo / "module.py").write_text("def changed(): pass\n")
            original = git_snapshot.read_objects
            with patch.object(git_snapshot, "read_objects", wraps=original) as batched:
                graph = analyze_git(repo, "HEAD")
            self.assertEqual(batched.call_count, 1)
            self.assertEqual(len(graph.revision or ""), 40)
            self.assertEqual(len(graph.edges), 1)
            self.assertEqual(graph.edges[0].caller, graph.edges[0].callee)
            self.assertEqual(len(graph.source_sha256), 1)


if __name__ == "__main__":
    unittest.main()
