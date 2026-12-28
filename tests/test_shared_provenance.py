# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import unittest
from collections.abc import Callable
from typing import TypedDict, Unpack

from source_ast.shared_provenance import Node, Provenance, Token, build_provenance


class BuildChanges(TypedDict, total=False):
    language: str
    adapter: str
    adapter_version: str
    tokens: tuple[Token, ...]
    nodes: tuple[Node, ...]


class ProvenanceTests(unittest.TestCase):
    def build(self, **changes: Unpack[BuildChanges]) -> Provenance:
        return build_provenance(
            "src/a",
            b"ab cd",
            language=changes.get("language", "example"),
            adapter=changes.get("adapter", "example-parser"),
            adapter_version=changes.get("adapter_version", "1"),
            tokens=changes.get("tokens", (Token("word", 0, 2), Token("word", 3, 5))),
            nodes=changes.get(
                "nodes",
                (
                    Node(("root",), "file", "root", 0, 5),
                    Node(("root", "0"), "identifier", "name", 0, 2),
                ),
            ),
        )

    def test_deterministic_identity_and_adapter_order(self) -> None:
        first = self.build()
        second = self.build(
            tokens=tuple(reversed(first.tokens)), nodes=tuple(reversed(first.nodes))
        )
        self.assertEqual(first.json_bytes(), second.json_bytes())
        self.assertEqual(first.source_sha256, hashlib.sha256(b"ab cd").hexdigest())
        self.assertNotEqual(
            first.json_bytes(), self.build(adapter_version="2").json_bytes()
        )
        self.assertNotEqual(
            first.json_bytes(),
            build_provenance(
                "src/a",
                b"ab ce",
                language="example",
                adapter="example-parser",
                adapter_version="1",
                tokens=first.tokens,
                nodes=first.nodes,
            ).json_bytes(),
        )

    def test_refuses_invalid_adapters(self) -> None:
        root = Node(("root",), "file", "root", 0, 5)
        cases: tuple[Callable[[], Provenance], ...] = (
            lambda: self.build(tokens=(Token("word", 0, 3), Token("word", 2, 4))),
            lambda: self.build(tokens=(Token("word", -1, 2),)),
            lambda: self.build(tokens=(Token("word", 0, True),)),
            lambda: self.build(nodes=(root, root)),
            lambda: self.build(nodes=(root, Node(("root", "a", "b"), "x", "x", 0, 1))),
            lambda: self.build(
                nodes=(
                    Node(("root",), "file", "root", 1, 3),
                    Node(("root", "0"), "x", "x", 0, 1),
                )
            ),
            lambda: self.build(adapter_version=""),
        )
        for index, case in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(ValueError):
                case()
        for path in ("../x", "/x", "a//b", "a/./b", "a\\b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                build_provenance(
                    path,
                    b"",
                    language="x",
                    adapter="x",
                    adapter_version="1",
                    tokens=(),
                    nodes=(Node(("root",), "file", "root", 0, 0),),
                )


if __name__ == "__main__":
    unittest.main()
