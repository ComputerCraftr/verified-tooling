# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import unittest

from shared_provenance import Node, Token, build_provenance


class ProvenanceTests(unittest.TestCase):
    def build(self, **changes: object):
        values = dict(
            language="example",
            adapter="example-parser",
            adapter_version="1",
            tokens=(Token("word", 0, 2), Token("word", 3, 5)),
            nodes=(
                Node(("root",), "file", "root", 0, 5),
                Node(("root", "0"), "identifier", "name", 0, 2),
            ),
        )
        values.update(changes)
        return build_provenance("src/a", b"ab cd", **values)

    def test_deterministic_identity_and_adapter_order(self):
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

    def test_refuses_invalid_adapters(self):
        root = Node(("root",), "file", "root", 0, 5)
        for changes in (
            {"tokens": (Token("word", 0, 3), Token("word", 2, 4))},
            {"tokens": (Token("word", -1, 2),)},
            {"tokens": (Token("word", 0, True),)},
            {"nodes": (root, root)},
            {"nodes": (root, Node(("root", "a", "b"), "x", "x", 0, 1))},
            {
                "nodes": (
                    Node(("root",), "file", "root", 1, 3),
                    Node(("root", "0"), "x", "x", 0, 1),
                )
            },
            {"adapter_version": ""},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.build(**changes)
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
