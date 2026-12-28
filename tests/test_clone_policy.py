# SPDX-License-Identifier: BSD-3-Clause
"""Structural candidate groups and shared call graph controls."""

from __future__ import annotations

from dataclasses import replace
import unittest

from source_ast.clone_policy import (
    CallableRecord,
    build_callable,
    call_components,
    group_candidates,
)


def fixture(identity: str) -> CallableRecord:
    return build_callable(
        identity=identity,
        language="rust",
        adapter="syn",
        adapter_version="1",
        source_path="src/example.rs",
        qualified_name=identity,
        start_byte=0,
        end_byte=20,
        scope_key="component:engine",
        configuration=("cfg(feature = alpha)",),
        signature="fn __implementation(x: u8) -> u8",
        body="{ x + 2 }",
        normalization="alpha",
        resolved_calls=("crate::increment",),
        unresolved_calls=(),
    )


class ClonePolicyTests(unittest.TestCase):
    def test_groups_only_equal_full_canonical_records(self) -> None:
        one, two = fixture("a"), fixture("b")
        unequal = (
            replace(fixture("literal"), body="{ x + 3 }"),
            replace(fixture("scope"), scope_key="component:other"),
            replace(fixture("language"), language="python"),
            replace(fixture("cfg"), configuration=("cfg(feature = beta)",)),
            replace(fixture("call"), resolved_calls=("crate::other",)),
            replace(fixture("unknown"), unresolved_calls=("ambiguous call",)),
            replace(fixture("fallback"), normalization="exact"),
        )
        groups = group_candidates((two, *unequal, one))
        self.assertEqual(len(groups), 1)
        self.assertEqual([item.identity for item in groups[0].records], ["a", "b"])
        self.assertEqual(len(groups[0].fingerprint), 64)
        self.assertEqual(groups, group_candidates((one, two, *unequal)))

    def test_direct_invalid_record_and_duplicate_identity_are_refused(self) -> None:
        one = fixture("a")
        with self.assertRaises(ValueError):
            group_candidates((one, one))
        with self.assertRaises(ValueError):
            group_candidates((replace(one, source_path="../escape"),))
        with self.assertRaises(ValueError):
            group_candidates((replace(one, configuration=("z", "a")),))
        with self.assertRaises(ValueError):
            build_callable(
                identity=one.identity,
                language=one.language,
                adapter=one.adapter,
                adapter_version=one.adapter_version,
                source_path=one.source_path,
                qualified_name=one.qualified_name,
                start_byte=True,
                end_byte=one.end_byte,
                scope_key=one.scope_key,
                configuration=one.configuration,
                signature=one.signature,
                body=one.body,
                normalization=one.normalization,
                resolved_calls=one.resolved_calls,
                unresolved_calls=one.unresolved_calls,
            )

    def test_shared_scc_and_uncertainty_counts(self) -> None:
        one = replace(
            fixture("a"), resolved_calls=("b", "outside"), unresolved_calls=("dynamic",)
        )
        two = replace(
            fixture("b"), resolved_calls=("a",), unresolved_calls=("indirect", "macro")
        )
        result = call_components((one, two))
        self.assertEqual(
            {frozenset(group) for group in result.components}, {frozenset(("a", "b"))}
        )
        self.assertEqual(result.resolved_external_calls, 1)
        self.assertEqual(result.unresolved_calls, 3)
        with self.assertRaises(ValueError):
            call_components((one, one))


if __name__ == "__main__":
    unittest.main()
