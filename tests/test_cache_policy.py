# SPDX-License-Identifier: BSD-3-Clause
"""Bounded cache policy never counts a proposal as reclaimed space."""

import unittest

from host_lease.cache_policy import (
    CacheEntry,
    CacheIdentity,
    Holds,
    Policy,
    plan_admission,
)


def identity(character: str) -> CacheIdentity:
    return CacheIdentity(
        character * 40,
        character * 64,
        character * 64,
        character * 64,
        "aarch64-apple-darwin",
    )


def cleared() -> Holds:
    return Holds(False, False, False, False, False, False)


class CachePolicyTests(unittest.TestCase):
    def test_ttl_lru_and_actual_capacity_refusal(self) -> None:
        current = identity("a")
        entries = (
            CacheEntry("old", identity("b"), 20, 10, cleared()),
            CacheEntry("recent", identity("c"), 30, 90, cleared()),
            CacheEntry("current", current, 40, 1, cleared()),
        )
        policy = Policy(cap_bytes=100, ttl_ns=50)
        first = plan_admission(
            entries, policy, current, now_ns=100, requested=25, complete=True
        )
        self.assertEqual(first.status, "reclaim-required")
        self.assertEqual(first.candidates, ("old",))
        self.assertEqual(first.allocated, 90)
        # A proposal never authorizes admission until a new measurement confirms removal.
        after = plan_admission(
            entries[1:], policy, current, now_ns=100, requested=25, complete=True
        )
        self.assertEqual(after.status, "admitted")
        larger = plan_admission(
            entries, policy, current, now_ns=100, requested=60, complete=True
        )
        self.assertEqual(larger.status, "reclaim-required")
        self.assertEqual(larger.candidates, ("old", "recent"))
        refused = plan_admission(
            entries, policy, current, now_ns=100, requested=100, complete=True
        )
        self.assertEqual(refused.status, "over-budget")
        self.assertNotIn("current", refused.candidates)

    def test_every_hold_and_unknown_blocks_reclamation(self) -> None:
        current = identity("a")
        fields = ("active", "live", "unique", "reusable", "current", "pending")
        entries = tuple(
            CacheEntry(
                name,
                identity("b"),
                1,
                0,
                Holds(**{field: field == name for field in fields}),
            )
            for name in fields
        )
        entries += (CacheEntry("unknown", identity("c"), 1, 0, Holds()),)
        result = plan_admission(
            entries, Policy(0, 0), current, now_ns=1, requested=1, complete=True
        )
        self.assertEqual(result.status, "over-budget")
        self.assertEqual(result.candidates, ())

    def test_digest_is_order_independent_and_bound_to_exact_policy(self) -> None:
        current = identity("a")
        a, b = (
            CacheEntry("a", identity("b"), 1, 1, cleared()),
            CacheEntry("b", identity("c"), 2, 1, cleared()),
        )
        policy = Policy(10, 10)
        first = plan_admission(
            (a, b), policy, current, now_ns=2, requested=1, complete=True
        )
        second = plan_admission(
            (b, a), policy, current, now_ns=2, requested=1, complete=True
        )
        self.assertEqual(first.class_sha256, second.class_sha256)
        changed = plan_admission(
            (a, b), policy, current, now_ns=2, requested=2, complete=True
        )
        self.assertNotEqual(first.class_sha256, changed.class_sha256)
        self.assertNotEqual(
            identity("a"),
            CacheIdentity(
                "a" * 40, "a" * 64, "a" * 64, "a" * 64, "x86_64-unknown-linux-musl"
            ),
        )

    def test_incomplete_ambiguous_future_and_invalid_data_refuse(self) -> None:
        current = identity("a")
        a = CacheEntry("a", identity("b"), 1, 5, cleared())
        for entries, now, complete in (
            ((a,), 6, False),
            ((a, a), 6, True),
            ((a,), 4, True),
        ):
            with self.subTest(entries=entries, now=now), self.assertRaises(ValueError):
                plan_admission(
                    entries,
                    Policy(10, 10),
                    current,
                    now_ns=now,
                    requested=0,
                    complete=complete,
                )
        for bad in (-1, True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Policy(bad, 0)
        with self.assertRaises(ValueError):
            CacheIdentity("0" * 40, "a" * 64, "a" * 64, "a" * 64, "target")


if __name__ == "__main__":
    unittest.main()
