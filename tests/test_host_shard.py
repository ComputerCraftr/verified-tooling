# SPDX-License-Identifier: BSD-3-Clause
"""Canonical scheduler shard identity controls."""

import socket
import sys
import unittest

from host_lease.shard import shard_id


class ShardTests(unittest.TestCase):
    def test_stable_order_and_scope(self) -> None:
        item: dict[str, object] = {
            "source": "commit:abcd",
            "scope": "test",
            "toolchain": "rust:1",
            "host": socket.gethostname(),
            "platform": sys.platform,
            "features": ["b", "a"],
        }
        original = shard_id(item)
        self.assertEqual(original, shard_id({**item, "features": ["a", "b"]}))
        self.assertNotEqual(original, shard_id({**item, "scope": "proof"}))
        for change in (
            {"host": "other-host"},
            {"features": ["a", "a"]},
            {"source": ""},
            {"extra": True},
        ):
            with self.assertRaises(ValueError):
                shard_id({**item, **change})
