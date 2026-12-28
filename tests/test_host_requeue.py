# SPDX-License-Identifier: BSD-3-Clause
"""Same-boot requeue token and immutable-expiry controls."""

import unittest

from host_lease.requeue import create_record, valid


class RequeueTests(unittest.TestCase):
    def test_same_boot_exact_token_and_deadline(self) -> None:
        record, token = create_record(now=100, boot="boot-a", duration=5)
        self.assertTrue(valid(record, token, now=104.99, boot="boot-a"))
        self.assertFalse(valid(record, token, now=105, boot="boot-a"))
        self.assertFalse(valid(record, token, now=101, boot="boot-b"))
        self.assertFalse(valid(record, "wrong", now=101, boot="boot-a"))
        self.assertFalse(valid({**record, "extra": 1}, token, now=101, boot="boot-a"))
        self.assertFalse(
            valid({**record, "expires": 10000}, token, now=101, boot="boot-a")
        )
        with self.assertRaises(ValueError):
            create_record(now=100, boot="boot-a", duration=301)
