# SPDX-License-Identifier: BSD-3-Clause
"""No installation or shell interpretation in the launchd template."""

from pathlib import Path
import plistlib
import unittest

from ci_plan.dispatch.dispatch_core.launchd import template


class ReceiptLaunchdTests(unittest.TestCase):
    def test_explicit_program_and_stop_semantics(self) -> None:
        result = plistlib.loads(
            template(
                "private.receipts",
                Path("/bin/python"),
                Path("/private/driver.py"),
                Path("/private/config.json"),
                Path("/private/service.log"),
            )
        )
        self.assertEqual(
            result["ProgramArguments"],
            ["/bin/python", "-B", "/private/driver.py", "/private/config.json"],
        )
        self.assertEqual(result["KeepAlive"], {"SuccessfulExit": False})
        with self.assertRaises(ValueError):
            template(
                "bad;name",
                Path("/bin/python"),
                Path("/private/driver.py"),
                Path("/private/config.json"),
                Path("/private/log"),
            )
        with self.assertRaises(ValueError):
            template(
                "private.receipts",
                Path("python"),
                Path("/private/driver.py"),
                Path("/private/config.json"),
                Path("/private/log"),
            )
