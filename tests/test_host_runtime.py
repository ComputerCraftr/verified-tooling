# SPDX-License-Identifier: BSD-3-Clause
"""The resource directory can be established before allocating run scratch."""

import os
from pathlib import Path
import sys
import tempfile
import unittest

from host_lease.platforms import supported
from host_lease.runtime import create_run_scratch, resource_directory


@unittest.skipUnless(os.name == "posix" and supported(sys.platform), "POSIX runtime")
class HostRuntimeTests(unittest.TestCase):
    def test_resource_setup_does_not_create_job_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = resource_directory(Path(root), "scheduler")
            self.assertEqual(list(directory.iterdir()), [])
            self.assertEqual(directory, resource_directory(Path(root), "scheduler"))
            scratch = create_run_scratch(Path(root), "scheduler")
            self.assertEqual(scratch.resource_dir, directory)
            self.assertEqual(scratch.run_dir.parent, directory)
            self.assertEqual(scratch.run_dir.stat().st_mode & 0o777, 0o700)
