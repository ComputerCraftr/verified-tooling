# SPDX-License-Identifier: BSD-3-Clause
"""Real process contention and conservative claim recovery controls."""

import json
import os
import select
from pathlib import Path
import tempfile
import time
import unittest

from ci_plan import claim
from process import python_process as process


@unittest.skipUnless(os.name == "posix", "claims require POSIX ownership and locks")
class ClaimTests(unittest.TestCase):
    def test_live_expired_owner_holds_then_dead_owner_is_recovered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = (
                "import sys\nfrom pathlib import Path\nfrom ci_plan import claim\n"
                "claim.acquire(Path(sys.argv[1]),'task','child','a'*32,ttl=0.01)\n"
                "print('ready',flush=True)\nsys.stdin.readline()\n"
            )
            with process.Popen(
                process.python_argv("source", "-c", source, str(root)),
                stdin=process.PIPE,
                stdout=process.PIPE,
                stderr=process.PIPE,
                text=True,
            ) as child:
                if child.stdout is None or child.stdin is None:
                    self.fail("missing child pipes")
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                self.assertEqual(child.stdout.readline().strip(), "ready")
                time.sleep(0.05)
                with self.assertRaises(claim.ClaimBusy):
                    claim.acquire(root, "task", "parent", "b" * 32, ttl=2)
                child.stdin.write("done\n")
                child.stdin.flush()
                self.assertEqual(child.wait(timeout=5), 0)
            with self.assertRaisesRegex(claim.ClaimBusy, "generation"):
                claim.acquire(root, "task", "parent", "a" * 32, ttl=2)
            first = claim.acquire(root, "task", "parent", "b" * 32, ttl=2)
            self.assertEqual(
                first, claim.acquire(root, "task", "parent", "b" * 32, ttl=5)
            )
            with self.assertRaises(claim.ClaimBusy):
                claim.release(root, "task", "parent", "c" * 32)
            claim.release(root, "task", "parent", "b" * 32)
            claim.release(root, "task", "parent", "b" * 32)

    def test_simultaneous_claimants_have_one_winner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = (
                "import sys\nfrom pathlib import Path\nfrom ci_plan import claim\n"
                "root=Path(sys.argv[1]); owner=sys.argv[2]; generation=sys.argv[3]\n"
                "sys.stdin.readline()\n"
                "try:\n claim.acquire(root,'task',owner,generation,ttl=10); won=True\n"
                "except claim.ClaimBusy:\n won=False\n"
                "print('won' if won else 'busy',flush=True)\nsys.stdin.readline()\n"
                "if won: claim.release(root,'task',owner,generation)\n"
            )
            children = [
                process.Popen(
                    process.python_argv(
                        "source", "-c", source, str(root), owner, generation * 32
                    ),
                    stdin=process.PIPE,
                    stdout=process.PIPE,
                    stderr=process.PIPE,
                    text=True,
                )
                for owner, generation in (("first", "a"), ("second", "b"))
            ]
            try:
                for child in children:
                    if child.stdin is None:
                        self.fail("missing child input")
                    child.stdin.write("go\n")
                    child.stdin.flush()
                outcomes: list[str] = []
                for child in children:
                    if child.stdout is None:
                        self.fail("missing child output")
                    self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                    outcomes.append(child.stdout.readline().strip())
                self.assertEqual(sorted(outcomes), ["busy", "won"])
                for child in children:
                    child.communicate("done\n", timeout=5)
                    self.assertEqual(child.returncode, 0)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)

    def test_remote_expired_owner_and_malformed_ledger_are_held(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            claim.acquire(root, "task", "owner", "a" * 32, ttl=2)
            path = root / "claims.json"
            data = json.loads(path.read_text())
            data["task"].update(host="different-host", created_ns=1, expires_ns=2)
            path.write_text(json.dumps(data))
            with self.assertRaises(claim.ClaimBusy):
                claim.acquire(root, "task", "other", "b" * 32, ttl=2)
            path.write_text('{"task":{},"task":{}}')
            with self.assertRaisesRegex(ValueError, "duplicate"):
                claim.acquire(root, "task", "other", "b" * 32, ttl=2)


if __name__ == "__main__":
    unittest.main()
