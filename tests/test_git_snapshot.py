# SPDX-License-Identifier: BSD-3-Clause
from pathlib import Path
import shutil
from process import python_process as subprocess
import tempfile
import unittest
from unittest.mock import patch

from git_support import git_snapshot


@unittest.skipUnless(shutil.which("git"), "Git is required")
class GitSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)

    def git(self, *args: str, data: bytes = b"") -> bytes:
        return subprocess.check_output(["git", "-C", str(self.repo), *args], input=data)

    def test_batched_counts_and_commit(self) -> None:
        marks = self.repo / "marks"
        stream = bytearray()
        for i in range(1000):
            data = f"body {i}".encode()
            stream.extend(f"blob\nmark :{i + 1}\ndata {len(data)}\n".encode())
            stream.extend(data + b"\n")
        subprocess.run(
            [
                "git",
                "-C",
                str(self.repo),
                "fast-import",
                "--quiet",
                f"--export-marks={marks}",
            ],
            input=bytes(stream),
            check=True,
        )
        ids = [line.split()[1] for line in marks.read_text().splitlines()]
        original = git_snapshot.process.run
        for n in (1, 100, 1000):
            with patch.object(git_snapshot.process, "run", wraps=original) as run:
                result = git_snapshot.read_objects(
                    self.repo,
                    ids[:n],
                    "blob",
                    max_object_bytes=100,
                    max_total_bytes=100000,
                )
            self.assertEqual(run.call_count, 2)
            self.assertEqual(result, [f"body {i}".encode() for i in range(n)])
        (self.repo / "file").write_text("x")
        self.git("add", "file")
        self.git(
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.test",
            "commit",
            "-qm",
            "test",
        )
        commit = self.git("rev-parse", "HEAD").decode().strip()
        self.assertIn(
            b"tree ",
            git_snapshot.read_objects(
                self.repo,
                [commit],
                "commit",
                max_object_bytes=10000,
                max_total_bytes=10000,
            )[0],
        )
        with self.assertRaises(ValueError):
            git_snapshot.read_objects(
                self.repo, [ids[0]], "commit", max_object_bytes=100, max_total_bytes=100
            )
        with self.assertRaises(ValueError):
            git_snapshot.read_objects(
                self.repo, [ids[0]], "blob", max_object_bytes=1, max_total_bytes=100
            )

    def test_replacement_disabled(self) -> None:
        a = self.git("hash-object", "-w", "--stdin", data=b"original").decode().strip()
        b = (
            self.git("hash-object", "-w", "--stdin", data=b"replacement")
            .decode()
            .strip()
        )
        self.git("replace", a, b)
        self.assertEqual(
            git_snapshot.read_objects(
                self.repo, [a], "blob", max_object_bytes=100, max_total_bytes=100
            ),
            [b"original"],
        )

    def test_sha256_if_supported(self) -> None:
        other = self.repo / "sha256"
        p = subprocess.run(
            ["git", "init", "-q", "--object-format=sha256", str(other)],
            capture_output=True,
        )
        if p.returncode:
            self.skipTest("Git lacks SHA-256 support")
        oid = (
            subprocess.check_output(
                ["git", "-C", str(other), "hash-object", "-w", "--stdin"],
                input=b"hello",
            )
            .decode()
            .strip()
        )
        self.assertEqual(len(oid), 64)
        self.assertEqual(
            git_snapshot.read_objects(
                other, [oid], "blob", max_object_bytes=10, max_total_bytes=10
            ),
            [b"hello"],
        )


if __name__ == "__main__":
    unittest.main()
