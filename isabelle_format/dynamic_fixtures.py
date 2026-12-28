#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Exercise a dynamically imported Isabelle keyword with temporary sessions.

The caller must serialize native Isabelle runs using its host's shared lease.
"""

import argparse
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from process import python_process as process  # noqa: E402

ROOT = "session Dynamic_Fixture = HOL +\n  options [timeout = 60]\n  theories Child\n"
PARENT = 'theory Parent imports Main keywords "mycommand" :: thy_decl begin\nend\n'
CHILD = 'theory Child imports Parent begin\nmycommand "hello"\nend\n'


def run(isabelle: str) -> None:
    if not isabelle:
        raise ValueError("missing Isabelle executable")
    scala = Path(__file__).with_name("Dynamic.scala").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="isabelle-dynamic-fixtures-") as temp:
        base = Path(temp)
        cases: tuple[tuple[str, str, str | None, str, bool, str], ...] = (
            (
                "new",
                ROOT,
                PARENT,
                CHILD.replace('mycommand "hello"', '\nmycommand  "hello"'),
                True,
                "Matched 2 dynamically resolved theories",
            ),
            (
                "bad-command",
                ROOT,
                PARENT,
                CHILD.replace('mycommand "hello"', 'my command "hello"'),
                False,
                "theory tokens/spans changed",
            ),
            (
                "bad-quote",
                ROOT,
                PARENT,
                CHILD.replace('"hello"', '"goodbye"'),
                False,
                "theory tokens/spans changed",
            ),
            (
                "bad-root",
                ROOT.replace("timeout = 60", "timeout = 61"),
                PARENT,
                CHILD,
                False,
                "ROOT structure changed",
            ),
            (
                "bad-parent",
                ROOT,
                PARENT.replace("thy_decl", "thy_goal"),
                CHILD,
                False,
                "theory tokens/spans changed",
            ),
            ("missing-parent", ROOT, None, CHILD, False, "Cannot load theory file"),
        )
        old = base / "old"
        old.mkdir()
        (old / "ROOT").write_text(ROOT, encoding="utf-8")
        (old / "Parent.thy").write_text(PARENT, encoding="utf-8")
        (old / "Child.thy").write_text(CHILD, encoding="utf-8")
        env = os.environ.copy()
        env["USER_HOME"] = str(base / "isabelle-user")
        for name, root, parent, child, expected_success, expected_text in cases:
            target = base / name
            target.mkdir()
            (target / "ROOT").write_text(root, encoding="utf-8")
            if parent is not None:
                (target / "Parent.thy").write_text(parent, encoding="utf-8")
            (target / "Child.thy").write_text(child, encoding="utf-8")
            result = process.run(
                [
                    isabelle,
                    "scala",
                    str(scala),
                    str(old),
                    str(target),
                    "Dynamic_Fixture",
                    "mycommand",
                ],
                env=env,
                text=True,
                stdout=process.PIPE,
                stderr=process.STDOUT,
                timeout=150,
                check=False,
            )
            if (
                result.returncode == 0
            ) != expected_success or expected_text not in result.stdout:
                raise ValueError(
                    f"{name}: unexpected result {result.returncode}\n{result.stdout}"
                )
            print(f"{name}: PASS", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--isabelle", default="isabelle", help="Isabelle2026 executable"
    )
    args = parser.parse_args()
    run(args.isabelle)


if __name__ == "__main__":
    main()
