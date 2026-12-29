#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Simulate only the wire contract of the external domain validator."""

import json
from pathlib import Path
import sys


def main() -> None:
    data = json.load(sys.stdin)
    if not (Path(data["root"]) / "Proof.thy").is_file():
        raise ValueError("no source")
    reply = {k: data[k] for k in ("source", "tree", "pin")}
    reply.update(
        dependency_audit_sha256="1" * 64,
        sessions=[
            dict(
                name="Proof",
                theories=["Theory"],
                kernel_sha256="2" * 64,
                afp_sha256="3" * 64,
            )
        ],
    )
    if sys.argv[1] == "validate" and data["receipt"] != reply:
        raise ValueError("receipt changed")
    print(json.dumps(reply, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
