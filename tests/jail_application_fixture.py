# SPDX-License-Identifier: BSD-3-Clause
"""Disposable VM fixture staged as the fixed application entrypoint."""

import os
import subprocess
import tempfile
from pathlib import Path


def check() -> None:
    if (
        Path.cwd() != Path("/work")
        or 0 in {os.getuid(), os.getgid(), *os.getgroups()}
        or Path.home() != Path("/home/simpletickets-ci")
        or Path("/root/.ssh").exists()
    ):
        raise PermissionError("invalid disposable application role")
    for key, expected in (("security.jail.jailed", "1"),):
        if (
            subprocess.check_output(
                ["/sbin/sysctl", "-n", key], timeout=10, text=True
            ).strip()
            != expected
        ):
            raise RuntimeError("not in the expected jail")
    if (
        subprocess.check_output(
            ["pkg", "query", "%v", "ghc910"], text=True, timeout=30
        ).strip()
        != "9.10.3"
    ):
        raise RuntimeError("unverified guest package query")
    if (
        subprocess.check_output(["/usr/bin/locale", "charmap"], timeout=10).strip()
        != b"UTF-8"
    ):
        raise RuntimeError("missing jailed UTF-8 locale")
    if subprocess.check_output(
        ["ghc", "-e", "putStrLn [toEnum 187]"], timeout=90
    ) != "»\n".encode("utf-8"):
        raise RuntimeError("jailed GHC character encoding mismatch")
    for name in ("ghc", "ghc-pkg", "stack", "node", "npm", "pg_ctl", "psql"):
        subprocess.run([name, "--version"], timeout=60, check=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        data = str(Path(tmp) / "db")
        subprocess.run(
            ["initdb", "-D", data, "-A", "trust", "--no-sync"], check=True, timeout=90
        )
        ctl = ["pg_ctl", "-w", "-D", data]
        subprocess.run(
            [
                *ctl,
                "-o",
                f"-k {tmp} -c listen_addresses='' -c unix_socket_permissions=0700",
                "-l",
                tmp + "/log",
                "start",
            ],
            check=True,
            timeout=90,
        )
        try:
            output = subprocess.check_output(
                ["psql", "-X", "-h", tmp, "-At", "-d", "postgres", "-c", "SELECT 1"],
                timeout=30,
                text=True,
            )
            if output.strip() != "1":
                raise RuntimeError("local SQL control failed")
        finally:
            subprocess.run([*ctl, "-m", "fast", "stop"], check=True, timeout=90)
    # Deliberately leave an exited same-group grandchild for the VM supervisor.
    child = os.fork()
    if child == 0:
        os._exit(0)
    status = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
    if status is None or status.si_pid != child or status.si_status != 0:
        raise RuntimeError("expected a waitable group member")
    with Path("ci-result.json").open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(b'{"fixture":true}\n')


if __name__ == "__main__":
    check()
