# SPDX-License-Identifier: BSD-3-Clause
"""Verifier-owned Isabelle2026 target observations, never a job log parser."""

from collections.abc import Callable
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from uuid import UUID

from . import guardian_service as service


class Target:
    """One admitted target in a protected private output log directory.

    Only the trusted verifier may supply callbacks. The store reader must call
    Isabelle Store.read_build_uuid on the exact supplied database, never use
    get_session (which also searches the user and system stores).
    """

    def __init__(self, permit: service.Permit, name: str, output_log: Path):
        if not re.fullmatch("[A-Za-z][A-Za-z0-9_.']{0,255}", name):
            raise ValueError("invalid target")
        request = service.SLOT / "input/request"
        service.verify_input(request, permit.request.encode())
        sessions: object = json.loads(request.read_bytes())["sessions"]
        if not isinstance(sessions, list) or name not in sessions:
            raise ValueError("unapproved target")
        service.trusted(output_log)
        self._directory = output_log.stat()
        self._db = output_log / (name + ".db")
        self._permit = permit
        self._name = name
        self._execution: bytes | None = None
        self._closed = False
        self._check_live()
        if os.path.lexists(self._db):
            raise ValueError("preexisting target record")

    def _check_live(self) -> service.Permit:
        item = service.permit()
        item.check(
            item.owner,
            item.ticks,
            item.request.encode(),
            service.BOOT.read_text().strip(),
        )
        if (
            replace(self._permit, deadline_ns=item.deadline_ns) != item
            or item.deadline_ns < self._permit.deadline_ns
        ):
            raise ValueError("changed target authority")
        self._permit = item
        return item

    def session_setup(self, name: str) -> None:
        """Forward the exact target's Build.build session_setup event once."""
        if self._closed or self._execution is not None or name != self._name:
            self._closed = True
            raise ValueError("unexpected target setup")
        self._execution = service.running_execution(self._check_live())

    def _record(self) -> os.stat_result:
        service.trusted(self._db, False)
        info = self._db.lstat()
        if (
            not os.path.samestat(self._directory, self._db.parent.stat())
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size <= 0
        ):
            raise ValueError("invalid private target record")
        return info

    def finish(
        self,
        *,
        build_uuid: str,
        read_build_uuid: Callable[[Path, str], str],
        kernel_capture: bytes,
    ) -> bytes:
        """Frame the independent kernel capture for hashing and protected review."""
        if self._closed or self._execution is None:
            raise ValueError("missing fresh target execution")
        self._closed = True
        item = self._check_live()
        before = self._record()
        identifier = UUID(build_uuid)
        if (
            not identifier.int
            or str(identifier) != build_uuid
            or read_build_uuid(self._db, self._name) != build_uuid
        ):
            raise ValueError("target build identity mismatch")
        after = self._record()
        if (
            not os.path.samestat(before, after)
            or before.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("changed private target record")
        retirement = service.retired_execution(item)
        if retirement != self._execution:
            raise ValueError("different execution retired")
        header = (
            json.dumps(
                dict(
                    session=self._name,
                    build_uuid=build_uuid,
                    task=item.task,
                    generation=item.generation,
                    request=item.request,
                    snapshot=item.snapshot,
                    runtime=item.runtime,
                    retirement_sha256=sha256(retirement).hexdigest(),
                ),
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            + b"\n"
        )
        if type(kernel_capture) is not bytes or not 0 < len(kernel_capture) <= (
            64 << 20
        ) - len(header):
            raise ValueError("invalid native kernel capture")
        return header + kernel_capture
