# SPDX-License-Identifier: BSD-3-Clause
"""Transport an authenticated guest checkout and cache using caller-owned hooks.

The caller authenticates toolchain and cache inputs and owns the remote alias,
private guest directory, and process execution. No credentials are created here.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import cast

from . import guest, plan

Run = Callable[[list[str]], None]
Capture = Callable[[list[str]], bytes]
Append = Callable[[str, str], None]
_SAFE = re.compile(r"[A-Za-z0-9_./-]+\Z")
_PEER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


def _remote(value: str) -> str:
    path = PurePosixPath(value)
    if (
        type(value) is not str
        or not _SAFE.fullmatch(value)
        or not path.is_absolute()
        or value == "/"
        or any(part in (".", "..") for part in value.split("/"))
        or str(path) != value
    ):
        raise ValueError("unsafe guest path")
    return value


@dataclass(frozen=True)
class Transport:
    peer: str
    root: str
    source: str
    helper: str
    rsync: str = "/usr/local/bin/rsync"
    python: str = "3.12"

    def __post_init__(self) -> None:
        if type(self.python) is not str or self.python not in ("3.12", "3.13"):
            raise ValueError("unsupported guest Python")
        if type(self.peer) is not str or not _PEER.fullmatch(self.peer):
            raise ValueError("unsafe guest peer")
        for value in (self.root, self.source, self.helper, self.rsync):
            _remote(value)
        if not self.source.startswith(self.root + "/") or not self.helper.startswith(
            self.source + "/"
        ):
            raise ValueError("guest paths escape staging root")

    def rsync_arg(self) -> str:
        return "--rsync-path=" + self.rsync

    def helper_command(self, action: str) -> list[str]:
        if action not in {"archive-key", "stage-cache"}:
            raise ValueError("unknown guest helper action")
        return [
            "ssh",
            self.peer,
            "/usr/local/bin/python" + self.python,
            "-B",
            self.helper,
            action,
        ]


def _marker(name: str) -> str:
    if type(name) is not str or not _LEAF.fullmatch(name) or name in {".", ".."}:
        raise ValueError("invalid guest marker name")
    return name


def _pin(identity: plan.Identity) -> bytes:
    return json.dumps(
        {"revision": identity.revision, "tree": identity.tree, "links": identity.links},
        sort_keys=True,
    ).encode()


def verify_staged_source(
    source: Path, marker: str, links: frozenset[str]
) -> plan.Identity:
    """Reauthenticate the checkout against its host-generated pin marker."""
    pin = source / ".git" / _marker(marker)
    if pin.is_symlink() or not pin.is_file() or pin.stat().st_size > 65536:
        raise ValueError("missing guest source authority")

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate guest source authority field")
        return result

    raw: object = json.loads(pin.read_bytes(), object_pairs_hook=unique)
    if not isinstance(raw, dict):
        raise ValueError("invalid guest source authority")
    data = cast(dict[str, object], raw)
    if set(data) != {"revision", "tree", "links"} or not isinstance(
        data["revision"], str
    ):
        raise ValueError("invalid guest source authority")
    actual = guest.source_identity(source, data["revision"], links)
    if actual.tree != data["tree"] or list(map(list, actual.links)) != data["links"]:
        raise ValueError("guest source authority mismatch")
    return actual


def stage(
    source: Path,
    identity: plan.Identity,
    transport: Transport,
    *,
    pin_marker: str,
    markers: Mapping[str, bytes],
    validate_inputs: Callable[[Path], None],
    run: Run,
) -> None:
    """Stage, check caller-authenticated inputs, transport, and recheck source."""
    name = _marker(pin_marker)
    if name in markers or len(markers) > 32:
        raise ValueError("conflicting or excessive guest markers")
    for key, value in markers.items():
        _marker(key)
        if type(value) is not bytes or len(value) > 65536:
            raise ValueError("invalid guest marker content")
    source = source.resolve(strict=True)
    validate_inputs(source)
    with tempfile.TemporaryDirectory(prefix="guest-source-") as temporary:
        staged = Path(temporary) / "source"
        guest.stage_checkout(source, staged, identity)
        with (staged / ".git" / name).open("xb") as marker:
            marker.write(_pin(identity))
        for key, value in markers.items():
            with (staged / ".git" / key).open("xb") as marker:
                marker.write(value)
        validate_inputs(staged)
        run(["ssh", transport.peer, "mkdir", "-m", "700", transport.root])
        run(
            [
                "rsync",
                transport.rsync_arg(),
                "-rtp",
                str(staged) + "/",
                f"{transport.peer}:{transport.source}/",
            ]
        )
        guest.authenticate_checkout(source, identity)
        validate_inputs(source)


def archive_key(transport: Transport, capture: Capture) -> str:
    raw = capture(transport.helper_command("archive-key"))
    if type(raw) is not bytes or len(raw) > 1024:
        raise ValueError("invalid guest archive identity")
    try:
        key = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("invalid guest archive identity") from exc
    if re.fullmatch(r"vt-archives-v1-[a-f0-9]{64}", key) is None:
        raise ValueError("invalid guest archive identity")
    return key


def send_cache(transport: Transport, local: str, run: Run) -> None:
    if (
        not local
        or local.startswith("-")
        or any(char in local for char in ":\\\r\n\0")
        or ".." in PurePosixPath(local).parts
    ):
        raise ValueError("invalid local cache path")
    run(
        [
            "rsync",
            transport.rsync_arg(),
            "-rtp",
            local.rstrip("/") + "/",
            f"{transport.peer}:{transport.root}/incoming/",
        ]
    )


def collect(transport: Transport, local: str, run: Run) -> None:
    if (
        not local
        or local.startswith("-")
        or any(char in local for char in ":\\\r\n\0")
        or ".." in PurePosixPath(local).parts
    ):
        raise ValueError("invalid local cache path")
    run(transport.helper_command("stage-cache"))
    run(
        [
            "rsync",
            transport.rsync_arg(),
            "-rtp",
            f"{transport.peer}:{transport.root}/outgoing/",
            local.rstrip("/") + "/",
        ]
    )


def report(wrapper: Path, hit: str, label: str, append: Append) -> None:
    if not wrapper.is_file() or not os.access(wrapper, os.X_OK):
        raise RuntimeError("guest shell wrapper is missing or not executable")
    if (
        hit not in ("", "true", "false")
        or not label
        or any(c in label for c in "\r\n\0")
    ):
        raise ValueError("invalid guest report")
    append("GITHUB_PATH", str(wrapper.parent))
    message = f"{label}: {hit or 'unavailable'}"
    print(message, flush=True)
    append("GITHUB_STEP_SUMMARY", message)
