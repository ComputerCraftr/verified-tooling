# SPDX-License-Identifier: BSD-3-Clause
"""Bounded disposable Compose projects under an exclusive local operator.

The operator authenticates the profile and Docker context, persists the unique
project name before entry, and excludes other clients for its lifetime. Labels
and a receipt are observations, not authorization or crash-proof fencing.
External volumes and other resources Compose does not own are outside scope.
The caller must authenticate all transitive Compose inputs and Docker client
configuration. Receipt outcome only describes the callback; it does not
validate application behavior, container exit status or image provenance.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field, replace
from types import TracebackType
from typing import Literal, Self, cast

from . import process_group

_LABEL = "com.docker.compose.project"
_LIMIT = 65536


def _file(path: Path, digest: str) -> None:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("untrusted Compose file path")
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or not 0 < info.st_size <= 1048576
        or re.fullmatch("[a-f0-9]{64}", digest) is None
        or hashlib.sha256(path.read_bytes()).hexdigest() != digest
    ):
        raise ValueError("untrusted or changed Compose file")
    after = path.lstat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise ValueError("Compose file changed during verification")


@dataclass(frozen=True)
class BoundFile:
    path: Path
    sha256: str

    def verify(self) -> None:
        _file(self.path, self.sha256)


@dataclass(frozen=True)
class ComposeProfile:
    """Trusted owner-supplied local data; never deserialize network requests here."""

    docker: Path
    home: Path
    docker_config: Path
    context: str
    engine_id: str
    project: str
    files: tuple[BoundFile, ...]
    environment: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    env_file: BoundFile | None = None
    observation_timeout: int = 120
    cleanup_timeout: int = 120

    def verify(self) -> None:
        if (
            re.fullmatch(r"vtci-[a-f0-9]{32}", self.project) is None
            or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", self.context) is None
            or self.context.startswith("-")
            or re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", self.engine_id) is None
            or type(self.observation_timeout) is not int
            or not 1 <= self.observation_timeout <= 300
            or type(self.cleanup_timeout) is not int
            or not 1 <= self.cleanup_timeout <= 300
            or type(self.files) is not tuple
            or not 1 <= len(self.files) <= 4
            or len({entry.path for entry in self.files}) != len(self.files)
            or type(self.environment) is not tuple
            or len(self.environment) > 32
        ):
            raise ValueError("invalid Compose profile")
        self._verify_paths()
        self._verify_environment()
        for bound in (*self.files, *((self.env_file,) if self.env_file else ())):
            if type(bound) is not BoundFile:
                raise ValueError("invalid bound file")
            bound.verify()

    def _verify_paths(self) -> None:
        for directory in (self.home, self.docker_config):
            if (
                not directory.is_absolute()
                or directory.resolve(strict=True) != directory
            ):
                raise ValueError("invalid local directory")
            info = directory.stat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in (0, os.getuid())
                or info.st_mode & 0o022
            ):
                raise ValueError("untrusted local directory")
        if (
            not self.docker.is_absolute()
            or self.docker.resolve(strict=True) != self.docker
        ):
            raise ValueError("invalid Docker executable")
        info = self.docker.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o022
            or not info.st_mode & 0o111
        ):
            raise ValueError("untrusted Docker executable")

    def _verify_environment(self) -> None:
        names: set[str] = set()
        for item in self.environment:
            if type(item) is not tuple or len(item) != 2:
                raise ValueError("invalid local environment")
            key, value = item
            if (
                type(key) is not str
                or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key) is None
                or (
                    key.startswith(("DOCKER_", "COMPOSE_", "LD_", "DYLD_", "PYTHON"))
                    and not (
                        key == "COMPOSE_PARALLEL_LIMIT"
                        and type(value) is str
                        and value in {"1", "2", "3", "4", "5", "6", "7", "8"}
                    )
                )
                or key in {"HOME", "PATH", "ENV", "BASH_ENV"}
                or key in names
                or type(value) is not str
                or len(value) > 4096
                or any(ord(c) < 32 for c in value)
            ):
                raise ValueError("invalid local environment")
            names.add(key)

    def env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "DOCKER_CONFIG": str(self.docker_config),
            "COMPOSE_DISABLE_ENV_FILE": "1",
            **dict(self.environment),
        }

    def prefix(self) -> tuple[str, ...]:
        return (str(self.docker), "--context", self.context)

    def compose(self) -> tuple[str, ...]:
        args = (*self.prefix(), "compose", "--project-name", self.project)
        args += (
            "--env-file",
            str(self.env_file.path) if self.env_file else "/dev/null",
        )
        for item in self.files:
            args += ("--file", str(item.path))
        return args


@dataclass(frozen=True)
class ComposeReceipt:
    project: str
    context: str
    engine_id: str
    file_sha256: tuple[str, ...]
    containers: int
    body_completed: Literal[True] = True
    cleanup: Literal["verified-absent"] = "verified-absent"


def _run(profile: ComposeProfile, argv: tuple[str, ...], timeout: float) -> str:
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:

        def check_size() -> None:
            if any(os.fstat(stream.fileno()).st_size > _LIMIT for stream in (out, err)):
                raise ValueError("Docker response exceeds bound")

        code = process_group.run_group(
            argv,
            cwd=profile.home,
            env=profile.env(),
            timeout=timeout,
            cleanup_seconds=3,
            check=check_size,
            stdout=out.fileno(),
            stderr=err.fileno(),
        )
        check_size()
        if code != 0:
            raise RuntimeError("Docker operation failed")
        out.seek(0)
        return out.read().decode("utf-8", errors="strict")


def _remaining(deadline: float, maximum: float = 10) -> float:
    value = min(maximum, deadline - time.monotonic())
    if value <= 0:
        raise TimeoutError("Compose phase deadline expired")
    return value


def _engine(profile: ComposeProfile, deadline: float) -> None:
    if (
        _run(
            profile,
            (*profile.prefix(), "info", "--format", "{{.ID}}"),
            _remaining(deadline),
        ).strip()
        != profile.engine_id
    ):
        raise ValueError("Docker engine changed")


def _labels(text: str) -> dict[str, object]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate label")
        return result

    value: object = json.loads(text, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("invalid Docker labels")
    return cast(dict[str, object], value)


def _inventory_kind(
    profile: ComposeProfile, deadline: float, kind: str
) -> tuple[str, ...]:
    flags = (
        ("--all", "--no-trunc")
        if kind in ("container", "image")
        else (("--no-trunc",) if kind == "network" else ())
    )
    output = _run(
        profile,
        (
            *profile.prefix(),
            kind,
            "ls",
            *flags,
            "--quiet",
            "--filter",
            f"label={_LABEL}={profile.project}",
        ),
        _remaining(deadline),
    )
    items = tuple(output.splitlines())
    pattern = (
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}"
        if kind == "volume"
        else (r"sha256:[a-f0-9]{64}" if kind == "image" else r"[a-f0-9]{64}")
    )
    if (
        len(items) > 128
        or len(set(items)) != len(items)
        or any(re.fullmatch(pattern, item) is None for item in items)
    ):
        raise ValueError("ambiguous Docker project inventory")
    for item in items:
        field = (
            "{{json .Config.Labels}}"
            if kind in ("container", "image")
            else "{{json .Labels}}"
        )
        labels = _labels(
            _run(
                profile,
                (*profile.prefix(), kind, "inspect", "--format", field, item),
                _remaining(deadline),
            )
        )
        if labels.get(_LABEL) != profile.project:
            raise ValueError("Docker project ownership mismatch")
    return items


def _image_tags(
    profile: ComposeProfile, deadline: float, separator: str
) -> tuple[str, ...]:
    output = _run(
        profile,
        (
            *profile.prefix(),
            "image",
            "ls",
            "--all",
            "--no-trunc",
            "--filter",
            f"reference={profile.project}{separator}*",
            "--format",
            "{{.Repository}}:{{.Tag}}",
        ),
        _remaining(deadline),
    )
    tags = tuple(output.splitlines())
    pattern = (
        re.escape(profile.project + separator)
        + r"[a-z0-9][a-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
    )
    if (
        len(tags) > 128
        or len(set(tags)) != len(tags)
        or any(re.fullmatch(pattern, item) is None for item in tags)
    ):
        raise ValueError("ambiguous Docker project image tags")
    return tags


def _snapshot(profile: ComposeProfile, deadline: float) -> tuple[tuple[str, ...], ...]:
    return (
        *(
            _inventory_kind(profile, deadline, kind)
            for kind in ("container", "network", "volume", "image")
        ),
        *(_image_tags(profile, deadline, separator) for separator in ("-", "_")),
    )


def _remove_owned_image(profile: ComposeProfile, image: str, deadline: float) -> None:
    """Remove only a labelled image with no tags outside this project."""
    _engine(profile, deadline)
    labels = _labels(
        _run(
            profile,
            (
                *profile.prefix(),
                "image",
                "inspect",
                "--format",
                "{{json .Config.Labels}}",
                image,
            ),
            _remaining(deadline),
        )
    )
    if labels.get(_LABEL) != profile.project:
        raise ValueError("Docker image ownership changed")
    raw: object = json.loads(
        _run(
            profile,
            (
                *profile.prefix(),
                "image",
                "inspect",
                "--format",
                "{{json .RepoTags}}",
                image,
            ),
            _remaining(deadline),
        )
    )
    if raw is None:
        tags: list[object] = []
    elif isinstance(raw, list):
        tags = cast(list[object], raw)
    else:
        raise ValueError("invalid image tags")
    pattern = (
        re.escape(profile.project)
        + r"[-_][a-z0-9][a-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
    )
    if len(tags) > 128 or any(
        type(tag) is not str or re.fullmatch(pattern, tag) is None for tag in tags
    ):
        raise ValueError("image has ambiguous or foreign tags")
    _engine(profile, deadline)
    _run(profile, (*profile.prefix(), "image", "rm", image), _remaining(deadline))


class DisposableCompose:
    """Local caller runs its own commands; entry starts no services.

    The caller must use prefix() and environment() for its supervised commands,
    independently validate results, and propagate uncertain command outcomes.
    `receipt` is set only after a successful body and verified teardown.
    """

    def __init__(self, profile: ComposeProfile):
        self._profile = profile
        self.receipt: ComposeReceipt | None = None
        self._entered = False
        self._active = False
        self._count = 0

    def _cleanup(self) -> None:
        profile = self._profile
        deadline = time.monotonic() + profile.cleanup_timeout
        profile.verify()
        _engine(profile, deadline)
        self._count = max(self._count, len(_snapshot(profile, deadline)[0]))
        profile.verify()
        _engine(profile, deadline)
        _run(
            profile,
            (
                *profile.compose(),
                "down",
                "--volumes",
                "--rmi",
                "local",
                "--remove-orphans",
            ),
            _remaining(deadline, profile.cleanup_timeout),
        )
        remaining = _snapshot(profile, deadline)
        if any(remaining[:3]):
            raise RuntimeError("Compose project resources remain")
        for image in remaining[3]:
            _remove_owned_image(profile, image, deadline)
        if any(_snapshot(profile, deadline)):
            raise RuntimeError("Compose project resources remain")
        _engine(profile, deadline)
        _remaining(deadline)

    def __enter__(self) -> Self:
        if self._entered:
            raise ValueError("Compose session cannot be reused")
        self._entered = True
        profile = self._profile
        deadline = time.monotonic() + profile.observation_timeout
        profile.verify()
        _engine(profile, deadline)
        if any(_snapshot(profile, deadline)):
            raise ValueError("Compose project is already in use")
        profile.verify()
        _engine(profile, deadline)
        _remaining(deadline)
        self._active = True
        return self

    def prefix(self) -> tuple[str, ...]:
        if not self._active:
            raise ValueError("Compose session was not active")
        self._profile.verify()
        deadline = time.monotonic() + self._profile.observation_timeout
        _engine(self._profile, deadline)
        _remaining(deadline)
        return self._profile.compose()

    def environment(self) -> dict[str, str]:
        if not self._active:
            raise ValueError("Compose session was not active")
        self._profile.verify()
        return self._profile.env()

    def add_file(self, bound: BoundFile) -> None:
        """Bind a newly generated local override before the caller uses it."""
        if not self._active or type(bound) is not BoundFile:
            raise ValueError("invalid Compose session or override")
        candidate = replace(self._profile, files=(*self._profile.files, bound))
        candidate.verify()
        deadline = time.monotonic() + candidate.observation_timeout
        _engine(candidate, deadline)
        _remaining(deadline)
        self._profile = candidate

    def observe(self) -> int:
        """Observe current project-labelled containers without asserting success."""
        if not self._active:
            raise ValueError("Compose session was not active")
        profile = self._profile
        deadline = time.monotonic() + profile.observation_timeout
        profile.verify()
        _engine(profile, deadline)
        count = len(_snapshot(profile, deadline)[0])
        _engine(profile, deadline)
        _remaining(deadline)
        self._count = max(self._count, count)
        return count

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if not self._active:
            raise ValueError("Compose session was not active")
        self._active = False
        if kind is not None and issubclass(kind, process_group.GroupUnverified):
            return
        self._cleanup()
        if kind is None:
            self.receipt = ComposeReceipt(
                self._profile.project,
                self._profile.context,
                self._profile.engine_id,
                tuple(file.sha256 for file in self._profile.files),
                self._count,
            )
