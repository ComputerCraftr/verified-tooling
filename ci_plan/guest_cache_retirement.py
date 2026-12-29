# SPDX-License-Identifier: BSD-3-Clause
"""Read-only provenance of a guest archive. Ownership and removal are external."""

from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from .guest import authenticate_checkout
from .guest_cache import LIMIT, archive_digest, archive_regular, locked_archives
from .guest_identity import GuestIdentity
from .plan import Identity


def locked_crate(
    root: Path, source: Identity, guest: GuestIdentity, archive: Path
) -> dict[str, str]:
    """Verify the named archive without granting authority to retire it."""
    authenticate_checkout(root, source)
    checksums = locked_archives(root / "Cargo.lock", guest)
    if archive.name not in checksums or archive.resolve(strict=True) != archive:
        raise ValueError("archive outside authenticated lock or indirect path")
    before = archive.lstat()
    if (
        not archive_regular(archive.parent, archive)
        or before.st_nlink != 1
        or not 0 < before.st_size <= LIMIT
        or archive_digest(archive) != checksums[archive.name]
    ):
        raise ValueError("archive differs from locked source")
    authenticate_checkout(root, source)
    after = archive.lstat()
    if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise ValueError("archive changed during validation")
    return dict(
        revision=source.revision,
        tree=source.tree,
        filename=archive.name,
        sha256=checksums[archive.name],
        lock=guest.lock_sha256,
        guest_sha256=hashlib.sha256(
            json.dumps(asdict(guest), sort_keys=True).encode()
        ).hexdigest(),
    )
