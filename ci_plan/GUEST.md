# Guest staging and dependency cache v1

`guest.stage_checkout` creates an independent Git clone with its checked gitlinks,
verifies pinned clean revisions before and after staging, and excludes untracked
and ignored workspace files. The caller supplies an authenticated `plan.Identity`
and exclusively owns the destination parent. Preserve `.git` in the transferred
checkout and authenticate again on the guest before executing commands.

`guest.guest_steps` makes a versioned stage/optional-restore/check/publish DAG for
`plan.execute`; publication is blocked if any required check fails. The existing
executor is the only scheduler here. The transport and host lease are caller-owned.

A `GuestIdentity` identifies the actual OS, release, architecture, target, tool
versions, profile, build-configuration digest and locked dependencies. Use
`observe_guest` on the guest, with a digest covering the actual build flags and
configuration, and compare that identity before restoring. Do not use stale host
observations or a cache key without the guest's comparison.

`guest_cache.create_bundle` transfers only locked crates.io archives and, when
explicitly requested, complete dependency fingerprint/library groups. Restore
verifies identity, paths, lock checksums, byte limits and per-file digests before
publishing a new directory. Set `CARGO_HOME` and `CARGO_TARGET_DIR` to its `cargo`
and `target` children; keep the source checkout separate. Source files, workspace
outputs, executable artifacts, build scripts and dynamic libraries are excluded.
Compiled dependencies are only accepted from an independently trusted cache source;
manifest hashes do not authenticate an attacker-controlled cache. Cargo must still
validate freshness. Both cache operations require exclusive ownership of their
destination parent during publication. The default byte limit is 256 MiB.

Run small local controls with `python3 -m unittest tests.test_guest_adapter`. These
fixtures do not establish FreeBSD guest, network transport or platform CI coverage.
