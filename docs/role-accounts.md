# Role account API

`process.role_accounts.parse(data)` accepts UTF-8 JSON bytes. It checks
that the controller and every persistent role have distinct positive IDs,
rejects duplicate or unknown keys and returns one `Account` per role.
The controller is checked for collisions but is absent from the result.

`Account(role, uid, gid)` requires positive integers. A persistent `Role`
requires equal numeric UID and GID. A disposable `GuestRole` may have
different numbers. In both cases `Account.verify()` checks user and group
lookups in both directions, home, shell, private primary group and absence
of supplementary groups. The caller must check password locking separately.

Neither parsing nor verification creates accounts or proves process
retirement. The caller must establish policy provenance, exclusive use
and the required [retirement evidence](linux-guardian.md#retirement).
See the [identity design reference](guardian-donor.md).

The current `process.void_accounts` adapter accepts a fixed set of roles
and a fixed local policy location. It cannot accept a custom account list
or select identities from a job request. Its installation and operator
policy belong to the consuming service.

## Disposable FreeBSD CI

In a fresh hosted FreeBSD VM only, call
`process.role_accounts.create_guest(GuestRole.PKTHERE_CI, run)` after
verifying the release, staged source and cache state. Supply the existing
bounded local runner as a callback accepting one fixed argument tuple.
It must raise on command failure. The module uses the system
[pw utility](https://man.freebsd.org/cgi/man.cgi?query=pw&sektion=8)
with password login disabled. It rejects an existing name, group or home,
then verifies the nonroot identity, private group, shell and private home.
Only after it returns may the caller open workspace traversal and run the
existing privilege-drop checks. A failure leaves the workspace private
and cannot authorize cache publication. Discard the VM after the job.
Never reuse the guest identity on the host or reuse a post-job VM.
