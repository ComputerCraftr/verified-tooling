# Void Linux service accounts

This operator module provisions local identities only. The operator must
review the release and approve host changes separately. Keep services
disabled through qualification. No credentials, workload, network setting,
sudo rule, socket, mount or cgroup is installed by this procedure.

| Local user and private group | Home | Lifetime |
| --- | --- | --- |
| agy-receipt | /var/lib/agy-receipt | Persistent private state, mode 0700 |
| nc-proof | /nonexistent | Fixed untrusted proof worker identity |
| nc-verifier | /nonexistent | Fixed independent observer identity |

All three require a locked password, /usr/bin/nologin, a distinct UID
and matching private GID, no other primary group users and no supplemental
groups. Never recycle an AGY identity or copy an operator login into it.
Account creation alone grants no provider access. The guardian retains its
existing privilege drop and separate [execution gates](guardian-service.md).
The local controller UID must match the reviewed guardian policy. The
verifier must never share the worker's UID, writable state or credentials.

PKthere has no approved privileged Void role. Its FreeBSD guest and Alpine
image accounts stay in their respective guests. An extra role, command,
path or capability in the host policy is an error.

For optional protected supervision, review the separate
[Void cgroup boot procedure](void-cgroups.md) before enabling a guardian.

## Operator procedure

1. Review the [identity design reference](guardian-donor.md). Install the
   independently hash-verified Verified Tooling base wheel offline in a
   root-owned, read-only environment at /opt/verified-tooling/venv.
   Use a clean local root console and trusted system Python and shadow
   tools. Reject user-writable ancestors, unreviewed account hooks or
   account defaults, and systems with incomplete identity enumeration.
   Schedule exclusive access to account management.
2. Choose three unused system IDs in 100 through 999 within local allocation
   policy. Check names, numeric IDs, old file ownership, running processes
   and reserved ranges. Never reassign orphaned state. Confirm /nonexistent
   is absent. In root-owned /etc/verified-tooling (0700), create a regular
   single-link void-accounts.json owned by root with mode 0600. Replace
   these example values with the reviewed local IDs. Do not accept a
   policy from a job or peer.

   ```json
   {"controller":1000,"agy-receipt":771,"nc-proof":772,"nc-verifier":773}
   ```

3. Review the read-only plan. It checks for collisions and creates nothing.

   ```sh
   /opt/verified-tooling/venv/bin/python -IB -m verified_tooling.process.void_accounts plan
   ```

4. Only after separate operator approval, run the following locally.

   ```sh
   /opt/verified-tooling/venv/bin/python -IB -m verified_tooling.process.void_accounts apply
   /opt/verified-tooling/venv/bin/python -IB -m verified_tooling.process.void_accounts check
   ```

The module uses fixed groupadd and useradd arguments and checks password
lock status using passwd -S. It records the exact policy bytes in the
root-only void-accounts.installed file alongside the policy only after
all three postconditions pass. Repeat apply verifies the same identities.
Preserve the record and exact policy together. Any drift, collision,
partial creation or missing record requires independent operator review.
Stop on error. Do not fabricate the record, adopt an existing account,
remove persistent state or delete users to force a retry. The lock
serializes this tool only. The system account tools are not transactional.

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
Never put this guest role in the Void policy or reuse a post-job VM.
