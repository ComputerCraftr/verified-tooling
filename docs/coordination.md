# Process coordination

## Cooperative host lease

`host_lease.acquire` provides one POSIX advisory lease over an **existing** caller-supplied regular lock file. It never creates, replaces or unlinks that lock. Supply a different writable owner-receipt path and a positive finite contention timeout:

```python
from pathlib import Path
from verified_tooling.host_lease import acquire

with acquire(
    Path("/path/to/existing.lock"), Path("/path/to/owner.json"), wait_seconds=30
) as lease:
    exit_code = lease.run(["example-command", "--check"], timeout=120)
```

All participating jobs must use the same lock inode and a receipt reserved for that lock. The acquisition refuses nested leases in the same process, symbolic-link locks, inode replacement and owner-receipt modification. It records the PID, `ps` start string, lock device and inode, independent generation and nonce, and held or released state in a separate atomically replaced JSON receipt. The start string has the precision of the platform's `ps` output and is not a cryptographic identity. The contention timeout bounds waiting for `flock`; publishing the receipt and supervising a child take additional time.

`Lease.run` uses the common process handler to start a new POSIX session. The
caller must run on the acquiring main thread, use default SIGCHLD handling and
own child reaping exclusively. The supervisor pins the group leader with
`waitid(WNOWAIT)` while signalling the group, including when the direct child
exits first. After reaping it sends no further termination signals and requires
a group probe to report ESRCH. If cleanup cannot be established, the supervisor
holds the lock descriptor until its own exit. A new process group, a detached
session and supervisor crashes are outside this guarantee. A killed supervisor
can leave a stale receipt, replaced by the next holder's new generation.

The implementation requires `flock`, `ps` and a supported macOS, Linux or FreeBSD host. Unsupported platforms fail closed. It does not configure, create, or discover a machine-global lock and does not acquire a second lease.

`host_lease.platforms` also exposes canonical host and target identities for
consumers that need to compare platform labels. `current_host()` records the
native OS, machine and release, leaving the ABI unknown; `target_identity()`
describes only components present in the supplied target triple. Unknown
components remain explicit. Normalizing a name does not prove that a facility
is available or that a compiler used the target. The existing `supported()`
predicate retains its separate POSIX scheduler-selection behavior.

`create_run_scratch(private_root, resource)` supplies a stable host/UID/resource directory, an `owner.json` path within it, and a distinct `mkdtemp` directory for each run. The caller supplies an existing private root owned by its UID with mode 0700. The helper checks the root, resource directory and new run directory for ownership, mode and final-component symlinks, and checks directory identities before and after creation. The hostname is represented by its SHA-256 digest; stability depends on the host keeping its hostname. Run directories are retained for the caller to manage. These checks do not defend against an adversarial process running as the same UID and racing directory operations. They do not create or replace the separate existing host lock.

## Process supervision and native CI

Call `process.process_group.run_group(argv, timeout=seconds)` on the main thread.
It returns the direct exit status after retirement. Pass open nonnegative
file descriptors as `stdout` or `stderr`, or inherit the streams by default.
For large captures, use a caller-owned file, close it after return, then
read the result. Pipe sentinels are rejected. Keep scratch and ownership
on `GroupUnverified`, including when cleanup fails during exception handling.

On POSIX, the supervisor requires exclusive reaping, the default SIGCHLD
disposition and waitid with WNOWAIT. It signals only while the leader PID
is pinned, then requires an absent process group after reaping. A descendant
that changes its session or group is outside that guarantee. If a command
can detach, require a separate trustworthy containment mechanism before
deleting its workspace. A dead supervisor alone cannot certify retirement.

On Windows the native backend uses creation-time Job membership and
kill-on-close. It checks active Job members before returning. Hosts that
refuse Job membership must fail before the command can execute.

Run `python3 -B -m process.process_checks` to check native process behavior. Missing
or skipped required suites fail. CI uses native macOS and Windows runners,
a FreeBSD guest and the Linux full suite. The workflow defines the checks.
Consult the run for the exact commit before claiming platform coverage.

### Executor capacity

The host profile sets the shared reservation ceiling. Each admission also checks
the requesting process. Linux uses the online CPU count, process affinity and
the tightest visible cgroup v2 CPU quota (rounded down to whole CPU units).
Available memory is bounded by MemAvailable and the remaining memory.max
headroom at every visible level. A missing controller at a delegated level
adds no new limit. Unresolved membership, hybrid/v1 hierarchies or unavailable
measurements refuse execution. Hidden ancestor limits still need a conservative
host profile. Launch the scheduler inside the intended execution context.
A Docker client cannot inspect future guest constraints from its own cgroup.

An unsplit disk claim must fit independently on the runtime filesystem and
each declared target, cache or prune volume. Nonexistent outputs use the closest
existing ancestor. This assumes mount topology remains stable after admission.
These are scheduling estimates, not enforced per-process quotas.

On a single-slot Mac, when the host is idle, the oldest ticket whose memory
claim fits current headroom after the reserve gets first consideration. Older
tickets that do not fit retain their position. A younger job never displaces
an active job. This exception is limited to host-wide Mac memory pressure.
Per-executor Linux limits cannot establish what another queued worker can use.

### Optional run scratch retirement

Scheduler jobs retain scratch by default. A raw scheduler request or profile job may opt in with `"retire_scratch": true`; this policy is included in fair-shard identity. The scheduler only removes a private run after its existing supervisor has verified that the child group and, on Linux, an exclusive subreaper's adopted descendants are gone. It publishes and syncs a compact sibling `retired-<job_id>.json` before removal; that record contains the original receipt. The returned receipt's `scratch` path can therefore be absent for opted-in jobs.

Only the scheduler's intent, descendant attestation, receipt, and optional empty `stdout.log` and `stderr.log` are disposable. Bytecode, nested directories, nonempty logs, links, unexpected files, missing records and uncertain ownership hold the scratch. A dead owner can be recovered only after a durable descendant attestation and an absent process group. macOS and any run where the Linux subreaper could not establish exclusive tracking retain scratch; a process escaping the supervised group is never assumed dead. Existing requests and their in-scratch receipts are unchanged.

### Retiring attested cache files

The cache policy considers age, allocated bytes, current source identity and
explicit holds. The caller must supply fresh, complete observations and coordinate
all writers under the same resource lock. The policy does not reserve disk space.

`host_lease.cache_enforcement.retire_attested_files` acts only on explicitly
identified regular files, one per completed run. It checks their identities and
digests again before removal and records verified absence. No periodic purge
runs automatically. A pending retirement blocks new launches in that scheduler
directory while existing jobs can finish. Reconcile the intent and recorded
outcomes with the inventory before resuming admission. A missing outcome or
unverified file remains a hold.

## Keep a selected plan across dispatch turns

One POSIX coordinator owns a private 0700 directory per immutable plan.
Reconstruct `ci_plan.work_queue.Queue` from the same authenticated ordered
tuple of tasks after restart. The journal refuses a different plan in that
directory. Keep its plan source alongside the journal. Do not replicate the
live SQLite database to a second host.

* Give `take` only authorized, currently available platform and architecture
  pairs. Use a fresh random generation per attempt. Linux work can run on
  an authorized Linux executor. A macOS ARM task needs a native matching host.
* Submit `task.request(...)` to the existing host scheduler. A dispatch ticket
  owns no CPU, memory or resource lock. If admission times out before launch,
  call `defer`. The next attempt retains its position. Never defer an
  unverified running job. Recovery requires scheduler-confirmed retirement
  plus the existing claim's owner death and expiry checks.
* At an approved file or transport event call `ingest` with bounded bytes.
  Supply an independent decoder that authenticates the envelope, task key,
  generation, executor, measured caps and actual target/test inventories.
  Never derive trust from fields in the packet. The journal checks the
  resulting Execution against the selected lane and stores its packet digest.
* Call `ready` with a trusted assessment over the current remote parent,
  required checks and `assess_landing`. Its output is an idempotency key for a
  human-reviewed landing, never a push. On restart, poll
  `pending_landing(authorize)` with the same fresh checks. It returns the
  same key until main is confirmed, even if the first delivery was lost.
  Deduplicate by that key. Call `confirm_main` after fetching
  the authoritative main ref. Keep any separate consumer deletion checks.

This library neither discovers hosts nor starts a listener. A failed task
remains terminal for this batch. Preserve its evidence before planning a fix.

Use `ticket.claim_gen` and its random generation token together. Renew with
`queue.heartbeat`. `queue.launch` submits the authorized command to the host
profile at most once for that attempt. It preserves a live requeue token
until expiry and leaves pending work in its original order. Use local storage
with SQLite WAL and POSIX locks. The coordinator must keep the same process
identity through receipt ingest. It may spawn a direct child on the same
host to call `deliver(..., claimant_parent=original_pid)`. Pass the expected
PID from the claimant, never from the receipt. The receiver checks the parent
relationship, start time, host, boot, owner and generation. If the receiver
dies before commit, the live claimant can spawn another receiver for the
same packet. A dead claimant requires separate retirement and recovery.
A receiver cannot take over the original claimant’s heartbeat or launch work.

For offline delivery, `ci_plan.receipt_spool.stage` publishes one packet per
attempt into a private sender directory. Use independently provisioned random
keys of at least 32 bytes per trusted sender. Never place keys in the spool.
Deliver only through an authorized channel. The receiver calls `deliver` with
the expected ticket, sender key and a decoder of actual execution evidence.
Return the authenticated acknowledgement only after the transaction commits.
The sender calls `acknowledge` on that reply. On a lost reply, resend identical
bytes. No background network service or credentials are included.

## Dispatch Core

Use `git submodule update --init --recursive` in the consumer checkout.
The gitlink at `ci_plan/dispatch` pins Dispatch Core. The transport accepts
locally registered `receipt_spool.handler` callbacks. The application binds
the exact ticket, validation function and peer trust before opening a socket.
The outbox retains compact ACK digests, so retire its private directory only
after the replay window closes. Keep the acknowledgement of packet delivery
separate from notification consumption. Register an attempt before sending
and reconcile ambiguous attempts using independent consumer evidence.
