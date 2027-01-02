# Void Linux guardian service review

This is the process boundary for one exclusive Linux x86_64 slot. The
trusted controller calls guardian_service.service with its bound handler
and a readiness callback. The old standalone serve command refuses to start
without this handoff. Retire any installed standalone run script. The controller releases
the pinned client only after listen and rechecks the enrolled UID. VT accepts
one connection within three seconds and retains its original process supervisor.
The unprivileged deploy/linux/launch digest client is not a proof adapter.

Seal measurement checks the earlier of the lease and 30 seconds at directory
entries and 1 MiB read boundaries. Runtime and input share the time budget.
Each tree is limited to 131072 entries and 12 GiB. These are cooperative
checks on local immutable storage. A stalled kernel read still requires an
independent outer deadline. No scan timeout authorizes a partial digest.

On lease loss the authority calls revoke_authorized under the issuance lock.
The generation marker blocks later reads, renewal and final acceptance. It
preserves permit, active reservation and retirement evidence. A failed write
requires quarantine. The supervisor still enforces the last local deadline.

## Gates before any host changes

* Require review of the wheel, both client entrypoints, a sealed minimal rootfs and
  the authority integration. The last two are separate release requirements.
  Do not create accounts, fabricate permits, or enable service supervision
  to work around missing integration.
* Require Linux x86_64 with working SO_PEERPIDFD, unprivileged user namespaces
  and non-setuid /usr/bin/bwrap supporting all sandbox flags. Follow
  [the guardian prerequisites](linux-guardian.md). The existing root-owned
  domain /sys/fs/cgroup/dispatch-CONTROL_UID needs control and jobs children.
  Only the service moves itself. Do not delegate cgroup writes.
* The authenticated admission component must exclusively stage an immutable
  source snapshot and canonical request on a private, durable ext4 or XFS
  volume of at most 12 GiB, mounted rw,nodev,nosuid,noexec at
  /var/lib/dispatch-guardian/leases. Reject extra mounts, unrelated files,
  symlinks, hardlinks outside the snapshot, device files and shared writers.
  Require input and input/request root-owned, accessible read-only to the
  job. Require empty work mode 0700 owned by the dedicated job UID and GID.
  The job account must have no other sessions or background jobs.
* Bind the snapshot to independently checked source, tree, pin, manifest,
  authorized session list, immutable runtime, 300-second session limits and
  a clean registered cache. Keep Git metadata, keys, host sockets, persistent
  writable heaps and supervisor state outside the sandbox. The only host
  write bind is work. The sealed rootfs must contain mount points for input,
  work, proc and dev and the fixed executable /bin/entry. No shell strings
  or code from staged sources may be evaluated by the service.
* The trusted authority generates fences/permit under the state directory
  by atomic replacement on local root-only storage. It uses json.dumps with
  sort_keys=True and no trailing newline. Permit fields are task (64 lower
  hex), generation (positive number), boot (kernel boot ID), owner (client
  process ID preserved across exec), ticks (its proc stat start time),
  request (lowercase SHA-256 of input/request), runtime and snapshot
  (approved tree digests), deadline_ns (local monotonic
  nanoseconds). Only authenticated timely renewals may advance the deadline.
  Withhold a permit on any ownership, capacity or verification uncertainty.
  Keep inputs immutable until retirement. No manual per-job files.
* Dispatch must continue accounting for 4 CPUs, 6 GiB RAM, 12 GiB disk
  and a 680-second total deadline across staging, execution and validation.
  The system guardian also sets zero swap and requires a reviewed PID limit.
  It will not begin another generation while fences/active exists.
  Keep reserved names permanently. Compare the durable fence and retired
  records, verify actual waits and empty leaf, separately validate outputs,
  retire the lease and settle the journal once before the trusted authority
  clears active. On interruption or missing evidence retain the charge and
  follow the shared reconciliation procedure. Never clear active by hand.

The proof role's shared retirement contract requires the exact task,
generation and request and a verified Linux cgroup-forest fence. A process
group exit, including a subreaper observation, is not equivalent. The
contract checks identity and capability only: the caller must authenticate
the root-owned fence and retired record before constructing its evidence.
Dispatch must independently enforce that contract at protected scratch and
capacity release; the guardian review check alone does not enforce those
release paths. macOS and FreeBSD currently have no equivalent strict forest
backend in this service. Do not credit process-group cleanup on those systems
as protected forest retirement; retain the reservation when it is unproven.

## Proof integration

Keep the fixed locked nc-proof account and its dedicated group. The service
checks its account name and numeric identity, home, shell and supplemental groups.
The account lock is an operator prerequisite. Do not recycle an identity or
signal all of its processes. See [donor attribution](guardian-donor.md).

The runtime is a dedicated read-only nodev,nosuid SquashFS mount. Flatten
links when assembling the approved image. The image and immutable input
must contain only root:root regular files and directories without set-ID bits,
shared writes or hard links. The trusted build system computes the
process.guardian_seal.measure digest over the unpacked tree. Approve its
lowercase hex plus LF in /etc/dispatch-guardian/runtime.sha256 independently
of requests. Verify the image before mounting. No image is included here.

The root authority calls process.guardian_service.publish_authorized after
authenticating the exact claim and staging the immutable snapshot. Use
renew=False for issuance and renew=True only on confirmed renewal. The
lease must remain current while measuring the tree. The snapshot digest
covers input/request and every staged source. The request is the exact
canonical proof_job run request, including unique controller scratch paths.
The broker integration must enroll the precise proof-launch process before
its connection. No remote data may select a path, executable or identity.

Use deploy/linux/proof-launch as the hash-bound proof_job adapter alongside
the controller's number-compiler repository. It accepts run or validate.
The independently trusted verifier must review real kernel results, AFP,
theory inventory, dependency closure, tool pins and time bounds. It stages
a fresh results/REQUEST_SHA256 directory owned by root, mode 0750 with a
private controller group, containing root-owned 0640 records. Derive these
from the verifier's own observations. Never promote job-written assertions.
Use canonical sorted compact JSON plus one LF as in git_support.source_revision.wire.

* All records contain task, generation and request digest under request.
* audit also contains kind=dependencies, source, tree, pin, ordered sessions
  and passed=true. Include runtime_sha256, snapshot_sha256 and
  dependencies_sha256 from protected measurements.
* For each zero-based session index N, N.kernel and N.afp additionally
  contain kind=kernel or afp, name, the exact ordered theories, capture_sha256 and passed=true. Include runtime_sha256, snapshot_sha256 and
  dependencies_sha256 from protected measurements.
* After reviewing and independently hashing the canonical proof_job report,
  call accept_review with the current permit, report_sha256 and group. It
  checks the still-live lease, original ownership, successful exit and
  matching retirement fence before publishing accepted. The adapter reopens
  the records for validation and reconstructs the report independently.
  Do not clear the lease until validation finishes. If review fails,
  withhold acceptance and retain the charge until safe retirement.

The observer validates protected capture records against independent scope.
It does not create an authenticated raw Isabelle or AFP capture. A producer
outside the sandbox must attest the observed theory lists, findings, exit
status and hashes. The request, kernel and AFP records must remain bound to
one generation. A matching digest alone does not establish producer identity.
This package supplies neither the runtime image nor a host authorizer. Leave production disabled until those parts
and their native isolation tests are independently qualified.

## Operator prerequisites for an isolated trial

Keep the standalone runit unit disabled. The standalone serve command exits
before listening. An operator must first approve a controller that pins the
launcher pidfd, verifies the live lease and image, and releases the request
only after the bound service listens. A shell invocation cannot supply this
authority. Never launch a privileged process from a user checkout.

Before requesting host changes, review the following together.

* Authenticate the paired offline wheels and launcher files against a
  separately approved hash inventory. Prepare an isolated Python 3.12+
  environment at /opt/dispatch-guardian/venv as a separate read-only,
  nodev,nosuid SquashFS image. Measure its contents and the base interpreter
  independently. A writable pip installation cannot pass the launcher gate.
* Use the [Void account procedure](void-accounts.md) to reserve a locked
  nc-proof system account with a dedicated primary
  group, no supplemental groups, home /nonexistent and shell
  /usr/bin/nologin. The controller must use a distinct positive UID.
  The root-only /etc/dispatch-guardian/policy holds four space-separated
  integers in order — controller UID, proof UID, proof GID and reviewed
  PID limit. Never infer those values from a task.
* Plan root-owned /var/lib/dispatch-guardian with private fences (0700),
  restricted results and the bounded leases mount described above. Install
  the reviewed proof-launch client at /var/lib/dispatch-guardian/nc/proof/launch.
  Verify all ancestors and reject extra mounts and writable aliases.
* Require the protected verifier and the sealed runtime described above.
  Only after explicit installation approval, use the bound controller with
  an inert fixture to check UID, generation, request and mount refusal,
  credential isolation, read-only input and quota limits. Run the mixed-job
  owner-loss, renewal-loss and guardian-loss controls in
  [the Linux supervisor guide](linux-guardian.md). Require full retirement
  and uninterrupted sibling progress before enabling real workloads.

### Fresh target execution

For Isabelle2026 (096842708b28) the private output directory precedes
other input stores. A current target can succeed from an input store
without executing its theories. Preserve approved read-only parent heaps.
Exclude cached target heaps and databases from the visible inputs when
selecting the target. Do not force a rebuild of every parent.

The verifier-side `process.guardian_build.Target` API is a freshness guard.
Use one instance per requested session before the build starts, with the
current permit and a private, initially target-free protected log directory.
Only a trusted controller may call it.

1. Forward the exact target's native `Build.build` session_setup event
   during execution. A cache hit produces no such event. The callback
   precedes prover startup, so it cannot establish success by itself.
2. Obtain the build-context UUID independently and use the pinned
   `Store.read_build_uuid` on the exact new private session database.
   Do not use `get_session`, a matching UUID alone, job-provided paths or
   text from an ML log. The protected store reader must run outside the
   job and must never run Isabelle or open job-controlled SQL as root.
3. After successful forest retirement, pass the verifier-owned kernel
   capture and store reader to `finish`. Use its returned bytes as the
   kernel capture and hash those same bytes for SessionObservation.
   They include the request, snapshot, runtime, generation and matching
   live and retired forest identity. The existing observer still checks
   exact theory coverage, independent dependencies and mandatory AFP.

The disposable tests substitute the native callbacks. This API does not
install a trusted JVM bridge, generate a kernel observation or enable a
proof lane. A real cached-target refusal and a fresh execution with the
same parents remain required under the approved isolation controls.

### Export the approved checkout offline

Use the installed `verified_tooling.git_support.guardian_export.export` API
in the trusted **unprivileged** exporter before the proof job exists.
The caller owns the lease, the overall monotonic deadline and private 0700
scratch outside all repositories. Use operator-maintained clean caches
with previously authenticated origins and main refs. Keep the exporter
identity, caches and scratch inaccessible to the job.

* Supply an independent local `Authority(source, tree, base, pin, bundle)`.
  Do not construct this authority from the incoming packet. Supply a
  `Repository` for published history or the existing approved `Candidate`
  for a private path-scoped delta. Use a separate trusted tooling Repository
  whose approved history contains the exact pin. No network fetch is needed.
* Pass the canonical source packet, approved limits, scratch and deadline.
  The exporter reads verified Git objects for both trees, discards Git
  metadata, checks every file and directory against the expected bytes and
  modes, and publishes `scratch/checkout` by rename. The returned six fields
  match the Dispatch export manifest. Failure or interruption grants no
  authority to reuse the directory.
* The exporter-owned read-only preview is **not** the protected mount.
  The trusted installer must independently approve the manifest, copy
  regular files and directories into a fresh root-owned slot with identical
  modes, and remeasure with `guardian_seal.measure` before admission. Never
  change ownership in place, follow links, reuse open writable handles or
  grant a job access to staging. Keep the final input read-only inside
  Bubblewrap. The private source approval grants no execution permission.

### Native observer qualification (execution disabled)

The source bridge targets Isabelle2026 `096842708b28` and isabelle-linter
`146d9fc0bbd304dd6f15fdb607331f7d81e92723`. Authenticate the distribution
and component before loading either. The approved component digest over
sorted relative names and contents in src and etc is
`49ab1295b4daa9e2e877475f29ff82d54eebcc49023ebd1e27fb8c6920c85b64`.
Use a disposable, unprivileged verifier home with the pinned component
registered. Run this link check on the qualification host with absolute
paths to the approved Isabelle executable and installed VT package directory.

```sh
"$ISABELLE" scala "$VT/isabelle_format/Guardian.scala" preflight
```

Require exit zero, the exact distribution ID and all seven approved error
rules in sorted order. This checks linkage only. Ordinary hosted Python
tests exercise the capture contract with inert data. They cannot qualify
the JVM, prove ML isolation or authorize a lane.

1. Resolve sessions in the sealed source layout. Compute
   `Guardian_Observer.dependencies(deps, targets)` from independently
   enrolled inputs and again in the verifier. Compare the exact UTF-8
   JSON bytes without a trailing newline. The graph includes ordered
   targets, sorted session closure, dependencies, source checksums and
   theory imports. The snapshot and request separately bind the Git
   identities. Do not substitute the consumer's historical graph digest.
2. In the isolated verifier create a private Store with no target database.
   Use a single target per Build.Context. Construct the Scala
   `Guardian_Observer.Target` before invoking the engine with its
   `context`. Relay its synchronous onSetup only to the corresponding
   prearmed Python `process.guardian_build.Target.session_setup` over an
   authenticated controller-owned channel. Neither the JVM nor ML may
   inherit a root command interface. The JVM and its database must be
   outside the job's writable authority. Keep compatible parents read-only.
3. Pass the exact engine results to Scala `finish`. It compares live
   finished-theory markup and message hashes with the new store, then uses
   Linter.read_theory to reconstruct command spans before lint_snapshot.
   Preserve raw negative results. On successful retirement, use the UTF-8
   return bytes as kernel_capture for the Python Target.finish call. Read
   the UUID from that exact private database via the trusted store reader.
4. Call `git_support.guardian_native.collect` with the independent Scope,
   actual graph and dependency exit, guardian_service.retired_execution
   bytes, enrolled rule names and the ordered finished frames. Pass the
   resulting observation, dependencies and session iterator to Dispatch
   publish_native before review. A worker log or unauthenticated packet
   must never reach these APIs. No callback may grant credit by itself.
5. Under separately approved containment, use a disposable two-theory
   target with a known parent. Require a fresh target, both callbacks,
   zero findings, exact retirement and accepted review. Repeat against a
   visible warm target and require refusal without a setup event. Check
   a missing theory, changed markup, mandatory lint finding, stale generation
   and owner loss separately. Preserve the sibling workload and parent heaps.
   Keep four threads, 6 GiB, 300 seconds per session and 680 seconds total
   including the final 30-second review reserve.

The authenticated JVM channel and ML isolation must be qualified together.
The stock build starts the prover as a child. Running that JVM as root or
placing the observer in a job-writable environment is unacceptable. Keep
activation disabled until an approved launcher separates those authorities
and the host trials and independent receipt reconstruction pass.

### FreeBSD native control boundary

The FreeBSD 15.1 process lane requires both native procctl checks. One
uses a dedicated childless supervisor and verifies that a grandchild
which changes session is signalled and reaped before release. The other
requires acquisition to fail when a child already exists. The supervisor
must remain alive. These tests do not cover supervisor death or qualify
a protected job. Never use the process group, a UID, or this disposable
control as authorization to release protected scratch or capacity.
