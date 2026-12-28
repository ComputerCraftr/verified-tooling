# Native scheduler clients

These small standalone programs forward standard input, standard output and
standard error to `python -B -m verified_tooling.host_lease.scheduler`. The Python
scheduler is the only lease authority and validates the versioned request. The
clients do not parse, modify, or log requests or receipts.

Build with `rustc clients/rust/main.rs -o lease-rust` or
`c++ -std=c++17 clients/cpp/main.cpp -o lease-cpp`. Set
`VERIFIED_TOOLING_PYTHON` to the Python executable that can import the shared
scheduler; it defaults to `python3`. On POSIX the clients replace their own
process with the scheduler, preserving signals and the scheduler's exit status.
In a standalone donor checkout, set `VERIFIED_TOOLING_SCHEDULER_MODULE` to
`host_lease.scheduler`; the default is `verified_tooling.host_lease.scheduler`.

Run the conformance suite with
`python3 -m unittest discover -s clients/tests -p 'test_clients.py'`. It builds
both clients and uses a private runtime root to exercise actual contention,
cancellation, failure propagation and request refusal. When testing against a
separate scheduler checkout, set `VERIFIED_TOOLING_TEST_DONOR_ROOT` to its root.
The real scheduler module and both compilers must be available; missing scheduler
code is an error, not a simulated pass.

## Shared host profile

Point all clients on the host at the same private absolute profile file
(mode 0600 in an existing 0700 runtime directory). The directory containing
the profile is the ledger root. Use a single mode and one set of limits.
For example, the following profile allows one job and reserves 4 GiB of
measured memory and 8 GiB of free disk.

```json
{
  "schema": "verified-tooling-host-profile-v1",
  "legacy_lock": null,
  "limits": {
    "max_parallel": 1, "cpu_units": 8, "memory_bytes": 8589934592,
    "disk_bytes": 17179869184, "min_free_memory_bytes": 4294967296,
    "min_free_disk_bytes": 8589934592, "max_load_milli": 0
  }
}
```

Pass the same job on stdin to either native client or
`python3 -B -m verified_tooling.host_lease.scheduler` from a consumer checkout.

```json
{
  "schema": "verified-tooling-profile-job-v1",
  "profile": "/absolute/private/runtime/host.json",
  "source": "verified Git tree and dependency identity",
  "scope": "compiler-version", "features": [], "toolchain": "stable",
  "request": {
    "cpu_units": 1, "memory_bytes": 134217728, "disk_bytes": 1048576,
    "resources": [], "wait_seconds": 120, "timeout_seconds": 10
  },
  "command": ["rustc", "-Vv"]
}
```

The caller authenticates the source and toolchain and chooses a scope that
identifies the workload. Include target, build mode and effective flags in
features. Host and platform come from the scheduler. A duplicate means a
matching job already holds a ticket. It supplies no successful test result.
Reconcile against the owning run's receipt. The queue respects ticket order.
Use separate runtime budgets for admission and execution. The scheduler
creates scratch only after admission and keeps uncertain workload holds.

When the admission deadline expires, profile clients can receive
`status=requeue` and a private `resume_token`. Resubmit the same job with
that top-level token to recover its original ticket before the same-boot
monotonic deadline. Keep the receipt private. The initial request may set
`requeue_seconds` (default 60, maximum 300). Retries cannot extend that
deadline. Queued or expired tickets are not successful test results.
