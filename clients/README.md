# Native scheduler clients

These small standalone programs forward standard input, standard output and
standard error to `python -m verified_tooling.host_lease.scheduler`. The Python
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
