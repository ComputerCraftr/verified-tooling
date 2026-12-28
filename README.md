# Verified Tooling

Verified Tooling provides small BSD-3-Clause components for source provenance,
bounded structural checks, process supervision and cooperative host scheduling.
Consumers keep their own language semantics, proof obligations and release gates.

The Python packages use the standard library at runtime. Individual tools also
need the compilers, Git, Isabelle or quality tools described in their guides.
Python version requirements vary by feature; the strict quality runner needs
Python 3.11 or newer and Python clone analysis needs Python 3.12 or newer.

From this checkout, start with:

```sh
python3 -B -m process.process_checks
python3 -B -m quality.python_quality .
```

Install the pinned development tools in `requirements-quality.txt` before the
second command. The first command runs native process controls and fails if a
required suite does not run. See [testing](docs/testing.md) for prerequisites
and platform limits.

For a consumer, pin this repository as the `verified_tooling` Git submodule,
initialize that exact commit, and run module commands with the
`verified_tooling.` prefix from the consumer root. Review the pin and licenses
and run the consumer's own checks. [Usage and CLI](docs/cli.md) includes offline
checkout instructions and examples.

Read the [documentation index](docs/index.md) for architecture, scheduling,
source checks, development and support boundaries. Imported-source pins are in
[ORIGIN.md](ORIGIN.md); the license is [BSD-3-Clause](LICENSE).
