# Verified Tooling

Verified Tooling provides small BSD-3-Clause components for source provenance,
bounded structural checks, process supervision and CI validation.
Consumers keep their own language semantics, proof obligations and release gates.

The base package works with the Python standard library. Workflow preflight
requires PyYAML. Individual checks may also require Git, compilers, Isabelle
or quality tools. Use Python 3.12 or newer for clone analysis.

From the checkout, run the process controls and inspect the quality options.

```sh
python3 -B -m process.process_checks
python3 -B -m quality --help
```

Install the pinned development tools in `requirements-quality.txt` before
running the [quality checks](docs/cli.md#quality-and-structural-checks).
The first command runs native process controls and fails if a required suite
does not run. See [testing](docs/testing.md) for prerequisites
and platform limits.

For a consumer, pin this repository as the `verified_tooling` Git submodule,
initialize that exact commit, and run module commands with the
`verified_tooling.` prefix from the consumer root. Review the pin and licenses
and run the consumer's own checks. [Usage and CLI](docs/cli.md) includes offline
checkout instructions and examples.

Read the [documentation index](docs/index.md) for architecture, CI,
source checks, development and support boundaries. Imported-source pins are in
[ORIGIN.md](ORIGIN.md). The license is [BSD-3-Clause](LICENSE).

The checkout can also be built as the `verified-tooling` Python distribution.
The base package has no required runtime dependencies. `verified_tooling.process`
can be imported without extras. The `quality` extra pins Ruff, mypy and Pyright,
and the separate `yaml` extra supplies PyYAML for features that parse YAML. An
installed wheel provides library imports. Source-authenticated CI inventory
and native tests still require their original checkout and toolchains. A source
revision must be pinned and verified separately from the distribution version.
