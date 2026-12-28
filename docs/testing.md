# Testing

From the tooling root, the Python suite is:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests
```

Some tests need platform-specific facilities or compilers. For native process
conformance, run `python3 -B -m process.process_checks`.
Use `--full` to include the repository's full Python inventory and native
build-policy controls. The runner refuses missing required tests, skipped
required platform tests and duplicate test identities. On POSIX it also runs
the native client controls; those need working Rust and C++ compilers. The full
plan also requires `VERIFIED_PIP_WHEEL` to name the pinned offline wheel; the
real pip bootstrap test rejects a skipped or missing wheel.

The [CI workflow](../.github/workflows/ci.yml) runs the Linux full suite,
native macOS and Windows process suites, and a FreeBSD guest process suite.
A workflow definition describes intended coverage; consult the run for the
specific revision and platform before claiming a result.

In an activated isolated venv, install [requirements-quality.txt](../requirements-quality.txt)
with `python3 -B -m pip install --no-compile -r requirements-quality.txt`, then
run `python3 -B -m quality.python_quality .` for tracked Python formatting,
lint and strict typing. Consumers can include that requirements file and pin
their own dependencies separately. See [development](development.md) for
config and source-inventory details.

The Rust syntax adapter's [guide](../source_ast/rust_syn/README.md) describes
its locked Cargo tests. The [build-policy guide](../build_policy/README.md)
provides optional small ELF, PE and C++ cross-object controls. Native Isabelle
checks need the specified Isabelle installation and external host serialization;
see [Isabelle source comparisons](isabelle.md).

## Review test inventory changes

After committing test changes locally, regenerate the full inventory from Git HEAD.

```sh
python3 -B -m process.process_checks --emit-inventory > process/test_inventory.json
git diff -- process/test_inventory.json
```

Review the changed source hashes and test IDs before committing the inventory.
Generation runs no tests. To exercise the full suite against a reviewed ancestor,
use `python3 -B -m process.process_checks --full --reference <base-commit>`.
CI selects the push predecessor or pull request base with `--ci`. Removing a case
still fails against that reference even after regeneration.

To check the exact committed HEAD inventory without running the suite, run
`python3 -B -m process.process_checks --verify-inventory`. It checks every
selected test file and its full content hash, and refuses a dirty working copy
of the checked sources. It does not check the index or an uncommitted inventory:
commit source and the reviewed regenerated inventory first. For an opt-in
local pre-push hook, run this command before forwarding the original hook input
to your other pre-push handlers. It is a donor development check; consumers do
not need to run it on their own repositories.
