# Contributing to Recursion

Thank you for your interest in Recursion. Recursion is a provider-neutral agent
runtime with a zero-dependency pure-Python core (`core/recursion_core/`), an
optional Rust micro-kernel (`native/`), formal verification harnesses
(`verification/`), and protocol schemas (`schemas/`).

## Before you start

- Read [README.md](README.md) for quickstart instructions and
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component map and trust
  boundaries.
- For security vulnerabilities, **do not** open a public issue or pull request.
  Follow [SECURITY.md](SECURITY.md) to report privately.
- For bugs, questions, or feature ideas, search existing GitHub Issues first and
  open a clear, reproducible issue if one does not already exist.
- Prefer small, single-concern pull requests backed by reproducible tests.

## Local setup and checks

### Python versions

Recursion uses a two-runtime split (matching `pyproject.toml` and
[docs/BETA-INSTALL.md](docs/BETA-INSTALL.md)):

- **CLI, local commands, and library imports (`recursion-control`,
  `recursiond --help`, `recursiond local-doctor`, `recursiond local-serve`,
  core SDK):** Python 3.12+ (`requires-python = ">=3.12"`, with WAL-safe
  SQLite for local storage).
- **Linux `recursiond serve` daemon, signed plugins (`[plugins]`), and
  free-threaded runtime tests:** free-threaded CPython 3.14t executed with
  `-X gil=0`.

You also need Git. On Windows, pass `-c core.longpaths=true` on Git commands
where paths may exceed 260 characters.

### Requirements and lockfiles

Requirements and lockfiles at the repository root and in core packages serve
distinct roles:

- `requirements-ci.txt` -- hash-pinned provider-free CI and test dependencies
  (`jsonschema` for schema tests, `cryptography` for plugin-signing tests).
- `requirements-runtime.txt` -- hash-pinned wheel runtime dependencies used for
  the release SBOM (kept in exact version and hash parity with
  `requirements-ci.txt`).
- `requirements-release.in` -- unpinned release verification and SBOM tooling
  inputs (`twine`, `cyclonedx-bom`).
- `requirements-release.txt` -- hash-pinned resolution of
  `requirements-release.in` for CPython 3.12 on Linux `x86_64`, installed only
  into an isolated release-tools environment (never into the product).
- `core/recursion_core/plugin_security/requirements.txt` -- plugin signature
  backend dependency declaration (`cryptography>=43`).

### Running checks

Run the provider-free repository gate from the repository root before opening a
pull request:

```text
python -X utf8 -B tools/ci_gate.py --force
```

Additional targeted checks you may want to run locally:

```text
python -X utf8 -B tools/test_ci_gate.py
python -X utf8 -B tools/check_beta_packaging.py --json
python -X utf8 -B tools/release/licence_checks.py --release
```

For the optional Rust crates in `native/`, see [native/README.md](native/README.md).

### Test layout and naming conventions

Tests are organized by subsystem and runner:

- `core/recursion_core/**/tests/test_*.py` -- per-package unit and integration
  suites discovered by `tools/ci_gate.py`.
- `core/tests/test_*.py` and `core/tests/dst/test_*.py` -- core package-manifest
  (`test_core_list.py`), accept-risk, settings tiers and IO fallback,
  stream/serialization, work-bound, and deterministic simulation (`core/tests/dst/`)
  suites.
- `tools/test_*.py` -- repository gate, packaging, workflow, and release-check
  tests.
- `tests/test_*.py` (and `tests/**/test_*.py`, plus `tests/**/*.test.py` when
  present) -- cross-subsystem, native parity, and verification contract tests
  discovered by `tools/ci_gate.py`.
- `scripts/tests/**/*.test.py` and `scripts/tests/**/test_*.py` -- schema,
  fixture materialization, dependency lock, and inventory floor tests (plus
  `materialize.py --check` and `materialize_fixtures.py --check`).
- `eval/tests/tests_*.py` -- evaluation harness and scorecard suites (run via
  `tools/check_eval_and_desktop_gates.py`).
- `desktop/tests/check_*.py` and `desktop/tests/js/check_*.mjs` -- desktop UI
  contract checks (JS suites discovered by `desktop/tests/run_test_ui.mjs`).
- `tools/check_c_*.py` -- standalone mutation-testing harnesses run on demand.
- `conformance/tests.py` -- wire-conformance client suite (also exercised via
  `tools/test_wire_conformance.py`).

`tools/ci_gate.py` (`TEST_GLOBS`) also watches `experiments/**/test_*.py` and
`*_test.py`/`*_tests.py` patterns under `tests/` if such suites are added.

## Pull request guidelines

- Branch from an up-to-date `master`. Never commit directly to `master` and
  never force-push a shared review branch.
- Non-draft pull requests from human contributors currently require an
  uppercase `CSL-N` Linear key (matching `CSL-[0-9]+`) in the branch name or
  pull request title (`.github/workflows/pr-lint.yml`). If you do not have
  Linear access, open a GitHub Issue or a **draft pull request** first; a
  maintainer will create a linked Linear issue and share the `CSL-N` key to
  add to your title before marking the pull request ready for review.
- Keep documentation and workflow files pure 7-bit ASCII with LF line endings
  and no trailing whitespace.
- Never commit secrets, real credentials, personal paths, or private data.
- Add tests for new behavior or regressions. Do not relax or delete existing
  assertions without explicit reviewer approval.
- Live provider execution, package tagging, and PyPI publication are strictly
  human-gated with maintainers.

## Sign-off (Developer Certificate of Origin)

<!-- tools/release/licence_checks.py holds this section word for word (SIGN_OFF): change both together. -->

Recursion is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`); its
copyright holder is CSL Laboratories and Contributors.
From the commit that applies the licence on,
every commit must carry a sign-off line naming the person who submits it:

```text
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it from your Git name and e-mail. By signing off you certify
the Developer Certificate of Origin, version 1.1
(<https://developercertificate.org/>): that you wrote the change, or otherwise have
the right to submit it under the project's licence, and that you understand the
change and your sign-off are public and kept for good. Use your real name or the
name you are known by, and one identity per person.

A sign-off is a person's certification. An automated agent or bot does not add one;
a commit an agent prepares is signed off by the person who submits it, and that
person makes the certification. A pull request with a commit that lacks a sign-off
is not merged. Commits made before the licence was applied carry no sign-off; they
are not re-signed.

## Maintainer workflow

Maintainers with direct Linear access branch as `csl-<N>-<slug>` (putting the
uppercase `CSL-N` key in the pull request title so `pr-lint` passes) and link
completed work with `Fixes CSL-N` in the pull request body. Extended maintainer
governance and review-loop rules live in
[docs/AGENT-GOVERNANCE.md](docs/AGENT-GOVERNANCE.md) (including
[docs/AGENT-GOVERNANCE.md#when-claude-cant-fix-a-review-thread](docs/AGENT-GOVERNANCE.md#when-claude-cant-fix-a-review-thread)).
