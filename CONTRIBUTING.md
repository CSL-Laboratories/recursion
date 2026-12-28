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

You need Python 3.12+ (or free-threaded CPython 3.14t for daemon runtime tests)
and Git. On Windows, pass `-c core.longpaths=true` on Git commands where paths
may exceed 260 characters.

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
