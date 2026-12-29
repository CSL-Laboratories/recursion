# Public release runbook

`CSL-Laboratories/recursion` is a live public repository for the Recursion
pure-Python beta (`v0.1.0b1`). By policy, public package releases (Git tags
`v*`, GitHub Releases, and Trusted Publishing uploads to TestPyPI and PyPI
through `.github/workflows/release.yml`, `.github/workflows/release-build.yml`,
and `.github/workflows/release-testpypi.yml`) remain strictly human-gated with
founders; enforcement controls (deployment environments and tag rules) must be
activated before any release tag is created or publish workflow is dispatched.

This runbook documents both:

- the verification gates that must pass before any public package tag or release
  publication from `master`; and
- the offline procedure (`tools/public_release.py`) for producing and checking a
  clean, parentless single-commit export on branch `public/recursion-v3` when a
  fresh-history snapshot of one reviewed commit is required.

Agents must not rewrite history, cut release tags, or publish packages. A founder
runs the release steps deliberately; publication is irreversible once executed.

## Preconditions

- The commit you reviewed is on `master`, and you know its full id: on that
  branch, `git rev-parse HEAD` prints it.
- You run the two offline export commands below from the repository's top folder,
  with Python's `-I` as written.
- You accept that an exported snapshot holds exactly the files of that commit, as
  committed, and nothing of your working folder: a file that is untracked,
  ignored, staged and not committed, or changed and not committed is not in the
  release, and a file deleted in the working tree but not committed
  IS published as it was committed. Commit every edit and every deletion you mean
  to publish first.

## 1. Make the release commit

Put the full id of the reviewed commit in place of SOURCE and run:

```bash
python -I tools/public_release.py prepare SOURCE
```

`tools/public_release.py` makes ONE commit without a parent on the branch
`public/recursion-v3` from that commit's own tree, with `git commit-tree`. It
makes the commit without reading the index or the working tree, so no file of
your working folder can enter the release. For its checks it does read the
working tree: it compares the scope gate and itself with the reviewed commit's
files, and with the index it lists the paths of the WARNING below. It refuses,
and makes nothing, when SOURCE is not the full id of a commit of `master`, when
it is a commit without a parent or the release branch's own commit, when you are
not at the repository's top folder, when a branch or tag named
`public/recursion-v3` exists (it names the command that removes it), or when this
copy lacks objects of that commit (a partial `--filter` copy): use a complete
copy first.

It then runs the scope gate (`tools/check_public_scope.py --rev`, the copy of the
reviewed commit) and the secret scan over the release commit, and prints what the
commit is: the source id, the release id in full, the tree id and that it is the
source commit's tree, the count of files, the author and committer with their
dates, and the message, then the command of step two. The scope gate looks for
other projects' names and the secret scan for the shapes of keys; neither looks
for anything else, so read the list of files yourself.

When your working tree differs from the source commit, its last lines are a
WARNING that lists the paths: D, deleted in the working tree but not committed,
IS published as committed; M is published as committed, without your change; A
and ? are not published.

## 2. Check it

Put the same id in place of SOURCE, and in place of ID the confirmation step one
printed:

```bash
python -I tools/public_release.py check SOURCE --confirm ID
```

It makes every check again in its own process and prints one line that begins
`CHECK HOLDS:` when the release branch holds exactly one commit without a parent,
whose id begins with ID, whose tree id is the source commit's tree id, whose
header and message are the ones step one writes, and over which the scope gate
passed. Anything else is a line that begins `REFUSED:` with the reason and what
to do, and a status that is not zero.

## Release gates and history caveats

Before tagging a public beta release (such as `v0.1.0b1`) or publishing to
TestPyPI or PyPI, confirm every gate below passes on the reviewed commit:

- `tools/check_public_scope.py --rev HEAD` passes with zero foreign identifiers.
- The secret scan in `tools/public_release.py` (run via `prepare` in step 1,
  which prints every matching line for manual review) reports no unreviewed
  credential hits; do not publish until the scope gate passes and every
  secret-scan hit reported by `prepare` has been read and confirmed to contain no
  real credential (for example a synthetic test value, a static refusal string,
  or an environment-variable lookup).
- `tools/check_product_pin.py` and `tools/check_wheel_reachability.py --json`
  pass (`unreachable_count == 0`).
- `tools/release/licence_checks.py --release` passes (`LICENSE`, `NOTICE`,
  `CONTRIBUTING.md`, and `SECURITY.md` rules all hold) and GitHub private
  vulnerability reporting is enabled in repository settings.
- `tools/check_beta_packaging.py --json` passes offline (verifying metadata
  parity, wheel/sdist layout, clean-venv smoke, and zero outbound network calls).
- Founder-reviewed `testpypi` and `pypi` deployment environments, `v*` tag
  protection rules, and Trusted Publishing configuration are active before any
  release tag is created or publish workflow is dispatched.

Scrubbing `HEAD` alone leaves earlier commits in a multi-commit history. When a
fresh single-commit snapshot is required, steps 1 and 2 above isolate the
reviewed tree onto `public/recursion-v3` without carrying earlier history.

## 3. Publish

This program does not push the release, and this runbook holds no command that
does. Do not push the branch `public/recursion-v3` by hand: any export push,
release tag creation, or Trusted Publishing approval comes as its own
founder-reviewed step. Until then the snapshot is made and checked locally, and
stays in this repository.

Before announcing a release, verify the published archives, checksums, and
CycloneDX 1.7 SBOM attestations, and review the public repository as a fresh
visitor.
