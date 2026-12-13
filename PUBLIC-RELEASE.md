# Public release runbook — fresh history

Recursion is published from a clean, single-commit history that contains only the Recursion
product. The private history — which retains removed workstreams, private content, and local
paths — is never published.

Agents must not rewrite history (`AGENTS.md` rules 1 and 4). The commands below are run by a founder.
The push is irreversible for the destination repository; do it deliberately.

## Preconditions

- The commit you reviewed is on the private line (`master`), and you know its full id: on that
  branch, `git rev-parse HEAD` prints it. (The history-pruning decision is D-017 in the frozen
  legacy log, `state/DECISIONS.md`, now in csl-research history; this branch does not assume it
  performed the pruning.)
- You run the two commands below from the repository's top folder, with Python's `-I` as written.
- You accept that the release holds exactly the files of that commit, as committed, and nothing of
  your working folder: a file that is untracked, ignored, staged and not committed, or changed and
  not committed is not in the release, and a file deleted in the working tree but not committed
  IS published as it was committed. Commit every edit and every deletion you mean to publish
  first.

## 1. Make the release commit

Put the full id of the reviewed commit in place of SOURCE and run:

```bash
python -I tools/public_release.py prepare SOURCE
```

`tools/public_release.py` makes ONE commit without a parent on the branch `public/recursion-v3`
from that commit's own tree, with `git commit-tree`. It makes the commit without reading the index
or the working tree, so no file of your working folder can enter the release. For its checks it
does read the working tree: it compares the scope gate and itself with the reviewed commit's files,
and with the index it lists the paths of the WARNING below. It refuses, and makes nothing, when
SOURCE is not the full id of a commit of `master`, when it is a commit without a parent or the
release branch's own commit, when you are not at the repository's top folder, when a branch or
tag named `public/recursion-v3` exists (it names the command that removes it), or when this clone
lacks objects of that commit (a clone made with `--filter`): make a complete clone first.

It then runs the scope gate (`tools/check_public_scope.py --rev`, the copy of the reviewed commit)
and the secret scan over the release commit, and prints what the commit is: the source id, the
release id in full, the tree id and that it is the source commit's tree, the count of files, the
author and committer with their dates, and the message, then the command of step two. The scope
gate looks for other projects' names and the secret scan for the shapes of keys; neither looks for
anything else, so read the list of files yourself.

When your working tree differs from the source commit, its last lines are a WARNING that lists the
paths: D, deleted in the working tree but not committed, IS published as committed; M is published
as committed, without your change; A and ? are not published.

## 2. Check it

Put the same id in place of SOURCE, and in place of ID the confirmation step one printed:

```bash
python -I tools/public_release.py check SOURCE --confirm ID
```

It makes every check again in its own process and prints one line that begins `CHECK HOLDS:` when
the release branch holds exactly one commit without a parent, whose id begins with ID, whose tree
id is the source commit's tree id, whose header and message are the ones step one writes, and over
which the scope gate passed. Anything else is a line that begins `REFUSED:` with the reason and
what to do, and a status that is not zero.

## Caveat — the history leak remains

On this tree the scope gate is clean: `tools/check_public_scope.py` passes and no known foreign
identifier remains in the published text. The private git history is the only remaining
publication concern — a fresh history fixes that **history** leak, but it is not fixed by
scrubbing `HEAD` alone.

Do not publish until the scope gate passes and the secret scan is empty.

## 3. Publish

This program does not push the release, and this runbook holds no command that does. Do not push
the branch `public/recursion-v3` by hand: the push will come as its own reviewed step. Until then
the release is made and checked here, and stays in this repository.

Then review the public repository as a fresh visitor before announcing it.
