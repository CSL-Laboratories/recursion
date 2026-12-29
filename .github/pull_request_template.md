Related to CSL-___
<!-- Use `Fixes` instead of `Related to` only when this PR completes the issue's acceptance criteria (docs/AGENT-GOVERNANCE.md#linear-first-workflow, "Filing and shipping"). -->
Touches other repos? (link the cross-repo Linear issue)

## Summary
<!-- What changed and why. -->

## Branch
<!-- `csl-<N>-<slug>`, or `username/csl-<N>-<slug>`. pr-lint matches CSL-[0-9]+ case-sensitively, so a lowercase branch name alone does not pass. The CSL-N key in this PR title satisfies the check. -->

## Test plan
<!-- Commands, checks, or review steps that prove this change. -->

## Checklist
- [ ] Agent PRs: confirmed claim record on the Linear issue (link it); the human assignee stays unchanged (docs/AGENT-GOVERNANCE.md#bounded-issue-execution-and-shared-evidence). Human authors: N/A
- [ ] CSL key in branch name and PR title
- [ ] Linear issue updated, and any follow-ups filed to Triage
- [ ] No secrets in tracked files, logs, or notifications
- [ ] Perf impact noted (or N/A)
- [ ] Codex review completed on the current head commit
- [ ] All review threads resolved (or answered with rationale)
- [ ] Linear checked for an open `Stuck PR threads: recursion#<PR>` roll-up on this PR (if you file the fallback, first description line is `<!-- stuck-pr-threads:recursion#<PR> -->`)
- [ ] Tests run locally and/or green in CI (name the commands)
