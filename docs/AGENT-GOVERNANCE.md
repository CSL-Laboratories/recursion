# Agent Governance -- Recursion

> **Scope (maintainer-internal):** This handbook defines repository-maintainer automation,
> review-loop, and governance conventions; it is not a user-facing product or API document.

Extended Linear, GitHub, research-vault, review-loop, and CI automation rules for
Recursion. [AGENTS.md](../AGENTS.md) is the lean per-session entrypoint; `CONTROL_PLANE.md`
is read first and wins on any conflict; `ANCHOR.md` limits product scope.

> **Reading order:** internal workspace onboarding and background docs do not change the
> reading order: `CONTROL_PLANE.md` is still read first and wins on any conflict.

The former v3 specifications, research, and frozen decision logs (through D-044) moved
byte for byte under CSL-536 to the companion research vault (`CSL-Laboratories/csl-research`)
under `contracts/recursion/history/`.

## Linear-first operations (applies to every agent and Grok Bot)

Linear is the basis of operations (the repository's Linear workspace, team key **CSL**,
project **recursion**). Before starting work, check Linear for overlapping issues and PRs.

- Work only from a Linear issue (`CSL-N`). Keep it updated with status, milestone comments
  (started, blocked, PR opened, done), and PR links.
- Every review request, blocker, or question for a dev must be posted as an @mention
  comment on the matching CSL Linear issue so the Linear bot notifies them. A GitHub
  mention alone is not enough. Look up the current maintainer handle directly in Linear
  rather than hardcoding handles here (use `.github/CODEOWNERS` only for GitHub
  reviewer logins). This applies to interactive agents and Grok Bot. The GitHub-only
  Claude Code Action fixer has no Linear tooling; it replies on PR threads, and the PR
  author relays anything it cannot fix to the Linear issue.
- **Formal GitHub review requests.** Every review ask also needs a formal GitHub review
  request, not only the Linear @mention above. Use
  `gh pr edit <n> --add-reviewer samir-shah-ahmed,CDanTheMan` (whichever reviewers apply).
  PRs that touch protected or CODEOWNED paths also request the code owner (`@NotSkittlz`,
  per `.github/CODEOWNERS`); do not copy the example above and skip them. If the PR author
  is a requested code owner, skip requesting them: GitHub rejects review requests to the
  author. Request the other founders listed in `.github/CODEOWNERS` for independent review
  instead. For paths where the author is the sole code owner, note on the Linear issue
  that no eligible code owner can be requested and that the founders' reviews are
  independent review, not code-owner review. Both (a) the Linear @mention and (b) this
  GitHub request are required.
- **Wait for jobs before human sign-off.** Order: the Codex review that the Codex gate
  requests on each non-draft head runs first, then required CI. No human approves or
  requests changes on a PR until both have finished on the current head commit. A review on
  a stale head does not count. After new pushes, the reviewer reviews again.
- Autonomously file research findings, ideas, and bugs to **Triage**, deduped, with one
  Type label, the repo label `recursion`, the `recursion` project, and a link back to the
  parent issue or PR.
- **Research and vault storage.** Ground every issue and every execution in research
  before the work; size it to the task. No specific tool is required, and there is no
  mandatory research pipeline. Research may use any deep-research source the team has, such
  as Parallel, Exa, Claude Deep Research, Open Deep Research, ChatGPT Deep Research, or the
  web. Current library docs (such as Context7), primary sources, and repo evidence also
  count. Prefer already-paid subscriptions; metered tools such as Exa stay within existing
  approved per-person monthly spending ceilings (per reserved spending authority in
  `CONTROL_PLANE.md`). Scheduled routines never start metered or paid research on their
  own. Each run
  records its tool, its run id, and its cost (or `unknown + reason`) in its research-vault
  record.
- All research output (notes, briefs, findings, source tables, competitor or frontier
  writeups, research registers or indexes) goes to the research vault as
  `submissions/<record_id>/`, through a PR in that repo, with a digest on the Linear issue.
  Never commit research content to this repo; this repo only links to the vault record
  (repo, 40-hex commit, path, claim, limitations). New non-public docs (research, specs,
  decisions, evidence and receipts, gate artifacts, and runbooks that aren't public) go to
  that vault through a PR there, except operational contracts and runbooks that this
  repository's code, a gate, or CI reads: those stay here. Existing files stay out of this
  repo now: CSL-536 moved the existing docs and frozen decision logs to the research vault
  `contracts/recursion/history/`; new decision records go to the research vault. The only
  other new docs allowed here are public knowledge-base, README, setup and implementation
  instructions for outside readers, and agent instruction files. If the research vault is
  not accessible, stop and post a blocker on the Linear issue; do not fall back to this
  repo.
  A research body produced under an admitted issue is published there as part of that
  issue; no separate admission is needed. Follow that repo's README, AGENTS.md, templates,
  and `tools/check_submission.py`, and open the vault PR before releasing the issue claim.
  The record carries the sanitized report, its SHA-256, tool or processor, run id,
  retrieval time, cost or `unknown + reason`, source-to-claim mapping, and `issue_urls`. A
  Linear comment alone is not the record. A research pass on a Linear issue is complete
  only when its record is in the research vault `submissions/` and the PR link is on the
  issue.
- **Decision briefs.** On a decision or direction issue, the assignee or claimant must
  post the cited brief (options, tradeoffs, recommendation, target metrics) on the Linear
  issue. A Grok Bot coordinator acting for its owner may prepare it, attributed exactly as
  `Grok Bot, preparing research for <owner>`; do not phrase it as the owner personally
  authored or endorsed the recommendation. Publishing a brief never marks the issue
  decided, never clears a hold, and never authorizes implementation. Only the designated
  human decision-maker, or an explicitly authorized research team, decides. The developer
  decides, or @mentions the approver; a coding agent @mentions its developer and does not
  decide.

## Bounded issue execution and shared evidence

`CONTROL_PLANE.md` wins over this section, and `ANCHOR.md` limits its scope. Nothing here
creates a supervisor, a standing executive, autonomous reprioritisation, or cross-repository
orchestration.

The loop starts from an objective, feature admission, or direction decision approved by a
founder acting within `CONTROL_PLANE.md` authority. Within one admitted task (one
repository/worktree, explicit allowed paths, explicit non-goals, and one machine-checkable
gate), an agent runs bounded research, development, and tests. Closeout records the full
40-hex commit tested, the commands and results, unresolved criteria, review evidence, and
linked follow-ups. An implementer's PASS, a GitHub merge, and a Linear **Done** status are
never empirical or product acceptance.

When blocked, preserve work and record the blocker. The Linear issue comment is the
canonical escalation; `state/INBOX.md` is optional. Flag required decision records for
the research vault; legacy decision logs were archived under CSL-536 and must not be
edited here. Release your claim with a release record (below). Releasing the claim does not
release a hold. Product decisions are never inferred from silence, elapsed time, CI
results, or issue status. Product-spec changes follow the two author-specific acceptance
paths in `CONTROL_PLANE.md` (Product-spec acceptance) and `ANCHOR.md`: spec PRs by other
founders (or their attributed agents) require another founder's GitHub `APPROVED` review
on the exact PR head SHA with a SHA-256 digest map of the accepted paths, while spec PRs
by the designated founder retain that founder's existing personal acceptance path. Agents
do not invent receipts or present their own records as founder statements; the one
exception is a developer-approved comment that counts under `CONTROL_PLANE.md` (D-043).

Moving to other work means taking only a separately admitted, already-authorised task that
is next under an explicit human-approved priority or order. If ambiguous, propose the next
choice to the founders on Linear and wait.

Ownership is manual and human-coordinated. The Linear assignee stays the human owner;
agents do not assign or unassign themselves. An agent claims execution with a claim record
from the CSL-357 agent work protocol (spec draft v7), edited in place afterwards:

```
Agent (<tool>/<session id>, for <developer>): claim v1
claim: <random uuid>
scope: whole issue | sub-issue CSL-M
branch: <name> @ <head sha>, base <sha>
confirmed-at: <filled in after read-back>
heartbeat-at: <filled in on each renewal>
release-on: done | decision needed | handoff | lease expiry
```

- **Claim** only admitted work that is next under the human-approved order, has no live
  claim, and is not held. Each claim covers one issue in one repository; a session may hold
  several claims at once, but no two in a repository may cover the same issue (counting a
  `sub-issue CSL-M` scope) or name the same branch.
- **Confirm.** After at least 60 seconds, re-read all comments on the issue, parent issue,
  and any covered sub-issues, then search Linear for your exact branch name in quotes
  (including archived issues) and read every claim comment. The earliest Linear `createdAt`
  wins (tie-break: lower uuid). The winner sets `confirmed-at` and moves the issue to
  **In Progress**; a loser edits its claim to `withdrawn: superseded by <uuid>` and stops.
  Make no write (push, PR, label, thread resolve, status change) before `confirmed-at`.
  Before every write, repeat these reads and read the remote head.
- **Lease.** Renew `heartbeat-at` at least hourly with the real edit time. The lease runs 2
  hours from the claim comment's last Linear `updatedAt` (plus 30 minutes grace). After
  lease plus grace, never renew the claim; release it as lease expiry and take a fresh
  claim after re-reading the issue.
- **Takeover** of an expired claim only when all hold: lease plus grace has passed by
  `updatedAt`; no commit on the branch is newer than the last heartbeat; and no Actions/CI
  run started under that claim is in progress. Post `takeover of <uuid>` in your own claim
  and wait 15 minutes before your first write. Otherwise the owner decides. The owner can
  revoke a claim with an unprefixed `REVOKE CLAIM <uuid>`. Cross-repo: the other product
  repository forbids automatic takeover and needs `ACK TAKEOVER`; recursion allows takeover
  after lease plus grace; an agent working in both repos follows each repo's own rule.
- **Release** a claim only after its writers have stopped and no started job is running.
  Edit the claim to `released`, then post an agent-prefixed `release v1` record with
  `claim`, `reason`, `done`, `evidence`, `open`, `next`, and `files`.
- **Commits** carry no `Agent-Claim` trailer and no other AI trailer.

Keep evidence classes distinct: source-documented, locally observed, inferred, and
unmeasured are different things. Never commit secrets, private account details, raw chats,
signed URLs, bulk copyrighted material, or datasets to Git.

## Proceed or escalate

`CONTROL_PLANE.md` decides who decides. Claude Code can invoke `.claude/skills/proceed-or-escalate/SKILL.md`;
Cursor, Codex, and Grok follow this section.

- **Proceed** only when all hold: the work is within an admitted issue's acceptance
  criteria or is a clear defect with evident cause; stays inside allowed paths; does not
  alter unspecified product behavior, UX, public API, contract, or data meaning; is
  reversible and test-covered; requires no new spend, credentials, permissions, settings,
  or protected-path edits; and has no overlapping live claim or writer run.
- **Escalate** when any holds: product/UX/scope/priority call needed; multiple reasonable
  readings; architecture/language/dependency/data-source choice; governance, decision
  records, contracts, or another owner's work; tool/platform refusal; unlinked decision
  claim; or automation signal needing a human (fixer paused or at loop cap, pause label,
  unverifiable receipt, rebased branch with fixer receipts, uncertain `ci:full` ownership).
- **How:** stuck review threads go in the PR's `Stuck PR threads:` roll-up (found only by
  its `<!-- stuck-pr-threads:recursion#<PR> -->` marker, never by title). Otherwise post
  one Linear comment @mentioning the issue owner with the question, 2-3 options, your
  recommendation, and what you will do meanwhile, then release your claim.
- **Comment labels.** Start every agent comment with `Agent (<tool/session>, for <developer>):`.
  A developer-approved comment counts as that developer's personal receipt only when it
  satisfies all conditions in `CONTROL_PLANE.md` (D-043) and carries
  `developer-approved: <developer>, exact text confirmed <UTC time>, session <id>`. It is
  never a GitHub review verdict.
- **Unattended runs** may only do proceed-list work, never resolve human-authored threads,
  never mark ready or mutate labels/workflows, and prefix every comment
  `Agent (unattended run, for <developer>):`.

## Hard rules

1. **Never `git push --force`.**
2. **Never commit to or merge into `master`.** Commit on `csl-<N>-<slug>` (optional
   username prefix) and open a PR with `CSL-N` in the PR title (`pr-lint` matches
   `CSL-[0-9]+` case-sensitively). Agents never merge. No founder merges their own PR
   without another founder's approval.
3. **Protected paths** require a separately recorded founder-approved authoring session
   under `CONTROL_PLANE.md` (Protected paths): `CONTROL_PLANE.md`, `ANCHOR.md`, `.env`,
   `scripts/ci/**`, `scripts/tests/**/fixtures/**`, `tools/ci_gate.py`, auth/credential
   configuration, and frozen legacy decision logs (archived under CSL-536 and never
   edited here). See `.github/CODEOWNERS` for GitHub code-owner reviewer assignments.
   Outside that scope, propose changes in `state/PROPOSALS.md`.
4. **No secrets in tracked files, logs, or notifications.**
5. **Every task needs a parent goal and a machine-checkable gate.** No gate, no work.
6. **An implementer's PASS is not acceptance.** Independent verification reruns the exact
   candidate (prefer a different model family).
7. **Generated output without verification is not progress.**
8. **Live provider/host actions, spending, and quota resets are human-gated** per
   `CONTROL_PLANE.md` (including the landed R2a prerequisite for developer-approved live
   actions and reserved spending authority).

## Engineering stack

Do not add paid services or raise spend limits.

- **Parallel Search MCP** (`https://search.parallel.ai/mcp`) and **Context7 MCP**
  (`https://mcp.context7.com/mcp`) -- declared in `.cursor/mcp.json` and `.mcp.json`. Never
  put secrets, proprietary code, private data, or unreleased details in queries.
- **Exa MCP** (`https://mcp.exa.ai/mcp`) -- deep research, key via `EXA_API_KEY` secret
  only, capped at the existing approved per-person monthly spending limit (per
  `CONTROL_PLANE.md` reserved spending authority).
- **Linear MCP** (`https://mcp.linear.app/mcp`) -- the repository's Linear workspace, team
  **CSL**, project **recursion**.
- **GitHub** -- org **CSL-Laboratories**; **GitHub Actions** (free GitHub-hosted runners)
  is the only CI.
- **Codex** -- bot PR reviewer of record (CSL-645).
- **Claude Code Action** (`.github/workflows/claude.yml`) -- PR fixer for human `@claude`
  mentions on open same-repo PRs by verified writers.

## Linear-first workflow

**Filing and shipping.**
- Branch from up-to-date `master` as `csl-<N>-<slug>`.
- Put `CSL-N` in the PR title. Put `Fixes CSL-N` in the PR body only when the PR completes
  the issue's acceptance criteria (merging moves the issue to **Done** automatically); when
  scope or decisions remain, use `Related to CSL-N`.
- One issue per PR; keep PRs small and stackable. Move the issue to **In Review** if
  automation does not.
- Route issues with `for-claude` or `for-cursor`; use `needs-decision` for human calls.
- **Shared files.** [`.github/workflows/linear-pr-sync.yml`](../.github/workflows/linear-pr-sync.yml)
  upserts one Linear comment per PR, marked `<!-- pr-sync:<repo>#<n> -->` (edit in place,
  never a second comment), showing PR status, mergeable state, head SHA, Codex review on
  head, and top changed files. **Grok Bots must read those Linear PR-sync comments before
  touching shared files** -- multiple contributors work concurrently. This workflow is not
  a required check.
- **Assignees.** Maintainers and code owners are listed in `.github/CODEOWNERS`. Check the
  current assignee or project lead in Linear; never hardcode owners.

## CI

- Required check: `linux` (GitHub-hosted).
- Windows and macOS run on the `ci:full` label, on manual dispatch, and on `master` (macOS
  nightly at 07:17 UTC). Superseded runs are cancelled.
- A `ci:full` added by a person persists; remove it once its full run has passed on the
  current head. A manual removal is a human hold on that head; a fresh READY on a later
  head can add the label again.
- A red `watch` (stuck-thread watch) check showing `login_skip=1` and "API rate limit
  exceeded" is a shared `CODEX_TRIGGER_PAT` rate limit, not a CI failure.
- A new `tools/test_*.py` file needs no edit to `.claude/settings.json`: the allowed
  `tools/ci_gate.py --force` rule already runs it (`tools/test_claude_settings.py`).

## Review roles

- **Codex** is the bot PR reviewer of record (CSL-645). `.github/workflows/codex-gate.yml`
  posts one `@codex review` per non-draft head. Codex reviews only and never pushes fixes.
- **Claude Code Action** (`.github/workflows/claude.yml`) fixes only on human `@claude`
  mentions on open same-repo PRs from verified write/maintain/admin contributors. Forks and
  nonwriters are skipped; reviews and dispatches never start it. Fixers share the per-PR
  concurrency group (`queue: max`, up to 100 pending writers).
- **Stuck-thread watch** (`.github/workflows/stuck-thread-watch.yml`) mediates stuck review
  threads and updates one Linear roll-up per PR (`Stuck PR threads: recursion#<PR>`), not
  one issue per thread. As mediator Codex must not push code. The workflow may auto-resolve
  a thread only after a trusted `CODEX-THREAD: RESOLVE` ruling.
- Interactive agents must not post review verdicts or run review-fix loops on other agents'
  PRs. Humans merge (`CONTROL_PLANE.md`).

## When Claude can't fix a review thread

Codex reviews only and never fixes, so a thread is never handed back to Codex. Claude
leaves the thread open, replies explaining why it couldn't fix it, and @mentions the PR
author. If no `Stuck PR threads: recursion#<PR>` issue appears within one watcher cycle,
the PR author files it titled `Stuck PR threads: recursion#<PR>` with
`<!-- stuck-pr-threads:recursion#<PR> -->` as the first line of the description.

## Review loop

Codex reviews. Claude fixes on a human `@claude` request (`.github/workflows/claude.yml`).
**Scope limitation (CSL-648):** [`.github/workflows/stuck-thread-watch.yml`](../.github/workflows/stuck-thread-watch.yml)
and `.github/scripts/stuck_thread_watch.py` currently match only threads opened by the
retired legacy automated reviewer login (retargeting or removal is tracked under `CSL-648`),
so Codex-authored review threads do not currently trigger automatic mediation or roll-up
and must be tracked manually when stuck. For eligible legacy threads that stay stuck --
Claude said it needs a human / could not fix, or the thread is still open more than six
hours (configurable) after Claude's last reply -- the watcher posts one `@codex review`
comment (via `CODEX_TRIGGER_PAT`; skipped with a notice if that secret is missing). A
Codex **MEDIATE** verdict updates one Linear Triage roll-up per PR titled `Stuck PR
threads: recursion#<PR>`, labeled `needs-decision`, with a checklist of stuck threads
(update that issue; do not file one issue per thread). The watcher skips drafts,
merged/closed PRs, and PRs approved on the current head with green checks.

Codex is asked to emit a per-thread `CODEX-THREAD: RESOLVE|DECIDE|MISSING|AMBIGUOUS` block
plus the inspected `HEAD` SHA. If the ruling is `RESOLVE`, that SHA is the PR's current
head, required checks on that head are green, and GitHub's rendered `bodyHTML` shows each
`CODEX-THREAD:` line as plain text in its own top-level paragraph, the watcher replies on
the thread citing the ruling and SHA, then resolves it (`resolveReviewThread` via
`CODEX_TRIGGER_PAT`, keeping `github.token` at `pull-requests: read` rather than
attributing the resolve to `github-actions[bot]`). `DECIDE`, `MISSING`, `AMBIGUOUS`, a
stale HEAD, pending/failing required checks, or non-paragraph rendering stay on the
needs-decision path. Human-authored threads are
never resolved unless Codex was explicitly asked about them (trusted mediation marker or a
human `@codex review` naming the thread id). Caps: one mediation per thread and one
auto-resolve per thread; three of each per PR per UTC day. The watcher never pushes or
merges.

Before merging any PR, check Linear for an open `Stuck PR threads: recursion#<PR>` issue
tied to it and resolve the checklist or record the decision first. If no such issue appears
within one watcher cycle, the PR author files it titled `Stuck PR threads: recursion#<PR>`
with `<!-- stuck-pr-threads:recursion#<PR> -->` as the first line of the description.

## Code Review Rules

Codex GitHub reviews route CI readiness and human mediation (CSL-102/CSL-201), not fixes.
Codex is the bot reviewer of record (CSL-645); only human `@claude` requests trigger
Claude. When ready or needing human mediation, end the Codex review with exactly one of
these lines (not in a code fence or only an inline comment):

CODEX-GATE: READY
CODEX-GATE: MEDIATE

- **READY** -- no fixer; apply the `ci:full` label so the full CI matrix runs.
- **MEDIATE** -- a review thread is stuck after Claude's reply; hand off to
  `.github/workflows/stuck-thread-watch.yml` for this PR. The watcher applies its own stuck
  rules, so a MEDIATE on fresh threads usually does nothing until a later scheduled run --
  it is not an immediate `@codex review`. Do not push, merge, or resolve threads.

If findings still need fixing without human mediation, report pending without a verdict.
Legacy `CODEX-GATE: FIX` is ignored and produces no acted marker; missing verdicts never
dispatch a fixer. No timeout/wait job exists. Historical FIX/timeout markers do not block
later READY/MEDIATE. A human `@claude` mention runs the mention fixer immediately. There is
no daily dispatch cap; the mention fixer pauses after eight Claude commits since the last
human commit (a human commit re-arms it).

## Security, performance, and guardrails

- Never commit secrets; never bypass GitHub secret scanning or push protection.
- Dependabot security updates follow the normal review flow.
- Note performance impact in the PR description for performance-sensitive changes.
- Do **not** edit CI/runner configuration (`.github/workflows/**`, runner labels, caching,
  concurrency), repo rulesets, or the MCP server list unless a Linear issue explicitly
  assigned by a human asks for it. Do not add paid services or raise spend limits.

### Fixer receipts and READY label reconciliation

The receipt, journal, and READY reconciliation rules govern the Codex gate and shared fixer
helpers (`scripts/ci/claude_fixer_receipts.py` and `scripts/ci/codex_gate.py`):

- Structured Claude result receipts bind the root ID and exact body fingerprint. An
  addressed receipt is honored only when its pushed fix descends from the recorded base and
  is reachable from the live PR head. A `needs-human` receipt stops automatic retries until
  a substantive trusted follow-up, changed finding, or authorized manual retry.
- A trusted current fixer pause invalidates older READY decisions. Codex READY reconciles
  live unresolved findings and the current head before and after its label write; MEDIATE
  remains available. The gate records ownership of its exact `ci:full` label event so a
  later pause revokes only that owned event and preserves human label overrides.
- READY is reconciled from current unresolved findings and live label state, not old READY
  comments. An already-present label causes no repeat label or audit writes. Verified human
  label removal is preserved on that head; a fresh READY on a later head can authorize CI
  again.
- Handled receipts (v3) bind the exact observation token and durable generation from the
  authenticated Actions observation journal. Contradictory GraphQL/REST snapshots, missing
  authors, invalid flags, or incomplete chains fail closed; API lag is retried rather than
  treated as clean.
- For an uncertain `ci:full` label write (ownership event visibility is retried after 1s
  and 2s; confirmed HTTP rejection closes its intent, whereas timeouts/transport errors stay
  uncertain), inspect the label and post the exact gate-printed command as the entire
  comment from a human writer:
  `/claude-fixer reconcile-label <nonce> <live-head-sha>`.
  This acknowledges uncertainty only and does not carry forward after a push.
