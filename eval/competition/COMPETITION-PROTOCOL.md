# Competition eval protocol, version 3

Written before any measured run. This file and the scoring code it names are hashed in
`eval/competition/FROZEN.sha256`, a manifest separate from `eval/FROZEN.sha256` (which this protocol never
touches). A change to any frozen file is a new protocol version and never applies to a run already made.
Hashes are taken over LF-normalised bytes, so a CRLF checkout gives the same values.

## 1. What this is, and what it is not

A deterministic runner for agent tasks shaped like four suites (terminal tasks, repository patches,
desktop state, UI end-to-end receipts), and a signed, reproducible scorecard over its receipts.

The adapters in `eval/competition/adapters/` are synthetic offline conformance fixtures. Every receipt they
produce carries the marker `offline-conformance-fixture`. No result here is a public benchmark score: a
public score needs that suite's official, pinned grader and its own protocol version. The example HMAC key
in `eval/scorecard/register.py` exists for offline fixtures only; it proves no authorship and must never
sign a published scorecard.

## 2. Tasks and adapters

A task is a frozen `TaskSpec(id, suite, version, recipe_digest, instruction, time_ms, turns, grader_kind)`.
`recipe_digest` is the SHA-256 of the task's canonical recipe.

An adapter gives a fresh environment and a fresh grader for every attempt and every replay. The lifecycle
is the parent's: setup, turns, stop writers, snapshot, grade, and teardown always, even after a fault.
Fixture tools are synchronous; `stop_writers()` confirms they have returned. Snapshots use bounded reads
and refuse links and reparse points; open ancestor handles prevent path replacement from escaping the root. The grader
sees
only the parent's immutable snapshot of the work folder, taken after the last turn, and the expected
outcome it holds itself. A verdict file the agent writes (`verdict.json`) is recorded as `agent_claim`
for audit and is never a grade.

## 3. Runs

- **Seeds.** `SHA-256("recursion-competition-seed/1" 0x00 || len-prefixed recipe_digest, task_id, suite,
  attempt_index, replay_kind)`, first 8 bytes big-endian. The sampling seed of attempt i is the value for
  `primary`; its replays reuse it. A run's identity (`run_id`) is the value for its own replay kind.
- **Work folders.** A new temporary folder per attempt and per replay, removed after teardown. None is
  ever reused. Suite scratch ownership is reference-counted across live attempts so final scratch
  removal waits until the last attempt (including a timed-out worker unwinding teardown) releases it.
- **Turn cap.** At most `turns` policy actions, `finish` included. An attempt that reaches the cap is
  graded on its state and marked `turn_cap`.
- **Deadline.** A parent monotonic deadline of `time_ms` spans policy initialization, setup, every turn,
  grading and teardown. The parent refuses a late worker as `timeout`; cancellation fences its next
  lifecycle operation. Python threads cannot kill a blocked call: it may return later and tear down,
  but its result is never graded or admitted. Outstanding live attempts are bounded separately from
  orchestration workers (`max_live_attempts`, which must be at least `workers`); exhausting live-attempt
  capacity returns an `infra_error` outcome rather than spawning unbounded threads. An attempt's slot
  and lease pass from the parent to its worker exactly once, when the worker starts running; a fault or
  an interrupt before then releases them in the parent, and any setup fault after acquisition becomes
  an `infra_error` outcome with both released. Worker outcomes and setup exceptions cross through a
  single-outcome synchronized mailbox so setup faults become structured `infra_error` receipts. This
  fixture runner is not a sandbox for untrusted code. SimClock remains separate and deterministic.
  Exceeding its budget also produces `timeout`.
- **Policy state.** Every run uses a new factory result, explicit `clone()`, or deep copy of the original
  policy. A factory can expose `name`; otherwise its receipt policy label is `factory`.
- **Fault injection.** `flaky_first` affects only primary attempt index zero, independent of construction order.
- **Faults.** A fault of the environment, policy or grader is `infra_error` and fails; it is never a pass.
- **Order.** Receipts come back in job order (adapter, task, attempt). One worker and many workers give
  byte-identical receipts when neither run exceeds the real deadline. A job that raises aborts the run
  without waiting: queued jobs are cancelled, running ones are fenced at their next lifecycle check,
  and each running job keeps the suite scratch until it returns.

## 4. Attribution (rules version 1)

A failed primary attempt is replayed three times with its own seed: `control` (unmodified),
`tool_repair` (the harness's tools repaired) and `history_trim` (the policy shown only its last four
observations). The first matching row names the cause:

| Order | Label | Rule over the outcomes |
|---|---|---|
| 1 | `env_flakiness` | the control replay disagrees with the primary |
| 2 | `harness_tool` | control fails, tool repair passes |
| 3 | `context_bloat` | control fails, history trim passes |
| 4 | `model_reasoning` | control, tool repair and history trim all fail |
| 5 | `unknown` | anything else (an infra failure in a replay, for one) |

Only outcomes are evidence; the policy's name never is. `--attribution telemetry` asks the optional
telemetry CLI as a subprocess over UTF-8 JSON bytes (leaving stderr undecoded) and falls back to this
table when it is absent, undecodable, nested too deeply to decode or answers badly; the receipt names
the source.

## 5. Scores

- **Receipts** are canonical JSON (sorted keys, no spaces, ASCII). Their Merkle root uses leaf prefix
  `0x00`, node prefix `0x01` (RFC 6962 split) and root prefix `0x02` with the 8-byte big-endian leaf count.
- **pass@k** is `1 - C(n - c, k) / C(n, k)` per task in exact fractions, averaged over tasks.
- **p99** is the nearest rank: the value at rank `ceil(99 n / 100)` of the sorted latencies.
- **Cost per success** is the cost of every attempt, failed ones included, over the passes.
- **Paired tests.** McNemar's exact two-sided test on the attempt-0 outcomes per task (discordant pairs
  only); a paired bootstrap of the mean per-task pass-rate difference (SHA-256 counter stream, the arms
  always resampled together; percentile and BCa intervals); Holm-Bonferroni across the planned
  comparisons, ties ordered by name.

## 6. Plan and bundle

The plan is written once, before any run (`O_CREAT | O_EXCL`, then `fsync`), signed, and lists every
primary attempt and every allowed rerun with its reason. Scores use primary receipts only. The audit
refuses a missing, unplanned or repeated primary and a rerun without its pre-registered reason.

The bundle is a ZIP with stored entries in sorted order, each stamped 1980-01-01 00:00:00, LF-only CSVs,
`SHA256SUMS` and a final signed manifest. The verifier never executes anything from the bundle, refuses
an unsigned final manifest, checks `SHA256SUMS`, and replays every table from the receipts.
HMAC authenticates algorithm and key identity as well as document content; verification requires the
expected key identity. The manifest must bind the actual frozen-protocol digest and exact disclaimer.
Receipt schemas, nonnegative integer costs and times, outcomes, attribution and task digests are checked
before aggregation. Comparison identities and bootstrap seed suffixes use canonical JSON arm pairs.
Plan creation flushes both file and containing directory on POSIX; Windows flushes the file only because
its directories cannot be opened with `os.open` for `fsync`.

## Versions

- 1 (2026-12-14): first version.
- 2 (2026-12-14): bounded execution and I/O, fresh policy state, authenticated metadata and strict ingestion.
- 3 (2026-12-29): reference-counted suite scratch ownership, exactly-once attempt ownership handoff,
  bounded live attempts no fewer than workers, bounded abort of a failing parallel run, worker
  setup-error mailbox, and UTF-8 byte-mode telemetry transport with a depth-safe decode.
