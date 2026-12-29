# eval/: the evaluation runner and task harvest

Evaluation harness for measuring an engine run directly against the same engine run under Recursion.
Nothing here is product code. Read `PROTOCOL.md` first: it says what is measured, how it is scored and
how a result may be worded.

| File | What it is |
|---|---|
| `PROTOCOL.md` | the protocol, frozen with `analyze.py` and `passk.py` by `FROZEN.sha256` |
| `run` | the runner's command (`eval/run --help`) |
| `runner.py` | one suite run per arm: scratch runtime, fresh copy, engine, diff, hidden tests, record |
| `arms.py` | The direct arm (stand-in engine, Claude Code) and the Recursion arm, which currently refuses at preflight even when the workspace and usage hooks are present |
| `standin_engine.py` | a scripted stand-in engine that edits the work tree, for offline runs; not a measurement |
| `record.py`, `schema/recursion-eval-run-1.json` | the `recursion-eval-run/1` record and its checks |
| `passk.py` | pass^k and pass@1 from per-task counts; task-level bootstrap, paired and clustered intervals |
| `analyze.py` | the frozen analysis: headline and valid-runs scores, bounds, intervals, paired comparison, claim wording |
| `suite.py` | the pinned suite manifest (`recursion-eval-suite/1`) |
| `heldout.py` | the held-out guard |
| `harvest.py`, `validate.py` | held-out tasks from merged commits; the fail-on-parent, pass-on-commit check |
| `devset/`, `dev.py` | the 12-task dev set and its pin and check tool |
| `competition/` | competition benchmark protocol (`COMPETITION-PROTOCOL.md`, `FROZEN.sha256`), supervisor, receipt checks, and adapters (`osworld`, `swe_bench`, `terminal_bench`, `ui_e2e`) |
| `scorecard/` | sequential SAVI scorecard (`sequential_savi.py`), stats, bundle builder, and bundle verification |
| `flywheel/` | flywheel stage controller, verifier quarantine, and ZDR safety merge helpers |
| `tests/` | evaluation unit tests (`tests_*.py`; `eval/` is outside `tools/ci_gate.py`'s `TEST_GLOBS` and runs via `python -m unittest discover -s eval -t .`) |

Run the offline example from the repository root on Linux. The runner creates its scratch
folders under `/var/tmp/csl-lanes-eval` and `/dev/shm/csl-lanes-eval` by default. Replace
`RECORD_ID` with the record ID from the path the runner prints.

    python -m unittest discover -s eval -t .
    eval/run --suite dev --arms direct --k 5 --engine standin
    python -m eval.analyze eval/results/dev/RECORD_ID.json
    python -m eval.dev check

Asking for both arms with `--arms direct,recursion` makes the runner exit 3 if the direct
arm runs and the Recursion arm refuses. The direct record alone cannot compare the arms.

Standard library only. Records go to `eval/results/<suite>/` and trial artifacts only where `--artifacts` says;
neither is committed (`eval/.gitignore`): publishing any record is a maintainer decision.
