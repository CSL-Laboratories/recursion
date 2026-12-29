# Repository Tools

Maintainer and contributor verification scripts, CI gates, release checks, performance
harnesses, and targeted mutation campaigns for Recursion.

## CI and Contract Gates

| Path | Role |
|---|---|
| [`tools/ci_gate.py`](ci_gate.py) | Primary provider-free CI gate (lint, byte-compile, and contract tests); verifies every test module is accounted for. |
| [`tools/_ci_parallel.py`](_ci_parallel.py) | Bounded parallel step runner and serial-suite list used by `tools/ci_gate.py`. |
| [`tools/check_public_scope.py`](check_public_scope.py) | Verifies committed trees contain no out-of-scope repository identifiers (`--rev HEAD`). |
| [`tools/check_product_pin.py`](check_product_pin.py) | Validates [`contract/PRODUCT.pin.json`](../contract/PRODUCT.pin.json) schema keys and pinned fields. |
| [`tools/check_wheel_reachability.py`](check_wheel_reachability.py) | Confirms every shipped `.py` module under `core/recursion_core/` is reachable from public entrypoints (`--json`). |
| [`tools/check_beta_packaging.py`](check_beta_packaging.py) | Builds and validates the pure-Python beta sdist/wheel offline, or inspects a prebuilt archive pair (`--json`). |
| [`tools/check_eval_and_desktop_gates.py`](check_eval_and_desktop_gates.py) | Standalone runner for evaluation, frozen-eval, desktop checks, and optional `--include-check-c` mutation gates. |
| [`tools/check_a53_dual_runtime.py`](check_a53_dual_runtime.py) | Dual-runtime verification helper comparing standard CPython and free-threaded CPython 3.14t on one checkout. |
| [`tools/run_root_test_ui.mjs`](run_root_test_ui.mjs) | Node entrypoint invoked by `npm run test:ui` in [`package.json`](../package.json). |

## Release and Compliance (`tools/release/`)

| Path | Role |
|---|---|
| [`tools/release/licence_checks.py`](release/licence_checks.py) | Validates `LICENSE` (exact Apache-2.0 text), `NOTICE`, `CONTRIBUTING.md` (sign-off section), and `SECURITY.md` (`--release` checks non-reserved `CONTACT`). |
| [`tools/release/_licence_holders.py`](release/_licence_holders.py) | Pure text, copyright-holder, and `NOTICE`/`CONTRIBUTING.md`/`SECURITY.md` policy evaluators for `tools/release/licence_checks.py`. |
| [`tools/release/_licence_html.py`](release/_licence_html.py) | Pure HTML tag, inline link, entity, `mailto:`, and address scanner for `SECURITY.md`. |
| [`tools/release/_licence_markdown.py`](release/_licence_markdown.py) | CommonMark block and inline Markdown scanner for `tools/release/licence_checks.py`. |
| [`tools/release/check_tag.py`](release/check_tag.py) | Exits 0 only when a release tag matches `v` + `[project].version` in [`pyproject.toml`](../pyproject.toml). |
| [`tools/release/signing_prep.py`](release/signing_prep.py) | Offline release signing-plan builder and human-gate workflow fence scanner. |
| [`tools/public_release.py`](public_release.py) | Builds and checks a public release snapshot commit from a reviewed tree. |

## Performance and Measurement

| Path | Role |
|---|---|
| [`tools/perf_bench.py`](perf_bench.py) | Planning-kernel latency benchmark (canonical digest, strict decode, policy, and DAG validation). |
| [`tools/perf_workload.json`](perf_workload.json) | Workload specification consumed by the performance harnesses. |
| [`tools/perf_compare.py`](perf_compare.py) | Compares two provider-free benchmark reports and flags candidate median regressions. |
| [`tools/perf_ci.py`](perf_ci.py) | PR benchmark runner comparing `HEAD` against a detached base worktree. |
| [`tools/perf_two_tier_gate.py`](perf_two_tier_gate.py) | Offline two-tier performance gate evaluator printing a JSON pass/fail decision. |
| [`tools/host_measure.py`](host_measure.py) | Measures child host ready time and Linux `/proc` idle memory, printing three JSON rows. |
| [`tools/ci_runner_cost.py`](ci_runner_cost.py) | Offline CI runner cost estimator from normalized Actions job exports. |

## Targeted Mutation Harnesses (`tools/check_c_*.py`)

These standalone mutation and invariant verification scripts are run manually (or via
`tools/check_eval_and_desktop_gates.py --all --include-check-c`) rather than on every
`tools/ci_gate.py` invocation:

- [`tools/check_c_stage2_h0_flight_recorder.py`](check_c_stage2_h0_flight_recorder.py)
- [`tools/check_c_w1_1_codemode.py`](check_c_w1_1_codemode.py)
- [`tools/check_c_w1_2_120hz.py`](check_c_w1_2_120hz.py)
- [`tools/check_c_w1_3_rex_cli.py`](check_c_w1_3_rex_cli.py)
- [`tools/check_c_w1_4_ring_swar.py`](check_c_w1_4_ring_swar.py)
- [`tools/check_c_w1_5_render_plan.py`](check_c_w1_5_render_plan.py)
- [`tools/check_c_w2_1a_dst.py`](check_c_w2_1a_dst.py)
- [`tools/check_c_w2_1b_ports.py`](check_c_w2_1b_ports.py)
- [`tools/check_c_w2_2_turnlog.py`](check_c_w2_2_turnlog.py)
- [`tools/check_c_w3_1_vfs.py`](check_c_w3_1_vfs.py)
- [`tools/check_c_w3_2_broker.py`](check_c_w3_2_broker.py)
- [`tools/check_c_w4_1_eval.py`](check_c_w4_1_eval.py)

## Maintainer Protocol Checker and Test Suites

- [`tools/agent_protocol_sim.py`](agent_protocol_sim.py): Offline Linear claim, hold, takeover, and violation protocol checker.
- `tools/test_*.py`: Contract, gate, packaging, licensing, and hardening suites discovered and executed by `tools/ci_gate.py` (excluding explicit `TEST_EXCLUDE` entries such as [`tools/test_claude_pr_fixer.py`](test_claude_pr_fixer.py)).

## Common Commands

Run from the repository root with bytecode writes disabled:

```bash
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -B tools/check_public_scope.py --rev HEAD
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -B tools/check_product_pin.py
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -B tools/check_wheel_reachability.py --json
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -B tools/release/licence_checks.py --release
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -B tools/ci_gate.py --force
```
