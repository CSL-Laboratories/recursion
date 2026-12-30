"""Offline properties of arm selection, scheduling, measurements and reports."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from fractions import Fraction
from itertools import combinations, permutations, product
from pathlib import Path, PurePosixPath, PureWindowsPath
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval import analyze, arms, passk, record, runner
from eval.competition import receipt
from eval.scorecard import register
from eval.tests import build_record, trial


LABEL = "caf\u00e9-\u96ea-\U0001f680"


def suite_with(**pins):
    return SimpleNamespace(split="dev", frozen=False, arms={"claude_code": pins})


def options(**overrides):
    args = dict(engine="claude_code", model=None, effort=None, permission_mode=None,
                claude_binary="engine with spaces", claude_home=None, pass_env=None)
    return SimpleNamespace(**{**args, **overrides})


class ArmConfigurationTests(unittest.TestCase):
    def test_cli_strips_empty_fields_and_preserves_selection_order(self):
        cases = [(None, ["direct", "recursion"]), (" , direct,, ", ["direct"]),
                 ("\t recursion ,,\u2003direct, ", ["recursion", "direct"])]
        for raw, names in cases:
            argv = ["--suite", "dev"] + ([] if raw is None else ["--arms", raw])
            with (self.subTest(raw=raw), patch.object(runner, "load_suite", return_value=suite_with()),
                  patch.object(runner, "run", return_value=runner.Outcome()) as run):
                self.assertEqual(runner.main(argv), 0)
                selected = run.call_args.args[1]
                self.assertEqual([a.name for a in selected], names)
                self.assertEqual([a.engine for a in selected], ["standin"] * len(names))

    def test_cli_rejects_empty_unknown_and_duplicate_names_before_setup(self):
        for raw, reason in [(" , ,", "at least one arm"), ("Direct", "unknown arm"),
                            (LABEL, "unknown arm"), ("direct, direct ", "duplicate arm names")]:
            err = io.StringIO()
            with (self.subTest(raw=raw), patch.object(runner, "load_suite", return_value=suite_with()),
                  patch.object(runner, "runner_sha256") as setup, redirect_stderr(err)):
                self.assertEqual(runner.main(["--suite", "dev", "--arms", raw]), 2)
                self.assertIn(reason, err.getvalue())
                setup.assert_not_called()

    def test_overrides_share_canonical_settings_and_leave_pins_alone(self):
        suite = suite_with(model="old", effort="low", route="route", permission_mode="manual",
                           extra_args=["--tag", "two words", "--tag"])
        args = options(model=LABEL, effort="high", permission_mode="plan", pass_env=["NO_PROXY"])
        direct, recursion = runner.make_arms(["direct", "recursion"], suite, args)
        expected = dict(engine="claude_code", model=LABEL, effort="high", route="route",
                        permission_mode="plan", extra_args=["--tag", "two words", "--tag"])
        canonical = json.dumps(expected, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        self.assertEqual(suite.arms["claude_code"]["model"], "old")
        suite.arms["claude_code"]["extra_args"].clear()
        for arm in (direct, recursion):
            arm.settings()["extra_args"].append("edited")
            self.assertEqual(arm.settings(), expected)
            self.assertEqual(arm.settings_sha256(), digest)
        self.assertEqual(direct.argv(), ["engine with spaces", "-p", "--input-format", "stream-json",
                                        "--output-format", "stream-json", "--verbose", "--model", LABEL,
                                        "--effort", "high", "--permission-mode", "plan", *expected["extra_args"]])

    def test_settings_identity_ignores_transport_but_tracks_each_shared_field(self):
        pins = dict(model="m", route="r", effort="low", permission_mode="auto", extra_args=["a", "b"])
        base = arms.RecursionArm("claude_code", **pins).settings_sha256()
        for binary in ("one", "path with spaces/two"):
            args = options(claude_binary=binary, claude_home=binary, pass_env=["HTTPS_PROXY"])
            direct, = runner.make_arms(["direct"], suite_with(**pins), args)
            self.assertEqual(direct.settings_sha256(), base)
        for key, value in dict(model="M", route="R", effort="max", permission_mode="plan",
                               extra_args=["b", "a"]).items():
            with self.subTest(key=key):
                other = arms.RecursionArm("claude_code", **{**pins, key: value})
                self.assertNotEqual(other.settings_sha256(), base)
        self.assertNotEqual(arms.DirectArm("standin").settings_sha256(),
                            arms.DirectArm("claude_code").settings_sha256())

    def test_optional_flags_and_pin_order_do_not_change_arm_parity(self):
        efforts = (None, "low", "medium", "high", "xhigh", "max")
        modes = (None, "acceptEdits", "auto", "bypassPermissions", "manual", "dontAsk", "plan")
        for effort, mode in product(efforts, modes):
            with self.subTest(effort=effort, mode=mode):
                pins = dict(model=LABEL, permission_mode=mode, effort=effort, extra_args=None)
                direct, = runner.make_arms(["direct"], suite_with(**pins), options())
                reversed_pins = dict(reversed(pins.items()))
                recursion, = runner.make_arms(["recursion"], suite_with(**reversed_pins), options())
                self.assertEqual(direct.settings_sha256(), recursion.settings_sha256())
                self.assertEqual(direct.settings()["extra_args"], [])
                tail = ["--model", LABEL]
                if effort:
                    tail.extend(["--effort", effort])
                if mode:
                    tail.extend(["--permission-mode", mode])
                argv = direct.argv()
                self.assertEqual(argv[argv.index("--model"):], tail)

    def test_frozen_pins_cannot_be_overridden_even_with_the_same_value(self):
        suite = suite_with(model="m", route="r", effort="medium", permission_mode="plan")
        suite.frozen = True
        for arm in runner.make_arms(["direct", "recursion"], suite, options()):
            self.assertIsNone(runner._pinned_settings_problem(suite, arm))
        for key in ("model", "effort", "permission_mode"):
            args = options(**{key: suite.arms["claude_code"][key]})
            with self.subTest(key=key), self.assertRaisesRegex(runner.RunRefused, "frozen suite"):
                runner.make_arms(["direct"], suite, args)

    def test_invalid_combinations_and_overriding_flags(self):
        for pins in ({"effort": "HIGH"}, {"permission_mode": "Plan"}, {"effort": ""}):
            for name in ("direct", "recursion"):
                with self.subTest(name=name, pins=pins), self.assertRaises(runner.RunRefused):
                    runner.make_arms([name], suite_with(**pins), options())
        for settings in (dict(permission_mode="plan"), dict(extra_args=["--verbose"])):
            with self.assertRaisesRegex(arms.ArmRefused, "stand-in"):
                arms.DirectArm("standin", claude=arms.ClaudeCodeSettings(**settings))
        for flag in ("--effort", "--model", "--agent", "--permission-mode", "--settings",
                     "--fallback-model", "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions"):
            for args in ([flag, "v"], [flag + "=v"]):
                with self.subTest(args=args), self.assertRaisesRegex(arms.ArmRefused, "named setting"):
                    arms.RecursionArm("claude_code", extra_args=args)

    def test_refused_environment_names_are_unique_and_sorted(self):
        for names in permutations(["Z_BAD", "HTTPS_PROXY", "A_BAD"]):
            settings = arms.ClaudeCodeSettings(pass_env=[*names, "Z_BAD"])
            with self.assertRaisesRegex(arms.ArmRefused, r"^direct arm: A_BAD, Z_BAD may not be passed"):
                arms.DirectArm("claude_code", claude=settings).preflight()


class PlanTests(unittest.TestCase):
    def test_plan_handles_one_shot_inputs_and_refuses_invalid_parameters(self):
        direct = arms.DirectArm("standin")
        plan = dict(k=1, attempts=1, replacements=0, label="dev", artifacts=None)
        suite = suite_with()
        runner.check_plan(suite, iter([direct]), **plan)
        for selection in ([], iter(()), "direct", b"direct", None, [object()], [SimpleNamespace(name=LABEL)],
                          iter([direct, arms.DirectArm("standin")])):
            with self.subTest(selection=selection), self.assertRaises(runner.RunRefused):
                runner.check_plan(suite, selection, **plan)
        for change in (dict(k=0), dict(k=True), dict(k=2), dict(attempts=0), dict(attempts=1.0),
                       dict(seed=False), dict(replacements=-1), dict(replacements=True), dict(label=LABEL)):
            with self.subTest(change=change), self.assertRaises(runner.RunRefused):
                runner.check_plan(suite, [direct], **{**plan, **change})

    def test_schedule_is_a_seeded_product_with_alternating_arm_order(self):
        tasks = ["z", LABEL, "a", "b", "c"]
        for names in ([], ["direct"], ["recursion", "direct"], ["direct", "recursion"]):
            for seed in (-11, 0, 37):
                with self.subTest(names=names, seed=seed):
                    inputs = (tasks.copy(), names.copy())
                    jobs = runner.schedule(*inputs, 4, seed)
                    self.assertEqual(inputs, (tasks, names))
                    self.assertEqual(jobs, runner.schedule(tasks.copy(), names.copy(), 4, seed))
                    self.assertCountEqual(jobs, product(names, tasks, range(1, 5)))
                    width = len(names) * len(tasks)
                    for i in range(4):
                        block = jobs[i * width:(i + 1) * width]
                        order = names if i % 2 == 0 else names[::-1]
                        self.assertEqual([a for a, _, _ in block], order * len(tasks))
                        for task in tasks:
                            self.assertEqual([(a, j) for a, t, j in block if t == task],
                                             [(a, i + 1) for a in order])
        self.assertEqual(runner.schedule([], ["direct"], 1, 0), [])
        self.assertNotEqual(runner.schedule(tasks, ["direct"], 4, 0),
                            runner.schedule(tasks, ["direct"], 4, 37))

    def test_scorecard_requires_distinct_arms_and_unique_comparisons(self):
        tasks = [("s", "t", "0" * 64, "1" * 64)]
        for names in ([], ["a"], ["a", "a"], ["a", LABEL], "ab"):
            with self.subTest(names=names), self.assertRaisesRegex(register.PlanError, "^arms$"):
                register.make_plan("p", names, tasks, 1)
        for pairs in ([("a", "a")], [("a", "c")], [("a", "b")] * 2):
            with self.subTest(pairs=pairs), self.assertRaisesRegex(register.PlanError, "comparison"):
                register.make_plan("p", ["a", "b"], tasks, 1, comparisons=pairs)
        plan = register.make_plan("p", iter(["b", "a"]), tasks, 2)
        self.assertEqual(plan["comparisons"], [["a", "b"]])
        self.assertEqual([register.attempt_key(e) for e in plan["primary_attempts"]],
                         list(product(["b", "a"], ["s"], ["t"], range(2))))


class SettingsPathTests(unittest.TestCase):
    def test_config_directory_precedes_home_under_both_path_flavors(self):
        arm = arms.DirectArm("claude_code")
        cases = [(PurePosixPath, "/route home", "/cfg", "C:/relative-on-posix"),
                 (PureWindowsPath, r"C:\route home", r"\\server\share\cfg", r"C:relative")]
        for flavor, home, config, relative in cases:
            with self.subTest(flavor=flavor), patch.object(arms, "Path", flavor):
                self.assertEqual(arm._user_settings({"HOME": home}),
                                 [flavor(home) / ".claude" / "settings.json"])
                env = {"HOME": home, "CLAUDE_CONFIG_DIR": config + "/" + LABEL}
                self.assertEqual(arm._user_settings(env), [flavor(config) / LABEL / "settings.json"])
                for value in ("", "~/cfg", "../cfg", relative):
                    with self.subTest(value=value), self.assertRaisesRegex(arms.ArmRefused, "CLAUDE_CONFIG_DIR"):
                        arm._user_settings({"HOME": home, "CLAUDE_CONFIG_DIR": value})

    def test_settings_scan_filters_and_orders_files_even_with_crlf(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp) / "managed settings"
            folder.mkdir()
            for name, data in [("z.json", b"\xff"), ("empty.json", b"{}\r\n"), ("skip.txt", b"bad"),
                               ("schema.json", b'{"$schema":"v1"}'), ("list.json", b"[]"),
                               ("a.json", json.dumps({"name": LABEL}, ensure_ascii=False).encode("utf-8"))]:
                (folder / name).write_bytes(data)
            self.assertEqual(arms.settings_in_effect([folder / "missing", str(folder)]),
                             [str(folder / name) for name in ("a.json", "list.json", "z.json")])

    def test_base_capabilities_require_control_hooks(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "core" / "recursion_core"
            for name in ("workspace", "events", "control"):
                (package / name).mkdir(parents=True)
            for control, workspace, events in product((False, True), repeat=3):
                for name, present in (("control", control), ("workspace", workspace), ("events", events)):
                    path = package / name / "hooks.py"
                    if present:
                        path.touch()
                    else:
                        path.unlink(missing_ok=True)
                self.assertEqual(arms.probe_base(Path(tmp)), dict(control_hooks=control,
                                 workspace=control and workspace, usage_events=control and events))


def result_line(**fields):
    message = {"type": "result", "subtype": "success", **fields}
    return json.dumps(message, ensure_ascii=False).encode("utf-8")


class EngineStreamTests(unittest.TestCase):
    def test_failure_classification_uses_the_most_specific_signal(self):
        limit = {"rate_limit_info": {}}
        cases = [({"error": "authentication_failed", "api_error_params": limit}, "auth_failed"),
                 ({"error": "rate_limit", "api_error_status": 401}, "vendor_limit"),
                 ({"api_error_params": limit, "api_error_status": 401}, "vendor_limit"),
                 ({"error": [], "api_error_params": [], "api_error_status": 401}, "auth_failed"),
                 ({"api_error_params": {"rate_limit_info": None}}, "engine_error")]
        for fields, failure in cases:
            with self.subTest(fields=fields):
                line = result_line(is_error=True, **fields)
                parsed = arms.parse_stream_json(line, cost_basis="billed")
                self.assertIs(parsed["claimed_done"], False)
                self.assertEqual(parsed["failure"], failure)

    def test_last_result_replaces_usage_and_ignores_non_results(self):
        noise = [b"\xff", b"{", b"[]", b'{"type":"assistant"}', b"null"]
        first = result_line(usage={"input_tokens": 7}, total_cost_usd=1)
        last = result_line(is_error=True, error=LABEL, api_error_status=401)
        for sep in (b"\n", b"\r\n"):
            def parse(*lines):
                return arms.parse_stream_json(sep.join(lines), cost_basis="billed")

            self.assertEqual(parse(*noise), dict(has_result=False, claimed_done=False, failure=None,
                                                detail=None, usage=record.empty_usage()))
            self.assertEqual(parse(first, *noise, last, *noise),
                             dict(has_result=True, claimed_done=False, failure="auth_failed",
                                  detail=LABEL, usage=record.empty_usage()))
            self.assertEqual(parse(last, *noise, first), parse(first))

    def test_only_nonnegative_integer_counts_and_finite_costs_survive(self):
        fields = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"]
        for value in (False, True, -1, 1.0, "2", None, [], {}, float("nan"), float("inf")):
            with self.subTest(value=value):
                line = result_line(usage=dict.fromkeys(fields, value), total_cost_usd=value)
                usage = arms.parse_stream_json(line, cost_basis="billed")["usage"]
                expected = dict(record.empty_usage(), source="engine_output")
                if type(value) is float and value == 1.0:
                    expected.update(cost=1.0, cost_basis="billed", cost_unit="USD")
                self.assertEqual(usage, expected)
        line = result_line(usage=dict(zip(fields, [0, 1, 2, 2**64])), total_cost_usd=10**400)
        usage = arms.parse_stream_json(line, cost_basis="billed")["usage"]
        self.assertEqual(usage, dict(record.empty_usage(), source="engine_output", uncached_input=0,
                                     cache_write=1, cache_read=2, output=2**64))

    def test_usage_aggregation_keeps_zero_unknown_and_not_run_distinct(self):
        rows = []
        for i, (cost, basis) in enumerate([(0, "billed"), (0.5, "reported_not_billed"), (1, "billed")], 1):
            line = result_line(usage={"output_tokens": i}, total_cost_usd=cost)
            usage = arms.parse_stream_json(line, cost_basis=basis)["usage"]
            self.assertIs(type(usage["cost"]), float)
            rows.append(trial("t", i, "pass" if i == 1 else "fail", usage=usage))
        rows.append(trial("t", 4, "not_run"))
        for order in permutations(rows):
            totals = analyze.usage_totals({"trials": order})
            self.assertEqual(totals["output"], dict(known=3, unknown=0, sum_of_known=6))
            self.assertEqual(totals["cache_read"], dict(known=0, unknown=3, sum_of_known=None))
            self.assertEqual(totals["cost_units"], ["USD"])
            self.assertEqual(totals["cost_bases"], ["billed", "reported_not_billed"])
            self.assertEqual(totals["cost_per_resolved"], 1.5)
        rows.append(trial("t", 5, "fail"))
        totals = analyze.usage_totals({"trials": rows})
        self.assertIsNone(totals["cost_per_resolved"])
        self.assertEqual(totals["cost"], dict(known=3, unknown=1, sum_of_known=1.5))


class MetricProperties(unittest.TestCase):
    def test_all_and_any_pass_match_enumeration_without_replacement(self):
        for n in range(1, 9):
            for c in range(n + 1):
                counts = passk.Counts(n, c)
                flags = [True] * c + [False] * (n - c)
                for k in range(1, n + 1):
                    with self.subTest(n=n, c=c, k=k):
                        samples = list(combinations(flags, k))
                        every = Fraction(sum(map(all, samples)), len(samples))
                        some = Fraction(sum(map(any, samples)), len(samples))
                        self.assertEqual(passk.pass_hat_k(counts, k), every)
                        self.assertEqual(passk.pass_at_k(counts, k), some)
                        self.assertEqual(receipt.pass_at_k(n, c, k), some)

    def test_empty_short_and_invalid_inputs(self):
        for allow in (True, False):
            score = passk.suite_metric({}, passk.pass_at_1, allow_not_estimable=allow)
            self.assertEqual(score, passk.SuiteValue(None, {}, ()))
        for fn in (passk.pass_hat_k, passk.pass_at_k):
            for k in (0, -1, True, 1.0):
                with self.subTest(fn=fn, k=k), self.assertRaisesRegex(ValueError, "positive integer"):
                    fn(passk.Counts(1, 1), k)
            with self.assertRaises(passk.NotEstimable):
                fn(passk.Counts(0, 0), 1)
        for n, c in ((1, 2), (2, -1), (-1, 0), (True, 0), (1, False), (1.0, 0)):
            with self.assertRaises(ValueError):
                passk.Counts(n, c)
        self.assertEqual(receipt.summary_rows([]), [])
        self.assertIsNone(analyze.percentile([], 95))

    def test_suite_values_and_short_task_names_are_sorted_and_unweighted(self):
        tasks = {"z": passk.Counts(1, 1), LABEL: passk.Counts(0, 0),
                 "b": passk.Counts(4, 2), "a": passk.Counts(2, 2)}
        for order in permutations(tasks.items()):
            for allow in (True, False):
                score = passk.suite_metric(dict(order), lambda c: passk.pass_hat_k(c, 2),
                                           allow_not_estimable=allow)
                self.assertEqual(list(score.per_task.items()), [("a", 1), ("b", Fraction(1, 6))])
                self.assertEqual(score.not_estimable, (LABEL, "z"))
                self.assertEqual(score.value, Fraction(7, 12) if allow else None)

    def test_summary_groups_by_arm_and_suite_and_ignores_reruns(self):
        def row(arm, suite, passed, cost):
            return dict(arm=arm, suite=suite, task_id="shared", attempt_kind="primary", passed=passed,
                        attribution={"label": None if passed else "unknown"}, elapsed_ms=cost, cost_micros=cost)

        rows = [row("b", "s", False, 2), row("a", "s", True, 3), row("a", "s", False, 8),
                row("a", "t", True, 4), dict(row("a", "t", False, 99), attempt_kind="rerun")]
        expected = receipt.summary_rows(rows)
        self.assertEqual([(r["arm"], r["suite"]) for r in expected],
                         [("a", "all"), ("a", "s"), ("a", "t"), ("b", "all"), ("b", "s")])
        self.assertEqual(expected[0], dict(arm="a", suite="all", tasks=2, attempts=3, passes=2, k=1,
                         pass_at_1="3/4", pass_at_k="3/4", p99_ms=8, cost_per_success="15/2",
                         env_flakiness=0, harness_tool=0, context_bloat=0, model_reasoning=0, unknown=1))
        self.assertEqual(expected[1]["pass_at_k"], "1/1")
        self.assertEqual(expected[-1]["cost_per_success"], "none")
        for order in permutations(rows):
            self.assertEqual(receipt.summary_rows(order), expected)


class ReportTests(unittest.TestCase):
    def test_duplicate_ids_and_attempts_are_refused_before_scoring(self):
        rows = [trial(LABEL, 1, "pass"), trial(LABEL, 2, "fail")]
        duplicate = dict(rows[1], trial_id=rows[0]["trial_id"])
        repeated = dict(rows[1], attempt=rows[0]["attempt"])
        for data, reason in [(build_record([], attempts=2), "non-empty list"),
                             (build_record(rows, tasks=[LABEL, LABEL], attempts=2), "duplicate task id"),
                             (build_record([rows[0], duplicate], attempts=2), "duplicate trial_id"),
                             (build_record([rows[0], repeated], attempts=2), "planned attempts")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                analyze.summarize(data, resamples=1000)

    def test_exclusion_bounds_for_every_three_trial_tier_combination(self):
        for outcomes in product(("pass", "fail", "vendor_limit", "grader_failed", "not_run"), repeat=3):
            rows = [trial("a", i, outcome) for i, outcome in enumerate(outcomes, 1)]
            data = build_record(rows, k=2, attempts=3)
            with self.subTest(outcomes=outcomes):
                out = analyze.summarize(data, resamples=1000)
                passed, failed = outcomes.count("pass"), outcomes.count("fail")
                self.assertEqual(out["counts"]["a"], {"headline": [3, passed], "valid": [passed + failed, passed]})
                # Three unordered pairs. A pair is possible unless either member is a known failure.
                certain = sum(a == b == "pass" for a, b in combinations(outcomes, 2))
                possible = sum("fail" not in pair for pair in combinations(outcomes, 2))
                self.assertEqual(out["bounds_pass_hat_k"],
                                 dict(excluded_as_failed=certain / 3, excluded_as_passed=possible / 3))
                self.assertEqual(out["valid_runs_only"]["not_estimable"], ["a"] if passed + failed < 2 else [])
                self.assertIsNone(out["headline"]["intervals_pass_hat_k"]["bootstrap"])

    def test_replacements_and_reports_are_independent_of_trial_order(self):
        rows = [trial("a", 1, "vendor_limit"), trial("a", 2, "pass", wall=3),
                trial("a", 3, "pass", planned=False, replacement_for="r.a.1", wall=5),
                trial("b", 1, "fail", claimed=True, wall=2), trial("b", 2, "grader_failed", wall=4),
                trial("b", 3, "setup_failed", planned=False, replacement_for="r.b.2", wall=6)]
        data = build_record(rows, attempts=2, clusters={"a": "left", "b": LABEL})
        out = analyze.summarize(data, resamples=1000, seed=13)
        self.assertEqual(out["headline"]["first_attempt"], 0)
        self.assertEqual(out["headline"]["pass_at_1"], 0.25)
        self.assertEqual(out["bounds_pass_hat_k"], dict(excluded_as_failed=0, excluded_as_passed=0.5))
        valid = out["valid_runs_only"]
        self.assertEqual(valid["pass_hat_k"], 1)
        self.assertEqual(valid["not_estimable"], ["b"])
        self.assertEqual(valid["excluded"], dict(infra=2, grader=1, unknown=0))
        self.assertEqual(valid["excluded_planned"], dict(infra=1, grader=1, unknown=0, missing=0))
        self.assertEqual(out["wall_seconds"]["all"], dict(p50=3, p95=6, trials=6))
        self.assertEqual(out["wall_seconds"]["resolved"], dict(p50=3, p95=5, trials=2))
        self.assertEqual(out["false_done"], dict(claimed_done=3, false_done=1, rate=1 / 3, claim_unknown=0))
        for order in (rows[::-1], rows[::2] + rows[1::2]):
            reordered = analyze.summarize(dict(data, trials=order), resamples=1000, seed=13)
            self.assertEqual(reordered, out)

    def test_paired_report_aligns_ids_and_changes_sign_when_arms_swap(self):
        tasks = ["z", LABEL, "a", "b"]
        a = build_record([trial(t, 1, "pass" if t == "a" else "fail") for t in tasks],
                         tasks=tasks, k=1, attempts=1)
        b = build_record([trial(t, 1, "fail" if t == "a" else "pass", record_id="s") for t in tasks],
                         tasks=tasks[::-1], k=1, attempts=1, record_id="s", arm="recursion")
        forward = analyze.compare(a, b, resamples=1000, seed=19)
        reverse = analyze.compare(b, a, resamples=1000, seed=19)
        for metric in ("pass_hat_k", "pass_at_1"):
            diff = forward[metric]
            self.assertEqual(list(diff["per_task_difference"].items()), [("a", -1), ("b", 1), (LABEL, 1), ("z", 1)])
            self.assertEqual(diff["mean_difference"], 0.5)
            self.assertEqual(reverse[metric]["mean_difference"], -0.5)
            self.assertEqual(reverse[metric]["bootstrap"], tuple(-v for v in reversed(diff["bootstrap"])))
        b["arm"]["route"] = LABEL
        with self.assertRaisesRegex(ValueError, r"arm\.route"):
            analyze.compare(a, b, resamples=1000)

    def test_claim_wording_and_signed_precision_at_zero_and_away(self):
        for interval in ((-0.125, 0), (0, 0), (0, 0.25)):
            self.assertIn("no detectable difference", analyze.claim("full", interval))
        for label in ("dev", "shakedown", "screen", "pilot"):
            self.assertIn("no superiority claim", analyze.claim(label, (0.125, 0.25)))
        self.assertEqual(analyze.claim("full", (-0.25, -0.125), LABEL),
                         f"FULL COMPARISON: B is lower than A in {LABEL} "
                         "(95% task-level interval -25.0 to -12.5 points)")
        self.assertIn("+12.5 to +25.0 points", analyze.claim("full", (0.125, 0.25)))

    def test_utf8_record_and_ascii_report_round_trip_under_narrow_locales(self):
        rows = [trial(LABEL, i, "pass" if i == 1 else "fail") for i in (1, 2, 3)]
        data = build_record(rows, k=1)
        raw = record.canonical_json(data)
        self.assertIn(LABEL.encode("utf-8"), raw)
        self.assertEqual(record.loads(record.dumps(data)), data)
        reports = []
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "run with spaces.json"
            for ending in (b"\r\n", b"\n"):
                path.write_bytes(raw + ending)
                with io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict", newline="\n") as output:
                    with redirect_stdout(output):
                        self.assertEqual(analyze.main([str(path), "--resamples", "1000"]), 0)
                    output.flush()
                    reports.append(output.buffer.getvalue())
        self.assertEqual(reports[0], reports[1])
        report = record.loads(reports[0])
        summary, = report["summaries"]
        self.assertEqual(summary["headline"]["per_task_pass_hat_k"], {LABEL: 0.3333})
        self.assertEqual(reports[0], record.dumps(report).encode("ascii"))


class ConcurrentParityTests(unittest.TestCase):
    def test_concurrent_settings_stream_schedule_and_metrics_match_serial_bytes(self):
        suite = suite_with(route=LABEL, extra_args=["--tag", LABEL])
        tasks = ["z", "a", LABEL, "b", "c"]
        data = build_record([trial(t, 1, "pass" if t in ("a", "b") else "fail") for t in tasks],
                            k=1, attempts=1)
        before = record.canonical_json(data)

        def snapshot(seed):
            direct, recursion = runner.make_arms(["direct", "recursion"], suite, options(model=f"m{seed}"))
            stream = result_line(usage={"input_tokens": seed}, total_cost_usd=seed / 4)
            parsed = arms.parse_stream_json(stream, cost_basis="billed")
            jobs = runner.schedule(tasks, [direct.name, recursion.name], 3, seed)
            report = analyze.summarize(data, resamples=1000, seed=seed)
            return record.canonical_json([direct.argv(), direct.settings_sha256(), recursion.settings_sha256(),
                                          parsed, jobs, report])

        seeds = range(4)
        serial = [snapshot(seed) for seed in seeds]
        barrier = Barrier(4, timeout=5)

        def worker(offset):
            barrier.wait()
            return [snapshot((i + offset) % 4) for i in seeds]

        with ThreadPoolExecutor(max_workers=4) as pool:
            for offset, results in enumerate(pool.map(worker, seeds)):
                self.assertEqual(results, serial[offset:] + serial[:offset])
        self.assertEqual(record.canonical_json(data), before)


if __name__ == "__main__":
    unittest.main()
