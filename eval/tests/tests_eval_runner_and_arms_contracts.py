"""Offline contracts at the plan, engine, grading and run-record boundaries."""
import hashlib
import json
import math
import random
import sys
import unittest
from concurrent.futures import Future
from copy import deepcopy
from datetime import datetime, timezone
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from eval import arms, record, runner, scratch
from eval.suite import Suite
from eval.tasks import Task
from eval.tests import SHA, build_record, trial


def task(name):
    return Task(name, "fix \u03bb\n\U0001f600", ["grade"], {"test.py": b"pass\n"}, {}, SHA,
                start_files={"source": b"original"}, parent_tree="tree")


class PlanContracts(unittest.TestCase):
    def setUp(self):
        self.arm = arms.DirectArm("standin")
        self.plan = dict(suite=SimpleNamespace(split="dev"), arms=[self.arm], k=1, attempts=1,
                         replacements=0, seed=-1, label="dev", artifacts=None)

    def test_arm_input_must_yield_distinct_known_names(self):
        cases = [
            ("direct", "string or bytes"), (b"direct", "string or bytes"), (None, "iterable"),
            (iter(()), "at least one arm"), ([object()], "arm name"),
            ([SimpleNamespace(name=[])], "arm name"), ([SimpleNamespace(name="Direct")], "arm name"),
            (iter([self.arm, arms.DirectArm("claude_code")]), "duplicate arm names"),
        ]
        for value, reason in cases:
            with self.subTest(value=value), self.assertRaisesRegex(runner.RunRefused, reason):
                runner.check_plan(**(self.plan | {"arms": value}))

    def test_integer_domains_at_the_minimum_plan(self):
        self.assertIsNone(runner.check_plan(**self.plan))
        invalid = (True, False, 1.0, "1", None, math.inf, -math.inf, math.nan)
        for key, below in (("k", (0, -1)), ("attempts", (0, -1)), ("replacements", (-1,)), ("seed", ())):
            for value in invalid + below:
                with self.subTest(key=key, value=value), self.assertRaisesRegex(runner.RunRefused, "^" + key):
                    runner.check_plan(**(self.plan | {key: value}))

    def test_measurements_check_all_arms_even_in_one_shot_iterators(self):
        real = arms.DirectArm("claude_code", model="m")
        oracle = arms.RecursionArm("standin")
        for label in ("screen", "pilot", "full"):
            plan = dict(self.plan, label=label, suite=SimpleNamespace(split="held_out", frozen=True),
                        arms=[real], artifacts=Path("logs"), k=5, attempts=5)
            with self.subTest(label=label):
                self.assertIsNone(runner.check_plan(**plan))
                for change, reason in ((dict(k=4), "at least 5"), (dict(artifacts=None), "--artifacts"),
                                       (dict(arms=iter([real, oracle])), "stand-in")):
                    with self.assertRaisesRegex(runner.RunRefused, reason):
                        runner.check_plan(**(plan | change))

    def test_schedule_is_replayable_paired_and_independent_of_global_random(self):
        tasks = list("fbdace")
        names = ["recursion", "direct"]
        state = random.getstate()
        schedules = []
        for seed in (-31, 0, 2**65):
            jobs = runner.schedule(tasks, names, 4, seed)
            self.assertEqual(jobs, runner.schedule(tasks, names, 4, seed))
            self.assertEqual(len(jobs), 48)
            orders = []
            for index in range(1, 5):
                block = jobs[(index - 1) * 12:index * 12]
                order = [job[1] for job in block[::2]]
                self.assertCountEqual(order, tasks)
                pair = names if index % 2 else names[::-1]
                self.assertEqual(block, [(arm, name, index) for name in order for arm in pair])
                orders.append(tuple(order))
            self.assertGreater(len(set(orders)), 1)
            schedules.append(tuple(orders))
        self.assertEqual(len(set(schedules)), 3)
        self.assertEqual((tasks, names), (list("fbdace"), ["recursion", "direct"]))
        self.assertEqual(random.getstate(), state)

    def test_retries_are_per_task_and_emitted_in_plan_order(self):
        outcomes = {"z": ["vendor_limit", "grader_failed", "engine_missing"],
                    "a": ["grader_failed", "pass"], "b": ["timeout"], "c": ["unclassified"]}

        def attempt(ctx, arm, item, index, **kwargs):
            return trial(item.id, index, outcomes[item.id][index - 1], record_id=ctx.record_id, **kwargs)

        suite = Suite("demo", "1", "dev", False, SHA, Path("demo"), None, None, {}, {},
                      [task(name) for name in outcomes])
        with (TemporaryDirectory() as tmp, patch.object(scratch, "check_bases"),
              patch.object(runner, "run_attempt", attempt), patch.object(runner, "datetime") as clock,
              patch.object(runner.platform, "platform", return_value="offline"),
              patch.object(runner.secrets, "token_hex", return_value="abcdef")):
            clock.now.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
            result = runner.run(suite, iter([self.arm]), k=1, replacements=2, out_dir=Path(tmp), log=lambda _: None)
            data = record.load(result.records["direct"])
        rid = data["record_id"]
        expected = [(name, i, i == 1, None if i == 1 else f"{rid}.{name}.{i-1}",
                     None if outcome == "pass" else outcome)
                    for name, sequence in outcomes.items() for i, outcome in enumerate(sequence, 1)]
        self.assertEqual([(row["task_id"], row["attempt"]["index"], row["attempt"]["planned"],
                           row["attempt"]["replacement_for"], row["error"]["class"])
                          for row in data["trials"]], expected)

    def test_recollecting_after_interrupt_only_fills_newly_finished_rows(self):
        futures = {name: Future() for name in ("old", "cancelled", "interrupted", "ready", "late")}
        futures["old"].set_result("would overwrite")
        futures["cancelled"].cancel()
        futures["interrupted"].set_exception(KeyboardInterrupt())
        futures["ready"].set_result("first")
        done = {"old": "original"}
        submitted = list(futures.items())
        with patch.object(futures["late"], "result") as pending:
            runner._collect(submitted, done)
            pending.assert_not_called()
        self.assertEqual(done, {"old": "original", "ready": "first"})
        futures["late"].set_result("second")
        runner._collect(submitted, done)
        runner._collect(submitted, done)
        self.assertEqual(done, {"old": "original", "ready": "first", "late": "second"})


class ArmContracts(unittest.TestCase):
    def test_shared_settings_are_snapshots_and_argument_order_matters(self):
        extra = ["--first", "--second"]
        config = arms.ClaudeCodeSettings(binary="engine", extra_args=extra, permission_mode="plan")
        direct = arms.DirectArm("claude_code", model="\u03bb", claude=config)
        other = arms.RecursionArm("claude_code", model="\u03bb", permission_mode="plan", extra_args=iter(extra))
        digest = direct.settings_sha256()
        extra.reverse()
        direct.settings()["extra_args"].clear()
        other.settings()["extra_args"].append("--third")
        direct.argv().clear()
        self.assertEqual(direct.argv()[-2:], ["--first", "--second"])
        self.assertEqual(direct.settings_sha256(), digest)
        self.assertEqual(other.settings_sha256(), digest)
        self.assertNotEqual(arms.DirectArm("claude_code", model="\u03bb", claude=config).settings_sha256(), digest)

    def test_settings_directory_is_sorted_and_fails_closed_on_malformed_bytes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            entries = []
            for name, content in (("z.json", b"[]"), ("a.json", b'"\xff"'), ("b.json", b"{"),
                                  ("c.json", b'{"$schema":"url"}'), ("d.json", b"{}"), ("x.txt", b"1")):
                (root / name).write_bytes(content)
                entries.append(root / name)
            # A filesystem that already lists alphabetically would hide a missing sort.
            with patch.object(Path, "iterdir", return_value=iter(entries)):
                found = arms.settings_in_effect([root / "missing", root])
            self.assertEqual(found, [str(root / name) for name in ("a.json", "b.json", "z.json")])

    def test_pin_defaults_and_diagnostics_are_stable(self):
        arm = arms.RecursionArm("claude_code", model="m", route="r", effort="max", permission_mode="plan")
        pins = dict(model="m", route="r", effort="max", permission_mode="plan")
        suite = SimpleNamespace(arms={arm.engine: pins})
        self.assertIsNone(runner._pinned_settings_problem(suite, arm))
        pins.update(extra_args=["--first", "--second"])
        self.assertIn("differ", runner._pinned_settings_problem(suite, arm))
        pins.update(z=1, a=2)
        self.assertIn("fields no arm uses: ['a', 'z']", runner._pinned_settings_problem(suite, arm))
        pins.update(route=0, effort="", model=None)
        self.assertIn("has no model, route, effort", runner._pinned_settings_problem(suite, arm))

    def test_last_result_replaces_usage_and_survives_corrupt_following_lines(self):
        data = (b'{"type":"result","usage":{"output_tokens":9},"total_cost_usd":2,"error":"rate_limit"}\r\n'
                b'{"type":"result","subtype":"success"}\n'
                b'{"type":"result","error":"\xff"}\nnull\n[]\n{"type":"result"\n{"type":"assistant"}')
        unknown = dict(uncached_input=None, cache_write=None, cache_read=None, output=None,
                       cost=None, cost_basis="unknown", cost_unit=None, source=None)
        self.assertEqual(arms.parse_stream_json(data, cost_basis="billed"),
                         dict(has_result=True, claimed_done=True, failure=None, detail=None, usage=unknown))

    def test_failure_priority_when_signals_conflict(self):
        limit = {"rate_limit_info": {}}
        cases = [
            (dict(error="oauth_token_expired", api_error_params=limit), "auth_failed"),
            (dict(error="rate_limit", api_error_status=401), "vendor_limit"),
            (dict(error=[], api_error_params=limit, api_error_status=401), "vendor_limit"),
            (dict(api_error_params={"rate_limit_info": []}, api_error_status=401), "auth_failed"),
            (dict(error={"rate_limit": True}, api_error_status="401"), "engine_error"),
            (dict(subtype="success", is_error=True, error="rate_limit"), "vendor_limit"),
            (dict(subtype="success", is_error=False, error="rate_limit"), None),
        ]
        for fields, failure in cases:
            with self.subTest(fields=fields):
                line = json.dumps(dict(type="result", **fields)).encode()
                parsed = arms.parse_stream_json(line, cost_basis="billed")
                self.assertEqual(parsed["failure"], failure)
                self.assertIs(parsed["claimed_done"], failure is None)

    def test_cost_and_counts_have_different_numeric_domains(self):
        keys = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")
        for value, count, cost in ((0, 0, 0.0), (0.5, None, 0.5), (10**400, 10**400, None),
                                   (True, None, None), (False, None, None), (-1, None, None), ("0", None, None),
                                   (math.nan, None, None), (math.inf, None, None), (-math.inf, None, None)):
            with self.subTest(value=value):
                line = json.dumps(dict(type="result", usage=dict.fromkeys(keys, value), total_cost_usd=value))
                usage = arms.parse_stream_json(line.encode(), cost_basis="billed")["usage"]
                expected = dict.fromkeys(("uncached_input", "cache_write", "cache_read", "output"), count)
                expected.update(cost=cost, cost_unit="USD" if cost is not None else None,
                                cost_basis="billed" if cost is not None else "unknown", source="engine_output")
                self.assertEqual(usage, expected)
                self.assertIs(type(usage["cost"]), type(cost))


class RecordContracts(unittest.TestCase):
    def test_utf8_record_file_round_trip_is_stable_and_load_validates(self):
        row = trial("a", 1, "fail")
        row["error"]["detail"] = "\u03bb\r\n\U0001f600"
        data = build_record([row], k=1, attempts=1)
        text = record.dumps(data)
        self.assertEqual(text, json.dumps(data, sort_keys=True, indent=1) + "\n")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.json"
            path.write_bytes(json.dumps(data, ensure_ascii=False, indent=2).replace("\n", "\r\n").encode("utf-8"))
            loaded = record.load(path)
            self.assertEqual(loaded, data)
            self.assertEqual(record.dumps(loaded), text)
            path.write_bytes(b'{"schema":"x","schema":"y"}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
                record.load(path)
            row["engine"]["exit"] = False
            path.write_bytes(record.dumps(data).encode("utf-8"))
            with self.assertRaisesRegex(ValueError, r"trials\[0\]\.engine\.exit: must be an integer"):
                record.load(path)

    def test_canonical_bytes_and_digest_are_independent_of_mapping_order(self):
        pairs = [("z", [2, 1]), ("\u00e9", "\U0001f600"), ("a", {"y": None, "b": True})]
        raw = b'{"a":{"b":true,"y":null},"z":[2,1],"\xc3\xa9":"\xf0\x9f\x98\x80"}'
        for order in permutations(pairs):
            obj = dict(order)
            self.assertEqual(record.canonical_json(obj), raw)
            self.assertEqual(record.sha256_json(obj), hashlib.sha256(raw).hexdigest())
            self.assertEqual(record.loads(raw), obj)
            self.assertEqual(record.canonical_json(record.loads(record.dumps(obj))), raw)

    def test_surrogate_pairs_decode_but_lone_surrogates_cannot_be_hashed(self):
        self.assertEqual(record.loads(r'"\ud83d\ude00"'), "\U0001f600")
        for char in ("\ud800", "\udfff"):
            obj = {"text": char}
            self.assertEqual(record.loads(record.dumps(obj).encode("ascii")), obj)
            with self.assertRaises(UnicodeEncodeError):
                record.sha256_json(obj)
        with self.assertRaises(UnicodeDecodeError):
            record.loads(b'{"text":"\xff"}')

    def test_ambiguous_numbers_and_duplicate_decoded_keys_at_depth(self):
        for token, reason in ((r'{"a":0,"\u0061":1}', "duplicate JSON field"),
                              ("1e309", "non-finite"), ("-1e309", "non-finite"),
                              ("NaN", "constant"), ("Infinity", "constant"), ("-Infinity", "constant")):
            text = '{"rows":[' + token + ']}'
            for data in (text, text.encode()):
                with self.subTest(data=data), self.assertRaisesRegex(ValueError, reason):
                    record.loads(data)
        self.assertEqual(record.loads('[{"a":1e308},{"a":0}]'), [{"a": 1e308}, {"a": 0}])

    def test_invalid_measurements_are_reported_at_each_field(self):
        row = trial("a", 1, "pass")
        data = build_record([row], k=1, attempts=1)
        row["usage"].update(cost=0, cost_unit="USD", cost_basis="billed")
        self.assertEqual(record.validate(data), [])
        for value in (math.nan, math.inf, -math.inf, 10**400, True, -0.01):
            with self.subTest(value=value):
                row["usage"]["cost"] = value
                row["timing"] = dict.fromkeys(("wall_seconds", "engine_seconds", "grading_seconds"), value)
                paths = [error.split(":")[0] for error in record.validate(data)]
                self.assertCountEqual(paths, ["record.trials[0].usage.cost"] +
                                      ["record.trials[0].timing." + key for key in row["timing"]])
                if isinstance(value, float) and not math.isfinite(value):
                    for encode in (record.dumps, record.canonical_json):
                        with self.assertRaises(ValueError):
                            encode(data)

    def test_plan_binds_task_order_manifest_and_arm_but_trial_order_is_free(self):
        data = build_record([trial("b", 1, "pass"), trial("a", 1, "fail")], k=1, attempts=1)
        for order in permutations(data["trials"]):
            data["trials"] = list(order)
            before = deepcopy(data)
            self.assertIs(record.require_valid(data), data)
            self.assertEqual(data, before)
        for section, key in (("arm", "settings_sha256"), ("suite", "manifest_sha256"), ("plan", "tasks")):
            changed = deepcopy(data)
            changed[section][key] = data["plan"]["tasks"][::-1] if key == "tasks" else "f" * 64
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "record.plan.plan_sha256"):
                record.require_valid(changed)

    def test_only_typed_infra_errors_can_accompany_a_failed_grade(self):
        row = trial("a", 1, "vendor_limit")
        data = build_record([row], k=1, attempts=1)
        for name in ("vendor_limit", "auth_failed", "engine_missing", "setup_failed", "start_tree_mismatch"):
            row["error"]["class"] = name
            with self.subTest(name=name):
                if name in ("vendor_limit", "auth_failed"):
                    self.assertEqual(record.validate(data), [])
                else:
                    with self.assertRaisesRegex(ValueError, "unresolved trial is infra only"):
                        record.require_valid(data)

    def test_duplicate_identifiers_and_indexes_are_separate_errors(self):
        data = build_record([trial("a", 1, "pass"), trial("a", 2, "pass")], k=1, attempts=2)
        self.assertEqual(record.validate(data), [])
        for reason in ("duplicate task id", "duplicate trial_id", "planned attempts"):
            changed = deepcopy(data)
            if reason == "duplicate task id":
                changed["plan"]["tasks"].append(deepcopy(data["plan"]["tasks"][0]))
            elif reason == "duplicate trial_id":
                changed["trials"][1]["trial_id"] = "r.a.1"
            else:
                changed["trials"][1]["attempt"]["index"] = 1
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                record.require_valid(changed)


def completed(stdout=b"", *, exit=0, signal=None, timeout=False):
    return dict(stdout=stdout, stderr=b"\xfferr", exit=exit, signal=signal, timed_out=timeout, seconds=0.25)


SUCCESS = b'{"type":"result","subtype":"success","usage":{"output_tokens":0}}\n'
LIMIT = b'{"type":"result","error":"rate_limit"}\n'


class AttemptContracts(unittest.TestCase):
    """Keep actual scratch lifetime, engine adapter, grader and artifact writes."""

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.ctx = runner.Context("r", root / "tmp", root / "xdg", None)
        for base in (self.ctx.tmp_base, self.ctx.xdg_base):
            base.mkdir()
            (base / "keep").write_bytes(b"untouched")
        # The two bases are private fixtures. Avoid home, uid and runtime discovery.
        self.enterContext(patch.object(scratch, "check_bases"))
        self.enterContext(patch.object(scratch, "_make_base"))
        self.snapshot = self.enterContext(patch.object(runner.gitutil, "snapshot", return_value=("base", "tree")))
        self.diff = self.enterContext(patch.object(runner.gitutil, "diff_from", return_value=(b"delta", ["source"])))
        self.process = self.enterContext(patch.object(arms, "run_process"))
        self.clock = self.enterContext(patch.object(runner, "time"))
        self.arm = arms.DirectArm("standin")
        self.task = task("one")

    def attempt(self, *responses, leftover=None):
        self.clock.monotonic.side_effect = [10.0, 11.5]
        self.process.reset_mock()
        self.process.side_effect = responses
        row = runner.run_attempt(self.ctx, self.arm, self.task, 1)
        self.assertEqual(self.process.call_count, len(responses))
        self.assertEqual(row["timing"]["wall_seconds"], 1.5)
        self.assertIs(row["scratch"]["removed"], leftover is None)
        for key, base in (("tmpdir", self.ctx.tmp_base), ("xdg_runtime_dir", self.ctx.xdg_base)):
            self.assertEqual(row["scratch"][key], str(base / "r-one-1"))
            self.assertEqual((base / "keep").read_bytes(), b"untouched")
            expected = ["keep", "r-one-1"] if key == leftover else ["keep"]
            self.assertCountEqual([p.name for p in base.iterdir()], expected)
        self.assertEqual(record.validate(build_record([row], k=1, attempts=1)), [])
        return row

    def test_grade_takes_priority_then_timeout_then_typed_result_then_exit(self):
        auth = completed(b'{"type":"result","api_error_status":401}', exit=1)
        unknown = completed(b'{"type":"result","error":"unknown"}', exit=1)
        cases = [
            (auth, completed(exit=1), "unresolved", "auth_failed", "infra", False),
            (unknown, completed(exit=1), "unresolved", "engine_error", "agent", False),
            (completed(LIMIT), completed(), "resolved", None, "none", False),
            (completed(LIMIT), completed(exit=5), "not_graded", "no_tests_ran", "grader", False),
            (completed(LIMIT), completed(exit=1), "unresolved", "vendor_limit", "infra", False),
            (completed(LIMIT, timeout=True), completed(exit=1), "unresolved", "timeout", "agent", None),
            (completed(SUCCESS, timeout=True), completed(exit=1), "unresolved", "timeout", "agent", None),
            (completed(SUCCESS, exit=1), completed(exit=1), "unresolved", "tests_failed", "agent", True),
            (completed(SUCCESS), completed(timeout=True), "unresolved", "tests_failed", "agent", True),
            (completed(), completed(exit=1), "unresolved", "no_result", "agent", False),
            (completed(exit=None, signal=9), completed(exit=1), "unresolved", "engine_crash", "agent", False),
        ]
        for engine, grader, verdict, error, tier, claim in cases:
            with self.subTest(engine=engine, grader=grader):
                row = self.attempt(engine, grader)
                self.assertEqual(row["grade"]["verdict"], verdict)
                self.assertEqual(row["grade"]["exit"], None if grader["timed_out"] else grader["exit"])
                self.assertEqual((row["error"]["class"], row["error"]["tier"]), (error, tier))
                self.assertIs(row["engine"]["claimed_done"], claim)
                self.assertIs(row["engine"]["timed_out"], engine["timed_out"])
                self.assertEqual(row["engine"]["exit"], engine["exit"])
                self.assertEqual(row["engine"]["signal"], engine["signal"])
                if error == "vendor_limit":
                    self.assertEqual(row["error"]["detail"], "rate_limit")

    def test_exceptions_are_attributed_to_the_failing_stage_and_cleaned_up(self):
        cases = [
            ((arms.ArmRefused("policy"),), "setup_failed", "infra", "policy"),
            ((arms.EngineMissing("missing"),), "engine_missing", "infra", "missing"),
            ((RuntimeError("x" * 501),), "unclassified", "unknown", ("RuntimeError: " + "x" * 501)[:500]),
            ((completed(LIMIT), arms.EngineMissing("missing")), "grader_failed", "grader", "missing"),
            ((completed(SUCCESS), ValueError("bad")), "grader_failed", "grader", "ValueError: bad"),
        ]
        for responses, error, tier, detail in cases:
            with self.subTest(error=error, tier=tier):
                row = self.attempt(*responses)
                self.assertEqual(row["error"], {"class": error, "tier": tier, "detail": detail})
                self.assertEqual(row["grade"]["verdict"], "not_graded")
                self.assertIsNone(row["grade"]["exit"])
        self.snapshot.side_effect = OSError("copy")
        row = self.attempt()
        self.assertEqual(row["error"], {"class": "setup_failed", "tier": "infra", "detail": "OSError: copy"})

    def test_failed_diff_keeps_exact_engine_and_grader_bytes_and_a_valid_grade(self):
        self.ctx.artifacts = self.ctx.tmp_base.parent / "artifacts"
        self.diff.side_effect = runner.gitutil.GitError("diff \u03bb")
        row = self.attempt(completed(SUCCESS), completed(b"ok\r\n"))
        engine, grader = self.process.call_args_list
        self.assertEqual(json.loads(engine.kwargs["stdin"].decode("utf-8")),
                         {"type": "user", "message": {"role": "user", "content": [
                             {"type": "text", "text": self.task.prompt}]}})
        self.assertIsNone(grader.kwargs["stdin"])
        self.assertEqual(engine.kwargs["env"]["TMPDIR"], row["scratch"]["tmpdir"])
        self.assertEqual(grader.kwargs["env"]["XDG_RUNTIME_DIR"], row["scratch"]["xdg_runtime_dir"])
        log = b"ok\r\n\xfferr"
        folder = self.ctx.artifacts / "r.one.1"
        self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()},
                         {"engine.jsonl": SUCCESS, "engine.stderr.txt": b"\xfferr", "test.log": log,
                          "patch-error.txt": b"diff \xce\xbb"})
        self.assertEqual(row["grade"]["verdict"], "resolved")
        self.assertEqual(row["grade"]["details_sha256"], hashlib.sha256(log).hexdigest())
        self.assertEqual(row["artifacts"], dict(patch_sha256=None, patch_bytes=None, patch_empty=None,
                         files_changed=None, test_log_sha256=hashlib.sha256(log).hexdigest(),
                         trajectory_sha256=hashlib.sha256(SUCCESS).hexdigest(), trajectory_format="stream-json",
                         retained=True, artifact_error=None))

    def test_failed_cleanup_after_pass_needs_grader_evidence(self):
        remove = scratch._rmtree

        def fail_xdg(path):
            if path.parent == self.ctx.xdg_base:
                raise OSError("busy")
            remove(path)

        with patch.object(scratch, "_rmtree", fail_xdg):
            row = self.attempt(completed(SUCCESS), completed(), leftover="xdg_runtime_dir")
        self.assertEqual(row["error"], {"class": "grader_failed", "tier": "grader", "detail": "OSError: busy"})
        self.assertEqual((row["grade"]["verdict"], row["grade"]["exit"]), ("not_graded", 0))
        data = build_record([row], k=1, attempts=1)
        for section, key, value in (("error", "detail", " "), ("grade", "grader_id", " "),
                                    ("grade", "grader_sha256", None), ("grade", "details_sha256", None)):
            changed = deepcopy(data)
            changed["trials"][0][section][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "exit 0 requires resolved"):
                record.require_valid(changed)


if __name__ == "__main__":
    unittest.main()
