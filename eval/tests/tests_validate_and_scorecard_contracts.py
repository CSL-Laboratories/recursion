"""Offline contracts for task checks, grading and reproducible competition scorecards."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))

from eval import arms, dev, gitutil, record, runner, scratch, suite, tasks, validate
from eval.competition import attribution, receipt, supervisor
from eval.competition.adapters import all_adapters, ui_e2e
from eval.competition.task_protocol import Snapshot, VERDICT_FILE
from eval.scorecard import bundle, register, sequential_savi, verify_bundle

PARENT, COMMIT = "a" * 40, "b" * 40
NONFINITE = (float("nan"), float("inf"), -float("inf"))
BAD_INTS = (True, False, None, "1", 1.0, *NONFINITE)
PASS, FAIL, UNGRADED = record.VERDICTS


class TaskFiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "suite.json"
        self.meta = dict(id="tiny", test_command=["check", "{hidden}"], grading_timeout_s=2)
        data = self.write_task(self.meta)
        entry = dict(id="tiny", file="tiny.txtar", sha256=sha256(data).hexdigest(),
                     parent_tree=PARENT, commit_tree=COMMIT, parent_commit="c" * 40, commit="d" * 40)
        self.doc = dict(schema="recursion-eval-suite/1", id="dev", version="1", split="dev",
                        frozen=False, tasks=[entry])
        self.path.write_bytes(json.dumps(self.doc).encode())
        self.loaded = suite.load_dev(self.path)
        self.task = self.loaded.task("tiny")

    def write_task(self, meta):
        text = ("-- task.json --\n" + json.dumps(meta) + "\n-- prompt.md --\nChange x\n"
                "-- start/x --\nold\n-- solution/x --\nnew\n-- hidden/h --\ncheck\n")
        data = text.encode()
        (self.root / "tiny.txtar").write_bytes(data)
        return data


class InputContracts(TaskFiles):
    def test_valid_pins_and_command(self):
        self.assertEqual(self.loaded.manifest_sha256, sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(self.task.command(), ["check", "h"])
        self.assertEqual((self.task.parent_tree, self.task.commit_tree), (PARENT, COMMIT))

    def test_invalid_json_and_ambiguous_fields(self):
        raw = self.path.read_bytes()
        for data, why in [(raw[:-1], "not JSON"), (b'{"id":"dev",' + raw[1:], "duplicate JSON field")]:
            self.path.write_bytes(data)
            with self.assertRaisesRegex(suite.SuiteError, why):
                suite.load_dev(self.path)
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            self.path.write_bytes(b'{"extra":' + token + b"," + raw[1:])
            with self.subTest(token=token), self.assertRaisesRegex(suite.SuiteError, "not JSON"):
                suite.load_dev(self.path)

    def test_missing_fields_types_and_duplicate_ids(self):
        entries = self.doc["tasks"]
        for key, why in (("schema", "not a recursion"), ("id", "bad suite id"), ("version", "version"),
                         ("split", "split"), ("frozen", "frozen"), ("tasks", "non-empty list")):
            with self.subTest(key=key), self.assertRaisesRegex(suite.SuiteError, why):
                self.path.write_bytes(json.dumps({k: v for k, v in self.doc.items() if k != key}).encode())
                suite.load_dev(self.path)
        for change, why in [({"tasks": entries * 2}, "duplicate task 'tiny'"),
                            ({"tasks": {}}, "non-empty list"), ({"frozen": 0}, "true or false"),
                            ({"version": 1}, "non-empty string"), ({"tasks": [None]}, "object"),
                            ({"tasks": [dict(entries[0], sha256="9" * 64)]}, "pinned sha256")]:
            self.path.write_bytes(json.dumps(self.doc | change).encode())
            with self.subTest(change=change), self.assertRaisesRegex(suite.SuiteError, why):
                suite.load_dev(self.path)

    def test_task_command_and_time_limits(self):
        path = self.root / "tiny.txtar"
        for command in (None, [], "test", [False], [""]):
            self.write_task(dict(self.meta, test_command=command))
            with self.subTest(command=command), self.assertRaisesRegex(tasks.TaskError, "test_command"):
                tasks.load_txtar(path)
        for key in ("timeout_s", "grading_timeout_s"):
            for value in (0, -1, True, "1", threading.TIMEOUT_MAX + 1, *NONFINITE):
                self.write_task(self.meta | {key: value})
                with self.subTest(key=key, value=value), self.assertRaisesRegex(tasks.TaskError, key):
                    tasks.load_txtar(path)
            for value in (0.125, threading.TIMEOUT_MAX):
                self.write_task(self.meta | {key: value})
                self.assertEqual(getattr(tasks.load_txtar(path), key), value)

    def test_check_cli_status_and_streams(self):
        pins = (self.task.parent_commit, PARENT, self.task.commit, COMMIT)
        for platform, code, status, output in [
                ("linux", 1, 0, "ok tiny\n"),
                ("linux", 0, 1, "tiny: run 1 of 2: hidden tests pass on the parent: nothing to solve\n"),
                ("win32", 1, 2, "")]:
            for _ in range(2):
                out, err = io.StringIO(), io.StringIO()
                runs = [(PARENT, code, False, b""), (COMMIT, 0, False, b"")] * 2
                with (patch.object(dev, "MANIFEST", self.path), patch.object(dev, "commits_for", return_value=pins),
                      patch.object(dev, "sys", SimpleNamespace(platform=platform, stderr=err)),
                      patch.object(validate, "_run", side_effect=runs) as run, redirect_stdout(out)):
                    self.assertEqual(dev.main(["check"]), status)
                self.assertEqual(out.getvalue(), output)
                self.assertEqual(run.call_count, {0: 4, 1: 1, 2: 0}[status])
                self.assertEqual(err.getvalue(), "refused: eval.dev requires POSIX scratch directories "
                                 "and process management; use Linux or WSL\n" if status == 2 else "")

    def test_both_work_trees_at_one_rerun(self):
        dirs = [scratch.Scratch(str(i), self.root / str(i), self.root) for i in range(2)]
        for item in dirs:
            item.tmpdir.mkdir()

        def tree(work):
            return (work / "x").read_text(encoding="ascii"), (work / "h").exists()

        self.task.parent_tree, self.task.commit_tree = ("old\n", False), ("new\n", True)
        observed = []

        def process(argv, *, cwd, timeout_s, **kwargs):
            observed.append((argv, tree(cwd), timeout_s))
            return dict(exit=int(tree(cwd)[0] == "old\n"), timed_out=False, stdout=b"", stderr=b"")

        with (patch.object(scratch, "attempt", side_effect=map(nullcontext, dirs)),
              patch.object(gitutil, "tree_of_files", side_effect=tree),
              patch.object(arms, "run_process", side_effect=process)):
            result = validate.validate(self.task, reruns=1)
        self.assertEqual(result, validate.Validation(True, None, ("old\n", False),
                                                     [("parent", 1, False), ("commit", 0, False)]))
        self.assertEqual(observed, [(["check", "h"], (x, True), 2) for x in ("old\n", "new\n")])


class ValidationContracts(unittest.TestCase):
    task = SimpleNamespace(parent_tree=PARENT, commit_tree=COMMIT)
    parent = (PARENT, 1, False, b"")
    commit = (COMMIT, 0, False, b"")

    def test_bad_reruns_do_no_work(self):
        with patch.object(validate, "_run") as run:
            for count in (0, -1, *BAD_INTS):
                with self.subTest(count=count), self.assertRaisesRegex(ValueError, "at least 1"):
                    validate.validate(self.task, reruns=count)
            run.assert_not_called()

    def check_failure(self, steps, reason):
        with patch.object(validate, "_run", side_effect=steps) as run:
            result = validate.validate(self.task)
        self.assertIs(result.ok, False)
        self.assertIn(reason, result.reason)
        sides = ["parent", "commit", "parent", "commit"][:len(steps)]
        self.assertEqual([c.args[1] for c in run.call_args_list], sides)
        self.assertEqual(result.runs, [(side, s[1], s[2]) for side, s in zip(sides, steps)])

    def test_parent_must_fail_normally(self):
        for code in (-1, *BAD_INTS):
            with self.subTest(code=code):
                self.check_failure([(PARENT, code, False, b"")], "did not exit normally on the parent")
        self.check_failure([(PARENT, 1, True, b"")], "past their limit on the parent")
        self.check_failure([(PARENT, 5, False, b"")], "ran no test on the parent")
        self.check_failure([(COMMIT, 1, False, b"")], f"start tree is {COMMIT}, pinned {PARENT}")

    def test_commit_requires_a_real_zero(self):
        for code in (-1, 1, 0.0, *BAD_INTS):
            with self.subTest(code=code):
                self.check_failure([self.parent, (COMMIT, code, False, b"log")], "fail on the commit")
        self.check_failure([self.parent, (COMMIT, 5, False, b"")], "ran no test on the commit")
        self.check_failure([self.parent, (COMMIT, 0, True, b"")], "past their limit on the commit")
        self.check_failure([self.parent, (PARENT, 0, False, b"")], f"not the pinned commit tree {COMMIT}")

    def test_late_failure_reports_run_and_log_tail(self):
        ok = [self.parent, self.commit]
        self.check_failure(ok + [(PARENT, 0, False, b"")], "run 2 of 2 (flaky: an earlier run agreed)")
        steps = ok + [self.parent, (COMMIT, 3, False, b"old" + b"x" * 399 + b"\xff")]
        with patch.object(validate, "_run", side_effect=steps):
            result = validate.validate(self.task)
        self.assertIs(result.ok, False)
        self.assertEqual(result.reason, "run 2 of 2 (flaky: an earlier run agreed): "
                         "hidden tests fail on the commit (exit 3): " + "x" * 399 + "\ufffd")


KEY = b"local-test-only"
SUMMARY = "tables/summary.csv"
COMPARISONS = "tables/comparisons.csv"


def card():
    adapter = next(a for a in all_adapters() if a.suite == "ui_e2e")
    specs = adapter.tasks()
    plan = register.make_plan("demo", ["low", "high", "mix"], specs, 2, resamples=64,
                              comparisons=[["high", "low"], ["mix", "low"]])
    rows = []
    for arm in plan["arms"]:
        for i, task in enumerate(specs):
            for j in range(2):
                seed = f"{supervisor.derive_seed(task, j, 'primary'):016x}"
                passed = arm == "high" or (arm == "mix" and i == j == 0)
                rows.append(dict(schema=supervisor.RECEIPT_SCHEMA, marker=adapter.offline_marker,
                                 arm=arm, policy="demo", suite=task.suite, task_id=task.id,
                                 task_digest=task.digest(), recipe_digest=task.recipe_digest,
                                 attempt_index=j, attempt_kind="primary", rerun_reason=None,
                                 turn_cap=task.turns, time_ms=task.time_ms, seed=seed, run_id=seed,
                                 status="finished", error=None, passed=passed, agent_claim=True,
                                 turns_used=1, elapsed_ms=10 + 2 * i + j, cost_micros=10,
                                 attribution=attribution.attribute(passed, lambda _: False)))
    return register.sign(plan, KEY), rows


class ScorecardContracts(unittest.TestCase):
    def setUp(self):
        self.plan, self.rows = card()

    def test_empty_has_no_score(self):
        self.assertEqual(receipt.summary_rows([]), [])
        self.assertIsNone(receipt.cost_per_success([]))
        with self.assertRaisesRegex(register.AuditError, "^primary_missing$"):
            bundle.build_tables(self.plan, [])
        with self.assertRaisesRegex(register.PlanError, "^tasks$"):
            register.make_plan("empty", ["a", "b"], [], 1)

    def test_exact_buckets_and_paired_results(self):
        tables = bundle.build_tables(self.plan, iter(self.rows))
        expected = ("arm,suite,tasks,attempts,passes,pass_at_1,pass_at_k,k,p99_ms,cost_per_success,"
                    "env_flakiness,harness_tool,context_bloat,model_reasoning,unknown\n")
        for arm, scores in [("high", "4,1/1,1/1,2,13,10/1,0,0,0,0,0"),
                            ("low", "0,0/1,0/1,2,13,none,0,0,0,4,0"),
                            ("mix", "1,1/4,1/2,2,13,40/1,0,0,0,3,0")]:
            for group in ("all", "ui_e2e"):
                expected += f"{arm},{group},2,4,{scores}\n"
        self.assertEqual(tables[SUMMARY], expected.encode("ascii"))
        self.assertEqual(tables[COMPARISONS].splitlines()[1:], [
            b'"[""high"",""low""]",high,low,2,2,0,1/2,1/1,no,1/20,1/1,1/1,1/1,1/1,1/1,64,19/20',
            b'"[""mix"",""low""]",mix,low,2,1,0,1/1,1/1,no,1/20,1/4,0/1,1/2,0/1,1/2,64,19/20'])
        self.assertEqual(tables, bundle.build_tables(self.plan, reversed(self.rows)))

    def test_repeated_and_concurrent_bytes(self):
        before = deepcopy((self.plan, self.rows))
        expected = bundle.build_bundle(self.plan, self.rows, KEY)
        self.assertEqual(sha256(expected).hexdigest(),
                         "3bd652323aad1e612b3e030d168a20fd7e6d8186b02979ef4dce6987944a78b6")
        report = verify_bundle.verify(expected, KEY)
        self.assertIs(report["ok"], True)
        self.assertEqual((report["plan_id"], report["receipts"]), ("demo", 12))
        self.assertEqual(report["merkle_root"], receipt.merkle_root(self.rows))
        barrier = threading.Barrier(4, timeout=5)

        def render(_):
            barrier.wait()
            return bundle.build_bundle(self.plan, self.rows, KEY)

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(render, range(16))), [expected] * 16)
        self.assertEqual(bundle.build_bundle(self.plan, self.rows, KEY), expected)
        self.assertEqual((self.plan, self.rows), before)

    def test_interpreter_modes_render_identical_archives(self):
        source = ("import sys\nfrom eval.tests.tests_validate_and_scorecard_contracts import card, bundle, KEY\n"
                  "sys.stdout.buffer.write(bytes([sys.flags.utf8_mode]) + bundle.build_bundle(*card(), KEY))")
        expected = bundle.build_bundle(self.plan, self.rows, KEY)
        for option, mode in [("utf8", 1), ("utf8=0", 0)]:
            child = subprocess.run([sys.executable, "-B", "-X", option, "-c", source], cwd=ROOT,
                                   capture_output=True, timeout=10)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertEqual(child.stdout, bytes([mode]) + expected)

    def test_verifier_cli(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        archive, key = root / "card.zip", root / "key"
        archive.write_bytes(bundle.build_bundle(self.plan, self.rows, KEY))
        argv = [sys.executable, "-B", "-m", "eval.scorecard.verify_bundle", str(archive)]
        for material, status in [(KEY, 0), (b"wrong", 1)]:
            key.write_bytes(material)
            outputs = []
            for _ in range(2):
                done = subprocess.run(argv + ["--key-file", str(key)], capture_output=True, cwd=ROOT, timeout=10)
                self.assertEqual((done.returncode, done.stderr), (status, b""))
                outputs.append(done.stdout)
            self.assertEqual(outputs[0], outputs[1])
            if status:
                self.assertEqual(outputs[0].splitlines(), [b"REFUSED manifest_signature_invalid"])
            else:
                self.assertIs(json.loads(outputs[0])["ok"], True)
                self.assertEqual(json.loads(outputs[0])["receipts"], 12)

    def test_only_complete_well_typed_primaries_score(self):
        for rows, code in [(self.rows[:-1], "primary_missing"), (self.rows * 2, "primary_duplicate"),
                           ([dict(self.rows[0], attempt_index=2)] + self.rows, "primary_unplanned")]:
            with self.assertRaisesRegex(register.AuditError, "^" + code + "$"):
                bundle.build_tables(self.plan, rows)
        for key, value in [("passed", 1), ("passed", "false"), ("cost_micros", True), ("elapsed_ms", -1),
                           ("turns_used", 6), ("agent_claim", 1), ("attempt_index", False), ("status", "timeout")]:
            rows = deepcopy(self.rows)
            rows[4][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    register.AuditError, "^receipt_semantics$"):
                bundle.build_tables(self.plan, rows)

    def refused(self, entries, reason):
        with self.assertRaises(verify_bundle.VerifyError) as caught:
            verify_bundle.verify(bundle.zip_bytes(entries), KEY)
        self.assertEqual(str(caught.exception), reason)

    def test_manifest_and_artifact_digests(self):
        entries = bundle.bundle_entries(self.plan, self.rows, KEY)
        manifest = json.loads(entries["manifest.json"])
        for field, reason in [("plan_sha256", "plan_digest"), ("merkle_root", "manifest_merkle_root"),
                              ("competition_frozen_sha256", "competition_frozen_digest"),
                              ("sha256sums_sha256", "sha256sums_digest")]:
            altered = manifest | {field: "0" * 64}
            for doc, code in [(altered, "manifest_signature_invalid"), (register.sign(altered, KEY), reason)]:
                with self.subTest(field=field, code=code):
                    self.refused(entries | {"manifest.json": receipt.canonical_json(doc) + b"\n"}, code)
        for name in ("receipts.jsonl", SUMMARY, COMPARISONS):
            self.refused(entries | {name: entries[name] + b" "}, "sha256sums_mismatch:" + name)

    def test_replay_detects_changed_cell_even_with_new_sums(self):
        entries = bundle.bundle_entries(self.plan, self.rows, KEY)
        entries[SUMMARY] = entries[SUMMARY].replace(b"1/4", b"3/4", 1)
        entries["SHA256SUMS"] = bundle.sha256sums(entries)
        manifest = bundle.manifest_for(entries, self.plan, self.rows, KEY, register.EXAMPLE_KEY_ID)
        entries["manifest.json"] = receipt.canonical_json(manifest) + b"\n"
        self.refused(entries, "replay_mismatch:" + SUMMARY)

    def test_signed_plan_and_receipt_bindings(self):
        with self.assertRaisesRegex(register.PlanError, "^plan_signature$"):
            bundle.build_bundle(dict(self.plan, k=3), self.rows, KEY)
        for field in ("recipe_digest", "task_digest"):
            rows = deepcopy(self.rows)
            rows[0][field] = "e" * 64
            with self.assertRaisesRegex(register.AuditError, "^receipt_digest_mismatch$"):
                bundle.build_bundle(self.plan, rows, KEY)

    def test_decision_thresholds(self):
        for n, e, crossed, passed in [(1000, 0, False, True), (999, 0, False, False),
                                      (1000, 20, False, False), (1000, 0, True, False)]:
            self.assertIs(sequential_savi.evaluate_p1(n, e, crossed).passed, passed)
        for value in NONFINITE:
            self.assertIs(sequential_savi.evaluate_p1(1000, value, False).passed, False)
            with self.assertRaisesRegex(sequential_savi.SaviError, "E_SAVI_INVALID_INPUT"):
                sequential_savi.serialize_decision_record("P1", "PASS", value)


class RunnerGrading(TaskFiles):
    def setUp(self):
        super().setUp()
        self.space = scratch.Scratch("test", self.root, self.root / "xdg")

    def grade(self, code, late=False):
        done = dict(exit=code, timed_out=late, seconds=0.5, stdout=b"out", stderr=b"err")
        with patch.object(arms, "run_process", return_value=done) as run:
            result = runner.grade(self.task, self.root, self.space)
        run.assert_called_once_with(["check", "h"], cwd=self.root, env=scratch.environment(self.space),
                                    stdin=None, timeout_s=2)
        self.assertEqual((self.root / "h").read_bytes(), b"check\n")
        return result

    def test_exact_grades_and_logs(self):
        for code, late, verdict, error, detail in [
                (0, False, PASS, None, None),
                (1, False, FAIL, "tests_failed", "hidden tests exit 1"),
                (-9, False, FAIL, "tests_failed", "hidden tests exit -9"),
                (5, False, UNGRADED, "no_tests_ran", "the hidden-test command ran no test"),
                (0, True, FAIL, "tests_failed", "hidden tests ran past 2 s"),
                (5, True, FAIL, "tests_failed", "hidden tests ran past 2 s")]:
            with self.subTest(code=code, late=late):
                for _ in range(2):
                    self.assertEqual(self.grade(code, late), dict(verdict=verdict, error=error, detail=detail,
                                     exit=None if late else code, seconds=0.5, log=b"outerr"))

    def test_error_tier_precedence(self):
        for code, failure, category, tier, detail in [
                (0, "engine_error", None, "none", None),
                (5, "vendor_limit", "no_tests_ran", "grader", "the hidden-test command ran no test"),
                (1, None, "tests_failed", "agent", "hidden tests exit 1"),
                (1, "other", "tests_failed", "agent", "hidden tests exit 1"),
                *[(1, f, f, "infra", "engine") for f in ("auth_failed", "vendor_limit")],
                *[(1, f, f, "agent", "engine") for f in ("timeout", "engine_crash", "engine_error", "no_result")]]:
            with self.subTest(code=code, failure=failure):
                trial = runner.blank_trial("t", "tiny", 1, True, None)
                runner.classify(trial, self.grade(code), SimpleNamespace(failure=failure, detail="engine"))
                self.assertEqual(trial["error"], {"class": category, "tier": tier, "detail": detail})

    def test_missing_engine_and_unexpected_errors(self):
        with patch.object(arms, "run_process", side_effect=arms.EngineMissing("unavailable")):
            result = runner.grade(self.task, self.root, self.space)
        self.assertEqual(result, dict(verdict="not_graded", error="grader_failed", detail="unavailable",
                                      exit=None, log=b"", seconds=None))
        with patch.object(arms, "run_process", side_effect=OSError("broken pipe")):
            with self.assertRaisesRegex(OSError, "broken pipe"):
                runner.grade(self.task, self.root, self.space)

    def test_incomplete_process_response_becomes_grader_failure(self):
        ctx = runner.Context("r", self.root, self.root, None)
        engine = arms.EngineOutcome(0, None, False, True, None, None, record.empty_usage(), b"", b"", 0.1)
        arm = SimpleNamespace(run=lambda *args: engine)
        with (patch.object(scratch, "attempt", return_value=nullcontext(self.space)),
              patch.object(gitutil, "snapshot", return_value=("base", PARENT)),
              patch.object(gitutil, "diff_from", return_value=(b"", [])),
              patch.object(arms, "run_process", return_value=dict(exit=0, stdout=b"", stderr=b"", seconds=0))):
            trial = runner.run_attempt(ctx, arm, self.task, 1)
        self.assertEqual(trial["grade"]["verdict"], "not_graded")
        self.assertEqual(trial["error"], {"class": "grader_failed", "tier": "grader",
                                          "detail": "KeyError: 'timed_out'"})

    def test_malformed_passing_records_rejected(self):
        digest = "a" * 64
        arm = SimpleNamespace(settings_sha256=lambda: digest)
        plan = runner.build_plan(self.loaded, arm, k=1, attempts=1, replacements=0, seed=0)
        trial = runner.blank_trial("t", "tiny", 1, True, None)
        trial["grade"].update(verdict=PASS, exit=0, grader_id="test", grader_sha256=digest, details_sha256=digest)
        trial["error"] = {"class": None, "tier": "none", "detail": None}
        doc = dict(schema=record.SCHEMA_ID, record_id="r", label="dev", plan=plan, trials=[trial],
                   suite=dict(id="dev", version="1", split="dev", frozen=False,
                              manifest_sha256=self.loaded.manifest_sha256),
                   runner=dict(version="1", sha256=digest, pinned=False, evaluated_commit=None),
                   arm=dict(name="direct", engine="standin", engine_version=None, model=None, route=None,
                            effort=None, settings_sha256=digest), environment=dict(python="3", platform="test"),
                   protocol=dict(protocol_sha256=digest, analysis_sha256=digest), started_at="now", finished_at=None)
        self.assertEqual(record.validate(doc), [])
        for change in [{"exit": v} for v in (*BAD_INTS, 0.0, 1, 5)] + [{"verdict": "pass"}, {"verdict": True}]:
            bad = deepcopy(doc)
            bad["trials"][0]["grade"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, r"trials\[0\]\.grade"):
                record.require_valid(bad)


class SnapshotGrading(unittest.TestCase):
    def setUp(self):
        self.adapter = next(a for a in all_adapters() if a.suite == "ui_e2e")
        self.task = self.adapter.task("ui-gui-stop")
        self.grader = self.adapter.new_grader(self.task)
        self.green = json.loads(self.adapter.RECIPES[0]["files"][ui_e2e.RECEIPT_FILE])
        for row in self.green["checks"]:
            row.update(verdict="PASS", code="ok", ms=0)
        self.green.update(verdict="green", totals={"pass": 2, "fail": 0, "not_run": 0, "not_applicable": 0})

    def check_grade(self, data, expected):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        snap = Snapshot(((ui_e2e.RECEIPT_FILE, raw), (VERDICT_FILE, b'{"passed":true}')))
        self.assertIs(snap.agent_claim(), True)
        for _ in range(2):
            self.assertIs(self.grader.grade(self.task, snap), expected)

    def test_recomputed_verdict_and_required_checks(self):
        self.check_grade(self.green, True)
        for state, verdict in [("NOT_RUN", "incomplete"), ("FAIL", "red"), ("NOT_APPLICABLE", "green")]:
            doc = deepcopy(self.green)
            doc["checks"][1]["verdict"] = state
            totals, actual = ui_e2e.recompute(doc)
            self.assertEqual(actual, verdict)
            self.assertEqual((totals["pass"], totals[state.lower()]), (1, 1))
            self.check_grade(doc, False)
            doc.update(totals=totals, verdict=actual)
            self.check_grade(doc, False)
        doc = deepcopy(self.green)
        doc["runtime_counters"]["page_errors"] = 1
        self.assertEqual(ui_e2e.recompute(doc)[1], "red")
        self.check_grade(doc, False)

    def test_claim_never_substitutes_for_evidence(self):
        with self.assertRaisesRegex(TypeError, "Snapshot"):
            self.grader.grade(self.task, self.green)
        for adapter in all_adapters():
            for task in adapter.tasks():
                snap = Snapshot(((VERDICT_FILE, b'{"passed":true}'),))
                self.assertIs(adapter.new_grader(task).grade(task, snap), False)
        for data in (b"{", b"\xff", None, [], {}, {"verdict": "green"}):
            self.check_grade(data, False)

    def test_bad_rows_counters_and_totals(self):
        for field, value in [("ms", True), ("ms", -1), ("ms", 2**53), ("ms", float("nan")),
                             ("engine", "unknown"), ("id", "U1.5"), ("verdict", "pass")]:
            doc = deepcopy(self.green)
            doc["checks"][1][field] = value
            with self.subTest(field=field, value=value):
                self.check_grade(doc, False)
        for key, field, value in [("runtime_counters", "page_errors", False), ("totals", "fail", False),
                                  ("totals", "pass", 1)]:
            doc = deepcopy(self.green)
            doc[key][field] = value
            self.check_grade(doc, False)


if __name__ == "__main__":
    unittest.main()
