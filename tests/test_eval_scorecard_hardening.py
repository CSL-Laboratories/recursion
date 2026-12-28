"""Regression tests for scorecard reproducibility, task validation and run record integrity."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from eval import analyze, arms, heldout, record, runner, scratch, suite, validate
from eval.competition.receipt import canonical_json
from eval.scorecard import bundle, register, verify_bundle
from eval.tests import make_suite, tiny_task
from eval.tests.tests_record import good
from eval.tests.tests_scorecard_bundle import KEY, fixture, resign


class RegistrationTests(unittest.TestCase):
    def test_duplicate_plan_field(self):
        plan, _ = fixture()
        data = canonical_json(plan)
        self.assertEqual(register.load_signed_plan(data, KEY), plan)
        for field in (b'"alpha":', b'"level":', b'"key_id":'):
            with self.subTest(field=field), self.assertRaises(register.PlanError):
                register.load_signed_plan(data.replace(field, field + b'null,' + field, 1), KEY)

    def test_rerun_indexes_are_integers(self):
        plan, _ = fixture()
        entry = plan["primary_attempts"][0]
        for index in (False, True, 1.0):
            rerun = dict(entry, attempt_index=index, reason="retry")
            with self.subTest(index=index), self.assertRaises(register.PlanError):
                register.validate_plan(dict(plan, reruns=[rerun]))

    def test_explicit_comparisons_are_never_invented(self):
        args = ("paired", ["a", "b"], [("osworld", "t", "1" * 64, "2" * 64)], 1)
        self.assertEqual(register.make_plan(*args)["comparisons"], [["b", "a"]])
        for comparisons in ([], ["ab"], [["a", {}]]):
            with self.subTest(comparisons=comparisons), self.assertRaises(register.PlanError):
                register.make_plan(*args, comparisons=comparisons)

    def test_invalid_dimensions_give_plan_errors(self):
        task = ("osworld", "t", "1" * 64, "2" * 64)
        for arms, k in ((["a"], 1), (["a", "b"], 1.5), ("ab", 1)):
            with self.subTest(arms=arms, k=k), self.assertRaises(register.PlanError):
                register.make_plan("paired", arms, [task], k)

    def test_invalid_attempt_fields_give_schema_errors(self):
        plan, _ = fixture()
        plan["primary_attempts"][0]["arm"] = []
        with self.subTest("plan"), self.assertRaises(register.PlanError):
            register.validate_plan(plan)
        plan, rows = fixture()
        rows[0]["task_id"] = []
        with self.subTest("receipts"), self.assertRaises(register.AuditError):
            register.audit(plan, rows)

    def test_cardinality_check_precedes_product_expansion(self):
        plan, _ = fixture()
        # No product needs to be generated to see that a primary is missing.
        plan["k"] += 1
        with mock.patch.object(register, "range", side_effect=AssertionError("expanded k"), create=True):
            with self.assertRaisesRegex(register.PlanError, "primary_attempt_missing"):
                register.validate_plan(plan)

    def test_paired_task_settings_match(self):
        for field in ("turn_cap", "time_ms"):
            plan, rows = fixture()
            rows[0][field] += 1
            with self.subTest(field=field), self.assertRaises(register.AuditError):
                register.audit(plan, rows)

    def test_sampling_identity_matches_the_planned_attempt(self):
        for fields in (("seed",), ("run_id",), ("seed", "run_id")):
            plan, rows = fixture()
            for row in rows:
                if row["attempt_index"] == 0:
                    for field in fields:
                        row[field] = "0" * 16
            with self.subTest(fields=fields), self.assertRaises(register.AuditError):
                register.audit(plan, rows)

    def test_failed_plan_creation_can_be_retried(self):
        plan, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            faults = [("write", [2, OSError("disk full")]), ("write", [0, OSError("second write")]),
                      ("fsync", [OSError("flush failed")])]
            for index, (op, effects) in enumerate(faults):
                with self.subTest(op=op, first=effects[0]):
                    path = Path(tmp) / f"plan-{index}.json"
                    with mock.patch.object(os, op, side_effect=effects) as call, self.assertRaises(OSError):
                        register.write_plan(path, plan, KEY)
                    if effects[0] == 0:
                        self.assertEqual(call.call_count, 1)
                    self.assertFalse(path.exists())
                    register.write_plan(path, plan, KEY)
                    self.assertEqual(register.load_signed_plan(path.read_bytes(), KEY), plan)


class TableTests(unittest.TestCase):
    def test_comparison_inputs_are_boolean_complete_and_unique(self):
        for case in ("integer", "duplicate", "absent", "float index"):
            plan, rows = fixture()
            if case == "integer":
                rows[0]["passed"] = 1
            elif case == "duplicate":
                rows.append(rows[0])
            elif case == "absent":
                rows.pop()
            else:
                rows[0]["attempt_index"] = 0.0
            with self.subTest(case=case), self.assertRaises(register.AuditError):
                bundle.comparison_rows(plan, rows)

    def test_tables_require_measured_primaries(self):
        for field, value in (("elapsed_ms", True), ("elapsed_ms", float("nan")), ("elapsed_ms", -1)):
            plan, rows = fixture()
            rows[0][field] = value
            with self.subTest(value=value), self.assertRaises(register.AuditError):
                bundle.build_tables(plan, rows)

    def test_tables_require_valid_arm_names(self):
        plan, rows = fixture()
        old = plan["arms"][0]
        name = "arm\r1"
        plan["arms"][0] = name
        plan["comparisons"][0][1] = name
        for item in plan["primary_attempts"] + rows:
            if item["arm"] == old:
                item["arm"] = name
        with self.assertRaises(register.PlanError):
            bundle.build_tables(plan, rows)

    def test_zip_envelope_is_reproducible(self):
        data = bundle.build_bundle(*fixture(), KEY)
        for other in (data + b"\n", b"\n" + data):
            with self.subTest(prefix=other[:2]), self.assertRaises(verify_bundle.VerifyError):
                verify_bundle.verify(other, KEY)

    def test_stored_entry_metadata_checked_before_read(self):
        data = bundle.build_bundle(*fixture(), KEY)
        for field, value in (("compress_size", 1), ("flag_bits", 1)):
            with self.subTest(field=field), zipfile.ZipFile(io.BytesIO(data)) as archive:
                info = archive.infolist()[0]
                setattr(info, field, value)
                with mock.patch.object(zipfile, "ZipFile", return_value=archive), \
                        mock.patch.object(archive, "read", side_effect=AssertionError("read invalid entry")):
                    with self.assertRaises(verify_bundle.VerifyError):
                        verify_bundle.verify(data, KEY)

    def test_leaf_counts_are_integers(self):
        for name in ("manifest.json", "merkle.json"):
            entries = bundle.bundle_entries(*fixture(), KEY)
            doc = json.loads(entries[name])
            doc["leaf_count"] = float(doc["leaf_count"])
            entries[name] = canonical_json(doc) + b"\n"
            resign(entries)
            with self.subTest(name=name), self.assertRaises(verify_bundle.VerifyError):
                verify_bundle.verify(bundle.zip_bytes(entries), KEY)

    def test_cli_inputs_must_be_regular_files(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            archive, key = Path(tmp) / "scores.zip", Path(tmp) / "key"
            archive.write_bytes(bundle.build_bundle(*fixture(), KEY))
            key.write_bytes(KEY)
            args = [str(archive), "--key-file", str(key)]
            for path in (archive, key):
                with self.subTest(path=path.name), mock.patch.object(
                        Path, "is_symlink", autospec=True, side_effect=lambda p: p == path):
                    self.assertEqual(verify_bundle.main(args), 1)
                with self.subTest(nonregular=path.name), mock.patch.object(
                        Path, "is_file", autospec=True, side_effect=lambda p: p != path):
                    self.assertEqual(verify_bundle.main(args), 1)

    def test_cli_bounds_key_reads(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            path = Path(tmp) / "key"
            path.write_bytes(KEY)
            stream = io.BytesIO(KEY)
            with mock.patch.object(verify_bundle, "MAX_ENTRY_BYTES", 8), \
                    mock.patch.object(Path, "open", return_value=contextlib.nullcontext(stream)):
                self.assertEqual(verify_bundle.main(["scores.zip", "--key-file", str(path)]), 1)
            self.assertEqual(stream.tell(), 9)


class RecordTests(unittest.TestCase):
    def test_repeated_nested_measurement_is_ambiguous(self):
        text = record.dumps(good())
        self.assertEqual(record.loads(text), good())
        with self.assertRaises(ValueError):
            record.loads(text.replace('"cost":', '"cost": 1, "cost":', 1))

    def test_nonfinite_json_numbers(self):
        for number in ("1e999", "-1e999"):
            with self.subTest(number=number), self.assertRaises(ValueError):
                record.loads('{"cost":' + number + '}')
        for number in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(number=number), self.assertRaises(ValueError):
                record.canonical_json({"cost": number})

    def test_metrics_outside_float_range_report_field_errors(self):
        for group, field in (("usage", "cost"), ("timing", "wall_seconds")):
            data = good()
            data["trials"][0]["usage"]["cost_unit"] = "USD"
            data["trials"][0][group][field] = 10 ** 400
            with self.subTest(field=field):
                self.assertTrue(any(field in e for e in record.validate(data)))

    def test_grades_must_agree_with_the_test_exit(self):
        for i, code in ((0, 1), (0, None), (0, False), (1, 0), (1, 5), (6, 0)):
            data = good()
            data["trials"][i]["grade"]["exit"] = code
            with self.subTest(i=i, code=code):
                self.assertTrue(any("grade" in e for e in record.validate(data)))

    def test_ungraded_exit_zero_requires_a_recorded_grader_failure(self):
        data = good()
        row = data["trials"][0]
        grade = dict(row["grade"], verdict="not_graded")
        error = {"class": "grader_failed", "tier": "grader", "detail": "PermissionError: cleanup"}
        row.update(grade=grade, error=error)
        self.assertEqual(record.validate(data), [])

        invalid = [{"error": None}, {"error": dict(error, tier="infra")}, {"error": dict(error, extra=True)}]
        for detail in (None, " \t", []):
            invalid.append({"error": dict(error, detail=detail)})
        for cls in ("not_run", "no_tests_ran", "setup_failed", "unclassified"):
            invalid.append({"error": {**error, "class": cls, "tier": record.CLASS_TIER[cls]}})
        for key, value in (("grader_id", None), ("grader_id", " "), ("grader_id", []),
                           ("grader_sha256", None), ("details_sha256", None), ("verdict", [])):
            invalid.append({"grade": {**grade, key: value}})
        for change in invalid:
            with self.subTest(change=change), mock.patch.dict(row, change):
                problems = record.validate(data)
                self.assertTrue(any(p.startswith("record.trials[0].grade:") for p in problems), problems)

    def test_cleanup_failure_after_passing_tests_is_saved_and_excluded(self):
        def windows_run_process(argv, *, cwd, env, stdin, timeout_s):
            if "SYSTEMROOT" in os.environ:
                env = dict(env, SYSTEMROOT=os.environ["SYSTEMROOT"])
            started = time.monotonic()
            done = subprocess.run(argv, cwd=cwd, env=env, input=stdin, capture_output=True, timeout=timeout_s)
            return {"exit": done.returncode, "signal": None, "timed_out": False, "stdout": done.stdout,
                    "stderr": done.stderr, "seconds": time.monotonic() - started}

        # Keep scratch outside HOME on POSIX. TemporaryDirectory also handles read-only Git files on Windows.
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=None if os.name == "nt" else "/tmp")))
        if os.name == "nt":
            self.enterContext(mock.patch.object(scratch, "check_bases"))
            self.enterContext(mock.patch.object(os, "getuid", return_value=0, create=True))
            self.enterContext(mock.patch.object(arms, "run_process", windows_run_process))

        bases = {"tmp_base": root / "tmp", "xdg_base": root / "xdg"}
        manifest = make_suite(root, {"cleanup": tiny_task("cleanup", ["solve"])}, **bases)
        loaded = suite.load_dev(manifest)
        with mock.patch.object(scratch, "_rmtree", side_effect=PermissionError("cleanup denied")):
            outcome = runner.run(loaded, [arms.DirectArm("standin")], k=1, replacements=0,
                                 out_dir=root / "out", log=lambda _: None, **bases)

        path = outcome.records["direct"]
        self.assertTrue(path.is_file())
        data = record.load(path)
        record.require_valid(data)
        row, = data["trials"]
        self.assertEqual(row["grade"]["verdict"], "not_graded")
        self.assertEqual(row["grade"]["exit"], 0)
        self.assertEqual(row["grade"]["grader_id"], "hidden-tests/1")
        self.assertEqual(row["grade"]["grader_sha256"], loaded.task("cleanup").grader_sha256())
        self.assertRegex(row["grade"]["details_sha256"], record.SHA256)
        self.assertEqual(row["error"]["class"], "grader_failed")
        self.assertEqual(row["error"]["tier"], "grader")
        self.assertIn("PermissionError", row["error"]["detail"])
        self.assertIs(row["scratch"]["removed"], False)
        self.assertEqual(analyze.summarize(data)["valid_runs_only"]["excluded"]["grader"], 1)

    def test_whole_digest_required(self):
        data = good()
        data["trials"][0]["grade"]["grader_sha256"] += "\n"
        self.assertTrue(any("grader_sha256" in e for e in record.validate(data)))

    def test_invalid_identifiers_are_field_errors(self):
        for key in ("id", "trial_id", "task_id", "class", "replacement_for"):
            data = good()
            row = data["trials"][3]
            field = {"id": data["plan"]["tasks"][0], "class": row["error"],
                     "replacement_for": row["attempt"]}.get(key, row)
            field[key] = []
            with self.subTest(key=key):
                self.assertTrue(any(key in e for e in record.validate(data)))

    def test_short_records_with_large_plans_report_missing_attempts(self):
        data = good()
        data["plan"]["attempts_per_task"] = 10 ** 30
        self.assertTrue(any("planned attempts" in e for e in record.validate(data)))


class SuiteTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name).resolve() / "suite.json"
        self.data = json.loads(runner.DEV_SUITE.read_bytes())
        self.entry = self.data["tasks"][0]
        self.data["tasks"] = [self.entry]
        first = runner.DEV_SUITE.parent / self.entry["file"]
        self.entry["file"] = "task.txtar"
        self.task = self.path.with_name(self.entry["file"])
        self.task.write_bytes(first.read_bytes())

    def write(self, **changes):
        self.path.write_bytes(json.dumps(dict(self.data, **changes)).encode("ascii"))

    def test_suite_json_has_unique_finite_fields(self):
        self.write()
        self.assertEqual(suite.load_dev(self.path).tasks[0].id, self.entry["id"])
        raw = self.path.read_bytes()
        for other in (raw.replace(b'"sha256":', b'"sha256": null, "sha256":'),
                      raw.replace(b'"arms": {}', b'"arms": {"standin": {"effort": NaN}}')):
            self.path.write_bytes(other)
            with self.subTest(other=other[:80]), self.assertRaises(suite.SuiteError):
                suite.load_dev(self.path)

    def test_suite_id_and_pins_are_well_formed(self):
        pinned = dict(frozen=True, runner={"version": "1", "sha256": "0" * 64},
                      evaluated_commit="1" * 40, engines={"standin": "1"})
        for changes in ({"id": "suite\n"}, {"version": None}, {"evaluated_commit": "unknown"},
                        {"runner": {"version": None, "sha256": "0" * 64}},
                        {"runner": {"version": "1", "sha256": "abc"}}, {"arms": []}):
            self.write(**(pinned | changes))
            with self.subTest(changes=changes), self.assertRaises(suite.SuiteError):
                suite.load_dev(self.path)

    def test_exactly_one_task_source(self):
        self.entry["dir"] = "alternative"
        self.write()
        with self.assertRaises(suite.SuiteError):
            suite.load_dev(self.path)

    def test_held_out_manifest_checked_and_loaded_once(self):
        self.write(split="held_out", id="held")
        with mock.patch.object(heldout, "_declared", None), \
                mock.patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
            loaded = runner.load_suite("held", str(self.path.parent))
        self.assertEqual(loaded.tasks[0].id, self.entry["id"])
        self.assertEqual(sum(call.args[0] == self.path for call in opened.call_args_list), 1)

    def test_held_out_rejects_ambiguous_manifest_before_task_load(self):
        self.write(split="held_out", id="held")
        raw = self.path.read_bytes()
        self.path.write_bytes(raw.replace(b'"file":', b'"file": null, "file":'))
        with mock.patch.object(heldout, "_declared", None), \
                mock.patch.object(suite.task_mod, "load_txtar", wraps=suite.task_mod.load_txtar) as read:
            with self.assertRaises((suite.SuiteError, heldout.HeldOutDenied)):
                runner.load_suite("held", str(self.path.parent))
            read.assert_not_called()

    def test_held_out_checks_require_a_relative_source_of_the_declared_kind(self):
        self.task.with_name("task-dir").mkdir()
        for name in (str(self.task), "task-dir"):
            self.entry["file"] = name
            self.write(split="held_out", id="held")
            with self.subTest(name=name), self.assertRaises(heldout.HeldOutDenied):
                heldout.check_sources(self.path.parent, self.path)


class ValidationTests(unittest.TestCase):
    def test_repeats_must_be_positive_integers(self):
        task = SimpleNamespace(parent_tree=None, commit_tree=None)
        for n in (True, 1.0, "1"):
            outcomes = [("p", 1, False, b""), ("c", 0, False, b"")]
            with self.subTest(reruns=n), mock.patch.object(validate, "_run", side_effect=outcomes) as run:
                with self.assertRaises(ValueError):
                    validate.validate(task, reruns=n)
                run.assert_not_called()

    def test_abnormal_grader_exit_does_not_validate_a_task(self):
        task = SimpleNamespace(parent_tree=None, commit_tree=None)
        for parent, commit in ((None, 0), (-1, 0), (True, 0), (1, False)):
            outcomes = [("p", parent, False, b""), ("c", commit, False, b"")]
            with self.subTest(parent=parent, commit=commit), \
                    mock.patch.object(validate, "_run", side_effect=outcomes):
                self.assertFalse(validate.validate(task, reruns=1).ok)


if __name__ == "__main__":
    unittest.main()
