"""An unpaired surrogate in a record is a structured validation error, never a raised UnicodeEncodeError."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from eval import arms, runner
from eval import record as record_mod
from eval.tests import build_record, trial

SURROGATES = ("\ud800", "\udbff", "\udc00", "\udfff", "ok\ud800", "\udc00\ud800", "a\udcffb")
REASON = "must not hold an unpaired surrogate"


def good() -> dict:
    return build_record([trial("a", 1, "pass"), trial("a", 2, "fail"), trial("a", 3, "vendor_limit"),
                         trial("a", 4, "pass", planned=False, replacement_for="r.a.3")], k=2, attempts=3)


def string_paths(value, path=()):
    """The path of every string in the record, so a field added later is covered as well."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from string_paths(item, (*path, key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from string_paths(item, (*path, i))
    elif isinstance(value, str):
        yield path


NULLABLE_PATHS = (
    ("finished_at",), ("arm", "engine_version"), ("arm", "model"), ("arm", "route"), ("arm", "effort"),
    ("runner", "evaluated_commit"), ("plan", "tasks", 0, "cluster"), ("plan", "tasks", 0, "created_at"),
    ("trials", 0, "run_id"), ("trials", 0, "attempt", "replacement_for"), ("trials", 0, "grade", "grader_id"),
    ("trials", 0, "grade", "details_sha256"), ("trials", 0, "error", "class"), ("trials", 1, "error", "detail"),
    ("trials", 0, "usage", "cost_unit"), ("trials", 0, "usage", "source"),
    ("trials", 0, "artifacts", "patch_sha256"), ("trials", 0, "artifacts", "trajectory_format"),
    ("trials", 0, "artifacts", "artifact_error"), ("trials", 0, "scratch", "tmpdir"),
    ("trials", 0, "scratch", "xdg_runtime_dir"),
)


def put(record: dict, path: tuple, value) -> dict:
    target = record
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return record


def dotted(path: tuple) -> str:
    return "record" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path)


class SurrogateValidationTests(unittest.TestCase):
    def assert_structured(self, problems: list) -> None:
        self.assertTrue(problems)
        for line in problems:
            self.assertIsInstance(line, str)
            self.assertIn(": ", line)
            line.encode("utf-8")  # a report that cannot be printed would only move the crash

    def test_the_base_record_is_valid(self):
        self.assertEqual(record_mod.validate(good()), [])

    def test_the_escaped_surrogate_of_the_bug(self):
        text = record_mod.dumps(good()).replace('"cluster": null', '"cluster": "\\ud800"')
        self.assertIn("\\ud800", text)
        record = record_mod.loads(text)
        with self.assertRaises(UnicodeEncodeError):  # the fault: no hash can be taken over this plan
            record_mod.sha256_json(record["plan"])
        self.assertEqual(record_mod.validate(record), [f"record.plan.tasks[0].cluster: {REASON}"])

    def test_every_kind_of_unpaired_surrogate(self):
        for value in SURROGATES:
            with self.subTest(value=ascii(value)):
                problems = record_mod.validate(put(good(), ("plan", "tasks", 0, "cluster"), value))
                self.assertEqual(problems, [f"record.plan.tasks[0].cluster: {REASON}"])

    def test_every_text_field_reports_it_at_its_own_path(self):
        base = good()
        paths = sorted({*string_paths(base), *NULLABLE_PATHS} - {("schema",)}, key=str)
        self.assertGreater(len(paths), 40)
        for path in paths:
            with self.subTest(path=dotted(path)):
                problems = record_mod.validate(put(copy.deepcopy(base), path, "x\ud800"))
                self.assert_structured(problems)
                self.assertIn(f"{dotted(path)}: {REASON}", problems)

    def test_the_schema_name_and_field_names_are_structured_errors_too(self):
        self.assert_structured(record_mod.validate(put(good(), ("schema",), "\ud800")))
        for where in ((), ("plan",), ("plan", "tasks", 0), ("trials", 0), ("trials", 0, "usage")):
            with self.subTest(where=where):
                self.assert_structured(record_mod.validate(put(good(), (*where, "\ud800"), 1)))

    def test_text_utf8_can_carry_stays_valid(self):
        paired = json.loads('"\\ud83d\\ude00"')  # a pair of escapes is one character, not two surrogates
        for value in (paired, "\u00e9", "\ufffd", "\ud7ff", "\ue000", "\uffff", "\x00", "\\ud800"):
            with self.subTest(value=ascii(value)):
                self.assertEqual(record_mod.validate(build_record(
                    [trial("a", 1, "pass")], k=1, attempts=1, clusters={"a": value})), [])

    def test_require_valid_and_load_refuse_with_a_printable_value_error(self):
        record = put(good(), ("plan", "tasks", 0, "cluster"), "\ud800")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "record.json"
            path.write_text(record_mod.dumps(record), encoding="utf-8")
            for name, call in (("require_valid", lambda: record_mod.require_valid(record)),
                               ("load", lambda: record_mod.load(path))):
                with self.subTest(name):
                    with self.assertRaises(ValueError) as caught:
                        call()
                    self.assertNotIsInstance(caught.exception, UnicodeError)
                    self.assertIn(REASON, str(caught.exception))
                    str(caught.exception).encode("utf-8")

    def test_a_plan_that_does_not_match_its_hash_is_still_found(self):
        problems = record_mod.validate(put(good(), ("plan", "tasks", 0, "cluster"), "other"))
        self.assertEqual(problems, ["record.plan.plan_sha256: does not match the plan it is stored with"])


class RunnerDetailTests(unittest.TestCase):
    """The engine writes the failure's text, so a surrogate there must not cost a finished run its record."""

    def test_an_engine_error_with_a_surrogate_still_gives_a_valid_record(self):
        parsed = arms.parse_stream_json(b'{"type": "result", "is_error": true, "error": "bad \\ud800 text"}\n',
                                        cost_basis="unknown")
        self.assertEqual(parsed["detail"], "bad \ud800 text")
        row = trial("a", 1, "fail")
        runner.classify(row, {"verdict": "unresolved", "error": None, "detail": None},
                        SimpleNamespace(failure=parsed["failure"], detail=parsed["detail"]))
        self.assertEqual(row["error"], {"class": "engine_error", "tier": "agent", "detail": "bad \\ud800 text"})
        self.assertEqual(record_mod.validate(build_record([row], k=1, attempts=1)), [])

    def test_other_details_are_kept_as_they_are(self):
        for detail, kept in ((None, None), ("", None), ("plain", "plain"), ("\u00e9 \\x", "\u00e9 \\x")):
            with self.subTest(detail=ascii(detail)):
                row = trial("a", 1, "fail")
                runner._set_error(row, "engine_error", detail)
                self.assertEqual(row["error"]["detail"], kept)


if __name__ == "__main__":
    unittest.main()
