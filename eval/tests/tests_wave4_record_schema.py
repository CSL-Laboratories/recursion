"""Parity tests between eval/record.py and eval/schema/recursion-eval-run-1.json for grade.exit and verdict rules."""
from __future__ import annotations

import copy
import json
import math
import re
import unittest

from eval import PACKAGE_ROOT
from eval import record as record_mod
from eval import runner as runner_mod
from eval.tests import SHA, build_record, trial

try:
    import jsonschema
except ImportError:  # free-threaded / minimal interpreters have no jsonschema
    jsonschema = None

SCHEMA = json.loads((PACKAGE_ROOT / "schema" / "recursion-eval-run-1.json").read_text(encoding="utf-8"))

_ANNOTATION_KEYS = frozenset({"$schema", "$id", "title", "description", "$defs"})
_HANDLED_KEYS = _ANNOTATION_KEYS | frozenset({
    "$ref", "type", "const", "enum", "pattern", "minLength", "minimum", "minItems",
    "required", "properties", "additionalProperties", "items",
    "allOf", "anyOf", "not", "if", "then", "else",
})


def _json_equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return a == b


def _matches_type(value, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return (isinstance(value, int) and not isinstance(value, bool)) or (
            isinstance(value, float) and math.isfinite(value) and value.is_integer()
        )
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    raise AssertionError(f"unsupported JSON Schema type {expected!r}")


def _resolve_ref(root: dict, ref: str) -> dict:
    if not ref.startswith("#/"):
        raise AssertionError(f"unsupported $ref {ref!r}")
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def _eval_schema(root: dict, sub: dict, value, path: str = "$") -> list[str]:
    errs: list[str] = []
    if "$ref" in sub:
        errs.extend(_eval_schema(root, _resolve_ref(root, sub["$ref"]), value, path))
    if "type" in sub and not _matches_type(value, sub["type"]):
        errs.append(f"{path}: expected type {sub['type']}")
        return errs
    if "const" in sub and not _json_equal(value, sub["const"]):
        errs.append(f"{path}: expected const {sub['const']!r}, got {value!r}")
    if "enum" in sub and not any(_json_equal(value, item) for item in sub["enum"]):
        errs.append(f"{path}: {value!r} not in enum {sub['enum']!r}")
    if isinstance(value, str):
        if "minLength" in sub and len(value) < sub["minLength"]:
            errs.append(f"{path}: shorter than {sub['minLength']}")
        if "pattern" in sub and re.search(sub["pattern"], value) is None:
            errs.append(f"{path}: does not match pattern {sub['pattern']!r}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in sub and value < sub["minimum"]:
            errs.append(f"{path}: {value} < minimum {sub['minimum']}")
    if isinstance(value, list):
        if "minItems" in sub and len(value) < sub["minItems"]:
            errs.append(f"{path}: len < {sub['minItems']}")
        if "items" in sub:
            for idx, item in enumerate(value):
                errs.extend(_eval_schema(root, sub["items"], item, f"{path}[{idx}]"))
    if isinstance(value, dict):
        for req in sub.get("required", ()):
            if req not in value:
                errs.append(f"{path}: missing required {req!r}")
        props = sub.get("properties", {})
        for key, prop_schema in props.items():
            if key in value:
                errs.extend(_eval_schema(root, prop_schema, value[key], f"{path}.{key}"))
        if sub.get("additionalProperties") is False:
            extra = [k for k in value if k not in props]
            if extra:
                errs.append(f"{path}: unexpected properties {extra!r}")
    for idx, branch in enumerate(sub.get("allOf", ())):
        errs.extend(_eval_schema(root, branch, value, f"{path}<allOf[{idx}]>"))
    if "anyOf" in sub:
        if not any(not _eval_schema(root, branch, value, path) for branch in sub["anyOf"]):
            errs.append(f"{path}: matched no anyOf branch")
    if "not" in sub and not _eval_schema(root, sub["not"], value, path):
        errs.append(f"{path}: matched forbidden not branch")
    if "if" in sub:
        if not _eval_schema(root, sub["if"], value, path):
            if "then" in sub:
                errs.extend(_eval_schema(root, sub["then"], value, path))
        elif "else" in sub:
            errs.extend(_eval_schema(root, sub["else"], value, path))
    return errs


def _collect_schema_keywords(node, out: set[str]) -> None:
    if not isinstance(node, dict):
        return
    for key, val in node.items():
        out.add(key)
        if key in ("properties", "$defs") and isinstance(val, dict):
            for child in val.values():
                _collect_schema_keywords(child, out)
        elif key in ("allOf", "anyOf") and isinstance(val, list):
            for child in val:
                _collect_schema_keywords(child, out)
        elif key in ("items", "if", "then", "else", "not") and isinstance(val, dict):
            _collect_schema_keywords(val, out)


def _single_trial_record(verdict: str, tier: str, cls: str | None, exit_code: int | None, *,
                         detail: str | None = None, grader_id: str | None = "hidden-tests/1",
                         grader_sha256: str | None = SHA, details_sha256: str | None = SHA) -> dict:
    row = trial("a", 1, "pass")
    row["grade"] = {
        "verdict": verdict,
        "grader_id": grader_id,
        "grader_sha256": grader_sha256,
        "details_sha256": details_sha256,
        "exit": exit_code,
    }
    row["error"] = {"tier": tier, "class": cls, "detail": detail}
    return build_record([row], k=1, attempts=1)


class EvalSchemaVerdictParityTests(unittest.TestCase):
    def _validate_all(self, rec: dict) -> tuple[bool, bool]:
        rec_ok = not record_mod.validate(rec)
        stdlib_ok = not _eval_schema(SCHEMA, SCHEMA, rec)
        if jsonschema is not None:
            js_ok = not list(jsonschema.Draft202012Validator(SCHEMA).iter_errors(rec))
            self.assertEqual(
                stdlib_ok, js_ok,
                f"stdlib schema evaluator ({stdlib_ok}) disagreed with jsonschema ({js_ok}) on trial={rec['trials'][0]}",
            )
        return rec_ok, stdlib_ok

    def test_schema_keywords_supported_and_valid_draft202012(self) -> None:
        used: set[str] = set()
        _collect_schema_keywords(SCHEMA, used)
        self.assertEqual(sorted(used - _HANDLED_KEYS), [], "unhandled keyword in recursion-eval-run-1.json")
        if jsonschema is not None:
            jsonschema.Draft202012Validator.check_schema(SCHEMA)

    def test_cross_product_grade_exit_verdict_error_parity(self) -> None:
        tier_classes: list[tuple[str, str | None]] = [("none", None)]
        for tier, classes in record_mod.CLASSES.items():
            for cls in classes:
                tier_classes.append((tier, cls))

        checked = 0
        valid_count = 0
        invalid_count = 0
        for verdict in record_mod.VERDICTS:
            for tier, cls in tier_classes:
                for exit_code in (None, 0, 1, 2, 5, -1, 137):
                    for detail in (None, "scratch cleanup failed"):
                        rec = _single_trial_record(verdict, tier, cls, exit_code, detail=detail)
                        rec_ok, schema_ok = self._validate_all(rec)
                        self.assertEqual(
                            schema_ok, rec_ok,
                            f"parity mismatch for verdict={verdict!r} tier={tier!r} class={cls!r} "
                            f"exit={exit_code!r} detail={detail!r}: record_ok={rec_ok} schema_ok={schema_ok}",
                        )
                        checked += 1
                        if rec_ok:
                            valid_count += 1
                        else:
                            invalid_count += 1

        self.assertEqual(checked, len(record_mod.VERDICTS) * len(tier_classes) * 7 * 2)
        self.assertGreater(valid_count, 0)
        self.assertGreater(invalid_count, 0)

    def test_grade_exit_contradictions_and_post_grading_cleanup_boundaries(self) -> None:
        # 1. Valid passing trial passes both validators; mutating grade.exit away from 0 fails both.
        base_pass = _single_trial_record("resolved", "none", None, 0)
        self.assertEqual(self._validate_all(base_pass), (True, True))
        for bad_exit in (5, 1, 2, -1, 137, None):
            with self.subTest(resolved_bad_exit=bad_exit):
                mutated = copy.deepcopy(base_pass)
                mutated["trials"][0]["grade"]["exit"] = bad_exit
                self.assertEqual(self._validate_all(mutated), (False, False))

        # 2. Exit 5 requires not_graded (never resolved or unresolved).
        for bad_verdict, tier, cls in (
            ("resolved", "none", None),
            ("unresolved", "agent", "tests_failed"),
            ("unresolved", "infra", "vendor_limit"),
            ("unresolved", "infra", "auth_failed"),
        ):
            with self.subTest(exit5_bad=(bad_verdict, tier, cls)):
                rec = _single_trial_record(bad_verdict, tier, cls, 5, detail="no tests")
                self.assertEqual(self._validate_all(rec), (False, False))

        # Exit 5 with not_graded is accepted for no_tests_ran and post-grading grader_failed.
        for cls, detail in (("no_tests_ran", "the hidden-test command ran no test"), ("grader_failed", "cleanup err")):
            with self.subTest(exit5_ok=cls):
                rec = _single_trial_record("not_graded", "grader", cls, 5, detail=detail)
                self.assertEqual(self._validate_all(rec), (True, True))

        # 3. Exit 0 with unresolved is always refused.
        for tier, cls in (("agent", "tests_failed"), ("agent", "timeout"), ("infra", "vendor_limit")):
            with self.subTest(exit0_unresolved=(tier, cls)):
                rec = _single_trial_record("unresolved", tier, cls, 0, detail="contradictory")
                self.assertEqual(self._validate_all(rec), (False, False))

        # 4. Exit 0 post-grading cleanup exception: valid record passes both, every missing/blank field fails both.
        post_fail = _single_trial_record(
            "not_graded", "grader", "grader_failed", 0,
            detail="OSError: scratch removal failed",
            grader_id="hidden-tests/1", grader_sha256=SHA, details_sha256=SHA,
        )
        self.assertEqual(self._validate_all(post_fail), (True, True))

        boundary_mutations = [
            ("missing_detail", lambda t: t["error"].update(detail=None)),
            ("empty_detail", lambda t: t["error"].update(detail="")),
            ("spaces_detail", lambda t: t["error"].update(detail="   ")),
            ("tabs_newlines_detail", lambda t: t["error"].update(detail="\t\n ")),
            ("missing_grader_id", lambda t: t["grade"].update(grader_id=None)),
            ("empty_grader_id", lambda t: t["grade"].update(grader_id="")),
            ("spaces_grader_id", lambda t: t["grade"].update(grader_id="   ")),
            ("tabs_newlines_grader_id", lambda t: t["grade"].update(grader_id="\t\r\n")),
            ("missing_grader_sha256", lambda t: t["grade"].update(grader_sha256=None)),
            ("missing_details_sha256", lambda t: t["grade"].update(details_sha256=None)),
            ("wrong_grader_class", lambda t: t["error"].update({"class": "no_tests_ran", "tier": "grader"})),
            ("infra_tier", lambda t: t["error"].update({"class": "setup_failed", "tier": "infra"})),
            ("unknown_tier", lambda t: t["error"].update({"class": "unclassified", "tier": "unknown"})),
        ]
        for label, mutate in boundary_mutations:
            with self.subTest(post_grading_boundary=label):
                bad = copy.deepcopy(post_fail)
                mutate(bad["trials"][0])
                self.assertEqual(self._validate_all(bad), (False, False))

        # 5. Non-exit-0 trials retain exact parity even with whitespace-only optional text fields.
        for exit_code in (1, 5, None):
            with self.subTest(whitespace_non_zero=exit_code):
                rec = _single_trial_record(
                    "not_graded", "grader", "grader_failed", exit_code,
                    detail="   ", grader_id="   ",
                )
                self.assertEqual(self._validate_all(rec), (True, True))

    def test_runner_classify_and_post_grading_failure_records_agree(self) -> None:
        class _Outcome:
            def __init__(self, failure: str | None = None, detail: str | None = None) -> None:
                self.failure = failure
                self.detail = detail

        graded_cases = [
            ("exit0_pass", {"verdict": "resolved", "error": None, "detail": None, "exit": 0}, _Outcome()),
            ("exit1_fail", {"verdict": "unresolved", "error": "tests_failed", "detail": "hidden tests exit 1", "exit": 1}, _Outcome()),
            ("exit5_no_tests", {"verdict": "not_graded", "error": "no_tests_ran", "detail": "no test ran", "exit": runner_mod.NO_TESTS_RAN}, _Outcome()),
            ("grade_timeout", {"verdict": "unresolved", "error": "tests_failed", "detail": "timed out", "exit": None}, _Outcome()),
            ("grader_missing", {"verdict": "not_graded", "error": "grader_failed", "detail": "missing", "exit": None}, _Outcome()),
            ("vendor_limit", {"verdict": "unresolved", "error": "tests_failed", "detail": "exit 1", "exit": 1}, _Outcome("vendor_limit", "429")),
        ]
        for label, graded, outcome in graded_cases:
            with self.subTest(runner_case=label):
                row = runner_mod.blank_trial("r.a.1", "a", 1, True, None)
                row["grade"] = {
                    "verdict": graded["verdict"],
                    "grader_id": runner_mod.GRADER_ID,
                    "grader_sha256": SHA,
                    "details_sha256": SHA,
                    "exit": graded["exit"],
                }
                runner_mod.classify(row, graded, outcome)
                rec = build_record([row], k=1, attempts=1)
                self.assertEqual(self._validate_all(rec), (True, True))

        # Simulated runner.py:218-220 post-grading exception after passing exit 0 and after exit 5.
        for prior_exit in (0, runner_mod.NO_TESTS_RAN):
            with self.subTest(post_grade_exc_exit=prior_exit):
                row = runner_mod.blank_trial("r.a.1", "a", 1, True, None)
                row["grade"] = {
                    "verdict": "not_graded",
                    "grader_id": runner_mod.GRADER_ID,
                    "grader_sha256": SHA,
                    "details_sha256": SHA,
                    "exit": prior_exit,
                }
                row["error"] = {"class": "grader_failed", "tier": "grader", "detail": "OSError: rmtree failed"}
                rec = build_record([row], k=1, attempts=1)
                self.assertEqual(self._validate_all(rec), (True, True))


def _cleanup_text_patterns(node, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for key, val in node.items():
            if key in ("grader_id", "detail") and isinstance(val, dict) and "pattern" in val:
                out.append((key, val["pattern"]))
            _cleanup_text_patterns(val, out)
    elif isinstance(node, list):
        for item in node:
            _cleanup_text_patterns(item, out)


class EvalSchemaCleanupWhitespaceParityTests(unittest.TestCase):
    """The exit-0 cleanup text pattern must agree with str.strip() in record.py on every code point."""

    def setUp(self) -> None:
        found: list[tuple[str, str]] = []
        _cleanup_text_patterns(SCHEMA, found)
        self.assertEqual(sorted(key for key, _ in found), ["detail", "grader_id"])
        patterns = {pattern for _, pattern in found}
        self.assertEqual(len(patterns), 1, "grader_id and detail must share one non-blank pattern")
        self.pattern = patterns.pop()
        self.assertTrue(self.pattern.isascii(), "pattern must stay 7-bit ASCII")
        self.assertNotIn("\\s", self.pattern.lower(), "\\s/\\S differ between ECMA-262 and Python re")

    def test_pattern_matches_strip_for_every_single_code_point(self) -> None:
        compiled = re.compile(self.pattern)
        mismatches = [hex(cp) for cp in range(0x110000)
                      if (compiled.search(chr(cp)) is not None) != bool(chr(cp).strip())]
        self.assertEqual(mismatches, [])

    def test_ecma_python_divergent_characters_follow_record_py(self) -> None:
        base = _single_trial_record(
            "not_graded", "grader", "grader_failed", 0,
            detail="OSError: scratch removal failed", grader_id="hidden-tests/1",
        )
        for ch in ("\u0085", "\u001c", "\u001d", "\u001e", "\u001f", "\ufeff"):
            expected = bool(ch.strip())
            self.assertEqual(expected, ch == "\ufeff")
            for field in ("grader_id", "detail"):
                for text in (ch, " " + ch + "\t", ch * 3):
                    with self.subTest(char=hex(ord(ch)), field=field, text=text):
                        rec = copy.deepcopy(base)
                        row = rec["trials"][0]
                        (row["grade"] if field == "grader_id" else row["error"])[field] = text
                        self.assertEqual(self._validate(rec), (expected, expected))

    def _validate(self, rec: dict) -> tuple[bool, bool]:
        rec_ok = not record_mod.validate(rec)
        schema_ok = not _eval_schema(SCHEMA, SCHEMA, rec)
        if jsonschema is not None:
            self.assertEqual(schema_ok, not list(jsonschema.Draft202012Validator(SCHEMA).iter_errors(rec)))
        return rec_ok, schema_ok


if __name__ == "__main__":
    unittest.main()
