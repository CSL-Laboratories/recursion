"""Seeded checks of the run schema, competition audit and task validation."""

import json
import math
import os
import random
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from itertools import product
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from eval import PACKAGE_ROOT, REPO_ROOT, record, validate
from eval.competition import attribution, receipt, supervisor
from eval.competition.adapters import all_adapters
from eval.scorecard import register
from eval.tests import build_record, trial


SCHEMA = json.loads((PACKAGE_ROOT / "schema" / "recursion-eval-run-1.json").read_bytes())
SEED = 731905
NONFINITE = (math.nan, math.inf, -math.inf)
DROP = object()


def changed(doc, path, value):
    """Make a separate document for each single edit."""
    if not path:
        return value
    other = deepcopy(doc)
    node = other
    for key in path[:-1]:
        node = node[key]
    if value is DROP:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return other


def location(path):
    return "record" + "".join(f"[{k}]" if isinstance(k, int) else f".{k}" for k in path)


def expand(spec):
    if "$ref" in spec:
        return SCHEMA["$defs"][spec["$ref"].split("/")[-1]]
    return spec


def schema_nodes(value, spec=SCHEMA, path=()):
    spec = expand(spec)
    yield path, spec, value
    if spec.get("type") == "object":
        for name in spec["required"]:
            yield from schema_nodes(value[name], spec["properties"][name], path + (name,))
    if spec.get("type") == "array":
        for i, item in enumerate(value):
            yield from schema_nodes(item, spec["items"], path + (i,))


def wrong_types(kind):
    if kind == "boolean":
        return (0, 1, "true", "", [], {})
    if kind in ("integer", "number"):
        return (True, False, "1", "", [], {}, *NONFINITE)
    if kind == "object":
        return ([], "", False, 1)
    if kind == "array":
        return ({}, "", False, 1)
    return (True, False, 0, 1, [], {}, "")


def outside_domain(spec):
    """Use the declared domain even when the valid row has null at this path."""
    variants = [expand(v) for v in spec.get("anyOf", [spec])]
    if not any(v.get("type") == "null" or None in v.get("enum", []) for v in variants):
        yield None
    domain, = (v for v in variants if v.get("type") != "null")
    kind = domain.get("type", "string")
    yield from wrong_types(kind)
    if "enum" in domain or "const" in domain:
        yield "outside-domain"
    if "pattern" in domain:
        yield from ("a" * 63, "b" * 65, "C" * 64, "z" * 64, "a" * 64 + "\n")
    if kind == "integer":
        yield from (1.0, 0.5)
    if "minimum" in domain:
        yield -1
        if domain["minimum"] == 1:
            yield 0
    if domain.get("minItems"):
        yield []


def run_sample(seed=SEED, attempts=1, tasks=1):
    rng = random.Random(seed)
    rows = []
    for i in range(tasks):
        for j in range(1, attempts + 1):
            outcome = rng.choice(("pass", "fail", "not_run"))
            row = trial(f"t{i}", j, outcome, claimed=rng.choice([None, True, False]))
            if outcome != "not_run":
                row["engine"].update(exit=0, signal=None)
                row["usage"].update({k: rng.choice((None, 0, 1, 2**40)) for k in record.TOKEN_FIELDS})
                row["usage"].update(cost=rng.random(), cost_unit="USD", cost_basis="billed",
                                    source="usage_events")
                row["timing"].update(engine_seconds=0.0, grading_seconds=rng.random())
                row["artifacts"].update(files_changed=0, patch_bytes=0, patch_empty=True)
            rows.append(row)
    rng.shuffle(rows)
    return build_record(rows, attempts=attempts, k=rng.randint(1, attempts),
                        record_id=f"\u03bb-{seed}", arm=rng.choice(("direct", "recursion")))


class RunSchemaProperties(unittest.TestCase):
    def setUp(self):
        self.doc = run_sample()
        self.assertEqual(record.validate(self.doc), [])

    def check_error(self, doc, path, message=""):
        problems = record.validate(doc)
        self.assertTrue(any(line.startswith(location(path) + ": " + message) for line in problems), problems)
        self.assertEqual(record.validate(doc), problems)
        with self.assertRaises(ValueError) as caught:
            record.require_valid(doc)
        self.assertEqual(str(caught.exception).split("\n  ")[1:], problems)

    def test_every_required_key_and_every_forbidden_addition(self):
        objects = fields = 0
        for path, spec, obj in schema_nodes(self.doc):
            if spec.get("type") != "object":
                continue
            objects += 1
            self.assertIs(spec["additionalProperties"], False)
            self.assertEqual(set(spec["required"]), set(spec["properties"]))
            self.assertEqual(set(obj), set(spec["required"]))
            with self.subTest(extra=path):
                self.check_error(changed(self.doc, path + ("extra",), None), path, "unknown fields ['extra']")
            for name in spec["required"]:
                fields += 1
                with self.subTest(missing=path + (name,)):
                    self.check_error(changed(self.doc, path + (name,), DROP), path, f"missing ['{name}']")
        self.assertEqual((objects, fields), (17, 91))

    def test_each_schema_path_rejects_out_of_domain_values_at_that_path(self):
        for path, spec, _ in schema_nodes(self.doc):
            for value in outside_domain(spec):
                with self.subTest(path=path, value=value):
                    self.check_error(changed(self.doc, path, value), path)

    def test_seeded_trial_errors_compose_in_row_and_field_order(self):
        rng = random.Random(SEED)
        fields = [("engine", "timed_out"), ("usage", "cache_write"), ("usage", "output"),
                  ("timing", "wall_seconds"), ("timing", "grading_seconds"),
                  ("artifacts", "files_changed"), ("scratch", "removed")]
        for seed in range(16):
            doc = run_sample(seed, attempts=3, tasks=2)
            self.assertEqual(record.validate(doc), [])
            expected = []
            for i, row in enumerate(doc["trials"]):
                where = f"record.trials[{i}]"
                errors = record._Errors()
                record._trial(errors, where, row)
                self.assertEqual(errors.items, [])
                picks = rng.sample(fields, rng.randint(2, len(fields)))
                for section, field in picks:
                    row[section][field] = rng.choice(("bad", {}, [], -1, math.inf))
                record._trial(errors, where, row)
                self.assertEqual([line.split(":")[0] for line in errors.items],
                                 [f"{where}.{s}.{f}" for s, f in fields if (s, f) in picks])
                expected.extend(errors.items)
            self.assertEqual(record.validate(doc), expected)

    def test_seeded_shuffled_rows_and_wire_round_trips(self):
        rng = random.Random(SEED)
        for seed in range(32):
            n, m = rng.randint(2, 6), rng.randint(2, 4)
            doc = run_sample(seed, n, m)
            self.assertEqual(record.validate(doc), [])
            for wire in (record.dumps(doc), record.canonical_json(doc)):
                self.assertEqual(record.require_valid(record.loads(wire)), doc)
            i = rng.randrange(len(doc["trials"]))
            row = doc["trials"][i]
            other = row["attempt"]["index"] % n + 1
            row["attempt"]["index"] = other
            self.check_error(doc, ("trials",), f"task {row['task_id']!r} has planned attempts")

    def test_plan_digest_binds_plan_metadata_suite_and_settings(self):
        for path, value in [(("plan", "seed"), -19), (("plan", "replacements_per_task"), 0),
                            (("plan", "tasks", 0, "cluster"), "\u2603"),
                            (("suite", "manifest_sha256"), "b" * 64),
                            (("arm", "settings_sha256"), "e" * 64)]:
            with self.subTest(path=path):
                doc = changed(self.doc, path, value)
                self.check_error(doc, ("plan", "plan_sha256"), "does not match the plan")
                plan = doc["plan"]
                del plan["plan_sha256"]
                plan["plan_sha256"] = record.sha256_json(dict(
                    plan, suite_manifest_sha256=doc["suite"]["manifest_sha256"],
                    arm_settings_sha256=doc["arm"]["settings_sha256"]))
                self.assertEqual(record.validate(doc), [])

    def test_ambiguous_names_and_overflow_in_nested_wire_values(self):
        self.doc["trials"][0]["timing"]["wall_seconds"] = 42
        wire = record.canonical_json(self.doc)
        key = b'"wall_seconds":42'
        self.assertEqual(wire.count(key), 1)
        self.assertEqual(record.require_valid(record.loads(wire)), self.doc)
        for literal, reason in [(b'0,"wall_\\u0073econds":42', "duplicate JSON field"),
                                (b"1e9999", "non-finite JSON number"),
                                (b"-1e9999", "non-finite JSON number"),
                                (b"NaN", "non-standard JSON constant"),
                                (b"Infinity", "non-standard JSON constant"),
                                (b"-Infinity", "non-standard JSON constant")]:
            with self.subTest(literal=literal):
                bad = wire.replace(key, b'"wall_seconds":' + literal)
                for data in (bad, bad.decode("utf-8")):
                    with self.assertRaisesRegex(ValueError, reason):
                        record.loads(data)


def competition(seed=SEED, k=1):
    rng = random.Random(seed)
    adapter = rng.choice(all_adapters())
    task = rng.choice(adapter.tasks())
    again = dict(arm="b", suite=task.suite, task_id=task.id, attempt_index=k - 1, reason="retry")
    plan = register.make_plan(f"p{seed}", ["a", "b"], [task], k, reruns=[again],
                              resamples=rng.choice((1, 100000)), seed=rng.randbytes(8).hex())
    rows = []
    for entry in plan["primary_attempts"] + plan["reruns"]:
        token = f"{supervisor.derive_seed(task, entry['attempt_index'], 'primary'):016x}"
        passed = "reason" in entry
        info = attribution.attribute(passed, lambda kind: kind == "tool_repair")
        rows.append(dict(schema=supervisor.RECEIPT_SCHEMA, marker=adapter.offline_marker, policy="test",
                         arm=entry["arm"], suite=task.suite, task_id=task.id, task_digest=task.digest(),
                         recipe_digest=task.recipe_digest, attempt_index=entry["attempt_index"],
                         attempt_kind="rerun" if passed else "primary", rerun_reason=entry.get("reason"),
                         turn_cap=task.turns, time_ms=task.time_ms, attribution=info, run_id=token, seed=token,
                         status="finished", error=None, passed=passed, agent_claim=False,
                         turns_used=rng.randrange(task.turns + 1), elapsed_ms=rng.randrange(task.time_ms + 1),
                         cost_micros=rng.randrange(10000)))
    return plan, rows


def edits(obj, path=()):
    """All keys, array members and nested objects of the competition examples."""
    if isinstance(obj, dict):
        yield path + ("extra",), True
        for key, item in obj.items():
            yield path + (key,), DROP
            yield from edits(item, path + (key,))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from edits(item, path + (i,))
    kind = {dict: "object", list: "array", int: "integer", bool: "boolean"}.get(type(obj), "string")
    for value in wrong_types(kind):
        yield path, value
    if obj is None:
        yield path, "unexpected"
    elif path != ("agent_claim",) and path[:-1] != ("attribution", "replays"):
        yield path, None
    if path and path[-1] in ("schema", "marker", "attempt_kind", "status", "label", "source", "suite"):
        yield path, "not a member"
    if type(obj) is int:
        for value in (-1, 0.5, float(obj)):
            yield path, value
    if path and path[-1] in ("task_digest", "recipe_digest", "run_id", "seed"):
        for value in (obj[:-1], obj + "0", "G" * len(obj)):
            yield path, value


class CompetitionProperties(unittest.TestCase):
    def setUp(self):
        self.plan, self.rows = competition()
        self.assertEqual(set(self.plan), set(register.PLAN_KEYS))
        self.assertEqual(register.validate_plan(self.plan), self.plan)
        for row in self.rows:
            self.assertEqual(set(row), set(register.RECEIPT_KEYS))
            self.assertIsNone(receipt.validate_receipt(row))
        self.assertIsNone(register.audit(self.plan, self.rows))

    def test_plan_tree_and_array_members(self):
        for path, value in edits(self.plan):
            with self.subTest(path=path, value=value):
                bad = changed(self.plan, path, value)
                with self.assertRaises(register.PlanError) as first:
                    register.validate_plan(bad)
                with self.assertRaises(register.PlanError) as second:
                    register.audit(bad, self.rows)
                self.assertTrue(str(first.exception))
                self.assertEqual(str(first.exception), str(second.exception))

    def test_primary_and_rerun_receipt_trees(self):
        # Audit owns the envelope. The standalone checker owns the values inside it.
        for i in (0, -1):
            for path, value in edits(self.rows[i]):
                with self.subTest(row=i, path=path, value=value):
                    bad = changed(self.rows[i], path, value)
                    rows = self.rows.copy()
                    rows[i] = bad
                    with self.assertRaises(register.AuditError) as caught:
                        register.audit(self.plan, rows)
                    if not path or (len(path) == 1 and (value is DROP or path == ("extra",))):
                        self.assertEqual(str(caught.exception), "receipt_keys")
                    else:
                        with self.assertRaisesRegex(ValueError, "^receipt_semantics$"):
                            receipt.validate_receipt(bad)

    def test_domain_edges_for_positive_counts_and_fractions(self):
        for path, values in [(("k",), (0,)), (("bootstrap", "resamples"), (0, 100001)),
                             (("bootstrap", "level"), ("0/1", "1/1", "1/0", "0.5")),
                             (("alpha",), ("2/1", "-1/2", "1/02", " 1/2")),
                             (("reruns", 0, "reason"), (" \t",))]:
            for value in values:
                with self.subTest(path=path, value=value), self.assertRaises(register.PlanError):
                    register.validate_plan(changed(self.plan, path, value))
        for key in ("time_ms", "turn_cap"):
            row = dict(self.rows[0], time_ms=1, turn_cap=1, elapsed_ms=0, turns_used=0)
            self.assertIsNone(receipt.validate_receipt(row))
            row[key] = 0
            with self.assertRaisesRegex(ValueError, "receipt_semantics"):
                receipt.validate_receipt(row)

    def test_status_controls_time_turns_and_error_detail(self):
        for status in ("finished", "turn_cap", "timeout", "infra_error"):
            infra = status == "infra_error"
            row = dict(self.rows[0], status=status, agent_claim=None, error="offline" if infra else None,
                       attribution=attribution.attribute(None if infra else False, lambda _: False))
            row.update(elapsed_ms=row["time_ms"], turns_used=row["turn_cap"])
            self.assertIsNone(register.audit(self.plan, [row, *self.rows[1:]]))
            for key, value, allowed in [
                ("turns_used", row["turn_cap"] - 1, status != "turn_cap"),
                ("turns_used", row["turn_cap"] + 1, False),
                ("elapsed_ms", row["time_ms"] + 1, status in ("timeout", "infra_error")),
                ("error", None if infra else "offline", False),
                ("error", "", False),
            ]:
                with self.subTest(status=status, key=key, value=value):
                    rows = [dict(row, **{key: value}), *self.rows[1:]]
                    if allowed:
                        self.assertIsNone(register.audit(self.plan, rows))
                    else:
                        with self.assertRaisesRegex(register.AuditError, "receipt_semantics"):
                            register.audit(self.plan, rows)

    def test_all_local_replay_triples_have_one_accepted_label(self):
        row = self.rows[0]
        for outcomes in product((False, None, True), repeat=3):
            replays = dict(zip(attribution.REPLAYS, outcomes, strict=True))
            info = attribution.attribute(False, replays.get)
            self.assertIsNone(register.audit(self.plan, [dict(row, attribution=info), *self.rows[1:]]))
            for label in attribution.LABELS:
                if label != info["label"]:
                    bad = dict(row, attribution=dict(info, label=label))
                    with self.subTest(outcomes=outcomes, label=label), self.assertRaises(register.AuditError):
                        register.audit(self.plan, [bad, *self.rows[1:]])

    def test_shuffled_rows_still_bind_budgets_and_attempt_identity(self):
        rng = random.Random(SEED)
        for seed in range(12):
            plan, rows = competition(seed, rng.randint(2, 5))
            rng.shuffle(rows)
            self.assertIsNone(register.audit(plan, rows))
            row = rng.choice(rows)
            for field in ("seed", "run_id", "turn_cap", "time_ms"):
                original = row[field]
                if isinstance(original, str):
                    row[field] = f"{int(original, 16) ^ 1:016x}"
                    reason = "receipt_attempt_mismatch"
                else:
                    row[field] += 1
                    reason = "receipt_budget_mismatch"
                self.assertIsNone(receipt.validate_receipt(row))
                with self.assertRaisesRegex(register.AuditError, reason):
                    register.audit(plan, rows)
                row[field] = original


class TaskValidationProperties(unittest.TestCase):
    """Exercise the real decision loop with scripted tree, exit, timeout and log data."""

    def setUp(self):
        self.task = SimpleNamespace(parent_tree="parent", commit_tree="commit")

    def scripted(self, runs, reruns):
        with patch.object(validate, "_run", side_effect=runs) as step:
            result = validate.validate(self.task, reruns=reruns)
        self.assertEqual([call.args[:2] for call in step.call_args_list],
                         [(self.task, side) for side, _, _ in result.runs])
        return result

    def test_invalid_rerun_count_never_starts_a_side(self):
        with patch.object(validate, "_run") as step:
            for value in (False, True, -1, 0, 1.0, 1.5, None, "2", *NONFINITE):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "reruns must be"):
                    validate.validate(self.task, reruns=value)
            step.assert_not_called()

    def test_seeded_transcripts_stop_at_first_bad_observation(self):
        rng = random.Random(SEED)
        for count in range(1, 6):
            runs = []
            for _ in range(count):
                runs.extend([("parent", rng.choice((1, 2, 3, 4, 6)), False, b""),
                             ("commit", 0, False, b"")])
            good = self.scripted(runs, count)
            self.assertTrue(good.ok)
            self.assertIsNone(good.reason)
            self.assertEqual(good.tree, "parent")
            self.assertEqual(good.runs, [r[:3] for r in runs])
            for pos, (side, code, _, _) in enumerate(runs):
                for bad, timeout in [(code, True), (0 if side == "parent" else 1, False),
                                     (5, False), (-1, False), (None, False), (True, False),
                                     (False, False), (float(code), False)]:
                    with self.subTest(count=count, pos=pos, bad=bad, timeout=timeout):
                        batch = runs[:pos] + [(side, bad, timeout, b"details")]
                        result = self.scripted(batch, count)
                        self.assertFalse(result.ok)
                        self.assertEqual(result.runs, [r[:3] for r in batch])
                        self.assertTrue(result.reason.startswith(f"run {pos // 2 + 1} of {count}"))
                        self.assertEqual("flaky" in result.reason, pos >= 2)
                        self.assertIn(side, result.reason)
                        self.assertEqual(result.reason, self.scripted(batch, count).reason)

    def test_tree_mismatch_precedes_timeout_and_exit_errors(self):
        pair = [("parent", 1, False, b""), ("commit", 0, False, b"")]
        for pos in range(6):
            batch = (pair * 3)[:pos] + [("other", 5, True, b"")]
            result = self.scripted(batch, 3)
            self.assertFalse(result.ok)
            self.assertEqual(len(result.runs), pos + 1)
            self.assertIn("other", result.reason)
            self.assertIn("pinned " + ("parent" if pos % 2 == 0 else "commit"), result.reason)

    def test_failure_log_is_bounded_in_decoded_characters(self):
        log = b"old" + b"\xc3\xa9" * 405 + b"\xff"
        result = self.scripted([("parent", 1, False, b""), ("commit", 2, False, log)], 1)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "run 1 of 1: hidden tests fail on the commit (exit 2): "
                         + "\xe9" * 399 + "\ufffd")


def damaged(doc):
    bad = deepcopy(doc)
    bad["extra"] = True
    bad["record_id"] = ""
    bad["suite"]["frozen"] = 1
    bad["environment"]["\u2603"] = None
    row = bad["trials"][0]
    row["engine"]["exit"] = False
    del row["usage"]["source"], row["usage"]["cache_read"]
    row["timing"]["engine_seconds"] = -1
    row["scratch"]["removed"] = 0
    return bad


EXPECTED = [
    "record: unknown fields ['extra']",
    "record.record_id: must be a non-empty string",
    "record.suite.frozen: must be true or false",
    "record.environment: unknown fields ['\u2603']",
    "record.trials[0].engine.exit: must be an integer or null",
    "record.trials[0].usage: missing ['cache_read', 'source']",
    "record.trials[0].timing.engine_seconds: must be a non-negative number or null",
    "record.trials[0].scratch.removed: must be true or false or null",
]


def diagnostics(doc, bad, plan, rows):
    valid = record.require_valid(record.loads(record.canonical_json(doc)))
    register.audit(plan, rows)
    try:
        register.validate_plan(dict(plan, k=False, alpha=""))
    except register.PlanError as exc:
        plan_error = str(exc)
    else:
        raise AssertionError("invalid plan accepted")
    try:
        register.audit(plan, [dict(rows[0], cost_micros=True), *rows[1:]])
    except register.AuditError as exc:
        audit_error = str(exc)
    else:
        raise AssertionError("invalid receipt accepted")
    return [valid["record_id"], record.validate(bad), plan_error, audit_error]


class DeterminismProperties(unittest.TestCase):
    def test_order_across_repeated_reads_and_member_permutations(self):
        rng = random.Random(SEED)
        bad = damaged(run_sample())
        for _ in range(24):
            for node in (bad, bad["trials"][0], bad["trials"][0]["usage"]):
                items = list(node.items())
                rng.shuffle(items)
                node.clear()
                node.update(items)
            first = record.validate(bad)
            self.assertEqual(first, EXPECTED)
            self.assertEqual(record.validate(bad), first)

    def test_hash_seeds_and_narrow_streams(self):
        script = (
            "import json, sys\n"
            "from eval.tests.tests_schema_strictness_and_validate_properties import "
            "competition, run_sample, damaged, diagnostics\n"
            "doc = run_sample()\n"
            "result = diagnostics(doc, damaged(doc), *competition())\n"
            "print(json.dumps([sys.flags.utf8_mode, result], ensure_ascii=True))\n"
        )
        for mode, flag, seed in [(0, "utf8=0", "42"), (1, "utf8", "719")]:
            env = dict(os.environ, LC_ALL="C", PYTHONCOERCECLOCALE="0", PYTHONHASHSEED=seed,
                       PYTHONIOENCODING="ascii:strict")
            env.pop("PYTHON_GIL", None)
            child = subprocess.run([sys.executable, "-B", "-X", flag, "-c", script], env=env,
                                   cwd=REPO_ROOT, capture_output=True, timeout=30)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertEqual(json.loads(child.stdout.decode("ascii")),
                             [mode, [f"\u03bb-{SEED}", EXPECTED, "k", "receipt_semantics"]])

    def test_concurrent_validation_of_shared_inputs_is_read_only(self):
        workers = 6
        start = Barrier(workers, timeout=30)
        docs = [run_sample(i, attempts=3, tasks=2) for i in range(workers)]
        cases = [(doc, damaged(doc), *competition(i, k=2)) for i, doc in enumerate(docs)]
        before = record.canonical_json(cases)

        def read(offset):
            start.wait()
            return [diagnostics(*cases[(i + offset) % workers]) for i in range(24)]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(read, range(workers), timeout=30))
        for offset, batch in enumerate(results):
            self.assertEqual(batch, [[f"\u03bb-{(i + offset) % workers}", EXPECTED, "k", "receipt_semantics"]
                                     for i in range(24)])
        self.assertEqual(record.canonical_json(cases), before)


if __name__ == "__main__":
    unittest.main()
