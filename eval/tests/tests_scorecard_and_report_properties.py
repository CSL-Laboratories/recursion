"""Offline properties of the competition tables, signed archive and JSON reports."""
from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))

from eval import analyze, record
from eval.competition import OFFLINE_FIXTURE_MARKER, attribution, receipt, supervisor
from eval.competition.task_protocol import TaskSpec
from eval.scorecard import bundle, register, stats, verify_bundle
from eval.tests import build_record, trial

KEY = register.EXAMPLE_FIXTURE_KEY
ARMS = ("base", "next", "third")
HOSTILE = ("<script>alert(1)</script>", "x|y", "`code`", "x\ny", "x\r\ny", "x\t", "x\0y", "x\x1b[31m",
           'x","y', "x\x7f", "x\u2603")
NOTE = "private-note " + " ".join(HOSTILE)


def _case(seed=23, *, count=5, k=3, errors=False):
    """Same task ids in distinct suites, with independently varied costs, outcomes and latencies."""
    rng = random.Random(seed)
    tasks = [TaskSpec(f"t{i // 2}", ("osworld", "terminal_bench")[i % 2], "1", f"{i:064x}",
                      "offline", 10000, 4, ("desktop_state", "file_state")[i % 2]) for i in range(count)]
    plan = register.make_plan(f"p-{seed}", ARMS, tasks, k, comparisons=[("next", "base"), ("third", "base")],
                              seed=f"{seed:016x}", resamples=61)
    specs = {(t.suite, t.id): t for t in tasks}
    rows = []
    for entry in plan["primary_attempts"]:
        task = specs[entry["suite"], entry["task_id"]]
        run = f"{supervisor.derive_seed(task, entry['attempt_index'], 'primary'):016x}"
        passed = not errors and rng.randrange(5) < 2
        cause = rng.choice((*attribution.REPLAYS, None))
        verdict = attribution.attribute(None if errors else passed, lambda kind: None if errors else kind == cause)
        rows.append(dict(entry, schema=supervisor.RECEIPT_SCHEMA, marker=OFFLINE_FIXTURE_MARKER,
                         task_digest=task.digest(), recipe_digest=task.recipe_digest, turn_cap=task.turns,
                         time_ms=task.time_ms, policy="fixture", attempt_kind="primary", rerun_reason=None,
                         run_id=run, seed=run, status="infra_error" if errors else "finished",
                         error="unavailable" if errors else None, passed=passed, agent_claim=None, turns_used=1,
                         attribution=verdict, elapsed_ms=rng.randrange(10001),
                         cost_micros=2**53 + rng.randrange(99)))
    return register.sign(plan, KEY), rows


def _shuffle_keys(value, rng):
    if isinstance(value, list):
        return [_shuffle_keys(v, rng) for v in value]
    if isinstance(value, dict):
        keys = list(value)
        rng.shuffle(keys)
        return {key: _shuffle_keys(value[key], rng) for key in keys}
    return value


def _csv_rows(tables, name):
    data = tables[f"tables/{name}.csv"]
    return list(csv.DictReader(io.StringIO(data.decode("ascii"), newline=""), strict=True))


def _ratio(num, den):
    value = Fraction(num, den)
    return f"{value.numerator}/{value.denominator}"


def _render(plan, rows):
    data = bundle.build_bundle(plan, rows, KEY)
    return data, receipt.canonical_json(verify_bundle.verify(data, KEY))


class RenderingProperties(unittest.TestCase):
    def test_receipt_permutations_preserve_tables_but_bind_evidence_order(self):
        for seed in (7, 39, 104):
            plan, rows = _case(seed)
            expected = bundle.build_tables(plan, rows)
            summary = receipt.canonical_json(receipt.summary_rows(rows))
            self.assertEqual(len(_csv_rows(expected, "summary")), 9)
            self.assertEqual(len(_csv_rows(expected, "comparisons")), 2)
            self.assertEqual(set(expected), set(bundle.TABLES))
            rng = random.Random(seed)
            for i in range(8):
                with self.subTest(seed=seed, permutation=i):
                    permuted = rng.sample(rows, len(rows))
                    self.assertNotEqual(permuted, rows)
                    self.assertEqual(receipt.canonical_json(receipt.summary_rows(permuted)), summary)
                    self.assertEqual(bundle.build_tables(plan, iter(permuted)), expected)
            # The archive records the sequence, even when every score is unchanged.
            first = bundle.bundle_entries(plan, rows, KEY)
            other = bundle.bundle_entries(plan, permuted, KEY)
            for name in bundle.TABLES:
                self.assertEqual(other[name], first[name])
                checksum = hashlib.sha256(expected[name]).hexdigest()
                line = f"{checksum}  {name}".encode("ascii")
                for entries in (first, other):
                    self.assertIn(line, entries["SHA256SUMS"].splitlines())
            for name in ("receipts.jsonl", "merkle.json", "SHA256SUMS", "manifest.json"):
                self.assertNotEqual(other[name], first[name], name)

    def test_nested_key_insertion_order_preserves_archive_and_verification(self):
        plan, rows = _case()
        data, report = _render(plan, rows)
        self.assertEqual(json.loads(report), dict(ok=True, receipts=len(rows), plan_id=plan["plan_id"],
                                                 merkle_root=receipt.merkle_root(rows),
                                                 competition_frozen_sha256=bundle.frozen_digest()))
        rng = random.Random(911)
        for i in range(9):
            with self.subTest(permutation=i):
                signed = _shuffle_keys(plan, rng)
                changed = _shuffle_keys(rows, rng)
                self.assertNotEqual(list(changed[0]), list(rows[0]))
                self.assertTrue(any(list(a["attribution"]) != list(b["attribution"])
                                    for a, b in zip(changed, rows)))
                actual, replay = _render(signed, changed)
                self.assertEqual(hashlib.sha256(actual).digest(), hashlib.sha256(data).digest())
                self.assertEqual(actual, data)
                self.assertEqual(replay, report)

    def test_concurrent_build_and_replay_share_no_rendering_state(self):
        cases = [_case(i, errors=i == 2) for i in range(3)]
        before = receipt.canonical_json(cases)
        expected = [_render(*case) for case in cases]
        self.assertEqual(len(set(expected)), len(cases))
        start = threading.Barrier(6, timeout=30)

        def worker(index):
            start.wait()
            return [_render(*cases[(index + offset) % 3]) for offset in range(4)]

        with ThreadPoolExecutor(max_workers=start.parties) as pool:
            for i, results in enumerate(pool.map(worker, range(start.parties))):
                self.assertEqual(results, [expected[(i + j) % 3] for j in range(4)])
        self.assertEqual(receipt.canonical_json(cases), before)


class ArithmeticProperties(unittest.TestCase):
    def test_every_summary_cell_against_planned_counts_and_exact_cost(self):
        # With exactly k primaries per task, pass@k is the fraction of tasks with any pass.
        for seed, k in ((53, 1), (11, 2), (77, 7)):
            plan, rows = _case(seed, count=7, k=k)
            actual = _csv_rows(bundle.build_tables(plan, rows), "summary")
            expected = []
            for arm in sorted(ARMS):
                for suite in ("all", "osworld", "terminal_bench"):
                    group = [r for r in rows if r["arm"] == arm and suite in ("all", r["suite"])]
                    tasks = [t for t in plan["tasks"] if suite in ("all", t["suite"])]
                    passes = [r for r in group if r["passed"]]
                    solved = {(r["suite"], r["task_id"]) for r in passes}
                    cost = sum(r["cost_micros"] for r in group)
                    labels = [r["attribution"]["label"] for r in group]
                    expected.append(dict(arm=arm, suite=suite, tasks=str(len(tasks)), attempts=str(len(tasks) * k),
                                         passes=str(len(passes)), k=str(k),
                                         pass_at_1=_ratio(len(passes), len(group)),
                                         pass_at_k=_ratio(len(solved), len(tasks)),
                                         p99_ms=str(max(r["elapsed_ms"] for r in group)),  # fewer than 100
                                         cost_per_success=_ratio(cost, len(passes)) if passes else "none",
                                         **{label: str(labels.count(label)) for label in attribution.LABELS}))
            self.assertEqual(actual, expected, seed)

    def test_p99_csv_changes_rank_at_hundred_attempt_boundary(self):
        for k, rank in ((99, 99), (100, 99), (101, 100)):
            plan, rows = _case(count=1, k=k)
            for row in rows:
                row["elapsed_ms"] = 3 * (k - row["attempt_index"])
            random.Random(k).shuffle(rows)
            summary = _csv_rows(bundle.build_tables(plan, rows), "summary")
            self.assertEqual([r["p99_ms"] for r in summary], [str(rank * 3)] * 6)

    def test_bootstrap_nearest_ranks_either_side_of_exact_half_level(self):
        # Paired differences in sevenths are 0, 1, 3, 7. Enumerate the sampled
        # sums independently of the bootstrap's scaling and quantile code.
        seed = b"ordinal"
        stream = stats.CounterStream(seed)
        sums = sorted(sum((0, 1, 3, 7)[stream.below(4)] for _ in range(4)) for _ in range(20))
        self.assertLess(sums[4], sums[5])
        self.assertLess(sums[14], sums[15])
        a = [Fraction(x, 7) for x in (2, 5, 4, 7)]
        b = [Fraction(x, 7) for x in (2, 4, 1, 0)]
        # At level 1/2 the two one-based ranks are exactly 5 and 15.
        for delta, low, high in ((-1, 6, 15), (0, 5, 15), (1, 5, 16)):
            level = Fraction(1, 2) + Fraction(delta, 2**60)
            out = stats.paired_bootstrap(a, b, seed=seed, resamples=20, level=level)
            self.assertEqual(out["estimate"], Fraction(11, 28))
            self.assertEqual(out["percentile"], (Fraction(sums[low - 1], 28), Fraction(sums[high - 1], 28)))

    def test_comparison_csv_distinguishes_percentile_and_bca_bounds(self):
        plan, rows = _case(seed=366, count=4, k=7)
        index = {(t["suite"], t["task_id"]): i for i, t in enumerate(plan["tasks"])}
        wins = {"base": (7, 2, 1, 0), "next": (5, 1, 2, 7), "third": (0, 1, 2, 2)}
        for row in rows:
            task = index[row["suite"], row["task_id"]]
            passed = row["attempt_index"] < wins[row["arm"]][task]
            row.update(passed=passed, attribution=attribution.attribute(passed, lambda _: False))

        # Differences in sevenths are (-2, -1, 1, 7) and (-7, -1, 1, 2).
        # Each counter block gives four indices (uint64 big-endian mod 4).
        # Of 61 sums, (below, tied) counts are (29, 6) and (21, 9). With
        # half-weight ties and leave-one-out accelerations +/-0.07069339,
        # BCa ranks are (4, 61) and (1, 56), versus (2, 60) for percentiles.
        # Read the sorted sums at those one-based ranks and divide by 4 * 7.
        fields = ("candidate", "mean_diff", "pct_lo", "pct_hi", "bca_lo", "bca_hi")
        comparisons = _csv_rows(bundle.build_tables(plan, rows), "comparisons")
        self.assertEqual([tuple(row[f] for f in fields) for row in comparisons], [
            ("next", "5/28", "-3/14", "4/7", "-5/28", "11/14"),
            ("third", "-5/28", "-4/7", "1/4", "-11/14", "3/14"),
        ])

    def test_first_attempt_test_and_all_attempt_intervals_at_holm_cutoff(self):
        plan, rows = _case(count=6, k=3, errors=True)
        for row in rows:
            # Six discordances in attempt zero for next. Only later wins for third.
            if (row["arm"] == "next" and row["attempt_index"] == 0 or
                    row["arm"] == "third" and row["attempt_index"] > 0):
                row.update(status="finished", error=None, passed=True,
                           attribution=attribution.attribute(True, lambda _: False))
        # 2 / 2**6, adjusted for two comparisons. All three alphas round to the same float.
        for delta, decision in ((-1, "no"), (0, "yes"), (1, "yes")):
            alpha = _ratio(2**56 + delta, 2**60)
            signed = register.sign(dict(plan, alpha=alpha), KEY)
            first, second = _csv_rows(bundle.build_tables(signed, rows), "comparisons")
            for row, arm, diff in ((first, "next", "1/3"), (second, "third", "2/3")):
                self.assertEqual(json.loads(row["comparison"]), [arm, "base"])
                self.assertEqual(row["alpha"], alpha)
                for field in ("mean_diff", "pct_lo", "pct_hi", "bca_lo", "bca_hi"):
                    self.assertEqual(row[field], diff, field)
            fields = ("n10", "n01", "mcnemar_p", "holm_adjusted_p", "holm_reject")
            self.assertEqual(tuple(first[f] for f in fields), ("6", "0", "1/32", "1/16", decision))
            self.assertEqual(tuple(second[f] for f in fields), ("0", "0", "1/1", "1/1", "no"))


class InputProperties(unittest.TestCase):
    def test_hostile_names_refused_before_rendering(self):
        plan, rows = _case(count=1, k=1)
        for payload in HOSTILE:
            name = "ok" + payload
            for field, code in (("arm", "arms"), ("task_id", "task_keys"), ("plan_id", "plan_id")):
                names = dict(plan_id="ok", arm="base", task_id="t0")
                names[field] = name
                task = dict(plan["tasks"][0], task_id=names["task_id"])
                with self.subTest(field=field, payload=payload), self.assertRaisesRegex(
                        register.PlanError, f"^{code}$"):
                    register.make_plan(names["plan_id"], [names["arm"], "next"], [task], 1)
            for field in ("arm", "task_id"):
                with self.subTest(receipt=field, payload=payload), self.assertRaisesRegex(
                        register.AuditError, "^primary_missing$"):
                    bundle.build_bundle(plan, [dict(rows[0], **{field: name}), *rows[1:]], KEY)
            with self.assertRaisesRegex(register.AuditError, "^receipt_keys$"):
                bundle.build_tables(plan, [dict(rows[0], notes=payload), *rows[1:]])

    def test_free_text_is_confined_to_json_and_rerun_cannot_change_scores(self):
        plan, rows = _case(errors=True)
        expected = bundle.build_tables(plan, rows)
        rerun = dict(plan["primary_attempts"][0], reason=NOTE)
        signed = register.sign(dict(plan, reruns=[rerun]), KEY)
        rows[0]["error"] = NOTE
        rows.insert(0, dict(rows[0], attempt_kind="rerun", rerun_reason=NOTE, status="finished", error=None,
                            passed=True, attribution=attribution.attribute(True, lambda _: False),
                            cost_micros=10**30))
        entries = bundle.bundle_entries(signed, rows, KEY)
        self.assertEqual(json.loads(entries["plan.json"])["reruns"][0]["reason"], NOTE)
        evidence = entries["receipts.jsonl"]
        self.assertEqual(evidence.count(b"\n"), len(rows))
        self.assertEqual([json.loads(line) for line in evidence.splitlines()], rows)
        for name in ("plan.json", "receipts.jsonl"):
            self.assertIn(json.dumps(NOTE).encode("ascii"), entries[name])
            self.assertTrue(all(32 <= ch <= 126 or ch == 10 for ch in entries[name]))
        for name in bundle.TABLES:
            self.assertEqual(entries[name], expected[name])
        report = verify_bundle.verify(bundle.zip_bytes(entries), KEY)
        self.assertEqual(report["receipts"], len(rows))
        for token in ("private-note", "<script>", "|", "`", "\\u001b"):
            self.assertNotIn(token, json.dumps(report))

    def test_all_infrastructure_failures_have_zero_rates_and_undefined_cost(self):
        plan, rows = _case(errors=True)
        tables = bundle.build_tables(plan, rows)
        summary = _csv_rows(tables, "summary")
        self.assertEqual(len(summary), 9)
        for row in summary:
            self.assertEqual(row["unknown"], row["attempts"])
            self.assertEqual((row["passes"], row["pass_at_1"], row["pass_at_k"], row["cost_per_success"]),
                             ("0", "0/1", "0/1", "none"))
        comparisons = _csv_rows(tables, "comparisons")
        self.assertEqual(len(comparisons), 2)
        for row in comparisons:
            self.assertEqual((row["mcnemar_p"], row["holm_adjusted_p"], row["holm_reject"]), ("1/1", "1/1", "no"))
            for field in ("mean_diff", "pct_lo", "pct_hi", "bca_lo", "bca_hi"):
                self.assertEqual(row[field], "0/1")

    def test_empty_and_nonfinite_values_cannot_reach_tables(self):
        plan, rows = _case(count=1, k=1)
        self.assertEqual(receipt.summary_rows([]), [])
        with self.assertRaisesRegex(register.AuditError, "^primary_missing$"):
            bundle.build_tables(plan, [])
        for change, code in ((dict(tasks=[]), "tasks"), (dict(k=0), "k")):
            with self.assertRaisesRegex(register.PlanError, f"^{code}$"):
                bundle.build_tables(dict(plan, **change), [])
        for value in (float("nan"), float("inf"), float("-inf")):
            for field in ("time_ms", "elapsed_ms", "cost_micros", "turn_cap", "turns_used", "attempt_index"):
                with self.subTest(value=value, field=field), self.assertRaisesRegex(
                        register.AuditError, "^receipt_semantics$"):
                    bundle.build_tables(plan, [dict(rows[0], **{field: value}), *rows[1:]])
            for field, code in (("alpha", "alpha"), ("level", "bootstrap_level"),
                                ("resamples", "bootstrap_resamples")):
                with self.subTest(value=value, field=field), self.assertRaisesRegex(
                        register.PlanError, f"^{code}$"):
                    register.make_plan("ok", ARMS, plan["tasks"], 1, **{field: value})

    def test_verifier_cli_refuses_bad_evidence_without_traceback(self):
        plan, rows = _case(count=1, k=1)
        entries = bundle.bundle_entries(plan, rows, KEY)
        cases = [(b"", "audit:primary_missing")]
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            original = str(rows[0]["cost_micros"]).encode("ascii")
            bad = entries["receipts.jsonl"].replace(b'"cost_micros":' + original, b'"cost_micros":' + token, 1)
            self.assertNotEqual(bad, entries["receipts.jsonl"])
            cases.append((bad, "malformed_bundle"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "card.zip"
            for evidence, reason in cases:
                # Authenticate the altered bytes so the refusal comes from parsing or audit.
                altered = dict(entries, **{"receipts.jsonl": evidence})
                altered["SHA256SUMS"] = bundle.sha256sums(altered)
                manifest = bundle.manifest_for(altered, plan, rows, KEY, register.EXAMPLE_KEY_ID)
                altered["manifest.json"] = receipt.canonical_json(manifest) + b"\n"
                path.write_bytes(bundle.zip_bytes(altered))
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = verify_bundle.main([str(path), "--fixture-key"])
                self.assertEqual((status, out.getvalue(), err.getvalue()), (1, f"REFUSED {reason}\n", ""))


class ReportProperties(unittest.TestCase):
    def test_shuffled_trials_preserve_canonical_summary_and_paired_report(self):
        rng = random.Random(896)
        ids = [f"task-{n}" for n in range(6)]
        records = []
        for run, arm in (("a", "direct"), ("b", "recursion")):
            trials = [trial(task, i, rng.choice(("pass", "fail", "vendor_limit")), record_id=run,
                            claimed=bool(rng.randrange(2)), wall=rng.randrange(50) / 4)
                      for task in ids for i in range(1, 5)]
            records.append(build_record(trials, attempts=4, arm=arm, record_id=run,
                                        clusters={t: str(i % 2) for i, t in enumerate(ids)}))

        def report(a, b):
            settings = dict(seed=322, resamples=1000)
            return receipt.canonical_json({"summaries": [analyze.summarize(r, **settings) for r in (a, b)],
                                           "paired": analyze.compare(a, b, **settings)})

        baseline = report(*records)
        decoded = json.loads(baseline)
        self.assertEqual(decoded["paired"]["pass_hat_k"]["tasks"], len(ids))
        self.assertNotEqual(decoded["paired"]["pass_at_1"]["mean_difference"], 0)
        self.assertIsNotNone(decoded["summaries"][0]["headline"]["intervals_pass_hat_k"]["clustered"])
        for i in range(5):
            shuffled = _shuffle_keys(records, rng)
            for original, changed in zip(records, shuffled):
                rng.shuffle(changed["trials"])
                self.assertNotEqual(original["trials"], changed["trials"])
            self.assertEqual(report(*shuffled), baseline, i)

    def test_no_estimable_trials_and_invalid_records(self):
        rows = [trial("t", i, "vendor_limit") for i in range(1, 4)]
        data = build_record(rows)
        summary = analyze.summarize(data)
        self.assertEqual(summary["bounds_pass_hat_k"], {"excluded_as_failed": 0.0, "excluded_as_passed": 1.0})
        valid = summary["valid_runs_only"]
        self.assertEqual((valid["tasks_counted"], valid["not_estimable"]), (0, ["t"]))
        self.assertIsNone(valid["pass_at_1"])
        self.assertIsNone(valid["pass_hat_k"])
        self.assertIsNone(summary["usage"]["cost_per_resolved"])
        self.assertIsNone(summary["false_done"]["rate"])
        self.assertEqual(summary["wall_seconds"]["resolved"], {"trials": 0, "p50": None, "p95": None})
        with self.assertRaisesRegex(ValueError, "planned attempts"):
            analyze.summarize(dict(data, trials=[]))
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "wall_seconds"):
                analyze.summarize(build_record([trial("t", 1, "pass", wall=value)], k=1, attempts=1))

    def _run(self, mode, *args, stdin=b""):
        env = dict(os.environ, LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0",
                   PYTHONHASHSEED="781" if mode == "utf8" else "123")
        # Windows and macOS may still use a wide encoding in the C locale.
        env["PYTHONIOENCODING"] = "ascii:strict" if mode == "utf8=0" else "utf-8:strict"
        done = subprocess.run([sys.executable, "-B", "-X", mode, *args], input=stdin, capture_output=True,
                              cwd=ROOT, env=env, timeout=30)
        self.assertEqual((done.returncode, done.stderr), (0, b""), (mode, args))
        return done.stdout

    def test_archive_bytes_and_verifier_stdout_across_locales(self):
        plan, rows = _case(errors=True)
        rows[0]["error"] = NOTE
        expected = bundle.build_bundle(plan, rows, KEY)
        report = verify_bundle.verify(expected, KEY)
        command = (
            "import json, sys\n"
            "from eval.scorecard import bundle, register\n"
            "plan, rows = json.load(sys.stdin.buffer)\n"
            "sys.stdout.buffer.write(bundle.build_bundle(plan, rows, register.EXAMPLE_FIXTURE_KEY))\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "card.zip"
            for mode in ("utf8=0", "utf8"):
                with self.subTest(mode=mode):
                    archive = self._run(mode, "-c", command, stdin=receipt.canonical_json([plan, rows]))
                    self.assertEqual(archive, expected)
                    path.write_bytes(archive)
                    output = self._run(mode, "-m", "eval.scorecard.verify_bundle", str(path), "--fixture-key")
                    self.assertEqual(output, (json.dumps(report, sort_keys=True) + os.linesep).encode("ascii"))

    def test_cli_preserves_exact_rates_across_locales(self):
        # Both rates and their mean are exact in binary and at four decimal places.
        tasks = ("a\u2603", "b\u00e9")
        rows = [trial(task, i, "pass" if i <= wins else "fail")
                for task, wins in zip(tasks, (1, 3)) for i in range(1, 17)]
        rows[-1]["error"]["detail"] = NOTE
        data = build_record(rows, k=1, attempts=16)
        full = analyze.summarize(data, resamples=1000)
        self.assertEqual(full["headline"]["per_task_pass_hat_k"], dict(zip(tasks, (1 / 16, 3 / 16))))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "record.json"
            path.write_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8"))
            outputs = [self._run(mode, "-m", "eval.analyze", str(path), "--resamples", "1000")
                       for mode in ("utf8=0", "utf8")]
        self.assertEqual(outputs[0], outputs[1])
        self.assertTrue(outputs[0].isascii())
        self.assertNotIn(b"private-note", outputs[0])
        self.assertNotIn(b"<script>", outputs[0])
        summary, = record.loads(outputs[0])["summaries"]
        self.assertEqual(summary["headline"]["per_task_pass_hat_k"], dict(zip(tasks, (0.0625, 0.1875))))
        self.assertEqual(summary["headline"]["pass_at_1"], 0.125)


if __name__ == "__main__":
    unittest.main()
