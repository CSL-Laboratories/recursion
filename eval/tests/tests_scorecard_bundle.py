"""PR-W4.1: the pre-registered plan, the exact statistics, the reproducible bundle and its offline verifier."""
from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import io
import itertools
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock
from fractions import Fraction
from pathlib import Path

from eval.competition import supervisor
from eval.competition.adapters import ReferencePolicy, all_adapters
from eval.competition.receipt import canonical_json
from eval.scorecard import bundle, register, stats, verify_bundle

KEY = register.EXAMPLE_FIXTURE_KEY
# Pinned across Windows and Linux, 3.12 and 3.14t (-X gil=0), and any PYTHONHASHSEED.
GOLDEN_BUNDLE_SHA256 = '8a2227a6540a5db970287b03d8ad970f07e1252bbc5d96174ee215bdb99bf670'


@functools.lru_cache(maxsize=1)
def _fixture_text() -> str:
    adapters = all_adapters()
    receipts = []
    for arm, permille, workers in (("baseline", 450, 1), ("candidate", 150, 8)):
        policy = ReferencePolicy(adapters, fail_permille=permille, name=arm, cost_base=40 if arm < "c" else 55)
        receipts += supervisor.run_suite(adapters, policy, arm=arm, k=3, workers=workers)
    tasks = [(task.suite, task.id, task.digest(), task.recipe_digest)
             for adapter in adapters for task in adapter.tasks()]
    plan = register.make_plan("fixture-plan", ["baseline", "candidate"], tasks, 3,
                              comparisons=[["candidate", "baseline"]], resamples=300)
    return json.dumps({"plan": register.sign(plan, KEY), "receipts": receipts})


def fixture():
    """A fresh copy of the signed plan and the receipts of two fixture arms."""
    data = json.loads(_fixture_text())
    return data["plan"], data["receipts"]


def rezip(entries: dict) -> bytes:
    return bundle.zip_bytes(entries)


def resign(entries: dict, key: bytes = KEY) -> None:
    """Rebuild SHA256SUMS and the signed manifest over the entries, as a key holder could."""
    entries["SHA256SUMS"] = bundle.sha256sums(entries)
    manifest = json.loads(entries["manifest.json"])
    manifest["sha256sums_sha256"] = hashlib.sha256(entries["SHA256SUMS"]).hexdigest()
    entries["manifest.json"] = canonical_json(register.sign(manifest, key)) + b"\n"


class ScorecardTests(unittest.TestCase):
    def assertRefused(self, data: bytes, code: str, key: bytes = KEY):
        with self.assertRaises(verify_bundle.VerifyError) as caught:
            verify_bundle.verify(data, key)
        self.assertEqual(str(caught.exception).split(":")[0], code)

    def tests_scorecard_receipt_semantics(self):
        plan, receipts = fixture()
        variants = [{"cost_micros": x} for x in (-1, float("nan"), float("inf"), True)]
        variants += [{"elapsed_ms": -1}, {"passed": 1}, {"status": "invented"},
                     {"attribution": {}}, {"attempt_kind": "invented"}, {"task_digest": "bad"},
                     {"recipe_digest": "f" * 64}, {"status": "timeout", "passed": True},
                     {"agent_claim": "true"}, {"turns_used": 10000}]
        for changes in variants:
            with self.subTest(changes=changes):
                rows = copy.deepcopy(receipts)
                rows[0].update(changes)
                with self.assertRaises(register.AuditError):
                    register.audit(plan, rows)
        from eval.competition.receipt import cost_per_success
        for cost in (-1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                cost_per_success([{"cost_micros": cost, "passed": True}])

    def tests_scorecard_manifest_bindings(self):
        plan, receipts = fixture()
        for field, value, code in (("competition_frozen_sha256", "not-a-digest", "competition_frozen_digest"),
                                   ("disclaimer", "public score", "disclaimer")):
            entries = bundle.bundle_entries(plan, receipts, KEY)
            manifest = json.loads(entries["manifest.json"])
            manifest[field] = value
            entries["manifest.json"] = canonical_json(register.sign(manifest, KEY)) + b"\n"
            self.assertRefused(rezip(entries), code)
        entries = bundle.bundle_entries(plan, receipts, KEY)
        manifest = json.loads(entries["manifest.json"])
        manifest["signature"]["key_id"] = "different"
        entries["manifest.json"] = canonical_json(manifest) + b"\n"
        self.assertRefused(rezip(entries), "manifest_signature_invalid")
        signed = register.sign({"test": 1}, KEY, "custom")
        self.assertFalse(register.signature_ok(signed, KEY))
        self.assertTrue(register.signature_ok(signed, KEY, "custom"))
        signed["signature"]["key_id"] = "changed"
        self.assertFalse(register.signature_ok(signed, KEY, "changed"))

    def tests_scorecard_seed_and_comparison_identity(self):
        task_ref = ("terminal_bench", "t", "0" * 64, "1" * 64)
        with self.assertRaisesRegex(register.PlanError, "bootstrap_seed"):
            register.make_plan("odd", ["a", "b"], [task_ref], 1, seed="a" * 17)
        arms = ["a-vs-b", "c", "a", "b-vs-c"]
        plan = register.make_plan("pairs", arms, [task_ref], 1,
                                  comparisons=[["a-vs-b", "c"], ["a", "b-vs-c"]], resamples=5)
        rows = [{**entry, "attempt_kind": "primary", "passed": True} for entry in plan["primary_attempts"]]
        with mock.patch.object(stats, "paired_bootstrap", wraps=stats.paired_bootstrap) as boot:
            comparisons = bundle.comparison_rows(plan, rows)
        self.assertEqual(len({r["comparison"] for r in comparisons}), 2)
        self.assertNotEqual(boot.call_args_list[0].kwargs["seed"], boot.call_args_list[1].kwargs["seed"])

    def tests_scorecard_plan_pins_task_digests(self):
        plan, receipts = fixture()
        # Changing a task's digest/recipe across ALL receipts after signing the plan is still refused.
        tampered = copy.deepcopy(receipts)
        for r in tampered:
            if (r["suite"], r["task_id"]) == ("terminal_bench", "tb-count"):
                r["task_digest"] = "f" * 64
                r["recipe_digest"] = "e" * 64
        with self.assertRaisesRegex(register.AuditError, "receipt_digest_mismatch"):
            register.audit(plan, tampered)
        entries = bundle.bundle_entries(plan, receipts, KEY)
        entries["receipts.jsonl"] = b"".join(canonical_json(r) + b"\n" for r in tampered)
        resign(entries)
        self.assertRefused(rezip(entries), "audit")

    def tests_scorecard_extreme_confidence(self):
        for a, b in (([1, 1], [0, 0]), ([0, 1, 2], [1, 0, 0])):
            out = stats.paired_bootstrap(a, b, resamples=20, seed=b"test",
                                         level=Fraction(999999999999999999, 1000000000000000000))
            self.assertLessEqual(out["bca"][0], out["bca"][1])
        self.assertEqual(stats.paired_bootstrap([1], [0], resamples=1, seed=b"x")["bca"], (1, 1))

    def tests_scorecard_cli_key_and_size(self):
        plan, receipts = fixture()
        key = b" \tkey\r\n"
        plan = register.sign(plan, key)
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "key").write_bytes(key)
            (root / "bundle").write_bytes(bundle.build_bundle(plan, receipts, key))
            args = [str(root / "bundle"), "--key-file", str(root / "key")]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify_bundle.main(args), 0)
            with mock.patch.object(verify_bundle, "MAX_BUNDLE_BYTES", 8), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(verify_bundle.main(args), 1)
            self.assertIn("REFUSED bundle_size", output.getvalue())

    def tests_scorecard_plan_directory_durability(self):
        plan, _ = fixture()
        for platform, expected in (("posix", [41, 42]), ("nt", [41])):
            with mock.patch.object(register.os, "name", platform), \
                    mock.patch.object(register.os, "O_DIRECTORY", 65536, create=True), \
                    mock.patch.object(register.os, "open", side_effect=[41, 42]), \
                    mock.patch.object(register.os, "write", side_effect=lambda fd, data: len(data)), \
                    mock.patch.object(register.os, "fsync") as sync, \
                    mock.patch.object(register.os, "close") as release:
                register.write_plan("plan.json", plan, KEY)
            self.assertEqual([call.args[0] for call in sync.call_args_list], expected)
            self.assertEqual([call.args[0] for call in release.call_args_list], expected)

    def tests_scorecard_cli_read_bound(self):
        stream = io.BytesIO(b"x" * 50)
        with mock.patch.object(verify_bundle, "MAX_BUNDLE_BYTES", 8), \
                mock.patch.object(Path, "open", return_value=contextlib.nullcontext(stream)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify_bundle.main(["bundle.zip", "--fixture-key"]), 1)
        self.assertEqual(stream.tell(), 9)

    def tests_scorecard_malformed_inputs(self):
        plan, receipts = fixture()
        for value in ("\u00e9" * 64, "z" * 64, [], None):
            entries = bundle.bundle_entries(plan, receipts, KEY)
            manifest = json.loads(entries["manifest.json"])
            manifest["signature"]["value"] = value
            entries["manifest.json"] = canonical_json(manifest) + b"\n"
            self.assertRefused(rezip(entries), "manifest_signature_invalid")
        for data in (b"not a zip", b"PK\x03\x04", b""):
            with self.assertRaises(verify_bundle.VerifyError):
                verify_bundle.verify(data, KEY)
        entries = bundle.bundle_entries(plan, receipts, KEY)
        entries["manifest.json"] = b'{"x":NaN}\n'
        with self.assertRaises(verify_bundle.VerifyError):
            verify_bundle.verify(rezip(entries), KEY)
        entries = bundle.bundle_entries(plan, receipts, KEY)
        corrupt = bytearray(rezip(entries))
        offset = corrupt.index(entries["NOTICE.txt"])
        corrupt[offset] ^= 1
        with self.assertRaises(verify_bundle.VerifyError):
            verify_bundle.verify(bytes(corrupt), KEY)

    def tests_scorecard_mcnemar_hand_values(self):
        concordant = [(True, True)] * 3 + [(False, False)] * 4
        for b, c, expected in ((5, 0, Fraction(1, 16)), (5, 1, Fraction(7, 32)), (6, 2, Fraction(37, 128)),
                               (0, 5, Fraction(1, 16)), (0, 0, Fraction(1)), (3, 3, Fraction(1))):
            pairs = [(True, False)] * b + [(False, True)] * c + concordant
            result = stats.mcnemar_exact(pairs)
            self.assertEqual((result["n10"], result["n01"], result["p"]), (b, c, expected), (b, c))

    def tests_scorecard_holm_ties(self):
        rows = [("b", Fraction(1, 100)), ("a", Fraction(1, 100)), ("c", Fraction(1, 30)), ("d", Fraction(1, 2))]
        expected = [("a", Fraction(1, 25), True), ("b", Fraction(1, 25), True), ("c", Fraction(1, 15), False),
                    ("d", Fraction(1, 2), False)]
        for order in itertools.permutations(rows):
            out = stats.holm(list(order), Fraction(1, 20))
            self.assertEqual([(r["name"], r["adjusted"], r["reject"]) for r in out], expected)
        both = stats.holm([("y", Fraction(3, 100)), ("x", Fraction(3, 100))], Fraction(1, 20))
        self.assertEqual([(r["name"], r["adjusted"], r["reject"]) for r in both],
                         [("x", Fraction(3, 50), False), ("y", Fraction(3, 50), False)])
        both = stats.holm([("y", Fraction(1, 50)), ("x", Fraction(1, 50))], Fraction(1, 20))
        self.assertEqual([r["reject"] for r in both], [True, True])
        for out in (stats.holm(rows, Fraction(1, 20)), both):
            self.assertTrue(all(r["reject"] == (r["adjusted"] <= Fraction(1, 20)) for r in out))
        with self.assertRaises(ValueError):
            stats.holm([("a", Fraction(1, 2)), ("a", Fraction(1, 3))], Fraction(1, 20))

    def tests_scorecard_bootstrap_paired(self):
        base = [0, 10, 3, 50, 7, 100, 2, 33, 1, 64]
        shifted = [x + 1 for x in base]
        result = stats.paired_bootstrap(shifted, base, resamples=500, seed=b"paired")
        self.assertEqual(result["estimate"], 1)
        self.assertEqual(result["percentile"], (1, 1))
        self.assertEqual(result["bca"], (1, 1))
        noisy = [Fraction(x % 4, 3) for x in base]
        one = stats.paired_bootstrap(noisy, base[::-1], resamples=400, seed=b"s1")
        self.assertEqual(one, stats.paired_bootstrap(noisy, base[::-1], resamples=400, seed=b"s1"))
        self.assertNotEqual(one["percentile"], stats.paired_bootstrap(noisy, base[::-1], resamples=400,
                                                                      seed=b"s2")["percentile"])
        self.assertLessEqual(one["percentile"][0], one["percentile"][1])
        self.assertLessEqual(one["bca"][0], one["bca"][1])
        stream = stats.CounterStream(b"x")
        draws = [stream.below(7) for _ in range(7000)]
        self.assertEqual(set(draws), set(range(7)))
        self.assertTrue(all(800 < draws.count(v) < 1200 for v in range(7)))
        with self.assertRaises(ValueError):
            stats.paired_bootstrap([1, 2], [1], resamples=10, seed=b"x")

    def tests_scorecard_missing_primary_refused(self):
        plan, receipts = fixture()
        register.audit(plan, receipts)
        dropped = [r for r in receipts if not (r["arm"] == "candidate" and r["task_id"] == "swe-add"
                                               and r["attempt_index"] == 2)]
        self.assertEqual(len(dropped), len(receipts) - 1)
        with self.assertRaises(register.AuditError) as caught:
            register.audit(plan, dropped)
        self.assertEqual(str(caught.exception), "primary_missing")
        with self.assertRaises(register.AuditError):
            bundle.build_bundle(plan, dropped, KEY)
        short = {key: value for key, value in plan.items() if key != "signature"}
        short["primary_attempts"] = short["primary_attempts"][1:]
        with self.assertRaises(register.PlanError) as caught:
            register.validate_plan(short)
        self.assertEqual(str(caught.exception), "primary_attempt_missing")
        with self.assertRaises(register.AuditError):
            register.audit(plan, receipts + [receipts[0]])

    def tests_scorecard_rerun_needs_reason(self):
        plan, receipts = fixture()
        body = {key: value for key, value in plan.items() if key != "signature"}
        entry = {"arm": "baseline", "suite": "osworld", "task_id": "os-dark-mode", "attempt_index": 1}
        for bad, code in (({**entry, "reason": ""}, "rerun_reason_missing"),
                          ({**entry, "reason": "   "}, "rerun_reason_missing"), (dict(entry), "rerun_keys"),
                          ({**entry, "attempt_index": 9, "reason": "host lost"}, "rerun_unplanned_attempt")):
            with self.subTest(code), self.assertRaises(register.PlanError) as caught:
                register.validate_plan({**body, "reruns": [bad]})
            self.assertEqual(str(caught.exception), code)
        planned = register.validate_plan({**body, "reruns": [{**entry, "reason": "host lost"}]})
        rerun = next(dict(r) for r in receipts if register.attempt_key(r) == register.attempt_key(entry))
        rerun.update(attempt_kind="rerun", rerun_reason="host lost")
        register.audit(planned, receipts + [rerun])
        for reason, code in ((None, "rerun_reason_missing"), ("", "rerun_reason_missing"),
                             ("other reason", "rerun_not_preregistered")):
            with self.subTest(reason), self.assertRaises(register.AuditError) as caught:
                register.audit(planned, receipts + [{**rerun, "rerun_reason": reason}])
            self.assertEqual(str(caught.exception), code)
        with self.assertRaises(register.AuditError):
            register.audit(plan, receipts + [rerun])  # not in this plan at all

    def tests_scorecard_table_edit_detected(self):
        plan, receipts = fixture()
        entries = bundle.bundle_entries(plan, receipts, KEY)
        verify_bundle.verify(rezip(entries), KEY)
        lines = entries["tables/summary.csv"].decode("ascii").split("\n")
        header = lines[0].split(",")
        cells = lines[1].split(",")
        column = header.index("cost_per_success")
        numerator, denominator = cells[column].split("/")
        cells[column] = f"{int(numerator) + 4}/{denominator}"  # for example 545/4 -> 549/4
        edited = dict(entries)
        edited["tables/summary.csv"] = "\n".join([lines[0], ",".join(cells)] + lines[2:]).encode("ascii")
        resign(edited)
        self.assertRefused(rezip(edited), "replay_mismatch")
        unsummed = dict(entries)
        unsummed["tables/summary.csv"] = edited["tables/summary.csv"]
        self.assertRefused(rezip(unsummed), "sha256sums_mismatch")
        flipped = dict(entries)
        rows = [json.loads(line) for line in entries["receipts.jsonl"].decode("ascii").splitlines()]
        rows[0]["passed"] = not rows[0]["passed"]
        flipped["receipts.jsonl"] = b"".join(canonical_json(r) + b"\n" for r in rows)
        resign(flipped)
        self.assertRefused(rezip(flipped), "audit")

    def tests_scorecard_signature_bypass_refused(self):
        plan, receipts = fixture()
        entries = bundle.bundle_entries(plan, receipts, KEY)
        manifest = json.loads(entries["manifest.json"])
        unsigned = dict(entries)
        unsigned["manifest.json"] = canonical_json({k: v for k, v in manifest.items() if k != "signature"}) + b"\n"
        self.assertRefused(rezip(unsigned), "manifest_unsigned")
        self.assertRefused(rezip(entries), "manifest_signature_invalid", key=b"another key")
        draft = dict(entries)
        draft["manifest.json"] = canonical_json(register.sign({**manifest, "final": False}, KEY)) + b"\n"
        self.assertRefused(rezip(draft), "manifest_not_final")
        none_alg = dict(entries)
        none_alg["manifest.json"] = canonical_json({**manifest, "signature": {"alg": "none", "key_id": "x",
                                                                              "value": ""}}) + b"\n"
        self.assertRefused(rezip(none_alg), "manifest_signature_invalid")
        forged_plan = dict(entries)
        forged_plan["plan.json"] = canonical_json({k: v for k, v in plan.items() if k != "signature"}) + b"\n"
        resign(forged_plan)
        manifest2 = json.loads(forged_plan["manifest.json"])
        manifest2["plan_sha256"] = hashlib.sha256(forged_plan["plan.json"]).hexdigest()
        forged_plan["manifest.json"] = canonical_json(register.sign(manifest2, KEY)) + b"\n"
        self.assertRefused(rezip(forged_plan), "plan_signature")
        before = set(sys.modules)
        extra = dict(entries, **{"evil.py": b"raise SystemExit('executed')\n"})
        self.assertRefused(rezip(extra), "bundle_entries")
        self.assertEqual(set(sys.modules) - before, set())
        self.assertRefused(b"not a zip", "bundle_not_zip")

    def tests_scorecard_csv_lf_only(self):
        plan, receipts = fixture()
        entries = bundle.bundle_entries(plan, receipts, KEY)
        for name in bundle.TABLES:
            data = entries[name]
            self.assertNotIn(b"\r", data, name)
            self.assertTrue(data.endswith(b"\n"), name)
            data.decode("ascii")
        self.assertTrue(all(b"\r" not in value for value in entries.values()))
        first = bundle.build_bundle(plan, receipts, KEY)
        self.assertEqual(first, bundle.build_bundle(*fixture(), KEY))
        with zipfile.ZipFile(io.BytesIO(first)) as archive:
            infos = archive.infolist()
        self.assertEqual([i.filename for i in infos], sorted(bundle.ENTRIES))
        self.assertTrue(all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in infos))
        self.assertTrue(all(i.compress_type == zipfile.ZIP_STORED and i.create_system == 3 for i in infos))
        self.assertEqual(hashlib.sha256(first).hexdigest(), GOLDEN_BUNDLE_SHA256)
        report = verify_bundle.verify(first, KEY)
        self.assertEqual((report["ok"], report["receipts"]), (True, len(receipts)))

    def tests_scorecard_plan_exclusive_create(self):
        plan, _receipts = fixture()
        body = {key: value for key, value in plan.items() if key != "signature"}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "plan.json"
            signed = register.write_plan(path, body, KEY)
            self.assertEqual(path.read_bytes(), canonical_json(signed) + b"\n")
            self.assertEqual(register.load_signed_plan(path.read_bytes(), KEY), signed)
            with self.assertRaises(FileExistsError):
                register.write_plan(path, body, KEY)
            self.assertEqual(path.read_bytes(), canonical_json(signed) + b"\n")
            with self.assertRaises(register.PlanError):
                register.load_signed_plan(path.read_bytes(), b"another key")
            with self.assertRaises(register.PlanError):
                register.write_plan(Path(root) / "bad.json", {**body, "extra": 1}, KEY)
            self.assertFalse((Path(root) / "bad.json").exists())

    def tests_scorecard_verify_cli(self):
        plan, receipts = fixture()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "scorecard.zip"
            path.write_bytes(bundle.build_bundle(plan, receipts, KEY))
            out = io.StringIO()
            stdout, sys.stdout = sys.stdout, out
            try:
                self.assertEqual(verify_bundle.main([str(path), "--fixture-key"]), 0)
                key_file = Path(root) / "key"
                key_file.write_bytes(b"another key" + os.linesep.encode("ascii"))
                self.assertEqual(verify_bundle.main([str(path), "--key-file", str(key_file)]), 1)
            finally:
                sys.stdout = stdout
        self.assertIn("REFUSED manifest_signature_invalid", out.getvalue())


if __name__ == "__main__":
    unittest.main()
