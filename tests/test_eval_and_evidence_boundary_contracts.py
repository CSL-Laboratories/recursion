"""Boundary contracts of the evaluation harness and of the evidence and packaging checks.

The harvest runs end to end over an in-memory git (``FakeGit`` answers its one git seam) and a stand-in
validator, so staging, publication and refusal run on every OS with no process and no clone. Expected
refusals go through ``outcome``: a missing or different refusal is a failed assertion, not a crash.
"""
from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import math
import os
import random
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _entry in (str(ROOT / "core"), str(ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from eval import analyze, harvest, record, runner
from eval import tasks as task_mod
from eval.scorecard import bundle, stats, verify_bundle
from eval.tests import build_record, trial
from recursion_core.cgroup_leaf import b6_evidence
from tools import check_beta_packaging as packaging
from tools.release import signing_prep

LEAF = "/system.slice/eval.service/leaf"


def outcome(call, *args, **kwargs):
    """("ok", value), or the exception's class name and message: a fault becomes a comparable value."""
    try:
        return "ok", call(*args, **kwargs)
    except Exception as exc:
        return type(exc).__name__, str(exc)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeGit:
    """A linear history in memory, answering exactly the git commands the harvest runs."""

    def __init__(self, trees):
        self.trees, self.blobs = trees, {}
        self.shas = [f"{number + 1:040x}" for number in range(len(trees))]

    def files(self, commit):
        return self.trees[self.shas.index(commit)]

    def __call__(self, args, cwd, *, input=None, check=True):
        verb = args[0]
        if verb == "cat-file":
            return b"".join(b"%s blob %d\n%s\n" % (sha, len(self.blobs[sha]), self.blobs[sha])
                            for sha in input.split())
        if verb == "rev-parse":
            return (self.shas[-1] if "--verify" in args else "7" + args[1][1:40]).encode() + b"\n"
        if verb == "rev-list" and "--timestamp" in args:
            # The first commit is older than every not-before date used here.
            return "".join(f"{1700000000 if not n else 1772000000 + n} {s}\n"
                           for n, s in enumerate(self.shas)).encode()
        if verb == "rev-list":
            number = self.shas.index(args[4])
            return " ".join(self.shas[max(0, number - 1):number + 1][::-1]).encode()
        if verb == "log":
            return b"Fix it\n" if "--format=%B" in args else b"2026-02-25T00:00:00+00:00\n"
        if verb == "ls-tree":
            rows = []
            for path, data in self.files(args[-2]).items():
                sha = hashlib.sha1(data).hexdigest().encode()
                self.blobs[sha] = data
                rows.append(b"100644 blob %s\t%s\0" % (sha, path.encode()))
            return b"".join(rows)
        if verb == "diff":
            old, new = self.files(args[-3]), self.files(args[-2])
            rows = [("D" if path not in new else "M" if path in old else "A", path)
                    for path in sorted({**old, **new}) if old.get(path) != new.get(path)]
            return "".join(f"{status}\0{path}\0" for status, path in rows).encode()
        raise AssertionError(f"unexpected git command {args}")


def step(number: int, **extra) -> dict:
    """The tree of commit ``number``: one source and one test change at every step."""
    return {"pkg/a.py": b"x = %d\n" % number, "tests/test_a.py": b"# %d\n" % number, **extra}


class HarvestFlowTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="w4n-evalev-")))
        self.repos = self.folder / "repos.json"
        self.out = self.folder / "held-out"
        self.entry = {"name": "calc", "path": str(self.folder / "clone"), "branch": "main",
                      "test_globs": ["tests/**/test_*.py"], "test_command": ["{python}", "{hidden}"]}
        self.write_repos([self.entry])
        self.verdicts, self.staged, self.logs = {}, [], []
        self.use_history([step(n) for n in range(4)])
        self.enterContext(mock.patch.object(harvest.scratch_mod, "check_bases", lambda *_: None))
        self.enterContext(mock.patch.object(harvest.validate_mod, "validate", self.check))

    def use_history(self, trees):
        self.git = FakeGit(trees)
        self.enterContext(mock.patch.object(harvest.gitutil, "git", self.git))

    def write_repos(self, repos, schema="recursion-eval-repos/1"):
        self.repos.write_text(json.dumps({"schema": schema, "repos": repos}), encoding="utf-8")

    def check(self, task, *, reruns, tmp_base, xdg_base):
        """Stand-in for the process-backed validator: note what is staged, answer from ``verdicts``."""
        self.staged.append(sorted(path.name for path in (self.out / ".staging").iterdir()) == [task.id])
        reason = self.verdicts.get(task.solution["pkg/a.py"])
        return harvest.validate_mod.Validation(ok=reason is None, reason=reason)

    def run_harvest(self, **kwargs):
        return outcome(harvest.harvest, self.repos, "2026-02-01", self.out, suite_id="pilot",
                       tmp_base=self.folder, xdg_base=self.folder, log=self.logs.append, **kwargs)

    def manifest(self) -> dict:
        return json.loads((self.out / "suite.json").read_text(encoding="utf-8"))

    def test_harvest_twice_gives_the_same_suite_and_a_report_that_adds_up(self):
        self.verdicts = {b"x = 2\n": "flaky"}
        status, first = self.run_harvest()
        self.assertEqual(status, "ok", first)
        suite, tasks = (self.out / "suite.json").read_bytes(), self.manifest()["tasks"]
        shas = self.git.shas
        self.assertEqual([(t["parent_commit"], t["commit"]) for t in tasks], [(shas[0], shas[1]), (shas[2], shas[3])])
        self.assertEqual([t["sha256"] for t in tasks], [task_mod.dir_digest(self.out / t["dir"]) for t in tasks])
        rejected = [{"repo": "calc", "commit": shas[2], "reason": "flaky"}]
        self.assertEqual((first["kept"], first["rejected"]), (2, rejected))
        self.assertEqual(first["repos_sha256"], digest(self.repos.read_bytes()))
        self.out = self.folder / "again"
        status, second = self.run_harvest()
        self.assertEqual(status, "ok", second)
        self.assertEqual((self.out / "suite.json").read_bytes(), suite)
        self.assertEqual({**first, "harvested_at": None}, {**second, "harvested_at": None})

    def test_max_per_repo_counts_kept_tasks_only_and_stops_there(self):
        self.verdicts = {b"x = 1\n": "tests pass on the parent"}
        status, report = self.run_harvest(max_per_repo=1)
        self.assertEqual(status, "ok", report)
        self.assertEqual((report["kept"], len(report["rejected"]), len(self.staged)), (1, 1, 2))
        self.assertEqual([t["commit"] for t in self.manifest()["tasks"]], [self.git.shas[2]])

    def test_an_escaping_path_rejects_its_candidates_and_nothing_else(self):
        evil = "..\\..\\evil.py"
        self.use_history([step(0), step(1), step(2, **{evil: b"boom\n"}), step(3), step(4)])
        status, report = self.run_harvest()
        self.assertEqual(status, "ok", report)
        shas = self.git.shas
        self.assertEqual([t["commit"] for t in self.manifest()["tasks"]], [shas[1], shas[4]])
        self.assertEqual([r["commit"] for r in report["rejected"]], [shas[2], shas[3]])
        reason = f"the task could not be built or checked: TaskError: bad file name {evil!r}"
        self.assertEqual({r["reason"] for r in report["rejected"]}, {reason})
        self.assertEqual([p for p in self.folder.rglob("*") if "evil" in p.name], [])

    def test_a_lone_surrogate_in_issue_text_ends_the_run_and_clears_staging(self):
        issues = self.folder / "issues.json"
        issues.write_text(json.dumps({self.git.shas[2]: "broken \ud800 text"}), encoding="ascii")
        status, _ = self.run_harvest(issues_path=issues)
        self.assertEqual(status, "UnicodeEncodeError")
        left = sorted(path.name for path in self.out.iterdir())
        self.assertEqual(len(left), 1, left)  # the task published before the fault, and only it
        self.assertEqual(task_mod.load_dir(self.out / left[0]).solution, {"pkg/a.py": b"x = 1\n"})

    def test_a_staging_folder_the_run_did_not_create_is_left_alone(self):
        foreign, load = self.out / ".staging" / "other-run.txt", harvest.load_repos

        def racing(path):
            foreign.parent.mkdir(parents=True)
            foreign.write_bytes(b"theirs")
            return load(path)

        with mock.patch.object(harvest, "load_repos", racing):
            status, _ = self.run_harvest()
        self.assertEqual(status, "FileExistsError")
        self.assertEqual([p.name for p in self.out.iterdir()], [".staging"])
        self.assertEqual(foreign.read_bytes(), b"theirs")

    def test_rejected_candidates_leave_staging_at_once_and_an_empty_harvest_has_no_suite(self):
        self.verdicts = {b"x = %d\n" % n: f"no {n}" for n in range(1, 4)}
        status, report = self.run_harvest()
        self.assertEqual(status, "ok", report)
        self.assertEqual(self.staged, [True, True, True])
        self.assertEqual([p.name for p in self.out.iterdir()], ["harvest-report.json"])
        self.assertEqual((report["kept"], [r["reason"] for r in report["rejected"]]), (0, ["no 1", "no 2", "no 3"]))
        self.assertEqual(self.logs, [f"rejected calc {self.git.shas[n][:12]}: no {n}" for n in range(1, 4)])

    def test_tree_entries_that_are_not_plain_utf8_files_are_refused_before_any_blob_is_read(self):
        commit, sha = "c" * 40, "d" * 40
        cases = ((f"120000 blob {sha}\tlink".encode(), "link is a blob with mode 120000"),
                 (f"160000 commit {sha}\tsub".encode(), "sub is a commit with mode 160000"),
                 (f"100644 blob {sha}\tbad-".encode() + b"\xff.py",
                  "the path 'bad-\ufffd.py' is not UTF-8; a task's paths are UTF-8 text"))
        for row, reason in cases:
            calls = []

            def listing(args, cwd, *, input=None, check=True):
                calls.append(args[0])
                return row + b"\0" if args[0] == "ls-tree" else f"{sha} blob 0\n\n".encode()

            with self.subTest(reason=reason), mock.patch.object(harvest.gitutil, "git", listing):
                got = outcome(harvest.tree_files, self.folder, commit)
                self.assertEqual(got, ("HarvestError", f"{commit[:12]}: {reason}"))
                self.assertEqual(calls, ["ls-tree"])

    def test_a_path_the_filesystem_encoding_cannot_hold_is_refused_in_ascii(self):
        name = "docs/caf\u00e9.md"
        encoders = {"strict": lambda text: text.encode("ascii"), "lossy": lambda text: text.encode("ascii", "replace")}
        for kind, encoder in encoders.items():
            with self.subTest(kind=kind):
                with mock.patch.object(os, "fsencode", encoder):
                    refused = outcome(harvest._refuse_unwritable_path, "e" * 40, name)
                    plain = outcome(harvest._refuse_unwritable_path, "e" * 40, "docs/plain.md")
                self.assertEqual(refused[0], "HarvestError")
                self.assertTrue(refused[1].isascii() and "'docs/caf\\xe9.md'" in refused[1], refused)
                self.assertEqual(plain, ("ok", None))

    def test_repository_list_refusals_name_the_exact_fault(self):
        good, here = self.entry, self.repos
        cases = (([good, dict(good)], f"{here}: bad or duplicate repository name 'calc'"),
                 ([dict(good, name="../calc")], f"{here}: bad or duplicate repository name '../calc'"),
                 ([dict(good, path="clone")], f"{here}: repository path must be absolute: 'clone'"),
                 ([dict(good, test_globs="tests/*.py")],
                  f"{here}: repository 'calc': test_globs must be a non-empty list of non-empty strings"),
                 ([{k: v for k, v in good.items() if k != "branch"}], f"{here}: a repository entry lacks 'branch'"),
                 ([], f"{here}: repos must be a non-empty list"))
        for repos, message in cases:
            with self.subTest(message=message):
                self.write_repos(repos)
                self.assertEqual(outcome(harvest.load_repos, here), ("HarvestError", message))
        self.write_repos([good], schema="recursion-eval-repos/2")
        refused = ("HarvestError", f"{here}: not a recursion-eval-repos/1 file")
        self.assertEqual(outcome(harvest.load_repos, here), refused)

    def test_caller_limits_are_finite_positive_and_representable(self):
        for key in ("timeout_s", "grading_timeout_s"):
            message = f"{self.repos}: repository 'calc': {key} must be a finite positive number"
            for value in (math.nan, math.inf, -math.inf, 0, -1, 10 ** 400):
                with self.subTest(key=key, value=str(value)[:8]):
                    got = outcome(harvest._refuse_caller_limits, self.repos, {**self.entry, key: value})
                    self.assertEqual(got, ("HarvestError", message))
            for value in (None, 5e-324, 1, 600.5):
                with self.subTest(key=key, value=value):
                    got = outcome(harvest._refuse_caller_limits, self.repos, {**self.entry, key: value})
                    self.assertEqual(got, ("ok", None))


def good_record() -> dict:
    """Task a: pass, fail, vendor limit replaced by a pass. Task b: two passes and a trial never run."""
    return build_record([trial("a", 1, "pass"), trial("a", 2, "fail"), trial("a", 3, "vendor_limit"),
                         trial("a", 4, "pass", planned=False, replacement_for="r.a.3"),
                         trial("b", 1, "pass"), trial("b", 2, "pass"), trial("b", 3, "not_run")], k=2, attempts=3)


def at(document, path):
    for key in path:
        document = document[key]
    return document


def dotted(path) -> str:
    """The validator's own name for a place in the record."""
    return "record" + "".join(f"[{part}]" if isinstance(part, int) else f".{part}" for part in path)


class RecordSchemaTests(unittest.TestCase):
    def test_canonical_json_is_utf8_sorted_and_refuses_what_json_cannot_say(self):
        self.assertEqual(outcome(record.canonical_json, {"b": [1, None], "a": "\u00e9"}),
                         ("ok", b'{"a":"\xc3\xa9","b":[1,null]}'))
        self.assertEqual(outcome(record.canonical_json, {"a": "\ud800"})[0], "UnicodeEncodeError")
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                self.assertEqual(outcome(record.sha256_json, {"a": [value]})[0], "ValueError")

    def test_each_malformed_field_gives_exactly_its_own_error(self):
        cases = ((("trials", 0, "usage", "output"), True, "must be a non-negative integer or null"),
                 (("trials", 0, "timing", "wall_seconds"), math.inf, "must be a non-negative number or null"),
                 (("trials", 0, "timing", "engine_seconds"), 10 ** 400, "must be a non-negative number or null"),
                 (("trials", 1, "grade", "exit"), True, "must be an integer or null"),
                 (("trials", 0, "artifacts", "patch_sha256"), "A" * 64, "does not match ^[0-9a-f]{64}$"),
                 (("suite", "frozen"), 0, "must be true or false"),
                 (("started_at",), "", "must be a non-empty string"))
        self.assertEqual(record.validate(good_record()), [])
        for path, value, message in cases:
            where = dotted(path)
            with self.subTest(where=where):
                broken = good_record()
                at(broken, path[:-1])[path[-1]] = value
                self.assertEqual(outcome(record.validate, broken), ("ok", [f"{where}: {message}"]))

    def test_schema_file_and_validator_close_the_same_objects_and_enums(self):
        schema = json.loads((ROOT / "eval/schema/recursion-eval-run-1.json").read_text(encoding="utf-8"))
        row = schema["$defs"]["trial"]
        blocks = [((), schema), (("trials", 0), row)]
        blocks += [((key,), value) for key, value in schema["properties"].items() if "properties" in value]
        blocks += [(("trials", 0, key), value) for key, value in row["properties"].items() if "properties" in value]
        self.assertEqual(len(blocks), 16)
        for path, block in blocks:
            where = dotted(path)
            self.assertIs(block["additionalProperties"], False, where)
            self.assertEqual(sorted(block["required"]), sorted(block["properties"]), where)
            for field in (*block["required"], "extra"):
                with self.subTest(where=where, field=field):
                    broken = good_record()
                    if at(broken, path).pop(field, self) is self:
                        at(broken, path)[field] = 1
                        expected = f"{where}: unknown fields ['extra']"
                    else:
                        expected = f"{where}: missing [{field!r}]"
                    status, problems = outcome(record.validate, broken)
                    self.assertEqual(status, "ok", problems)
                    self.assertIn(expected, problems)
        enums = {("label",): record.LABELS, ("suite", "split"): record.SPLITS, ("arm", "name"): record.ARMS}
        for path, values in enums.items():
            self.assertEqual(at(schema, [p for key in path for p in ("properties", key)])["enum"], list(values))
        rows = {("grade", "verdict"): record.VERDICTS, ("error", "tier"): record.TIERS,
                ("error", "class"): (None, *record.CLASS_TIER), ("usage", "cost_basis"): record.COST_BASES,
                ("usage", "source"): (None, *record.USAGE_SOURCES)}
        for path, values in rows.items():
            self.assertEqual(at(row, [p for key in path for p in ("properties", key)])["enum"], list(values))

    def test_malformed_shapes_are_reported_and_never_raise(self):
        spots = [(key,) for key in good_record() if key not in ("record_id", "started_at", "finished_at")]
        spots += [("trials", 0), *(("trials", 0, key) for key in ("attempt", "grade", "error", "usage", "scratch"))]
        for path in spots:
            for junk in (None, [], {}, "text", 7, math.nan, [None], {"id": []}):
                with self.subTest(path=path, junk=str(junk)):
                    broken = good_record()
                    at(broken, path[:-1])[path[-1]] = copy.deepcopy(junk)
                    status, problems = outcome(record.validate, broken)
                    self.assertEqual((status, bool(problems)), ("ok", True), problems)

    def test_record_text_is_order_free_and_only_a_valid_record_loads(self):
        rows = good_record()
        text = record.dumps(rows)
        self.assertEqual(record.dumps(dict(reversed(list(rows.items())))), text)
        with tempfile.TemporaryDirectory(prefix="w4n-evalev-") as folder:
            path = Path(folder) / "record.json"
            path.write_text(text, encoding="utf-8")
            self.assertEqual(outcome(record.load, path), ("ok", rows))
            path.write_text(text.replace('"label": "dev"', '"label": "final"'), encoding="utf-8")
            status, message = outcome(record.load, path)
        self.assertEqual(status, "ValueError")
        self.assertTrue(message.startswith("invalid recursion-eval-run/1 record:\n  record.label: must be one of"))
        self.assertEqual(outcome(record.dumps, {"a": math.nan})[0], "ValueError")


class RunnerAndStatsTests(unittest.TestCase):
    def test_every_classified_trial_is_one_the_record_accepts(self):
        cases = [("resolved", None, failure, (None, "none")) for failure in (None, "engine_crash", "vendor_limit")]
        cases += [("unresolved", "tests_failed", failure, (failure, tier)) for failure, tier in (
            ("vendor_limit", "infra"), ("auth_failed", "infra"), ("timeout", "agent"), ("engine_crash", "agent"),
            ("no_result", "agent"), ("engine_error", "agent"))]
        cases += [("unresolved", "tests_failed", None, ("tests_failed", "agent")),
                  ("not_graded", "no_tests_ran", "vendor_limit", ("no_tests_ran", "grader")),
                  ("not_graded", "grader_failed", None, ("grader_failed", "grader"))]
        for verdict, error, failure, expected in cases:
            with self.subTest(verdict=verdict, failure=failure):
                row = runner.blank_trial("r.a.1", "a", 1, True, None)
                row["grade"].update(verdict=verdict, exit={"resolved": 0, "unresolved": 1}.get(verdict))
                graded = {"verdict": verdict, "error": error, "detail": "graded"}
                runner.classify(row, graded, SimpleNamespace(failure=failure, detail="engine"))
                self.assertEqual((row["error"]["class"], row["error"]["tier"]), expected)
                self.assertEqual(record.validate(build_record([row], k=1, attempts=1)), [])

    def test_schedule_is_complete_seeded_and_alternates_the_first_arm(self):
        tasks, arms = [f"t{n}" for n in range(8)], ["direct", "recursion"]
        jobs = runner.schedule(tasks, arms, 4, seed=3)
        self.assertEqual(sorted(jobs), sorted((a, t, i) for a in arms for t in tasks for i in range(1, 5)))
        self.assertEqual(jobs, runner.schedule(tasks, arms, 4, seed=3))
        self.assertNotEqual(jobs, runner.schedule(tasks, arms, 4, seed=4))
        self.assertEqual([index for _, _, index in jobs], sorted(index for _, _, index in jobs))
        pairs = list(zip(jobs[::2], jobs[1::2]))
        self.assertTrue(all(a[1:] == b[1:] for a, b in pairs))
        self.assertEqual([a[0] for a, _ in pairs], [arms[(a[2] + 1) % 2] for a, _ in pairs])

    def test_summary_bounds_are_exact_and_ignore_trial_order(self):
        rows = good_record()
        first = analyze.summarize(rows, resamples=1000)
        self.assertEqual(first["counts"], {"a": {"headline": [3, 1], "valid": [3, 2]},
                                           "b": {"headline": [3, 2], "valid": [2, 2]}})
        self.assertEqual(first["bounds_pass_hat_k"], {"excluded_as_failed": 1 / 6, "excluded_as_passed": 2 / 3})
        self.assertEqual(first["valid_runs_only"]["excluded"], {"infra": 1, "grader": 0, "unknown": 1})
        low, high = first["headline"]["intervals_pass_hat_k"]["bootstrap"]
        self.assertTrue(0 <= low <= 1 / 6 <= high <= 1 / 3, (low, high))
        random.Random(5).shuffle(rows["trials"])
        self.assertEqual(analyze.summarize(rows, resamples=1000), first)

    def test_counter_stream_rejects_draws_that_would_bias_the_residue(self):
        for n in (3, 7, 10):
            limit = 2 ** 64 - 2 ** 64 % n
            with self.subTest(n=n):
                draws = iter([2 ** 64 - 1, limit, limit - 1])
                with mock.patch.object(stats.CounterStream, "next64", lambda _: next(draws)):
                    self.assertEqual(stats.CounterStream(b"s").below(n), n - 1)
                self.assertEqual(list(draws), [])


class ScorecardBundleTests(unittest.TestCase):
    def test_checksum_file_refusals_have_exact_codes(self):
        entries = {name: name.encode() for name in bundle.SUMMED}
        sums = bundle.sha256sums(entries)
        line = sums.split(b"\n")[0] + b"\n"

        def code(text, plan=entries["plan.json"], pinned=None):
            manifest = {"sha256sums_sha256": pinned or digest(text), "plan_sha256": digest(plan)}
            return outcome(verify_bundle._check_sums, {**entries, "SHA256SUMS": text}, manifest)

        self.assertEqual(code(sums), ("ok", None))
        cases = {"sha256sums_format": (sums[:-1], sums.replace(b"\n", b"\r\n"), sums + line, sums + b"\n",
                                       sums.replace(b"  ", b" *"), sums + b"\xff\n", line.upper() + sums),
                 "sha256sums_names": (sums[len(line):], sums + line.replace(b"NOTICE", b"../NOTICE")),
                 "sha256sums_mismatch:NOTICE.txt": (b"0" * 64 + sums[64:],)}
        for expected, texts in cases.items():
            for text in texts:
                with self.subTest(expected=expected, text=text[-90:]):
                    self.assertEqual(code(text), ("VerifyError", expected))
        self.assertEqual(code(sums, pinned="0" * 64), ("VerifyError", "sha256sums_digest"))
        self.assertEqual(code(sums, plan=b"another plan"), ("VerifyError", "plan_digest"))

    def test_receipt_lines_are_canonical_ascii_json(self):
        self.assertEqual(outcome(verify_bundle._receipts, b'{"a":1}\n{"a":2}\n'), ("ok", [{"a": 1}, {"a": 2}]))
        loose = (b'{"a": 1}\n', b'{"a":1}\r\n', b'{"b":1,"a":2}\n', b'{"a":1,"a":1}\n', b'{"a":1.50}\n')
        cases = {"receipts_format": (b'{"a":1}', b"\n", b'{"a":1}\n\n', b'{"a":"\xc3\xa9"}\n', b"{\n"),
                 "receipts_format_not_canonical": loose}
        for expected, lines in cases.items():
            for data in lines:
                with self.subTest(data=data):
                    self.assertEqual(outcome(verify_bundle._receipts, data), ("VerifyError", expected))
        self.assertEqual(outcome(verify_bundle._receipts, b'{"a":NaN}\n')[0], "ValueError")

    def test_bundle_archive_holds_exactly_its_members_and_no_other_bytes(self):
        entries = {name: b"x" for name in bundle.ENTRIES}
        data = bundle.zip_bytes(entries)
        self.assertEqual(outcome(verify_bundle._read_entries, data), ("ok", entries))
        fewer = {name: b"x" for name in bundle.ENTRIES[1:]}
        cases = ((b"not a zip", "bundle_not_zip"), (b"MZ" + data, "bundle_not_canonical"),
                 (bundle.zip_bytes(fewer), "bundle_entries"),
                 (bundle.zip_bytes({**fewer, "../NOTICE.txt": b"x"}), "bundle_entries"),
                 (bundle.zip_bytes({**entries, "tables/../../evil.csv": b"x"}), "bundle_entries"))
        for blob, expected in cases:
            with self.subTest(expected=expected, size=len(blob)):
                self.assertEqual(outcome(verify_bundle._read_entries, blob), ("VerifyError", expected))


class EvidenceAndPackagingTests(unittest.TestCase):
    def test_sdist_bytes_carry_no_host_name_time_or_input_order(self):
        files = {"b.txt": b"two", "a/z.txt": b"one", "PKG-INFO": b"meta"}
        with tempfile.TemporaryDirectory(prefix="w4n-evalev-") as folder:
            paths = [Path(folder) / "one.tar.gz", Path(folder) / "two.tar.gz"]
            packaging._write_sdist(paths[0], "pkg-1", files)
            packaging._write_sdist(paths[1], "pkg-1", dict(reversed(list(files.items()))))
            first, second = (path.read_bytes() for path in paths)
        self.assertEqual(first, second)
        self.assertEqual((first[:3], first[3], first[4:8]), (b"\x1f\x8b\x08", 0, bytes(4)))
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(first))) as archive:
            members = [(m.name, m.mtime, m.uid, m.gid, m.uname) for m in archive]
        self.assertEqual(members, [(f"pkg-1/{name}", 0, 0, 0, "") for name in sorted(files)])

    def test_wheel_record_lists_every_member_once_with_its_true_digest(self):
        files, name = {"pkg/a.py": b"a = 1\n", "pkg/b.py": b""}, "x.dist-info/RECORD"
        true = packaging._record("x.dist-info", files).decode()
        rows = true.splitlines(keepends=True)
        cases = ((true, ("ok", None)), ("".join(rows[1:]), ("ValueError", "incomplete RECORD")),
                 (true + rows[0], ("ValueError", "duplicate or unknown RECORD path: pkg/a.py")),
                 (true + "../evil.py,,\n", ("ValueError", "duplicate or unknown RECORD path: ../evil.py")),
                 (true.replace(",6\n", ",06\n"), ("ValueError", "invalid RECORD digest or size: pkg/a.py")),
                 (true.replace(",6\n", "=,6\n"), ("ValueError", "invalid RECORD digest or size: pkg/a.py")),
                 (true.replace("RECORD,,", "RECORD,,1"), ("ValueError", f"invalid RECORD digest or size: {name}")),
                 (true.replace(",6\n", "\n"), ("ValueError", "invalid RECORD row")))
        for text, expected in cases:
            with self.subTest(expected=expected, text=text[-60:]):
                self.assertEqual(outcome(packaging._check_record, {**files, name: text.encode()}, name), expected)

    def test_evidence_tests_and_key_material_never_ship(self):
        kept_out = ("recursion_core/daemon/evidence_e2e.py", "recursion_core/daemon/Evidence_ns.sh",
                    "recursion_core/cgroup_leaf/b6_evidence.py", "recursion_core/x/tests/helper.py",
                    "recursion_core/x/fixtures/a.json", "recursion_core/test_x.py", "recursion_core/x_test.py",
                    "recursion_core/.env.local", "recursion_core/id_ed25519", "recursion_core/a.pem")
        shipped = ("recursion_core/evidence.py", "recursion_core/latest_x.py", "recursion_core/testing.py",
                   "recursion_core/environment.py", "recursion_core/keys.py")
        self.assertEqual([n for n in kept_out if not packaging._excluded(n, ())], [])
        self.assertEqual([n for n in shipped if packaging._excluded(n, ())], [])

    def test_a_credential_refusal_repeats_and_never_echoes_the_credential(self):
        marker = "gh" + "p_" + "Z9" * 18
        data = f"value = '{marker}'\n".encode()
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                got = outcome(packaging._scan, "recursion_core/w4n_probe.py", data)
                self.assertEqual(got, ("ValueError", "credential marker in recursion_core/w4n_probe.py"))

    def test_signed_artifacts_still_need_a_plain_windows_file_name(self):
        launch = "python -m recursion_core"
        good = {"path": "bin/tool.exe", "signed": True}
        self.assertEqual(signing_prep.validate_windows_sac(launch, [good])["artifacts_checked"], 1)
        for name in ("readme.txt:payload", "C:/x/readme.txt:payload", "bin/../../tool.exe", "bin\\..\\tool.exe",
                     "tool\ud800.exe", "tool\0.exe", "tool\n.exe", " ", "", None, b"tool.exe"):
            with self.subTest(name=ascii(name)):
                status, message = outcome(signing_prep.validate_windows_sac, launch, [good, {**good, "path": name}])
                self.assertEqual((status, str(message)[:23]), ("SigningPrepError", "E_RELEASE_UNSIGNED_SHIM"))

    def test_one_evidence_field_cannot_forge_a_second_reason_line(self):
        base = {"uid": 1000, "pid": 5, "initial_cgroup": LEAF, "expected_pids": [5], "run_pids": {"5": LEAF},
                "refused": False}
        attach = {**base, "method": "attach_unit", "bus": "system", "call": b6_evidence.ATTACH_CALL,
                  "subcgroup": "", "pids": [5]}
        write = {**base, "method": "direct_write", "written_pid": 5}
        for separator in "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
            for attempt in ({**attach, "unit": f"a{separator}pass"},
                            {**write, "target": f"/a{separator}pass/cgroup.procs"}):
                with self.subTest(separator=ascii(separator), method=attempt["method"]):
                    ok, why = b6_evidence._absent_attempt(attempt, LEAF, 1000)
                    self.assertFalse(ok)
                    self.assertTrue(why.endswith("was not refused"), why)
                    self.assertEqual(len(why.splitlines()), 1, ascii(why))

    def test_evidence_paths_must_be_canonical_and_containment_is_by_component(self):
        for leaf in ("/a/../b", "/a/./b", "/a//b", "//a", "/a/", "a/b", "/", "/a\0", "", None, 7):
            with self.subTest(leaf=ascii(leaf)):
                self.assertEqual(outcome(b6_evidence.evaluate, {"leaf": leaf}),
                                 ("ok", {"verdict": "fail", "reasons": ["leaf path missing or not canonical"]}))
        inside = {LEAF: True, LEAF + "/sub": True, LEAF + "-evil": False, LEAF + "/../x": False, "/": False}
        self.assertEqual({path: b6_evidence._inside(path, LEAF) for path in inside}, inside)


if __name__ == "__main__":
    unittest.main()
