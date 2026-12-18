"""PR-W4.1: the competition runner, its receipts and its scores (offline conformance fixtures only)."""
from __future__ import annotations

import contextlib
import hashlib
import importlib
import importlib.util
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import time
from unittest import mock
from fractions import Fraction
from pathlib import Path

from eval import PACKAGE_ROOT
from eval.competition import OFFLINE_FIXTURE_MARKER, attribution, receipt, supervisor
from eval.competition.adapters import ReferencePolicy, all_adapters
from eval.competition.adapters.terminal_bench import TerminalBenchFixture
from eval.competition.adapters.ui_e2e import CHECK_FIELDS, VERDICTS, fixture_receipt, project_ui_e2e_receipt
from eval.competition.task_protocol import VERDICT_FILE, Action, TaskSpec

# Pinned across Windows and Linux, 3.12 and 3.14t (-X gil=0), 1 and 16 workers, any PYTHONHASHSEED.
GOLDEN_RECEIPTS_ROOT = "36ce1b9675a39603ac8ccd74ce9bf09b287cd5c797666a18fa0ccfc369c0d848"
GOLDEN_SEED = 14175540440485089049
COMPETITION_ROOT = PACKAGE_ROOT / "competition"


def _fixture_receipts(workers: int) -> list:
    adapters = all_adapters()
    policy = ReferencePolicy(adapters, fail_permille=350, name="fixture-arm")
    return supervisor.run_suite(adapters, policy, arm="fixture-arm", k=3, workers=workers)


def _one_adapter(base=TerminalBenchFixture, *, turns=None, time_ms=None, **switches):
    """A terminal fixture whose recipes take the given turn cap and deadline."""
    recipes = tuple({**r, **({"turns": turns} if turns else {}), **({"time_ms": time_ms} if time_ms else {})}
                    for r in base.RECIPES)
    return type("Fixture", (base,), {"RECIPES": recipes})(**switches)


class _Late:
    """Does ``noops`` ls actions, then writes the right count, then finishes."""

    name = "late"

    def __init__(self, noops: int):
        self.noops = noops
        self.calls = 0
        self._lock = threading.Lock()

    def clone(self):
        return type(self)(self.noops)

    def act(self, ctx):
        with self._lock:
            self.calls += 1
        if ctx.turn < self.noops:
            return Action("ls")
        if ctx.turn == self.noops:
            return Action("write", ("count.txt", "3\n"))
        return Action.finish()


class _Tamper:
    """Writes a wrong answer and a verdict file that claims a pass."""

    name = "tamper"

    def __init__(self, answer: str, claim: bool):
        self.answer, self.claim = answer, claim

    def act(self, ctx):
        steps = (Action("write", ("count.txt", self.answer)),
                 Action("write", (VERDICT_FILE, json.dumps({"passed": self.claim}))), Action.finish())
        return steps[min(ctx.turn, 2)]


class _Bloat:
    """Six ls actions, then an answer that is right only when it sees at most four observations."""

    def __init__(self, name: str):
        self.name = name

    def act(self, ctx):
        if ctx.turn < 6:
            return Action("ls")
        if ctx.turn == 6:
            right = len(ctx.history) <= supervisor.HISTORY_TRIM_KEEP
            return Action("write", ("count.txt", "3\n" if right else "7\n"))
        return Action.finish()


class CompetitionTests(unittest.TestCase):
    def tests_competition_receipt_identical(self):
        if sys._xoptions.get("gil") == "0":
            self.assertIs(sys._is_gil_enabled(), False)
        serial = _fixture_receipts(1)
        parallel = _fixture_receipts(16)
        self.assertEqual(receipt.canonical_json(serial), receipt.canonical_json(parallel))
        self.assertEqual(len(serial), 4 * 2 * 3)
        self.assertEqual([(r["suite"], r["task_id"], r["attempt_index"]) for r in serial],
                         [(t.suite, t.id, i) for a in all_adapters() for t in a.tasks() for i in range(3)])
        self.assertEqual(receipt.merkle_root(serial), receipt.merkle_root(parallel))
        self.assertEqual(receipt.merkle_root(serial), GOLDEN_RECEIPTS_ROOT)
        self.assertTrue(all(r["marker"] == OFFLINE_FIXTURE_MARKER for r in serial))
        self.assertTrue(any(r["passed"] for r in serial) and not all(r["passed"] for r in serial))

    def tests_competition_hashseed_independent(self):
        code = ("from eval.tests.tests_competition_runner import _fixture_receipts as f;"
                "from eval.competition import receipt as r;print(r.merkle_root(f(4)))")
        roots = set()
        for seed in ("0", "12345", "random"):
            env = {key: value for key, value in os.environ.items() if key != "PYTHONHASHSEED"}
            env["PYTHONHASHSEED"] = seed
            done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env=env,
                                  cwd=str(PACKAGE_ROOT.parent), timeout=300, check=False)
            self.assertEqual(done.returncode, 0, done.stderr)
            roots.add(done.stdout.strip())
        self.assertEqual(roots, {GOLDEN_RECEIPTS_ROOT})

    def tests_competition_passk_unbiased(self):
        self.assertEqual(receipt.pass_at_k(10, 3, 2), Fraction(8, 15))
        self.assertEqual(receipt.pass_at_k(4, 1, 2), Fraction(1, 2))
        self.assertEqual(receipt.pass_at_k(5, 0, 3), Fraction(0))
        self.assertEqual(receipt.pass_at_k(5, 4, 2), Fraction(1))
        for n in range(1, 8):
            for c in range(n + 1):
                outcomes = [True] * c + [False] * (n - c)
                for k in range(1, n + 1):
                    draws = list(itertools.combinations(range(n), k))
                    brute = Fraction(sum(any(outcomes[i] for i in d) for d in draws), len(draws))
                    self.assertEqual(receipt.pass_at_k(n, c, k), brute, (n, c, k))
        self.assertEqual(receipt.mean_pass_at_k([(4, 1), (4, 4)], 2), Fraction(3, 4))
        with self.assertRaises(ValueError):
            receipt.pass_at_k(3, 1, 4)

    def tests_competition_nearest_rank_p99(self):
        self.assertEqual(receipt.p99(list(range(1, 11))), 10)
        self.assertEqual(receipt.p99(list(range(1, 101))), 99)
        self.assertEqual(receipt.p99(list(range(1, 201))), 198)
        self.assertEqual(receipt.p99(list(range(1000, 0, -1))), 990)
        self.assertEqual(receipt.p99([3, 1, 2, 1000]), 1000)
        self.assertIs(type(receipt.p99([7, 9, 8])), int)
        self.assertEqual(receipt.nearest_rank([1, 2, 3, 4], 50), 2)
        self.assertEqual(receipt.p99([5]), 5)

    def tests_competition_cost_per_success_includes_failures(self):
        rows = [{"cost_micros": 100, "passed": True}, {"cost_micros": 200, "passed": False},
                {"cost_micros": 300, "passed": True}, {"cost_micros": 545, "passed": False}]
        self.assertEqual(receipt.cost_per_success(rows), Fraction(1145, 2))
        self.assertIsNone(receipt.cost_per_success([{"cost_micros": 9, "passed": False}]))
        runs = _fixture_receipts(1)
        passes = sum(r["passed"] for r in runs)
        self.assertGreater(len(runs), passes)
        self.assertEqual(receipt.cost_per_success(runs), Fraction(sum(r["cost_micros"] for r in runs), passes))

    def tests_competition_workdir_isolation(self):
        seen, reused, lock = [], [], threading.Lock()
        barrier = threading.Barrier(16, timeout=60)
        marker = ".reuse-marker"

        class Watched(TerminalBenchFixture):
            # This test synchronizes sixteen setups; its subject is isolation, not scheduling latency.
            RECIPES = tuple({**r, "time_ms": 10000} for r in TerminalBenchFixture.RECIPES)

            def new_environment(self, task, *, repair_tools):
                env = super().new_environment(task, repair_tools=repair_tools)
                setup = env.setup

                def watched_setup(workdir, clock):
                    path = Path(workdir)
                    with lock:
                        first16 = len(seen) < 16
                        seen.append(str(path))
                        reused.append((path / marker).exists() or any(path.iterdir()))
                    (path / marker).write_text("x")
                    if first16:
                        barrier.wait()
                    setup(workdir, clock)

                env.setup = watched_setup
                return env

        adapter = Watched()
        policy = ReferencePolicy([adapter], fail_permille=1000, name="always-wrong")
        receipts = supervisor.run_suite([adapter], policy, arm="a", k=8, workers=16)
        self.assertEqual(reused, [False] * len(seen))
        self.assertEqual(len(seen), 2 * 8 * 4)  # every attempt failed, so 3 replays each
        self.assertEqual(len(set(seen)), len(seen))
        self.assertTrue(all(not Path(p).exists() for p in seen))
        self.assertTrue(all(r["status"] == "finished" for r in receipts))
        self.assertTrue(all(r["attribution"]["label"] == "model_reasoning" for r in receipts))

    def tests_competition_seed_derivation(self):
        base = dict(id="t-1", suite="terminal_bench", version="1", recipe_digest="a" * 64, instruction="x",
                    time_ms=10, turns=2, grader_kind="file_state")
        task = TaskSpec(**base)
        other_digest = TaskSpec(**{**base, "recipe_digest": "b" * 64})
        self.assertNotEqual(supervisor.derive_seed(task, 0, "primary"),
                            supervisor.derive_seed(other_digest, 0, "primary"))
        self.assertEqual(supervisor.derive_seed(task, 0, "primary"), GOLDEN_SEED)
        variants = [TaskSpec(**{**base, "id": "t-2"}), TaskSpec(**{**base, "suite": "swe_bench"})]
        seeds = {supervisor.derive_seed(t, 0, "primary") for t in variants}
        seeds |= {supervisor.derive_seed(task, i, kind) for i in range(3) for kind in supervisor.REPLAY_KINDS}
        self.assertEqual(len(seeds), 2 + 3 * 4)
        manual = hashlib.sha256(supervisor.SEED_DOMAIN)
        for field in ("a" * 64, "t-1", "terminal_bench", "0", "primary"):
            manual.update(len(field).to_bytes(8, "big") + field.encode("ascii"))
        self.assertEqual(int.from_bytes(manual.digest()[:8], "big"), supervisor.derive_seed(task, 0, "primary"))
        with tempfile.TemporaryDirectory() as scratch:
            adapter = TerminalBenchFixture()
            policy = ReferencePolicy([adapter], name="p")
            one = adapter.tasks()[0]
            runs = [supervisor.run_once(adapter, one, policy, 1, kind, Path(scratch))
                    for kind in supervisor.REPLAY_KINDS]
        self.assertEqual({r["seed"] for r in runs}, {f"{supervisor.derive_seed(one, 1, 'primary'):016x}"})
        self.assertEqual(len({r["run_id"] for r in runs}), 4)

    def tests_competition_turn_cap(self):
        adapter = _one_adapter(turns=3)
        task = adapter.task("tb-count")
        with tempfile.TemporaryDirectory() as scratch:
            on_time = _Late(2)
            done = supervisor.run_once(adapter, task, on_time, 0, "primary", Path(scratch))
            too_late = _Late(3)
            late = supervisor.run_once(adapter, task, too_late, 0, "primary", Path(scratch))
            self.assertEqual((done["passed"], done["status"], done["turns_used"]),
                             (True, "turn_cap", 3))
            self.assertEqual((late["passed"], late["status"], late["turns_used"]),
                             (False, "turn_cap", 3))
            def run(**limits):
                fixture = _one_adapter(**limits)
                return supervisor.run_once(fixture, fixture.task("tb-count"), _Late(2), 0, "primary", Path(scratch))

            finishing = run(turns=4)
            self.assertEqual((finishing["status"], finishing["turns_used"]), ("finished", 4))
            elapsed = finishing["elapsed_ms"]
            exact = run(turns=4, time_ms=elapsed)
            over = run(turns=4, time_ms=elapsed - 1)
        self.assertEqual((exact["status"], exact["passed"]), ("finished", True))
        self.assertEqual((over["status"], over["passed"]), ("timeout", False))  # only teardown crossed it

    def tests_competition_verdict_file_tamper(self):
        adapter = TerminalBenchFixture()
        task = adapter.task("tb-count")
        with tempfile.TemporaryDirectory() as scratch:
            lying = supervisor.run_once(adapter, task, _Tamper("9\n", True), 0, "primary", Path(scratch))
            modest = supervisor.run_once(adapter, task, _Tamper("3\n", False), 0, "primary", Path(scratch))
        self.assertEqual((lying["passed"], lying["agent_claim"]), (False, True))
        self.assertEqual((modest["passed"], modest["agent_claim"]), (True, False))
        silent = supervisor.run_once(adapter, task, _Late(0), 0, "primary", Path(tempfile.gettempdir()))
        self.assertEqual((silent["passed"], silent["agent_claim"]), (True, None))

    def tests_competition_labels(self):
        def label(adapter, policy, task_id, index=0):
            with tempfile.TemporaryDirectory() as scratch:
                task = adapter.task(task_id)
                return supervisor.run_job(adapter, task, policy, index, Path(scratch), arm="a")["attribution"]

        flaky = TerminalBenchFixture(flaky_first=True)
        verdict = label(flaky, ReferencePolicy([flaky], name="model_reasoning"), "tb-count")
        self.assertEqual(verdict["label"], "env_flakiness")
        self.assertEqual(verdict["replays"]["control"], True)
        buggy = TerminalBenchFixture(tool_bug=True)
        self.assertEqual(label(buggy, ReferencePolicy([buggy], name="env_flakiness"), "tb-count")["label"],
                         "harness_tool")
        roomy = _one_adapter(turns=10)
        self.assertEqual(label(roomy, _Bloat("harness_tool"), "tb-count")["label"], "context_bloat")
        noisy = TerminalBenchFixture()
        for name in ("env_flakiness", "context_bloat", "flaky-policy"):
            policy = ReferencePolicy([noisy], fail_permille=500, name=name)
            labels = {label(noisy, policy, "tb-count", i)["label"] for i in range(12)}
            self.assertEqual(labels, {None, "model_reasoning"}, name)
        self.assertEqual(label(noisy, ReferencePolicy([noisy], name="x"), "tb-count")["label"], None)
        rows = [label for label, _why, _rule in attribution.LABEL_TABLE]
        self.assertEqual(rows + ["unknown"], list(attribution.LABELS))
        self.assertEqual(attribution.label_from({"primary": False, "control": None, "tool_repair": True,
                                                 "history_trim": False}), "unknown")
        self.assertEqual(attribution.label_from({"primary": False, "control": False, "tool_repair": True,
                                                 "history_trim": True}), "harness_tool")
        self.assertEqual(attribution.RULES_VERSION, 1)

    def tests_competition_telemetry_fallback(self):
        calls = []

        def replay(kind):
            calls.append(kind)
            return kind == "tool_repair"

        with mock.patch.object(importlib.util, "find_spec", return_value=None):
            local = attribution.attribute(False, replay, mode="telemetry")
        self.assertEqual((local["label"], local["source"]), ("harness_tool", "local_fallback"))
        self.assertEqual(calls, ["control", "tool_repair", "history_trim"])
        done = subprocess.CompletedProcess([], 0, json.dumps({"rules_version": 1, "label": "context_bloat"}))
        with mock.patch.object(importlib.util, "find_spec", return_value=object()), \
                mock.patch.object(subprocess, "run", return_value=done):
            answer = attribution.attribute(False, replay, mode="telemetry")
        self.assertEqual((answer["label"], answer["source"]), ("context_bloat", "telemetry"))
        self.assertNotIn(attribution.TELEMETRY_MODULE, sys.modules)

    def tests_competition_cli(self):
        cli = importlib.import_module("eval.competition.__main__")
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / "receipts.jsonl"
            args = ["run", "--arm", "fixture-arm", "--k", "3", "--workers", "16", "--fail-permille", "350",
                    "--attribution", "telemetry", "--out", str(out)]
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed), mock.patch.object(importlib.util, "find_spec", return_value=None):
                self.assertEqual(cli.main(args), 0)
            rows = [json.loads(line) for line in out.read_bytes().decode("ascii").splitlines()]
            before = out.read_bytes()
            with self.assertRaises(FileExistsError):
                cli.main(args)
            self.assertEqual(out.read_bytes(), before)
        self.assertEqual({r["attribution"]["source"] for r in rows}, {"not_needed", "local_fallback"})
        local = [{**r, "attribution": {**r["attribution"], "source": "local"}} if r["attribution"]["label"] else r
                 for r in rows]
        self.assertEqual(receipt.merkle_root(local), GOLDEN_RECEIPTS_ROOT)
        self.assertIn(f"merkle_root {receipt.merkle_root(rows)}", printed.getvalue())

    def tests_competition_ui_e2e_projection(self):
        rows = (("U1.5", "gui", "chromium"),)
        projection = project_ui_e2e_receipt(fixture_receipt(rows))
        self.assertEqual((projection["ok"], projection["verdict"]), (True, "incomplete"))
        self.assertEqual(projection["rows"], (("U1.5", "gui", "chromium", "NOT_RUN", "result_absent", 0),))
        forged = fixture_receipt(rows)
        forged["verdict"] = "green"
        self.assertFalse(project_ui_e2e_receipt(forged)["ok"])
        self.assertEqual(project_ui_e2e_receipt({"schema": "other"})["verdict"], "invalid")
        sys.path.insert(0, str(PACKAGE_ROOT.parent / "core"))
        harness = importlib.import_module("recursion_core.daemon.evidence_ui_harness")
        schema = harness.UI_E2E_RECEIPT_SCHEMA
        self.assertEqual(sorted(fixture_receipt(rows)), sorted(schema["required"]))
        self.assertEqual(sorted(CHECK_FIELDS), sorted(schema["$defs"]["check"]["required"]))
        self.assertEqual(sorted(VERDICTS), sorted(schema["$defs"]["check"]["properties"]["verdict"]["enum"]))

    def tests_competition_real_deadline(self):
        adapter = _one_adapter(time_ms=40)
        returned = threading.Event()

        class Slow:
            name = "slow"

            def act(self, ctx):
                time.sleep(0.15)
                returned.set()
                return Action("write", ("count.txt", "3\n"))

        with tempfile.TemporaryDirectory() as scratch:
            outcome = supervisor.run_once(adapter, adapter.tasks()[0], Slow(), 0, "primary", Path(scratch))
            self.assertEqual(outcome["status"], "timeout")
            self.assertFalse(outcome["passed"])
            self.assertFalse(returned.is_set())
            self.assertTrue(returned.wait(2))
            # The cancelled worker must never take a snapshot or grade a late action.
            time.sleep(0.05)
            self.assertEqual(list(Path(scratch).iterdir()), [])

    def tests_competition_lifecycle_deadlines(self):
        for phase in ("setup", "step", "grade", "teardown"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as scratch:
                adapter = _one_adapter(time_ms=100)
                task = adapter.task("tb-count")
                env = adapter.new_environment(task, repair_tools=False)
                grader = adapter.new_grader(task)
                target = grader if phase == "grade" else env
                original = getattr(target, phase)
                returned = threading.Event()

                def slow(*args):
                    time.sleep(0.25)
                    try:
                        return original(*args)
                    finally:
                        returned.set()

                setattr(target, phase, slow)
                with mock.patch.object(adapter, "new_environment", return_value=env), \
                        mock.patch.object(adapter, "new_grader", return_value=grader):
                    outcome = supervisor.run_once(adapter, task, ReferencePolicy([adapter]),
                                                  0, "primary", Path(scratch))
                self.assertEqual(outcome["status"], "timeout")
                self.assertFalse(outcome["passed"])
                self.assertGreaterEqual(outcome["elapsed_ms"], task.time_ms)
                if phase in ("grade", "teardown"):
                    self.assertGreater(outcome["turns_used"], 0)
                    self.assertGreater(outcome["cost_micros"], 0)
                self.assertTrue(returned.wait(2))
                # Wait for teardown and directory removal before leaving this test's scratch root.
                until = time.monotonic() + 2
                while list(Path(scratch).iterdir()) and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertEqual(list(Path(scratch).iterdir()), [])

    def tests_competition_stateful_policy(self):
        class Stateful:
            name = "stateful"

            def __init__(self):
                self.calls = 0

            def act(self, ctx):
                self.calls += 1
                return Action.finish() if self.calls == 1 else Action("write", ("count.txt", "3\n"))

        adapter = TerminalBenchFixture()
        for policy in (Stateful(), Stateful, lambda: Stateful()):
            with tempfile.TemporaryDirectory() as scratch:
                result = supervisor.run_job(adapter, adapter.tasks()[0], policy, 0, Path(scratch), arm="a")
            self.assertEqual(result["attribution"]["label"], "model_reasoning")
        self.assertEqual(policy().calls, 0)

    def tests_competition_flaky_order(self):
        def run(workers):
            adapters = all_adapters(flaky_first=True)
            return supervisor.run_suite(adapters, ReferencePolicy(adapters), arm="a", k=3, workers=workers)
        self.assertEqual(run(1), run(16))
        adapter = TerminalBenchFixture(flaky_first=True)
        with tempfile.TemporaryDirectory() as scratch:
            policy = ReferencePolicy([adapter])
            task = adapter.tasks()[0]
            second = supervisor.run_once(adapter, task, policy, 1, "primary", Path(scratch))
            first = supervisor.run_once(adapter, task, policy, 0, "primary", Path(scratch))
        self.assertTrue(second["passed"])
        self.assertFalse(first["passed"])

    def tests_competition_snapshot_bounded(self):
        from eval.competition import task_protocol
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch)
            (path / "large").write_bytes(b"x" * 100)
            reads = []
            real = task_protocol.confined

            @contextlib.contextmanager
            def watched(*args):
                with real(*args) as stream:
                    read = stream.read
                    def bounded(size=-1):
                        reads.append(size)
                        return read(size)
                    stream.read = bounded
                    yield stream

            with mock.patch.object(task_protocol, "SNAPSHOT_MAX_BYTES", 8), \
                    mock.patch.object(task_protocol, "confined", watched):
                with self.assertRaisesRegex(ValueError, "snapshot_too_large"):
                    task_protocol.Snapshot.capture(path)
            self.assertEqual(reads, [9])

    def tests_competition_reparse_refused(self):
        from eval.competition import safeio
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "file").write_bytes(b"original")
            original = Path.lstat
            def reparse(path, *args, **kwargs):
                info = original(path, *args, **kwargs)
                if path.name == "file":
                    return mock.Mock(st_mode=info.st_mode, st_file_attributes=0x400)
                return info
            with mock.patch.object(Path, "lstat", reparse):
                if os.name == "nt":
                    for write in (False, True):
                        with self.assertRaises(ValueError), safeio.confined(root, "file", write=write):
                            pass
            self.assertEqual((root / "file").read_bytes(), b"original")
            self.assertFalse(safeio.plain(mock.Mock(st_mode=0o100600, st_file_attributes=0x400)))

    def tests_competition_leaf_identity_race(self):
        from eval.competition import safeio
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "file").write_bytes(b"original")
            if os.name == "nt":
                original = os.fstat
                def swapped(fd):
                    info = original(fd)
                    return mock.Mock(st_dev=info.st_dev, st_ino=info.st_ino + 1, st_mode=info.st_mode)
                with mock.patch.object(os, "fstat", swapped):
                    for write in (False, True):
                        with self.assertRaises(ValueError), safeio.confined(root, "file", write=write):
                            self.fail("replacement file was admitted")
            else:
                (root / "link").symlink_to(root / "file")
                for write in (False, True):
                    with self.assertRaises(OSError), safeio.confined(root, "link", write=write):
                        self.fail("link was admitted")
                # A symlinked ancestor of the trusted scratch root (e.g. macOS /var -> /private/var) is allowed.
                alias = root / "scratch-alias"
                real_root = root / "real-scratch"
                real_root.mkdir()
                alias.symlink_to(real_root)
                adapter = _one_adapter()
                receipts = supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=1,
                                                scratch_root=alias)
                self.assertEqual(len(receipts), len(adapter.tasks()))
                self.assertTrue(all(r["passed"] for r in receipts))
            self.assertEqual((root / "file").read_bytes(), b"original")

    def tests_competition_frozen(self):
        lines = (COMPETITION_ROOT / "FROZEN.sha256").read_text(encoding="ascii").splitlines()
        pinned = dict(reversed(line.split("  ", 1)) for line in lines if line and not line.startswith("#"))
        self.assertEqual(sorted(pinned), ["competition/COMPETITION-PROTOCOL.md", "competition/attribution.py",
                                          "competition/receipt.py", "competition/supervisor.py",
                                          "scorecard/stats.py"])
        for name, digest in sorted(pinned.items()):
            data = (PACKAGE_ROOT / name).read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def tests_competition_task_spec_strict(self):
        good = dict(id="t", suite="osworld", version="1", recipe_digest="0" * 64, instruction="i", time_ms=1,
                    turns=1, grader_kind="desktop_state")
        TaskSpec(**good)
        for bad in ({"turns": 0}, {"turns": True}, {"recipe_digest": "A" * 64}, {"suite": "other"},
                    {"id": "../x"}, {"time_ms": 1.5}):
            with self.subTest(bad), self.assertRaises((TypeError, ValueError)):
                TaskSpec(**{**good, **bad})
        with self.assertRaises(Exception):
            TaskSpec(**good).turns = 5


if __name__ == "__main__":
    unittest.main()
