"""Lifecycle ownership, worker setup mailbox, run abort, and byte-mode telemetry regressions for
eval/competition."""
from __future__ import annotations

import dataclasses
import hashlib
import importlib
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from eval import PACKAGE_ROOT
from eval.competition import attribution, receipt, supervisor
from eval.competition.adapters import ReferencePolicy
from eval.competition.adapters.terminal_bench import TerminalBenchFixture
from eval.competition.task_protocol import Action


def _single_task_adapter(*, time_ms: int = 80, turns: int = 4):
    recipe = {**TerminalBenchFixture.RECIPES[0], "time_ms": time_ms, "turns": turns}
    return type("SingleTaskFixture", (TerminalBenchFixture,), {"RECIPES": (recipe,)})()


def _wait_empty(path: Path, timeout_s: float = 5.0) -> list[Path]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        remaining = list(path.iterdir())
        if not remaining:
            return []
        time.sleep(0.01)
    return list(path.iterdir())


class CompetitionLifecycleAndTelemetryTests(unittest.TestCase):
    def test_timed_out_worker_keeps_suite_scratch_alive_until_final_teardown(self) -> None:
        gate = threading.Event()
        entered = threading.Event()
        teardown_done = threading.Event()
        teardown_observations: list[tuple[bool, bool]] = []
        obs_lock = threading.Lock()

        class WatchedTeardownAdapter(_single_task_adapter(time_ms=250).__class__):
            def new_environment(self, task, *, repair_tools):
                env = super().new_environment(task, repair_tools=repair_tools)
                orig_setup = env.setup
                orig_teardown = env.teardown
                holder: list[Path] = []

                def watched_setup(workdir, clock):
                    holder.append(Path(workdir))
                    return orig_setup(workdir, clock)

                def watched_teardown():
                    wd = holder[0] if holder else None
                    with obs_lock:
                        teardown_observations.append((
                            wd is not None and wd.is_dir(),
                            wd is not None and wd.parent.is_dir(),
                        ))
                    try:
                        return orig_teardown()
                    finally:
                        teardown_done.set()

                env.setup = watched_setup
                env.teardown = watched_teardown
                return env

        class BlockingPolicy:
            name = "blocking"

            def act(self, ctx):
                entered.set()
                gate.wait(10.0)
                return Action("write", ("count.txt", "3\n"))

        adapter = WatchedTeardownAdapter()
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            try:
                receipts = supervisor.run_suite(
                    [adapter], BlockingPolicy(), arm="a", k=1, workers=1,
                    scratch_root=root, max_live_attempts=1,
                )
                self.assertTrue(entered.wait(2.0))
                self.assertEqual(len(receipts), 1)
                self.assertEqual(receipts[0]["status"], "timeout")
                self.assertFalse(receipts[0]["passed"])
                self.assertEqual(
                    receipts[0]["attribution"]["replays"],
                    {"control": None, "tool_repair": None, "history_trim": None},
                )
                self.assertEqual(receipts[0]["attribution"]["label"], "unknown")
                receipt.validate_receipt(receipts[0])

                # Suite scratch root must remain alive while the timed-out worker is still running.
                suite_dirs = [p for p in root.iterdir() if p.is_dir() and p.name.startswith("competition-")]
                self.assertEqual(len(suite_dirs), 1)
                self.assertFalse(teardown_done.is_set())
            finally:
                gate.set()

            self.assertTrue(teardown_done.wait(5.0))
            self.assertEqual(teardown_observations, [(True, True)])
            self.assertEqual(_wait_empty(root), [])

        # Normal (non-timeout) run removes its suite scratch directory before run_suite returns.
        fast = _single_task_adapter(time_ms=5000)
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            ok_receipts = supervisor.run_suite([fast], ReferencePolicy([fast]), arm="a", k=1, workers=1,
                                               scratch_root=root)
            self.assertEqual(len(ok_receipts), 1)
            self.assertTrue(ok_receipts[0]["passed"])
            self.assertEqual(list(root.iterdir()), [])

    def test_live_attempt_cap_bounds_threads_and_returns_infra_error(self) -> None:
        gate = threading.Event()
        entered_lock = threading.Lock()
        entered_count = [0]
        released = threading.Event()
        exited_count = [0]

        class CapBlockingPolicy:
            name = "cap-blocker"

            def act(self, ctx):
                with entered_lock:
                    entered_count[0] += 1
                try:
                    gate.wait(10.0)
                    return Action.finish()
                finally:
                    with entered_lock:
                        exited_count[0] += 1
                        if exited_count[0] >= 2:
                            released.set()

        adapter = _single_task_adapter(time_ms=250)
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            try:
                started = time.monotonic()
                receipts = supervisor.run_suite(
                    [adapter], CapBlockingPolicy(), arm="a", k=2, workers=1,
                    scratch_root=root, max_live_attempts=2,
                )
                elapsed = time.monotonic() - started
                self.assertEqual(len(receipts), 2)
                for row in receipts:
                    receipt.validate_receipt(row)
                self.assertEqual(receipts[0]["status"], "timeout")
                self.assertEqual(receipts[0]["attribution"]["replays"],
                                 {"control": False, "tool_repair": None, "history_trim": None})
                self.assertEqual(receipts[1]["status"], "infra_error")
                self.assertEqual(receipts[1]["error"], "LiveAttemptCapExceeded")
                self.assertFalse(receipts[1]["passed"])
                self.assertEqual((receipts[1]["turns_used"], receipts[1]["elapsed_ms"], receipts[1]["cost_micros"]),
                                 (0, 0, 0))
                self.assertEqual(receipts[1]["attribution"]["label"], "unknown")
                with entered_lock:
                    self.assertEqual(entered_count[0], 2)
                self.assertLess(elapsed, 3.0)
            finally:
                gate.set()

            self.assertTrue(released.wait(5.0))
            self.assertEqual(_wait_empty(root), [])

            # Invalid max_live_attempts values fail fast before creating scratch directories.
            for bad in (0, -1, True, "2", supervisor.MAX_LIVE_ATTEMPTS + 1):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=1,
                                         scratch_root=root, max_live_attempts=bad)
            self.assertEqual(list(root.iterdir()), [])

        # Thread start failure converts to infra_error and releases scratch lease cleanly.
        fast = _single_task_adapter(time_ms=5000)
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("thread_limit")):
                receipts = supervisor.run_suite([fast], ReferencePolicy([fast]), arm="a", k=1, workers=1,
                                                scratch_root=root)
            self.assertEqual(len(receipts), 1)
            self.assertEqual((receipts[0]["status"], receipts[0]["error"]), ("infra_error", "RuntimeError"))
            receipt.validate_receipt(receipts[0])
            self.assertEqual(list(root.iterdir()), [])

    def test_mkdtemp_setup_oserror_returns_infra_error_receipt_without_index_error(self) -> None:
        adapter = _single_task_adapter(time_ms=5000)
        real_mkdtemp = tempfile.mkdtemp
        attempt_calls = [0]

        def flaky_mkdtemp(*args, **kwargs):
            if kwargs.get("prefix") == "attempt-":
                attempt_calls[0] += 1
                if attempt_calls[0] == 1:
                    raise PermissionError("simulated scratch permission error")
            return real_mkdtemp(*args, **kwargs)

        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            with mock.patch.object(supervisor.tempfile, "mkdtemp", side_effect=flaky_mkdtemp):
                receipts = supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=2, workers=1,
                                                scratch_root=root)
            self.assertEqual(len(receipts), 2)
            for row in receipts:
                receipt.validate_receipt(row)
            self.assertEqual(receipts[0]["status"], "infra_error")
            self.assertEqual(receipts[0]["error"], "PermissionError")
            self.assertFalse(receipts[0]["passed"])
            self.assertIsNone(receipts[0]["agent_claim"])
            self.assertEqual((receipts[0]["turns_used"], receipts[0]["elapsed_ms"], receipts[0]["cost_micros"]),
                             (0, 0, 0))
            self.assertEqual(receipts[0]["attribution"]["label"], "unknown")
            self.assertEqual((receipts[1]["status"], receipts[1]["passed"]), ("finished", True))
            self.assertEqual(list(root.iterdir()), [])

        # Non-Exception BaseException in worker propagates through mailbox instead of IndexError.
        class BaseAbortPolicy:
            name = "base-abort"

            def act(self, ctx):
                raise SystemExit(7)

        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            with self.assertRaises(SystemExit) as caught:
                supervisor.run_suite([adapter], BaseAbortPolicy(), arm="a", k=1, workers=1, scratch_root=root)
            self.assertEqual(caught.exception.code, 7)
            self.assertEqual(list(root.iterdir()), [])

    def test_telemetry_byte_mode_handles_invalid_stderr_utf8_stdout_and_bad_bytes(self) -> None:
        def replay(kind: str):
            return kind == "tool_repair"

        with tempfile.TemporaryDirectory() as pkg_root:
            pkg = Path(pkg_root) / attribution.TELEMETRY_MODULE
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="ascii")
            cli_path = pkg / "cli.py"

            sys.path.insert(0, pkg_root)
            try:
                # Valid UTF-8 stdout (including non-ASCII) with invalid non-UTF-8 stderr bytes succeeds
                # even when the host runs with -X utf8=0 (locale cp1252 on Windows).
                cli_path.write_text(
                    "import json, sys\n"
                    "req = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
                    "assert req['rules_version'] == 1\n"
                    "sys.stderr.buffer.write(b'\\xff\\xfe\\x80\\x81bad-stderr\\n')\n"
                    "sys.stderr.buffer.flush()\n"
                    "out = {'rules_version': 1, 'label': 'context_bloat', 'note': '\\u2603\\u00e9'}\n"
                    "sys.stdout.buffer.write((json.dumps(out, ensure_ascii=False) + '\\n').encode('utf-8'))\n"
                    "sys.stdout.buffer.flush()\n",
                    encoding="ascii",
                )
                importlib.invalidate_caches()
                verdict = attribution.attribute(False, replay, mode="telemetry")
                self.assertEqual((verdict["label"], verdict["source"]), ("context_bloat", "telemetry"))

                # Invalid UTF-8 bytes on stdout cleanly select local_fallback without UnicodeDecodeError.
                cli_path.write_text(
                    "import sys\n"
                    "sys.stdout.buffer.write(b'\\xff\\xfe\\x80')\n"
                    "sys.stdout.buffer.flush()\n",
                    encoding="ascii",
                )
                fallback = attribution.attribute(False, replay, mode="telemetry")
                self.assertEqual((fallback["label"], fallback["source"]), ("harness_tool", "local_fallback"))

                # Boolean rules_version (True == 1) and non-string label are rejected -> local_fallback.
                for payload in (
                    '{"rules_version": true, "label": "context_bloat"}',
                    '{"rules_version": 1, "label": ["context_bloat"]}',
                ):
                    cli_path.write_text(
                        "import sys\n"
                        f"sys.stdout.buffer.write({payload.encode('ascii')!r})\n"
                        "sys.stdout.buffer.flush()\n",
                        encoding="ascii",
                    )
                    rejected = attribution.attribute(False, replay, mode="telemetry")
                    self.assertEqual((rejected["label"], rejected["source"]), ("harness_tool", "local_fallback"))
            finally:
                sys.path.remove(pkg_root)
                importlib.invalidate_caches()
            self.assertNotIn(attribution.TELEMETRY_MODULE, sys.modules)

    def test_cw41_anchors_protocol_v3_and_frozen_manifest(self) -> None:
        sup_lines = (PACKAGE_ROOT / "competition/supervisor.py").read_text(encoding="utf-8").splitlines()
        att_lines = (PACKAGE_ROOT / "competition/attribution.py").read_text(encoding="utf-8").splitlines()
        for anchor in (
            '    workdir = Path(tempfile.mkdtemp(prefix="attempt-", dir=scratch))',
            "    fields = (task.recipe_digest, task.id, task.suite, str(attempt_index), replay_kind)",
            "        for turn in range(task.turns):",
            "        passed = bool(grader.grade(task, snapshot))",
        ):
            self.assertEqual(sup_lines.count(anchor), 1, anchor)
        self.assertEqual(att_lines.count('    control = run_replay("control")'), 1)

        proto = (PACKAGE_ROOT / "competition/COMPETITION-PROTOCOL.md").read_text(encoding="utf-8")
        self.assertTrue(proto.startswith("# Competition eval protocol, version 3\n"))
        self.assertIn("\n- 3 (", proto)

        frozen_lines = (PACKAGE_ROOT / "competition/FROZEN.sha256").read_text(encoding="ascii").splitlines()
        pinned = dict(reversed(ln.split("  ", 1)) for ln in frozen_lines if ln and not ln.startswith("#"))
        self.assertEqual(len(pinned), 5)
        for name, expected in pinned.items():
            actual = hashlib.sha256((PACKAGE_ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            self.assertEqual(actual, expected, name)


class _CountingCap(supervisor._LiveAttemptCap):
    def __init__(self, limit: int):
        super().__init__(limit)
        self.releases = 0

    def release(self) -> None:
        self.releases += 1
        super().release()


class _CountingLease(supervisor._ScratchLease):
    def __init__(self, path: Path):
        super().__init__(path)
        self.releases = 0

    def release(self) -> None:
        self.releases += 1
        super().release()


def _interrupt_inside_start_wait(after_wait, launched: list):
    """A Thread.start whose internal startup wait raises KeyboardInterrupt after the thread launched."""
    real_start = threading.Thread.start

    def start(thread):
        real_wait = thread._started.wait

        def interrupted_wait(timeout=None):
            real_wait(timeout)
            launched.append(thread)
            after_wait()
            raise KeyboardInterrupt

        thread._started.wait = interrupted_wait
        return real_start(thread)

    return start


class CompetitionOwnershipAndAbortTests(unittest.TestCase):
    def _task_and_scratch(self, root: Path, *, time_ms: int = 5000):
        adapter = _single_task_adapter(time_ms=time_ms)
        scratch = root / "suite"
        scratch.mkdir()
        return adapter, adapter.tasks()[0], scratch

    def test_interrupt_in_start_wait_after_worker_claimed_leaves_worker_sole_owner(self) -> None:
        entered = threading.Event()
        gate = threading.Event()
        acts = [0]

        class BlockingPolicy:
            name = "blocking"

            def act(self, ctx):
                acts[0] += 1
                entered.set()
                gate.wait(10.0)
                return Action("write", ("count.txt", "3\n"))

        launched: list = []
        with tempfile.TemporaryDirectory() as root_str:
            adapter, task, scratch = self._task_and_scratch(Path(root_str))
            lease, cap = _CountingLease(scratch), _CountingCap(1)
            start = _interrupt_inside_start_wait(lambda: self.assertTrue(entered.wait(5.0)), launched)
            try:
                with mock.patch.object(threading.Thread, "start", start):
                    with self.assertRaises(KeyboardInterrupt):
                        supervisor.run_once(adapter, task, BlockingPolicy(), 0, "primary", scratch,
                                            _lease=lease, _live_budget=cap)
                self.assertEqual(len(launched), 1)
                self.assertTrue(launched[0].is_alive())
                # The parent released nothing: the running worker still holds its slot and lease.
                self.assertEqual((cap.releases, lease.releases), (0, 0))
                self.assertEqual((cap._active, lease._holders), (1, 2))
                self.assertTrue(scratch.is_dir())
            finally:
                gate.set()
            launched[0].join(5.0)
            self.assertFalse(launched[0].is_alive())
            # Exactly one release of each, by the worker; the interrupt fenced the next turn.
            self.assertEqual((cap.releases, lease.releases), (1, 1))
            self.assertEqual((cap._active, lease._holders), (0, 1))
            self.assertEqual(acts[0], 1)
            self.assertEqual(list(scratch.iterdir()), [])
            lease.release()
            self.assertFalse(scratch.exists())
            self.assertEqual(lease.releases, 2)

    def test_interrupt_in_start_wait_before_worker_claimed_releases_once_in_parent(self) -> None:
        claim_gate = threading.Event()
        real_claim = supervisor._AttemptOwnership.claim
        claims: list = []

        def gated_claim(owner):
            claim_gate.wait(10.0)
            claims.append(real_claim(owner))
            return claims[-1]

        class NeverPolicy:
            name = "never"

            def act(self, ctx):
                raise AssertionError("an abandoned worker must not run the attempt")

        launched: list = []
        with tempfile.TemporaryDirectory() as root_str:
            adapter, task, scratch = self._task_and_scratch(Path(root_str))
            lease, cap = _CountingLease(scratch), _CountingCap(1)
            start = _interrupt_inside_start_wait(lambda: None, launched)
            with mock.patch.object(supervisor._AttemptOwnership, "claim", gated_claim):
                try:
                    with mock.patch.object(threading.Thread, "start", start):
                        with self.assertRaises(KeyboardInterrupt):
                            supervisor.run_once(adapter, task, NeverPolicy(), 0, "primary", scratch,
                                                _lease=lease, _live_budget=cap)
                    self.assertTrue(launched[0].is_alive())
                    self.assertEqual((cap.releases, lease.releases), (1, 1))
                    self.assertEqual((cap._active, lease._holders), (0, 1))
                finally:
                    claim_gate.set()
                launched[0].join(5.0)
            self.assertFalse(launched[0].is_alive())
            self.assertEqual(claims, [False])
            self.assertEqual((cap.releases, lease.releases), (1, 1))
            self.assertEqual((cap._active, lease._holders), (0, 1))
            self.assertEqual(list(scratch.iterdir()), [])
            # The freed slot is usable at once.
            ok = supervisor.run_once(adapter, task, ReferencePolicy([adapter]), 1, "primary", scratch,
                                     _lease=lease, _live_budget=cap)
            self.assertEqual((ok["status"], ok["passed"]), ("finished", True))
            self.assertEqual((cap._active, lease._holders), (0, 1))

    def test_setup_fault_after_slot_acquired_releases_slot_and_lease(self) -> None:
        real_future = supervisor.Future
        calls = [0]

        def failing_future_once():
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError("mailbox_setup")
            return real_future()

        with tempfile.TemporaryDirectory() as root_str:
            adapter, task, scratch = self._task_and_scratch(Path(root_str))
            lease, cap = _CountingLease(scratch), _CountingCap(1)
            policy = ReferencePolicy([adapter])
            with mock.patch.object(supervisor, "Future", side_effect=failing_future_once):
                failed = supervisor.run_once(adapter, task, policy, 0, "primary", scratch,
                                             _lease=lease, _live_budget=cap)
                self.assertEqual((failed["status"], failed["error"]), ("infra_error", "RuntimeError"))
                self.assertEqual((cap.releases, lease.releases), (1, 1))
                self.assertEqual((cap._active, lease._holders), (0, 1))
                after = supervisor.run_once(adapter, task, policy, 1, "primary", scratch,
                                            _lease=lease, _live_budget=cap)
            self.assertEqual((after["status"], after["passed"]), ("finished", True))

            # An accepted time_ms too large for a float deadline is an infra_error, not a leaked slot.
            huge = dataclasses.replace(task, time_ms=10 ** 400)
            overflow = supervisor.run_once(adapter, huge, policy, 0, "primary", scratch,
                                           _lease=lease, _live_budget=cap)
            self.assertEqual((overflow["status"], overflow["error"]), ("infra_error", "OverflowError"))
            self.assertEqual((cap._active, lease._holders), (0, 1))
            again = supervisor.run_once(adapter, task, policy, 2, "primary", scratch,
                                        _lease=lease, _live_budget=cap)
            self.assertEqual((again["status"], again["passed"]), ("finished", True))
            self.assertEqual((cap._active, lease._holders), (0, 1))
            self.assertEqual(list(scratch.iterdir()), [])

    def test_live_cap_below_workers_is_refused_and_parallel_receipts_match_serial(self) -> None:
        adapter = _single_task_adapter(time_ms=5000)
        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            for workers, cap in ((2, 1), (8, 7), (64, 1)):
                with self.subTest(workers=workers, cap=cap), self.assertRaises(ValueError):
                    supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=2, workers=workers,
                                         scratch_root=root, max_live_attempts=cap)
            self.assertEqual(list(root.iterdir()), [])

            def run(workers: int, cap: int) -> list:
                return supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=2,
                                            workers=workers, scratch_root=root, max_live_attempts=cap)

            serial = run(1, 1)
            self.assertEqual([row["status"] for row in serial], ["finished", "finished"])
            for workers, cap in ((2, 2), (2, 5), (4, 4)):
                with self.subTest(workers=workers, cap=cap):
                    parallel = run(workers, cap)
                    self.assertEqual([receipt.canonical_json(row) for row in parallel],
                                     [receipt.canonical_json(row) for row in serial])
            self.assertEqual(list(root.iterdir()), [])

    def test_failing_parallel_job_aborts_without_waiting_and_survivor_keeps_scratch(self) -> None:
        adapter = _single_task_adapter(time_ms=200)
        real_run_job = supervisor.run_job
        blocked = threading.Event()
        gate = threading.Event()
        resumed: list = []
        finished = threading.Event()

        def scripted_run_job(adapter_, task, policy, index, scratch, **kwargs):
            if index == 0:  # first in job order: blocks outside any attempt deadline
                blocked.set()
                gate.wait(10.0)
                try:
                    resumed.append(Path(scratch).is_dir())
                    return real_run_job(adapter_, task, policy, index, scratch, **kwargs)
                finally:
                    finished.set()
            if not blocked.wait(5.0):
                raise AssertionError("job 0 never started")
            raise SystemExit(3)

        with tempfile.TemporaryDirectory() as root_str:
            root = Path(root_str)
            try:
                with mock.patch.object(supervisor, "run_job", scripted_run_job):
                    started = time.monotonic()
                    with self.assertRaises(SystemExit) as caught:
                        supervisor.run_suite([adapter], ReferencePolicy([adapter]), arm="a", k=3, workers=2,
                                             scratch_root=root)
                    elapsed = time.monotonic() - started
                    self.assertEqual(caught.exception.code, 3)
                    self.assertLess(elapsed, 3.0)
                    self.assertFalse(gate.is_set())
                    # The blocked job still owns the suite scratch after run_suite has raised.
                    suites = [p for p in root.iterdir() if p.name.startswith("competition-")]
                    self.assertEqual(len(suites), 1)
                    gate.set()
                    self.assertTrue(finished.wait(10.0))
            finally:
                gate.set()
            self.assertEqual(resumed, [True])
            self.assertEqual(_wait_empty(root), [])

        # The abort fences an attempt that is already running: it stops at its next lifecycle check.
        abort = threading.Event()
        abort.set()
        with tempfile.TemporaryDirectory() as root_str:
            fast, task, scratch = self._task_and_scratch(Path(root_str))
            fenced = supervisor.run_once(fast, task, ReferencePolicy([fast]), 0, "primary", scratch, _abort=abort)
            self.assertEqual((fenced["status"], fenced["passed"], fenced["turns_used"]), ("timeout", False, 0))
            self.assertEqual(list(scratch.iterdir()), [])

    def test_deeply_nested_telemetry_json_selects_local_fallback(self) -> None:
        def replay(kind: str):
            return kind == "tool_repair"

        with tempfile.TemporaryDirectory() as pkg_root:
            pkg = Path(pkg_root) / attribution.TELEMETRY_MODULE
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="ascii")
            cli_path = pkg / "cli.py"
            sys.path.insert(0, pkg_root)
            try:
                for head, tail in (("[", "]"), ('{"a":', "}")):
                    with self.subTest(head=head):
                        cli_path.write_text(
                            "import sys\n"
                            f"body = {head!r} * 200000 + '1' + {tail!r} * 200000\n"
                            "sys.stdout.buffer.write(body.encode('ascii'))\n"
                            "sys.stdout.buffer.flush()\n",
                            encoding="ascii",
                        )
                        importlib.invalidate_caches()
                        verdict = attribution.attribute(False, replay, mode="telemetry")
                        self.assertEqual((verdict["label"], verdict["source"]), ("harness_tool", "local_fallback"))
                with mock.patch.object(attribution.json, "loads", side_effect=RecursionError("depth")):
                    self.assertIsNone(attribution.telemetry_label({"primary": False, "control": False,
                                                                   "tool_repair": True, "history_trim": False}))
            finally:
                sys.path.remove(pkg_root)
                importlib.invalidate_caches()
            self.assertNotIn(attribution.TELEMETRY_MODULE, sys.modules)


if __name__ == "__main__":
    unittest.main()
