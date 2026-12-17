"""Regression tests for observation-enriched daemon lifecycle and await refresh.

Verifies two production invariants where the persisted control registry keeps
state='running' after natural engine exit while DaemonControl._observe() reports
the live terminal daemon row, result, and stdout output tail:
1. DaemonSessionsBridge refreshes and recomputes session/subagent state through
   DaemonControl's observation-enriched view without regressing back to active.
2. CrossFamilyOrchestrator.await_subagent polls lifecycle refresh in bounded
   condition-wait slices so natural mid-wait child completion wakes promptly.
"""

from __future__ import annotations

import json
import pathlib
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter, run_ids
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.sessions import hooks as session_hooks


class _MutableDaemonRegistry:
    """Thread-safe stand-in for Daemon.registry storing unit observation rows."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, SimpleNamespace] = {}

    def set_row(
        self, run_id: str, *, state: str = "running", detail: str = "", stop_requested: bool = False,
    ) -> None:
        with self._lock:
            self._rows[run_id] = SimpleNamespace(
                state=state,
                detail=detail,
                unit=f"recursion-run-{run_id}.service",
                stop_requested=stop_requested,
            )

    def get(self, run_id: str) -> SimpleNamespace:
        with self._lock:
            if run_id not in self._rows:
                raise KeyError(run_id)
            return self._rows[run_id]


def _make_observed_daemon(*, pre_runs: list[dict] | None = None, pre_rows: dict[str, dict] | None = None):
    tmpdir = tempfile.TemporaryDirectory()
    state_dir = pathlib.Path(tmpdir.name)
    registry = InMemoryRunRegistry()
    for item in pre_runs or ():
        registry.put(dict(item))
    daemon_reg = _MutableDaemonRegistry()
    for rid, spec in (pre_rows or {}).items():
        daemon_reg.set_row(rid, **spec)
    kill_tree = FakeKillTree(answers=(EMPTY,))
    starter = FakeStarter()
    starter.results = {}
    starter.failures = {}
    api = ControlAPI(registry, kill_tree, starter, clock=lambda: 1000.0, new_run_id=run_ids())
    hooks = control_hooks.compose()
    store = FakeStore()
    hooks.store = store
    hooks.methods.store = store
    daemon = SimpleNamespace(registry=daemon_reg)
    control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
    context = control_hooks.ServiceContext(
        daemon=daemon,
        registry=daemon_reg,
        control_registry=registry,
        control=control,
        store=store,
        state_dir=state_dir,
        clock=time.monotonic,
        closing=hooks.closing,
    )
    hooks.start_services(context)
    return tmpdir, state_dir, hooks, control, registry, daemon_reg, starter, context, store


def _teardown(tmpdir, hooks, context, store) -> None:
    try:
        hooks.stop_services(context)
    finally:
        try:
            store.close()
        finally:
            tmpdir.cleanup()


class DaemonObservedLifecycleTests(unittest.TestCase):
    def test_naturally_terminated_daemon_row_updates_session_and_subagent_with_output(self) -> None:
        tmpdir, state_dir, hooks, control, registry, daemon_reg, starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")

        child_ok = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "auditor",
                "prompt": "check",
            }
        )
        child_err = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "opencode",
                "role": "verifier",
                "prompt": "verify",
            }
        )
        self.assertEqual((child_ok["code"], child_err["code"]), ("ok", "ok"))
        ok_rid, err_rid = child_ok["child_run_id"], child_err["child_run_id"]
        daemon_reg.set_row(ok_rid, state="running")
        daemon_reg.set_row(err_rid, state="running")

        # Natural child exits: control registry stays state='running', daemon unit row becomes terminated.
        ok_dir = state_dir / "runs" / ok_rid
        ok_dir.mkdir(parents=True, exist_ok=True)
        (ok_dir / "stdout.jsonl").write_text('{"line":"audit green"}\n', encoding="utf-8")
        (ok_dir / "result.json").write_text(
            json.dumps({"status": "ok", "code": "completed", "detail": "clean"}),
            encoding="utf-8",
        )
        daemon_reg.set_row(ok_rid, state="terminated", detail="exit 0")

        starter.results[err_rid] = {"status": "error", "code": "tool_denied", "detail": "blocked"}
        daemon_reg.set_row(err_rid, state="terminated", detail="exit 1")

        # Raw persisted registry still says running for all three runs.
        for rid in (root_id, ok_rid, err_rid):
            self.assertEqual(registry.get(rid)["state"], "running")

        aw_ok = orch.await_subagent({"subagent_id": child_ok["subagent_id"], "timeout_ms": 0})
        self.assertEqual(aw_ok["code"], "ok", aw_ok)
        self.assertEqual(aw_ok["status"], "completed")
        self.assertEqual(aw_ok["result"]["code"], "completed")
        self.assertEqual(aw_ok["result"]["output"]["lines"], ['{"line":"audit green"}'])
        self.assertTrue(aw_ok["result"]["output"]["complete"])

        aw_err = orch.await_subagent({"subagent_id": child_err["subagent_id"], "timeout_ms": 0})
        self.assertEqual(aw_err["code"], "ok", aw_err)
        self.assertEqual(aw_err["status"], "failed")
        self.assertEqual(aw_err["error"], "engine_error:tool_denied")
        self.assertEqual(aw_err["result"]["detail"], "blocked")

        # Root exits naturally while raw control registry keeps state='running'.
        daemon_reg.set_row(root_id, state="terminated", detail="exit 0")
        rs = control.call("run.status", {"run_id": root_id})
        self.assertEqual(rs["code"], "ok")
        self.assertEqual(rs["run"]["state"], "ended")
        self.assertEqual(registry.get(root_id)["state"], "running")

        # session.status and repeated session.list must report ended, never regressing to active.
        ss1 = control.call("session.status", {"session_id": root_id})
        self.assertEqual(ss1["code"], "ok")
        self.assertEqual(ss1["session"]["status"], "ended")
        listed = control.call("session.list", {})
        self.assertEqual(listed["sessions"][0]["status"], "ended")
        ss2 = control.call("session.status", {"session_id": root_id})
        self.assertEqual(ss2["session"]["status"], "ended")

    def test_await_subagent_observes_natural_completion_mid_wait_without_timeout(self) -> None:
        tmpdir, _state_dir, hooks, control, registry, daemon_reg, starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")
        child = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "async-child",
                "prompt": "finish mid-wait",
            }
        )
        self.assertEqual(child["code"], "ok", child)
        child_rid = child["child_run_id"]
        daemon_reg.set_row(child_rid, state="running")

        def finish_later() -> None:
            time.sleep(0.04)
            starter.results[child_rid] = {"status": "ok", "code": "completed", "detail": "mid-wait-done"}
            daemon_reg.set_row(child_rid, state="terminated", detail="exit 0")

        worker = threading.Thread(target=finish_later, daemon=True)
        worker.start()
        t0 = time.monotonic()
        awaited = orch.await_subagent({"subagent_id": child["subagent_id"], "timeout_ms": 800})
        elapsed = time.monotonic() - t0
        worker.join(timeout=5.0)

        # Raw control registry stayed 'running'; first await still observed completion well before 800 ms.
        self.assertEqual(registry.get(child_rid)["state"], "running")
        self.assertEqual(awaited["code"], "ok", awaited)
        self.assertEqual(awaited["status"], "completed")
        self.assertEqual(awaited["result"]["detail"], "mid-wait-done")
        self.assertLess(elapsed, 0.5)

    def test_await_subagent_zero_timeout_and_true_timeout_semantics(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")
        child = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "still-live",
                "prompt": "stay running",
            }
        )
        daemon_reg.set_row(child["child_run_id"], state="running")

        t0 = time.monotonic()
        zero_ans = orch.await_subagent({"subagent_id": child["subagent_id"], "timeout_ms": 0})
        self.assertLess(time.monotonic() - t0, 0.2)
        self.assertEqual((zero_ans["code"], zero_ans["status"]), ("timeout", "running"))

        t1 = time.monotonic()
        short_ans = orch.await_subagent({"subagent_id": child["subagent_id"], "timeout_ms": 60})
        self.assertGreaterEqual(time.monotonic() - t1, 0.04)
        self.assertEqual((short_ans["code"], short_ans["status"]), ("timeout", "running"))

    def test_hydrate_observes_naturally_ended_preexisting_run(self) -> None:
        pre = [
            {
                "run_id": "run-pre-ended",
                "tenant": "t1",
                "engine": "claude_code",
                "state": "running",
                "cgroup": "/sys/fs/cgroup/fake/run-pre-ended",
                "started_at": 900.0,
                "stop": None,
                "start_key": None,
            }
        ]
        pre_rows = {"run-pre-ended": {"state": "terminated", "detail": "exit 0"}}
        tmpdir, _state_dir, hooks, control, _reg, _dreg, _starter, context, store = _make_observed_daemon(
            pre_runs=pre, pre_rows=pre_rows,
        )
        self.addCleanup(_teardown, tmpdir, hooks, context, store)

        status = control.call("session.status", {"session_id": "run-pre-ended"})
        self.assertEqual(status["code"], "ok")
        self.assertEqual(status["session"]["status"], "ended")

    def test_refresh_and_await_avoid_full_output_reads_until_terminal(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")
        child = orch.spawn_subagent(
            {
                "parent_run_id": root_id,
                "thread_id": root_id,
                "target_engine": "codex",
                "role": "hot-path-check",
                "prompt": "stay light while running",
            }
        )
        child_rid = child["child_run_id"]
        daemon_reg.set_row(child_rid, state="running")

        orig_observe = control.observe_run
        full_calls: list[str] = []

        def spy_observe(record, *, full=True):
            if full:
                full_calls.append(str(record.get("run_id")))
            return orig_observe(record, full=full)

        control.observe_run = spy_observe
        try:
            # Repeated session.list and an active 80 ms await must perform ZERO full stdout/result reads.
            for _ in range(3):
                listed = control.call("session.list", {})
                self.assertEqual(listed["code"], "ok")
            timed = orch.await_subagent({"subagent_id": child["subagent_id"], "timeout_ms": 80})
            self.assertEqual((timed["code"], timed["status"]), ("timeout", "running"))
            self.assertEqual(full_calls, [])

            # Upon natural terminal transition, full enrichment runs exactly once for the child.
            starter.results[child_rid] = {"status": "ok", "code": "completed", "detail": "done-once"}
            daemon_reg.set_row(child_rid, state="terminated", detail="exit 0")
            done = orch.await_subagent({"subagent_id": child["subagent_id"], "timeout_ms": 500})
            self.assertEqual((done["code"], done["status"]), ("ok", "completed"))
            self.assertEqual(done["result"]["detail"], "done-once")
            self.assertEqual(full_calls, [child_rid])

            # Subsequent session.list never repeats full reads for the already-completed child.
            control.call("session.list", {})
            self.assertEqual(full_calls, [child_rid])
        finally:
            control.observe_run = orig_observe


if __name__ == "__main__":
    unittest.main()
