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

    def test_merge_run_state_terminal_never_reverts_to_unknown(self) -> None:
        from recursion_core.sessions._daemon_bridge import _merge_run_state
        self.assertEqual(_merge_run_state("ended", "unknown"), "ended")
        self.assertEqual(_merge_run_state("stopped", "unknown"), "stopped")
        self.assertEqual(_merge_run_state("ended", "running"), "ended")
        self.assertEqual(_merge_run_state("ended", "stopped"), "stopped")

    def test_session_turn_on_ended_session_with_concurrent_status_preserves_revision(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "initial"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="terminated", detail="exit 0")
        ended = control.call("session.status", {"session_id": root_id})
        self.assertEqual(ended["session"]["status"], "ended")
        ended_rev = ended["session"]["revision"]

        # Intercept record_turn so concurrent session.status & session.list run right after
        # start_turn_run launches the new daemon run and BEFORE store.record_turn commits it.
        orig_record = orch.store.record_turn
        interleaved_checked = []

        def interleaved_record(*args, **kwargs):
            st = control.call("session.status", {"session_id": root_id})
            lst = control.call("session.list", {})
            interleaved_checked.append((st["session"]["status"], st["session"]["revision"], lst["code"]))
            return orig_record(*args, **kwargs)

        orch.store.record_turn = interleaved_record
        try:
            ans = orch.session_turn({
                "session_id": root_id,
                "prompt": "follow-up on ended session",
                "expected_revision": ended_rev,
            })
        finally:
            orch.store.record_turn = orig_record

        self.assertEqual(len(interleaved_checked), 1)
        self.assertEqual(interleaved_checked[0], ("ended", ended_rev, "ok"))
        self.assertEqual(ans["code"], "ok", ans)
        self.assertEqual(ans["session"]["status"], "active")
        self.assertEqual(ans["session"]["revision"], ended_rev + 1)
        self.assertTrue(ans["run_id"])

    def test_session_turn_aborts_specific_launched_run_on_stale_revision_conflict(self) -> None:
        tmpdir, _state_dir, hooks, control, registry, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")
        base = control.call("session.status", {"session_id": root_id})
        base_rev = base["session"]["revision"]

        # Simulate a concurrent revision bump between preview_turn and record_turn while session stays active.
        orig_record = orch.store.record_turn
        bumped = False
        launched_rids: list[str] = []

        def bump_then_record(sid, prompt, **kwargs):
            nonlocal bumped
            if not bumped:
                bumped = True
                if kwargs.get("run_id"):
                    launched_rids.append(kwargs["run_id"])
                orch.store.mark_session_status(sid, "active")
            return orig_record(sid, prompt, **kwargs)

        orch.store.record_turn = bump_then_record
        try:
            ans = orch.session_turn({
                "session_id": root_id,
                "prompt": "conflicting turn",
                "expected_revision": base_rev,
            })
        finally:
            orch.store.record_turn = orig_record

        self.assertEqual((ans["code"], ans["detail"]), ("conflict", "stale_revision"))
        self.assertEqual(len(launched_rids), 1)
        aborted_rid = launched_rids[0]
        # The launched daemon run must be stopped, while the active root run and session stay active.
        self.assertEqual(registry.get(aborted_rid)["state"], "stopped")
        self.assertEqual(registry.get(root_id)["state"], "running")
        after = control.call("session.status", {"session_id": root_id})
        self.assertEqual(after["session"]["status"], "active")

    def test_post_record_pre_commit_refresh_does_not_regress_ended_or_bump_rev(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="terminated", detail="exit 0")
        ended = control.call("session.status", {"session_id": root_id})
        ended_rev = ended["session"]["revision"]

        # Interleave session.status AFTER store.record_turn succeeds and BEFORE commit_fn runs!
        orig_record = orch.store.record_turn
        seen_post_record = []

        def record_then_refresh(*args, **kwargs):
            rec, turn = orig_record(*args, **kwargs)
            st = control.call("session.status", {"session_id": root_id})
            seen_post_record.append((st["session"]["status"], st["session"]["revision"]))
            return rec, turn

        orch.store.record_turn = record_then_refresh
        try:
            ans = orch.session_turn({
                "session_id": root_id,
                "prompt": "turn-after-ended",
                "expected_revision": ended_rev,
            })
        finally:
            orch.store.record_turn = orig_record

        self.assertEqual(ans["code"], "ok", ans)
        self.assertEqual(seen_post_record, [("active", ended_rev + 1)])
        self.assertEqual(ans["session"]["revision"], ended_rev + 1)
        # Returned revision must remain fresh for the caller's very next turn!
        st_after = control.call("session.status", {"session_id": root_id})
        self.assertEqual((st_after["session"]["status"], st_after["session"]["revision"]), ("active", ended_rev + 1))

    def test_aborted_turn_with_pending_stop_does_not_flip_session_to_stopping(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)
        bridge = orch._turn_starter.__self__

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")
        base_rev = control.call("session.status", {"session_id": root_id})["session"]["revision"]

        orig_stop = bridge._call_run_stop
        orig_record = orch.store.record_turn
        stopped_rids: list[str] = []

        def pending_stop(rid):
            stopped_rids.append(rid)
            return {"code": "pending"}

        def bump_then_record(sid, prompt, **kwargs):
            orch.store.mark_session_status(sid, "active")
            return orig_record(sid, prompt, **kwargs)

        bridge._call_run_stop = pending_stop
        orch.store.record_turn = bump_then_record
        try:
            ans = orch.session_turn({"session_id": root_id, "prompt": "conflict", "expected_revision": base_rev})
        finally:
            orch.store.record_turn = orig_record

        self.assertEqual((ans["code"], ans["detail"]), ("conflict", "stale_revision"))
        self.assertEqual(len(stopped_rids), 1)
        aborted_rid = stopped_rids[0]
        after = control.call("session.status", {"session_id": root_id})
        self.assertEqual(after["session"]["status"], "active")
        # Subsequent session.list must NOT promote the aborted turn run into a standalone root session.
        listed = control.call("session.list", {})
        self.assertEqual([s["session_id"] for s in listed["sessions"]], [root_id])

        # Session stop MUST still re-attempt stopping the unconfirmed aborted turn run and stay pending!
        try:
            stop1 = orch.session_stop({"session_id": root_id})
            self.assertEqual(stop1["code"], "pending", stop1)
            self.assertGreaterEqual(stopped_rids.count(aborted_rid), 2)
        finally:
            bridge._call_run_stop = orig_stop

        # Once real stop succeeds, session_stop confirms 'stopped' and drains pending aborted runs.
        stop2 = orch.session_stop({"session_id": root_id})
        self.assertEqual(stop2["code"], "stopped", stop2)
        self.assertEqual(bridge._pending_aborted_runs.get(root_id), None)

    def test_start_unconfirmed_subagent_retains_ownership_and_stops_on_cascade(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="running")

        # Force ControlAPI._put_running to fail once for the child spawn -> returns start_unconfirmed with live _launched handle.
        api = control.api
        orig_put_running = api._put_running
        failed_once = False

        def fail_once(rec, cgroup):
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                return False
            return orig_put_running(rec, cgroup)

        api._put_running = fail_once
        try:
            child = orch.spawn_subagent({
                "parent_run_id": root_id, "thread_id": root_id,
                "target_engine": "codex", "role": "unconfirmed-child", "prompt": "run unconfirmed",
            })
        finally:
            api._put_running = orig_put_running

        self.assertEqual(child["code"], "start_unconfirmed", child)
        child_rid = child["child_run_id"]
        self.assertTrue(child_rid)
        self.assertIn(child_rid, api._launched)
        # Subagent remains non-terminal (pending/running) so cascading Stop reaches its live handle.
        sub_rec = orch.store.get_subagent(child["subagent_id"])
        self.assertEqual(sub_rec.status, "running")
        self.assertEqual(sub_rec.child_run_id, child_rid)

        stop_ans = orch.session_stop({"session_id": root_id})
        self.assertEqual(stop_ans["code"], "stopped", stop_ans)
        self.assertIn(child["subagent_id"], stop_ans["stopped_subagents"])
        self.assertNotIn(child_rid, api._launched)
        self.assertEqual(orch.store.get_subagent(child["subagent_id"]).status, "stopped")

    def test_start_unconfirmed_turn_retains_ownership_and_stops_on_session_stop(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, daemon_reg, _starter, context, store = _make_observed_daemon()
        self.addCleanup(_teardown, tmpdir, hooks, context, store)
        orch = session_hooks.orchestrator_of(hooks)

        root_id = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "root"})["run"]["run_id"]
        daemon_reg.set_row(root_id, state="terminated", detail="exit 0")
        ended = control.call("session.status", {"session_id": root_id})
        self.assertEqual(ended["session"]["status"], "ended")

        api = control.api
        orig_put_running = api._put_running
        failed_once = False

        def fail_once(rec, cgroup):
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                return False
            return orig_put_running(rec, cgroup)

        api._put_running = fail_once
        try:
            turn_ans = orch.session_turn({
                "session_id": root_id, "prompt": "unconfirmed turn",
                "expected_revision": ended["session"]["revision"],
            })
        finally:
            api._put_running = orig_put_running

        self.assertEqual(turn_ans["code"], "start_unconfirmed", turn_ans)
        turn_rid = turn_ans["run_id"]
        self.assertTrue(turn_rid)
        self.assertIn(turn_rid, api._launched)
        self.assertEqual(turn_ans["session"]["status"], "active")

        stop_ans = orch.session_stop({"session_id": root_id})
        self.assertEqual(stop_ans["code"], "stopped", stop_ans)
        self.assertNotIn(turn_rid, api._launched)


if __name__ == "__main__":
    unittest.main()
