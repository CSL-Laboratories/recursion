"""A-4: pending stops and result callbacks must respect the winning store transition."""

from __future__ import annotations

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from recursion_core.sessions import CrossFamilyOrchestrator
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge


class StopCompleteAtomicTests(unittest.TestCase):
    def _new_session(self) -> None:
        self.orch = CrossFamilyOrchestrator()
        self.store = self.orch.store
        parent = self.store.create_session(engine="codex", tenant="t1")
        self.spawn = {
            "parent_run_id": parent.session_id, "thread_id": parent.thread_id,
            "target_engine": "recursion_loop", "role": "worker", "prompt": "work",
        }
        control = SimpleNamespace(_row=lambda rid: SimpleNamespace(state="terminated"))
        self.bridge = DaemonSessionsBridge(self.orch, control=control)

    def _child(self, run_id):
        self._new_session()
        self.orch.set_starter(lambda payload: {"run_id": run_id})
        child = self.orch.spawn_subagent(self.spawn)
        self.assertEqual(child["status"], "running")
        sid = child["subagent_id"]
        self.bridge._managed_runs[run_id] = ("subagent", sid, "t1")
        return sid

    def _interleave(self, first, second):
        entered, release = threading.Event(), threading.Event()

        def pause():
            entered.set()
            if not release.wait(2.0):
                raise AssertionError("store transition was never released")

        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(first, pause)
            try:
                self.assertTrue(entered.wait(1.0), "worker did not reach the transition")
                second()
            finally:
                release.set()
            return task.result(timeout=1.0)

    def test_result_checked_before_pending_stop_cannot_complete_child(self) -> None:
        rid = "run-result-first"
        sid = self._child(rid)
        complete = self.store.complete_subagent

        def result(pause):
            def before_commit(target, **kwargs):
                self.assertEqual((target, kwargs["status"]), (sid, "completed"))
                pause()
                return complete(target, **kwargs)

            with mock.patch.object(self.store, "complete_subagent", before_commit):
                self.bridge.on_run_result(rid, {"status": "ok", "text": "done"})

        def stop():
            self.bridge._apply_stop_code(rid, "pending")
            self.assertEqual(self.store.get_subagent(sid).status, "stopping")

        self._interleave(result, stop)
        sub = self.store.get_subagent(sid)
        self.assertEqual(sub.status, "stopping")
        self.assertIsNone(sub.completed_at)
        self.assertIsNone(sub.result)

    def _stopping_child(self, rid):
        sid = self._child(rid)
        self.bridge._apply_stop_code(rid, "pending")
        self.assertEqual(self.store.get_subagent(sid).status, "stopping")
        return sid

    def test_terminal_sync_preserves_failure_after_pending_stop(self) -> None:
        cases = (
            ({"state": "failed"}, "daemon_state:failed"),
            ({"state": "lost_reboot"}, "daemon_state:lost_reboot"),
            ({"state": "running", "observed": {"state": "lost_reboot"}}, "daemon_state:lost_reboot"),
            ({"state": "ended", "result": {"status": "error", "code": "boom"}}, "engine_error:boom"),
            ({"state": "ended", "observed": {"detail": "result_publish_failed"}}, "result_publish_failed"),
        )
        for run, error in cases:
            with self.subTest(run=run):
                rid = "run-failed"
                sid = self._stopping_child(rid)
                self.bridge.sync_run_record({"run_id": rid, "tenant": "t1", **run})
                sub = self.store.get_subagent(sid)
                self.assertEqual(sub.status, "failed")
                self.assertEqual(sub.error, error)
                self.assertEqual(sub.result, run.get("result"))
                self.assertIsNotNone(sub.completed_at)

    def test_terminal_sync_preserves_failure_across_concurrent_pending_stop(self) -> None:
        cases = (
            ({"state": "failed"}, "daemon_state:failed"),
            ({"state": "start_failed"}, "daemon_state:start_failed"),
            ({"state": "lost_reboot"}, "daemon_state:lost_reboot"),
            ({"state": "running", "observed": {"state": "lost_reboot"}}, "daemon_state:lost_reboot"),
            ({"state": "ended", "result": {"status": "error", "code": "boom"}}, "engine_error:boom"),
            ({"state": "ended", "observed": {"detail": "result_publish_failed"}}, "result_publish_failed"),
        )
        for run, error in cases:
            with self.subTest(run=run):
                rid = "run-concurrent-failed"
                sid = self._child(rid)
                complete = self.store.complete_subagent

                def sync(pause):
                    def before_commit(target, **kwargs):
                        self.assertEqual((target, kwargs["status"]), (sid, "failed"))
                        pause()
                        return complete(target, **kwargs)

                    with mock.patch.object(self.store, "complete_subagent", before_commit):
                        self.bridge.sync_run_record({"run_id": rid, "tenant": "t1", **run})

                def stop():
                    self.bridge._apply_stop_code(rid, "pending")
                    self.assertEqual(self.store.get_subagent(sid).status, "stopping")

                self._interleave(sync, stop)
                sub = self.store.get_subagent(sid)
                self.assertEqual(sub.status, "failed")
                self.assertEqual(sub.error, error)
                self.assertEqual(sub.result, run.get("result"))
                self.assertIsNotNone(sub.completed_at)

        with self.subTest(run="enriched engine_error during full read"):
            rid = "run-enrich-err"
            sid = self._child(rid)
            self.bridge._registry = SimpleNamespace()
            full_view = {"run_id": rid, "tenant": "t1", "state": "ended", "result": {"status": "error", "code": "boom"}}

            def sync(pause):
                def slow_read(read_rid, *, full=True):
                    self.assertEqual((read_rid, full), (rid, True))
                    pause()
                    return full_view

                with mock.patch.object(self.bridge, "_read_observed_run", slow_read):
                    self.bridge.sync_run_record({"run_id": rid, "tenant": "t1", "state": "ended"})

            def stop():
                self.bridge._apply_stop_code(rid, "pending")
                self.assertEqual(self.store.get_subagent(sid).status, "stopping")

            self._interleave(sync, stop)
            sub = self.store.get_subagent(sid)
            self.assertEqual(sub.status, "failed")
            self.assertEqual(sub.error, "engine_error:boom")
            self.assertEqual(sub.result, full_view["result"])
            self.assertIsNotNone(sub.completed_at)

    def test_terminal_sync_finishes_completed_run_as_stopped_across_concurrent_pending_stop(self) -> None:
        rid = "run-concurrent-ended"
        sid = self._child(rid)
        complete = self.store.complete_subagent

        def sync(pause):
            def before_commit(target, **kwargs):
                self.assertEqual((target, kwargs["status"]), (sid, "completed"))
                pause()
                return complete(target, **kwargs)

            with mock.patch.object(self.store, "complete_subagent", before_commit):
                self.bridge.sync_run_record({
                    "run_id": rid, "tenant": "t1", "state": "ended",
                    "result": {"status": "ok", "text": "done"},
                })

        def stop():
            self.bridge._apply_stop_code(rid, "pending")
            self.assertEqual(self.store.get_subagent(sid).status, "stopping")

        self._interleave(sync, stop)
        sub = self.store.get_subagent(sid)
        self.assertEqual(sub.status, "stopped")
        self.assertIsNone(sub.result)
        self.assertIsNone(sub.error)
        self.assertIsNotNone(sub.completed_at)

    def test_result_error_checked_before_pending_stop_preserves_failure(self) -> None:
        rid = "run-result-err-first"
        sid = self._child(rid)
        complete = self.store.complete_subagent

        def result(pause):
            def before_commit(target, **kwargs):
                self.assertEqual((target, kwargs["status"]), (sid, "failed"))
                pause()
                return complete(target, **kwargs)

            with mock.patch.object(self.store, "complete_subagent", before_commit):
                self.bridge.on_run_result(rid, {"status": "error", "code": "boom"})

        def stop():
            self.bridge._apply_stop_code(rid, "pending")
            self.assertEqual(self.store.get_subagent(sid).status, "stopping")

        self._interleave(result, stop)
        sub = self.store.get_subagent(sid)
        self.assertEqual(sub.status, "failed")
        self.assertEqual(sub.error, "engine_error:boom")
        self.assertEqual(sub.result, {"status": "error", "code": "boom"})
        self.assertIsNotNone(sub.completed_at)

    def test_terminal_sync_finishes_pending_stop_without_daemon_row(self) -> None:
        for control in (None, SimpleNamespace()):
            with self.subTest(control=control):
                rid = "run-ended"
                sid = self._stopping_child(rid)
                self.bridge._control = control
                self.bridge.sync_run_record({
                    "run_id": rid, "tenant": "t1", "state": "ended",
                    "result": {"status": "ok", "text": "done"},
                })
                sub = self.store.get_subagent(sid)
                self.assertEqual(sub.status, "stopped")
                self.assertIsNone(sub.result)
                self.assertIsNone(sub.error)
                self.assertIsNotNone(sub.completed_at)

    def test_running_sync_cannot_revert_pending_stop(self) -> None:
        rid = "run-still-running"
        sid = self._stopping_child(rid)
        self.bridge.sync_run_record({"run_id": rid, "tenant": "t1", "state": "running"})
        sub = self.store.get_subagent(sid)
        self.assertEqual(sub.status, "stopping")
        self.assertIsNone(sub.completed_at)

    def test_pending_stop_cannot_reopen_or_report_completed_child(self) -> None:
        for path in ("store", "descendants"):
            with self.subTest(path=path):
                rid = "run-stop-" + path
                sid = self._child(rid)

                def stop(pause):
                    if path == "store":
                        snapshot = self.store.get_subagent(sid)
                        self.assertEqual(snapshot.status, "running")
                        pause()
                        return self.store.mark_subagent_stopping(snapshot.subagent_id)

                    def pending(snapshot):
                        self.assertEqual((snapshot.subagent_id, snapshot.status), (sid, "running"))
                        pause()
                        return {"code": "pending"}

                    self.orch.set_stopper(pending)
                    return self.orch._stop_descendants(self.spawn["thread_id"])

                def result():
                    self.bridge.on_run_result(rid, {"status": "ok", "text": "done"})
                    self.assertEqual(self.store.get_subagent(sid).status, "completed")

                outcome = self._interleave(stop, result)
                if path == "descendants":
                    stopped_ids, pending_ids = outcome
                    self.assertEqual(stopped_ids, [])
                    with self.subTest(report="pending_ids"):
                        self.assertNotIn(sid, pending_ids)
                sub = self.store.get_subagent(sid)
                self.assertEqual(sub.status, "completed")
                self.assertIsNotNone(sub.completed_at)
                if path == "store":
                    self.assertEqual(outcome, sub)

        # A provisional stop during launch is different. Once the child run
        # becomes known, a still-pending real stop must reopen that record.
        with self.subTest(path="stop during launch"):
            self._new_session()
            provisional = []

            def launch(payload):
                self.orch.stop_thread(payload["parent_thread_id"])
                provisional.append(self.store.get_subagent(payload["subagent_id"]))
                return {"run_id": "run-late"}

            self.orch.set_starter(launch)
            self.orch.set_stopper(lambda sub: {"code": "pending" if sub.child_run_id else "stopped"})
            child = self.orch.spawn_subagent(self.spawn)
            self.assertEqual(provisional[0].status, "stopped")
            self.assertIsNone(provisional[0].child_run_id)
            self.assertEqual(child["code"], "ok", child)
            self.assertEqual(child["status"], "stopping", child)
            sid = child["subagent_id"]
            self.assertEqual(self.store.get_subagent(sid).status, "stopping")
            confirmed = self.store.complete_subagent(sid, status="stopped")
            self.assertEqual(confirmed.status, "stopped")
            self.assertEqual(self.store.get_subagent(sid), confirmed)


if __name__ == "__main__":
    unittest.main()
