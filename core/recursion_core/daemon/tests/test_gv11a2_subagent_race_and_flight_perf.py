"""Regression tests for GV-11a-2: subagent result-commit race and exact flight-store budget enforcement."""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from typing import Any

from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.store import SessionStore
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.workspace._flight_store import FlightBundleStore


class _FakeStarter:
    def __init__(self) -> None:
        self.active_ids: set[str] = set()

    def active(self, run_id: str) -> bool:
        return run_id in self.active_ids


class _FakeControl:
    def __init__(self, starter: _FakeStarter) -> None:
        self.starter = starter
        self.next_start_answer: dict[str, Any] = {}
        self.status_runs: dict[str, dict[str, Any]] = {}

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "run.start":
            return dict(self.next_start_answer)
        if method == "run.status":
            rid = params["run_id"]
            if rid in self.status_runs:
                return {"code": "ok", "run": dict(self.status_runs[rid])}
            return {"code": "run_unknown"}
        return {"code": "ok"}


class _FakeRegistry:
    def __init__(self) -> None:
        self.runs: dict[str, dict[str, Any]] = {}

    def get(self, run_id: str) -> dict[str, Any] | None:
        rec = self.runs.get(run_id)
        return dict(rec) if rec is not None else None


class _SubagentRaceTests(unittest.TestCase):
    def _make_bridge(self) -> tuple[SessionStore, DaemonSessionsBridge, _FakeStarter, _FakeControl, _FakeRegistry]:
        store = SessionStore()
        orch = CrossFamilyOrchestrator(store)
        starter = _FakeStarter()
        control = _FakeControl(starter)
        reg = _FakeRegistry()
        bridge = DaemonSessionsBridge(orch, control=control, control_registry=reg)
        return store, bridge, starter, control, reg

    def test_sync_subagent_defers_while_starter_active_then_preserves_text(self) -> None:
        store, bridge, starter, control, reg = self._make_bridge()
        parent = store.create_session(engine="grok", tenant="t1", session_id="parent-1", thread_id="parent-1")
        sub = store.register_subagent(
            parent_run_id=parent.session_id,
            parent_thread_id=parent.thread_id,
            target_engine="codex",
            role="worker",
            prompt="compute",
        )
        child_rid = "run-child-1"
        store.update_subagent_launch(sub.subagent_id, child_run_id=child_rid)
        bridge._managed_runs[child_rid] = ("subagent", sub.subagent_id, "t1")

        # Process exited before RouteStarter finished writing result.json: active() is still True.
        starter.active_ids.add(child_rid)
        pre_result_run = {
            "run_id": child_rid,
            "tenant": "t1",
            "engine": "codex",
            "state": "running",
            "observed": {"state": "terminated", "detail": "exited"},
            "output": {"stdout": "partial"},
            "result": None,
        }
        reg.runs[child_rid] = pre_result_run
        control.status_runs[child_rid] = pre_result_run

        bridge.sync_run_record(pre_result_run)
        mid = store.get_subagent(sub.subagent_id)
        self.assertIsNotNone(mid)
        assert mid is not None
        self.assertEqual(mid.status, "running")
        self.assertIsNone(mid.result)

        # Once RouteStarter commits result.json and clears active(), completion preserves result['text'].
        final_run = {
            **pre_result_run,
            "result": {"status": "ok", "text": '{"engine":"codex","ok":true}'},
        }
        reg.runs[child_rid] = final_run
        control.status_runs[child_rid] = final_run
        starter.active_ids.discard(child_rid)

        bridge.sync_run_record(final_run)
        done = store.get_subagent(sub.subagent_id)
        self.assertIsNotNone(done)
        assert done is not None
        self.assertEqual(done.status, "completed")
        self.assertIsInstance(done.result, dict)
        self.assertEqual(done.result["text"], '{"engine":"codex","ok":true}')

    def test_sync_subagent_defers_engine_error_and_completes_when_starter_inactive(self) -> None:
        store, bridge, starter, control, reg = self._make_bridge()
        parent = store.create_session(engine="grok", tenant="t1", session_id="parent-2", thread_id="parent-2")
        sub_err = store.register_subagent(
            parent_run_id=parent.session_id,
            parent_thread_id=parent.thread_id,
            target_engine="codex",
            role="worker",
            prompt="fail-job",
        )
        rid_err = "run-child-err"
        store.update_subagent_launch(sub_err.subagent_id, child_run_id=rid_err)
        bridge._managed_runs[rid_err] = ("subagent", sub_err.subagent_id, "t1")
        starter.active_ids.add(rid_err)

        early_row = {
            "run_id": rid_err,
            "tenant": "t1",
            "engine": "codex",
            "state": "running",
            "observed": {"state": "terminated", "detail": "exited"},
            "output": {"stderr": "boom"},
            "result": None,
        }
        reg.runs[rid_err] = early_row
        control.status_runs[rid_err] = early_row
        bridge.sync_run_record(early_row)
        self.assertEqual(store.get_subagent(sub_err.subagent_id).status, "running")

        # Engine commits an error result -> must record status='failed', never misclassified 'completed'.
        err_row = {**early_row, "result": {"status": "error", "code": "engine_crash"}}
        reg.runs[rid_err] = err_row
        control.status_runs[rid_err] = err_row
        starter.active_ids.discard(rid_err)
        bridge.sync_run_record(err_row)
        done_err = store.get_subagent(sub_err.subagent_id)
        self.assertEqual(done_err.status, "failed")
        self.assertEqual(done_err.error, "engine_error:engine_crash")

        # Non-RouteStarter or settled run without result still completes with output (never hangs).
        sub_nores = store.register_subagent(
            parent_run_id=parent.session_id,
            parent_thread_id=parent.thread_id,
            target_engine="codex",
            role="worker",
            prompt="nores-job",
        )
        rid_nores = "run-child-nores"
        store.update_subagent_launch(sub_nores.subagent_id, child_run_id=rid_nores)
        bridge._managed_runs[rid_nores] = ("subagent", sub_nores.subagent_id, "t1")
        nores_row = {
            "run_id": rid_nores,
            "tenant": "t1",
            "engine": "codex",
            "state": "ended",
            "observed": {"state": "terminated", "detail": "exited"},
            "output": {"stdout": "done"},
            "result": None,
        }
        reg.runs[rid_nores] = nores_row
        control.status_runs[rid_nores] = nores_row
        bridge.sync_run_record(nores_row)
        done_nores = store.get_subagent(sub_nores.subagent_id)
        self.assertEqual(done_nores.status, "completed")
        self.assertEqual(done_nores.result, {"output": {"stdout": "done"}})

    def test_start_subagent_run_defers_premature_completion_while_starter_active(self) -> None:
        store, bridge, starter, control, _reg = self._make_bridge()
        parent = store.create_session(engine="grok", tenant="t1", session_id="parent-3", thread_id="parent-3")
        rid = "run-fast-exit"
        starter.active_ids.add(rid)
        control.next_start_answer = {
            "code": "started",
            "run": {
                "run_id": rid,
                "tenant": "t1",
                "engine": "codex",
                "state": "running",
                "observed": {"state": "terminated", "detail": "exited"},
                "output": {"stdout": ""},
                "result": None,
            },
        }
        launched = bridge.start_subagent_run({
            "subagent_id": "sub-fast",
            "root_thread_id": parent.thread_id,
            "target_engine": "codex",
            "prompt": "fast",
        })
        self.assertEqual(launched, {"run_id": rid, "status": "running"})


class _FlightStoreExactBudgetTests(unittest.TestCase):
    def test_in_place_bundle_growth_is_detected_before_exceeding_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv11a2-grow-") as tmp:
            sd = pathlib.Path(tmp)
            budget = 24_000
            store = FlightBundleStore(sd, budget_bytes=budget)
            payload_500 = b"{" + b'"p":"' + (b"a" * 491) + b'"}\n'
            self.assertEqual(len(payload_500), 500)
            for i in range(12):
                ok, reason, evicted = store.write_bundle(f"b-{i:03d}", payload_500, recorded_seq=i + 1)
                self.assertTrue(ok, (i, reason))
                self.assertEqual(evicted, 0)

            # Append 17,500 bytes in place to an existing bundle (leaves bundles/ dir mtime/ctime/size unchanged).
            assert store.bundles_dir is not None
            grown = store.bundles_dir / "b-000.json"
            with open(grown, "ab") as fh:
                fh.write(b"Z" * 17_500)
            self.assertEqual(store.total_flight_bytes(), 12 * 500 + 17_500)

            # Next 1,000-byte write must immediately detect the growth and enforce total_flight_bytes() <= budget.
            payload_1000 = b"{" + b'"p":"' + (b"b" * 991) + b'"}\n'
            self.assertEqual(len(payload_1000), 1000)
            ok_next, reason_next, ev_next = store.write_bundle("b-012", payload_1000, recorded_seq=13)
            self.assertTrue(ok_next, reason_next)
            self.assertGreaterEqual(ev_next, 1)
            self.assertLessEqual(store.total_flight_bytes(), budget)

    def test_planted_files_in_flight_and_bundles_are_detected_immediately(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv11a2-plant-") as tmp:
            sd = pathlib.Path(tmp)
            budget = 24 * 1024
            store = FlightBundleStore(sd, budget_bytes=budget)
            payload = b'{"p":"' + (b"a" * 500) + b'"}\n'
            for i in range(12):
                ok, reason, _ = store.write_bundle(f"b-{i:03d}", payload, recorded_seq=i + 1)
                self.assertTrue(ok, reason)

            # 1) Plant a non-evictable file directly in flight/.
            assert store.flight_dir is not None and store.bundles_dir is not None
            blocker = store.flight_dir / "non_evictable.bin"
            blocker.write_bytes(b"Z" * (budget - 200))
            ok_blk, reason_blk, ev_blk = store.write_bundle("b-blocked-flight", payload, recorded_seq=13)
            self.assertFalse(ok_blk)
            self.assertEqual(reason_blk, "flight_ring_budget_exhausted")
            self.assertEqual(ev_blk, 0)
            self.assertEqual(store.bundle_count(), 12)
            blocker.unlink()

            # 2) Plant an external file inside bundles/ without touching mtime -> immediately detected!
            planted = store.bundles_dir / "external.bin"
            planted.write_bytes(b"Q" * (budget - 200))
            ok_p, reason_p, ev_p = store.write_bundle("b-blocked-bundles", payload, recorded_seq=14)
            self.assertFalse(ok_p)
            self.assertEqual(reason_p, "flight_ring_budget_exhausted")
            self.assertEqual(ev_p, 0)
            self.assertEqual(store.bundle_count(), 12)

            # 3) Removing external file restores budget and allows eviction-exact writes + seed_from_disk.
            planted.unlink()
            for i in range(12, 60):
                ok_ev, reason_ev, _ = store.write_bundle(f"b-{i:03d}", payload, recorded_seq=i + 3)
                self.assertTrue(ok_ev, (i, reason_ev))
                self.assertLessEqual(store.total_flight_bytes(), budget)
            reseeded = FlightBundleStore(sd, budget_bytes=budget)
            reseeded.seed_from_disk()
            self.assertEqual(len(reseeded._index), store.bundle_count())


if __name__ == "__main__":
    unittest.main()
