"""Hardening regression tests for GUI Stop fence, widget locks, stream bounds, and worker validation."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import unittest
from unittest import mock

from recursion_core.gui import codemode_worker, surface_ir, workspace_stream, workspace_widgets
from recursion_core.gui.codemode import CellBudget, run_cell
from recursion_core.gui.codemode_worker import CodeModeWorker, _outcome_frame, _validated_outcome
from recursion_core.gui.tests.test_surface_ir import HUMAN, authority, emitted
from recursion_core.gui.tests.test_workspace_live import s1_doc
from recursion_core.gui.workspace_stream import MAX_TEXT, StreamAccumulator
from recursion_core.gui.workspace_widgets import WorkspaceWidgets, _slot_available_ops, compile_widgets
from recursion_core.plugin_host.polyglot_abi import HostGrant
from recursion_core.tui.frame_budget import FrameScheduler


class SurfaceStopFenceAndPendingCapTests(unittest.TestCase):
    def test_commit_stop_toctou_blocks_post_stop_audit_delivery(self) -> None:
        delivered: list[dict] = []
        entered, release = threading.Event(), threading.Event()
        park_once = [False]

        def clock() -> float:
            if park_once[0]:
                park_once[0] = False
                entered.set()
                self.assertTrue(release.wait(10))
            return 100.0

        auth = authority(audit=delivered.append, clock=clock)
        sid = emitted(auth)
        ticket = auth.operate(sid, 1, "book")["ticket"]
        self.assertEqual(auth.approve(ticket, human=HUMAN), {"status": "READY"})

        park_once[0] = True
        out: list[dict] = []
        worker = threading.Thread(target=lambda: out.append(auth.commit(ticket)), daemon=True)
        worker.start()
        self.assertTrue(entered.wait(10))

        # Stop runs in the gap between commit()'s first _fence check and _inflight += 1.
        self.assertEqual(auth.stop(), 1)
        self.assertEqual(auth.audit_state()["state"], surface_ir.AUDIT_OK)
        release.set()
        worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(out, [{"status": "STOPPED"}])
        self.assertEqual(delivered, [])
        self.assertEqual(auth.effects(), [])
        self.assertEqual(auth._inflight, 0)

    def test_pending_ticket_cap_enforced_without_evicting_approved(self) -> None:
        pending_max = getattr(surface_ir, "PENDING_MAX", 1024)
        auth = authority()
        sid = emitted(auth)
        first = auth.operate(sid, 1, "book")["ticket"]
        self.assertEqual(auth.approve(first, human=HUMAN), {"status": "READY"})
        for _ in range(pending_max - 1):
            reply = auth.operate(sid, 1, "book")
            self.assertEqual(reply["status"], "READY")
        self.assertEqual(len(auth._pending), pending_max)
        overflow = auth.operate(sid, 1, "book")
        self.assertEqual(overflow["status"], "PENDING_LIMIT")
        self.assertEqual(len(auth._pending), pending_max)
        self.assertIn(first, auth._pending)
        self.assertIsNotNone(auth._pending[first].approved_until)

    def test_pending_cap_reclaims_expired_session_hold_tickets_and_preserves_valid(self) -> None:
        pending_max = getattr(surface_ir, "PENDING_MAX", 1024)
        now = [100.0]
        auth = authority(clock=lambda: now[0], mode="SESSION_HOLD", hold_ttl_s=10)
        sid_a = emitted(auth, run_id="run-a")
        sid_b = emitted(auth, run_id="run-b")

        first = auth.operate(sid_a, 1, "book")["ticket"]
        self.assertEqual(auth.approve(first, human=HUMAN), {"status": "READY"})
        for _ in range(pending_max - 1):
            self.assertEqual(auth.operate(sid_a, 1, "book")["status"], "READY")
        self.assertEqual(len(auth._pending), pending_max)

        # Before TTL expires, the pending capacity limit must still hold for unrelated surfaces.
        now[0] = 109.0
        self.assertEqual(auth.operate(sid_b, 1, "book")["status"], "PENDING_LIMIT")

        # After TTL expires, commit/approve reflect expiry on the old ticket, and a new operate()
        # reclaims expired backlog entries instead of failing with PENDING_LIMIT.
        now[0] = 110.0
        self.assertEqual(auth.commit(first)["status"], "HOLD_EXPIRED")
        self.assertEqual(auth.approve(first, human=HUMAN)["status"], "ALREADY_APPROVED")
        reply_b = auth.operate(sid_b, 1, "book")
        self.assertEqual(reply_b["status"], "APPROVAL_REQUIRED")
        self.assertEqual(len(auth._pending), 1)
        self.assertIn(reply_b["ticket"], auth._pending)
        self.assertEqual(auth.operate(sid_a, 1, "book")["status"], "APPROVAL_REQUIRED")

        # Mixed backlog at capacity: reclaim only expired entries while keeping valid holds and
        # unapproved tickets intact.
        now2 = [100.0]
        auth2 = authority(clock=lambda: now2[0], mode="SESSION_HOLD", hold_ttl_s=10)
        s1 = emitted(auth2, run_id="run-1")
        s2 = emitted(auth2, run_id="run-2")
        s3 = emitted(auth2, run_id="run-3")

        t1 = auth2.operate(s1, 1, "book")["ticket"]
        self.assertEqual(auth2.approve(t1, human=HUMAN), {"status": "READY"})
        for _ in range(pending_max - 3):
            self.assertEqual(auth2.operate(s1, 1, "book")["status"], "READY")

        now2[0] = 105.0
        valid_t = auth2.operate(s2, 1, "book")["ticket"]
        self.assertEqual(auth2.approve(valid_t, human=HUMAN), {"status": "READY"})
        unapproved_t = auth2.operate(s3, 1, "book")["ticket"]
        self.assertEqual(len(auth2._pending), pending_max)

        now2[0] = 111.0
        fresh = auth2.operate(s3, 1, "book")
        self.assertEqual(fresh["status"], "APPROVAL_REQUIRED")
        self.assertEqual(len(auth2._pending), 3)
        self.assertIn(valid_t, auth2._pending)
        self.assertIn(unapproved_t, auth2._pending)
        self.assertEqual(auth2.commit(valid_t)["status"], "COMMITTED")
        self.assertEqual(auth2.approve(unapproved_t, human=HUMAN), {"status": "READY"})

    def test_ascii_fast_paths_match_unicode_profile(self) -> None:
        self.assertIsNotNone(getattr(surface_ir, "_PRINTABLE_ASCII", None))
        for cp in range(0x00, 0x100):
            ch = chr(cp)
            expected = 0x20 <= cp <= 0x7E or (cp >= 0xA1 and cp != 0xAD)
            self.assertEqual(surface_ir.displayable(ch), expected, f"U+{cp:04X}")
        with self.assertRaises(surface_ir.AdmissionError):
            surface_ir.guard_text("hello\n")
        self.assertEqual(surface_ir.guard_text("Clean ASCII 123"), "Clean ASCII 123")
        self.assertEqual(surface_ir.escape_text("Clean ASCII 123"), "Clean ASCII 123")
        self.assertEqual(surface_ir.escape_text("a\\b\n"), "a\\\\b\\u000a")


class WorkspaceWidgetsFenceAndLockTests(unittest.TestCase):
    def test_stop_session_does_not_resurrect_resumed_fence(self) -> None:
        widgets = WorkspaceWidgets(clock=lambda: 0)
        doc = s1_doc()
        self.assertEqual(widgets.compile(doc, session_id="s1")["code"], "ok")

        entered, release = threading.Event(), threading.Event()
        real_stop = widgets._stop_entry

        def paused_stop(entry):
            retired = real_stop(entry)
            entered.set()
            release.wait(10)
            return retired

        stop_out: list[int | None] = []
        with mock.patch.object(widgets, "_stop_entry", side_effect=paused_stop):
            t = threading.Thread(target=lambda: stop_out.append(widgets.stop_session("s1")), daemon=True)
            t.start()
            self.assertTrue(entered.wait(10))
            resumed_epoch = widgets.resume_session("s1")
            self.assertEqual(resumed_epoch, 2)
            release.set()
            t.join(10)

        self.assertEqual(stop_out, [1])
        self.assertEqual(widgets.compile(doc, session_id="s1")["code"], "ok")

    def test_stop_run_surfaces_does_not_resurrect_cleared_run_fence(self) -> None:
        widgets = WorkspaceWidgets(clock=lambda: 0)
        doc = s1_doc()
        _, compiled = widgets.widgets_for({"surface": doc}, session_id="r1")
        self.assertEqual(compiled[0]["code"], "ok")

        entered, release = threading.Event(), threading.Event()
        real_stop = widgets._stop_entry

        def paused_stop(entry):
            real_stop(entry)
            entered.set()
            release.wait(10)
            return 2

        with mock.patch.object(widgets, "_stop_entry", side_effect=paused_stop):
            t = threading.Thread(target=lambda: widgets.stop_run_surfaces("r1"), daemon=True)
            t.start()
            self.assertTrue(entered.wait(10))
            with widgets._lock:
                widgets._stopped_runs.clear()
            release.set()
            t.join(10)

        with widgets._lock:
            self.assertEqual(len(widgets._stopped_runs), 0)

    def test_slot_available_ops_reads_under_lock_and_shared_scheduler_serializes(self) -> None:
        class ObservedScheduler(FrameScheduler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.unlocked_reads: list[str] = []

            def __getattribute__(self, name: str):
                if name in ("_last_slot", "_slot_spent"):
                    lock = object.__getattribute__(self, "_lock")
                    if not lock.locked():
                        object.__getattribute__(self, "unlocked_reads").append(name)
                return object.__getattribute__(self, name)

        obs = ObservedScheduler(clock=lambda: 0, budget_ops=1000, quantum=1000)
        _slot_available_ops(obs)
        self.assertEqual(obs.unlocked_reads, [])

        # Concurrent compile_widgets calls sharing one FrameScheduler must not clobber on_patch.
        doc = s1_doc()
        shared = FrameScheduler(clock=lambda: 0, budget_ops=8333, quantum=8333)
        n_threads = 6
        barrier = threading.Barrier(n_threads)
        results: list[dict] = []
        errors: list[BaseException] = []
        res_lock = threading.Lock()
        real_fast = workspace_widgets.diff_render_plans_fast

        def slow_diff(*args, **kwargs):
            threading.Event().wait(0.002)
            return real_fast(*args, **kwargs)

        def runner() -> None:
            try:
                barrier.wait(10)
                reply = compile_widgets(doc, scheduler=shared)
                with res_lock:
                    results.append(reply)
            except BaseException as exc:
                with res_lock:
                    errors.append(exc)

        with mock.patch.object(workspace_widgets, "diff_render_plans_fast", side_effect=slow_diff):
            threads = [threading.Thread(target=runner, daemon=True) for _ in range(n_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), n_threads)
        self.assertTrue(all(r["code"] == "ok" for r in results), results)
        self.assertIsNone(shared.on_patch)


class WorkspaceStreamBoundsTests(unittest.TestCase):
    def test_huge_single_chunk_is_clipped_and_shortened_marker_preserved(self) -> None:
        acc = StreamAccumulator()
        huge = "A" * (MAX_TEXT * 4)
        snap = acc.ingest({"lines": [json.dumps({"type": "text", "text": huge})], "complete": True})
        self.assertLessEqual(sum(len(s) for s in acc._reader.text), MAX_TEXT + 4)
        self.assertTrue(snap["text"].endswith("\n[... answer shortened by the workspace]"))
        self.assertTrue(snap["text"].startswith("A" * 64))

    def test_completed_and_open_deltas_text_chunks_and_tail_lines_stay_bounded(self) -> None:
        max_chunks = getattr(workspace_stream, "MAX_TEXT_CHUNKS", 256)
        max_delta_keys = getattr(workspace_stream, "MAX_DELTA_KEYS", 256)
        max_ingest = getattr(workspace_stream, "MAX_INGEST_LINES", 4096)
        acc = StreamAccumulator()
        for i in range(600):
            mid = f"m-{i}"
            acc.ingest({"lines": [
                json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": mid, "delta": "a"}}),
                json.dumps({"method": "item/completed", "params": {"item": {"id": mid, "type": "agentMessage", "text": "b"}}}),
            ]})
        self.assertEqual(len(acc._reader.deltas), 0)
        self.assertEqual(len(acc._reader.delta_order), 0)
        self.assertLessEqual(len(acc._reader.text), max_chunks)

        acc2 = StreamAccumulator()
        for i in range(max_delta_keys + 200):
            acc2.ingest({"lines": [
                json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": f"open-{i}", "delta": "x"}}),
            ]})
        self.assertLessEqual(len(acc2._reader.deltas), max_delta_keys)
        self.assertLessEqual(len(acc2._reader.delta_order), max_delta_keys)

        # Oversized lines in _prev_lines are compactly fingerprinted while preserving deduplication.
        acc3 = StreamAccumulator()
        big_line = json.dumps({"type": "text", "text": "Z" * 8192})
        s1 = acc3.ingest({"lines": [big_line]})
        s2 = acc3.ingest({"lines": [big_line]})
        self.assertEqual(s1["lines"], 1)
        self.assertEqual(s2["lines"], 1)
        self.assertIsInstance(acc3._prev_lines[0], tuple)

        # Hostile oversized single-poll lines list is bounded by MAX_INGEST_LINES.
        acc4 = StreamAccumulator()
        tiny = json.dumps({"type": "text", "text": "q"})
        acc4.ingest({"lines": [tiny] * (max_ingest + 500)})
        self.assertEqual(acc4.line_count, max_ingest)


class CodeModeWorkerOutcomeValidationTests(unittest.TestCase):
    def _base_frame(self, source: str = "result = 'x' * 220", *, grant: HostGrant | None = None,
                    budget: CellBudget | None = None) -> dict:
        outcome = run_cell(source, {}, grant=grant or HostGrant(), tools={}, budget=budget or CellBudget())
        return _outcome_frame(outcome, [])

    def test_validated_outcome_enforces_budget_grant_and_refusal_consistency(self) -> None:
        # 1. Payload exceeding parent budget.max_payload_bytes (< PAYLOAD_CAP) must be refused.
        tight = CellBudget(max_payload_bytes=200)
        frame = self._base_frame("result = 'x' * 220")
        self.assertGreater(len(frame["payload"]), tight.max_payload_bytes)
        with self.assertRaises(ValueError):
            _validated_outcome(frame, budget=tight, grant=HostGrant())

        # 2. Unauthorized tool call in receipt['calls'] must be refused when grant lacks tool.<name>.
        forged_calls = self._base_frame("result = 1")
        d = hashlib.sha256(b"{}").hexdigest()
        forged_calls["receipt"]["calls"] = [
            {"tool": "shell", "args_sha256": d, "output_sha256": d, "output_bytes": 2},
        ]
        forged_calls["receipt"]["tool_bytes"] = 2
        with self.assertRaises(ValueError):
            _validated_outcome(forged_calls, budget=CellBudget(), grant=HostGrant())
        with self.assertRaises(ValueError):
            _validated_outcome(forged_calls, budget=CellBudget(), grant=HostGrant(capabilities=frozenset({"tool.echo"})))
        # Authorized tool call passes validation.
        decoded, _ = _validated_outcome(
            forged_calls, budget=CellBudget(), grant=HostGrant(capabilities=frozenset({"tool.shell"})),
        )
        self.assertEqual(decoded.receipt["calls"][0]["tool"], "shell")

        # 3. Non-refused outcome with empty payload must be refused.
        empty_ok = self._base_frame("result = 1")
        empty_ok["payload"] = ""
        empty_ok["payload_sha256"] = hashlib.sha256(b"").hexdigest()
        empty_ok["receipt"]["context_bytes"] = 0
        empty_ok["receipt"]["context_sha256"] = empty_ok["payload_sha256"]
        with self.assertRaises(ValueError):
            _validated_outcome(empty_ok, budget=CellBudget(), grant=HostGrant())

        # 4. Refused outcome carrying payload or widget must be refused.
        bad_refused = self._base_frame("result = 1")
        bad_refused["refused"] = "CELL_ERROR"
        bad_refused["receipt"]["refusal_codes"] = ["CELL_ERROR"]
        with self.assertRaises(ValueError):
            _validated_outcome(bad_refused, budget=CellBudget(), grant=HostGrant())

        # 5. Unauthorized widget archetype in frame must be refused against grant.
        w_grant = HostGrant(capabilities=frozenset({"widget.comparisontable"}))
        w_frame = self._base_frame('emit_widget({"kind": "table", "rows": []}); result = 1', grant=w_grant)
        with self.assertRaises(ValueError):
            _validated_outcome(w_frame, budget=CellBudget(), grant=HostGrant())
        decoded_w, _ = _validated_outcome(w_frame, budget=CellBudget(), grant=w_grant)
        self.assertEqual(decoded_w.widget["kind"], "table")

        # 6. Steps above budget.max_steps and elision span above budget.max_result_bytes must be refused.
        over_steps = self._base_frame("result = 1")
        over_steps["receipt"]["steps"] = 10
        with self.assertRaises(ValueError):
            _validated_outcome(over_steps, budget=CellBudget(max_steps=5), grant=HostGrant())

        raw_span = b'"' + b"z" * 600 + b'"'
        span_sha = hashlib.sha256(raw_span).hexdigest()
        over_span = self._base_frame("result = 1")
        over_span["receipt"]["elision_spans"] = [{"start": 0, "end": len(raw_span), "sha256": span_sha}]
        over_span["spans"] = [[span_sha, raw_span.decode("ascii")]]
        with self.assertRaises(ValueError):
            _validated_outcome(over_span, budget=CellBudget(max_result_bytes=128), grant=HostGrant())

    def test_worker_run_reaps_child_on_budget_or_grant_forgery(self) -> None:
        forged = self._base_frame("result = 'x' * 220")
        with CodeModeWorker() as worker:
            with mock.patch.object(worker, "_next", return_value=copy.deepcopy(forged)):
                out = worker.run("result = 1", {}, grant=HostGrant(), budget=CellBudget(max_payload_bytes=200))
            self.assertEqual(out.refused, "WORKER_LOST")
            self.assertEqual(out.payload, b"")
            self.assertIsNone(out.widget)
            self.assertEqual(worker.kills, 1)


if __name__ == "__main__":
    unittest.main()
