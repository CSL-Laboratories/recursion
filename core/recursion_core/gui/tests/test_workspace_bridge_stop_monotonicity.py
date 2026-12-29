"""Deterministic concurrency and monotonicity tests for WorkspaceBridge stop/status ordering."""

from __future__ import annotations

import json
import threading
import unittest

from recursion_core.gui.client import ControlError
from recursion_core.gui.workspace_bridge import MAX_RUNS, WorkspaceBridge


class _GateClient:
    """In-memory ControlClient stand-in with event-synchronized control/stop hooks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.runs: dict[str, dict] = {}
        self.stop_replies: dict[str, dict | Exception] = {}
        self.start_hook: tuple[threading.Event, threading.Event, dict | None] | None = None
        self.status_hooks: dict[str, tuple[threading.Event, threading.Event, dict]] = {}
        self.list_hook: tuple[threading.Event, threading.Event, list[dict]] | None = None
        self._seq = 0

    def routes(self) -> list:
        return []

    def control(self, method: str, params: dict | None = None) -> dict:
        params = dict(params or {})
        if method in ("session.start", "session.list", "session.turn", "session.status"):
            return {"code": "method_unknown", "detail": method}
        if method == "run.start":
            with self._lock:
                self._seq += 1
                rid = f"run-{self._seq:04d}"
                hook = self.start_hook
                self.start_hook = None
                rec = {"run_id": rid, "engine": params["engine"], "state": "running", "tenant": params["tenant"]}
                self.runs[rid] = rec
            if hook is not None:
                entered, release, override = hook
                if override is not None:
                    rec = {**rec, **override}
                entered.set()
                if not release.wait(timeout=10):
                    raise TimeoutError(f"timed out waiting to release run.start for {rid}")
            return {"code": "started", "run_id": rid, "run": dict(rec)}
        if method == "run.status":
            rid = params["run_id"]
            with self._lock:
                hook = self.status_hooks.pop(rid, None)
            if hook is not None:
                entered, release, snapshot = hook
                entered.set()
                if not release.wait(timeout=10):
                    raise TimeoutError(f"timed out waiting to release run.status for {rid}")
                return {"code": "ok", "run": dict(snapshot)}
            with self._lock:
                rec = self.runs.get(rid)
                if rec is None:
                    return {"code": "run_unknown", "run_id": rid}
                return {"code": "ok", "run": dict(rec)}
        if method == "run.list":
            with self._lock:
                hook = self.list_hook
                self.list_hook = None
            if hook is not None:
                entered, release, items = hook
                entered.set()
                if not release.wait(timeout=10):
                    raise TimeoutError("timed out waiting to release run.list")
                return {"code": "ok", "runs": [dict(r) for r in items]}
            with self._lock:
                return {"code": "ok", "runs": [dict(r) for r in self.runs.values()]}
        return {"code": "method_unknown", "detail": method}

    def stop_run(self, run_id: str) -> dict:
        with self._lock:
            reply = self.stop_replies.get(run_id)
            if isinstance(reply, Exception):
                raise reply
            if reply is None:
                reply = {"code": "stopped", "run_id": run_id, "state": "stopped"}
            if run_id in self.runs and type(reply.get("state")) is str:
                self.runs[run_id]["state"] = reply["state"]
            return dict(reply)


class WorkspaceBridgeStopMonotonicityTests(unittest.TestCase):
    def test_delayed_status_after_confirmed_stop_preserves_stopped_in_lineage_session_and_snapshot(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.session_start({"engine": "claude_code", "prompt": "Long task"})
        run_id = started["run_id"]
        session_id = started["session"]["session_id"]

        entered, release = threading.Event(), threading.Event()
        client.status_hooks[run_id] = (
            entered,
            release,
            {"run_id": run_id, "engine": "claude_code", "state": "running", "observed": {"state": "running"}},
        )
        out: list[dict] = []
        errs: list[BaseException] = []

        def poll_status() -> None:
            try:
                out.append(bridge.run_status({"run_id": run_id}))
            except BaseException as exc:  # noqa: BLE001
                errs.append(exc)

        worker = threading.Thread(target=poll_status)
        worker.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            stopped = bridge.stop(run_id)
            self.assertEqual((stopped["code"], stopped["state"]), ("stopped", "stopped"))
        finally:
            release.set()
            worker.join(timeout=10)

        self.assertEqual(errs, [])
        self.assertEqual(len(out), 1)
        late = out[0]
        self.assertEqual((late["state"], late["live"], late["observed"]), ("stopped", False, "stopped"))
        self.assertEqual((late["trace"]["state"], late["trace"]["observed"]["state"]), ("stopped", "stopped"))
        self.assertEqual({row["run_id"]: row for row in bridge.lineage()}[run_id]["state"], "stopped")
        sess = bridge.session_status({"session_id": session_id})["session"]
        self.assertEqual((sess["state"], sess["turns"][0]["state"]), ("idle", "stopped"))
        listed = next(s for s in bridge.sessions()["sessions"] if s["session_id"] == session_id)
        self.assertEqual((listed["state"], listed["turns"][0]["state"]), ("idle", "stopped"))

    def test_delayed_run_list_after_confirmed_stop_preserves_stopped_in_lineage_and_list_snapshot(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.session_start({"engine": "codex", "prompt": "Listed task"})
        run_id = started["run_id"]
        session_id = started["session"]["session_id"]

        entered, release = threading.Event(), threading.Event()
        client.list_hook = (
            entered,
            release,
            [
                {"run_id": run_id, "engine": "codex", "state": "running", "live": True,
                 "observed": {"state": "running"}},
                {"run_id": "run-external", "engine": "codex", "state": "running"},
            ],
        )
        out: list[dict] = []
        errs: list[BaseException] = []

        def poll_list() -> None:
            try:
                out.append(bridge.runs())
            except BaseException as exc:  # noqa: BLE001
                errs.append(exc)

        worker = threading.Thread(target=poll_list)
        worker.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            stopped = bridge.stop(run_id)
            self.assertEqual(stopped["state"], "stopped")
        finally:
            release.set()
            worker.join(timeout=10)

        self.assertEqual(errs, [])
        listed_by_id = {r["run_id"]: r for r in out[0]["runs"]}
        self.assertEqual(listed_by_id[run_id]["state"], "stopped")
        self.assertFalse(listed_by_id[run_id]["live"])
        self.assertEqual(listed_by_id[run_id]["observed"]["state"], "stopped")
        self.assertEqual(listed_by_id["run-external"]["state"], "running")

        lineage = {row["run_id"]: row for row in bridge.lineage()}
        self.assertEqual(lineage[run_id]["state"], "stopped")
        self.assertNotIn("run-external", lineage)
        self.assertNotIn("run-external", bridge._run_epochs)
        self.assertEqual(bridge.session_status({"session_id": session_id})["session"]["state"], "idle")

    def test_delayed_status_preserves_pending_stop_and_terminal_state_resists_late_regression(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.run_start({"engine": "claude_code", "prompt": "Pending stop task"})
        run_id = started["run_id"]
        client.stop_replies[run_id] = {"code": "pending", "run_id": run_id, "state": "pending"}

        entered, release = threading.Event(), threading.Event()
        client.status_hooks[run_id] = (entered, release, {"run_id": run_id, "engine": "claude_code", "state": "running"})
        late_out: list[dict] = []
        worker = threading.Thread(target=lambda: late_out.append(bridge.run_status({"run_id": run_id})))
        worker.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            pending_stop = bridge.stop(run_id)
            self.assertEqual(pending_stop["state"], "pending")
        finally:
            release.set()
            worker.join(timeout=10)

        self.assertEqual((late_out[0]["state"], late_out[0]["live"]), ("pending", True))
        self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[run_id], "pending")

        # Newer status after pending Stop advances cleanly to terminal stopped.
        client.runs[run_id]["state"] = "stopped"
        final_st = bridge.run_status({"run_id": run_id})
        self.assertEqual((final_st["state"], final_st["live"]), ("stopped", False))

        # Subsequent lagging backend status or late pending Stop cannot regress terminal stopped.
        client.runs[run_id]["state"] = "running"
        lagging = bridge.run_status({"run_id": run_id})
        self.assertEqual((lagging["state"], lagging["live"]), ("stopped", False))
        late_pending = bridge.stop(run_id)
        self.assertEqual(late_pending["state"], "stopped")
        self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[run_id], "stopped")

    def test_normal_active_transitions_and_unconfirmed_stop_behavior(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.session_start({"engine": "codex", "prompt": "Normal run"})
        run_id = started["run_id"]
        session_id = started["session"]["session_id"]

        client.runs[run_id]["state"] = "starting"
        st1 = bridge.run_status({"run_id": run_id})
        self.assertEqual((st1["state"], st1["live"]), ("starting", True))

        client.runs[run_id]["state"] = "running"
        st2 = bridge.run_status({"run_id": run_id})
        self.assertEqual((st2["state"], st2["live"]), ("running", True))

        # Unconfirmed Stop (transport failure) or mismatched run_id reply must not mark run stopped.
        client.stop_replies[run_id] = ControlError("timeout")
        uncertain = bridge.stop(run_id)
        self.assertEqual((uncertain["code"], uncertain["state"]), ("unknown", None))
        self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[run_id], "running")

        for bad_id in ("run-other", 123, None, [run_id]):
            with self.subTest(bad_id=bad_id):
                client.stop_replies[run_id] = {"code": "stopped", "run_id": bad_id, "state": "stopped"}
                rejected = bridge.stop(run_id)
                self.assertEqual((rejected["code"], rejected["detail"], rejected["state"]),
                                 ("unknown", "run_id_mismatch", None))
                self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[run_id], "running")

        # Normal terminal completion still updates lineage and captures answer in bridged session.
        client.runs[run_id]["state"] = "ended"
        client.runs[run_id]["result"] = {"status": "ok", "code": None, "text": "All done.", "detail": ""}
        st3 = bridge.run_status({"run_id": run_id})
        self.assertEqual((st3["state"], st3["live"]), ("ended", False))
        sess = bridge.session_status({"session_id": session_id})["session"]
        self.assertEqual((sess["state"], sess["turns"][0]["state"], sess["turns"][0]["answer"]),
                         ("idle", "ended", "All done."))

    def test_concurrent_stop_and_status_stress_preserves_monotonicity(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        count = 16
        sessions = [bridge.session_start({"engine": "claude_code", "prompt": f"job {i}"}) for i in range(count)]
        run_ids = [s["run_id"] for s in sessions]
        session_ids = [s["session"]["session_id"] for s in sessions]

        entered_events = [threading.Event() for _ in range(count)]
        release_all = threading.Event()
        for rid, ev in zip(run_ids, entered_events):
            client.status_hooks[rid] = (ev, release_all, {"run_id": rid, "engine": "claude_code", "state": "running"})

        status_results: dict[str, dict] = {}
        stop_barrier = threading.Barrier(count)
        errors: list[BaseException] = []
        res_lock = threading.Lock()

        def poll_worker(rid: str) -> None:
            try:
                res = bridge.run_status({"run_id": rid})
                with res_lock:
                    status_results[rid] = res
            except BaseException as exc:  # noqa: BLE001
                with res_lock:
                    errors.append(exc)

        def stop_worker(rid: str) -> None:
            try:
                stop_barrier.wait(timeout=10)
                bridge.stop(rid)
            except BaseException as exc:  # noqa: BLE001
                with res_lock:
                    errors.append(exc)

        poll_threads = [threading.Thread(target=poll_worker, args=(rid,)) for rid in run_ids]
        stop_threads = [threading.Thread(target=stop_worker, args=(rid,)) for rid in run_ids]
        for t in poll_threads:
            t.start()
        try:
            for ev in entered_events:
                self.assertTrue(ev.wait(timeout=10))
            for t in stop_threads:
                t.start()
            for t in stop_threads:
                t.join(timeout=10)
        finally:
            release_all.set()
            for t in poll_threads:
                t.join(timeout=10)

        self.assertEqual(errors, [])
        lineage = {r["run_id"]: r for r in bridge.lineage()}
        for rid, sid in zip(run_ids, session_ids):
            self.assertEqual(status_results[rid]["state"], "stopped")
            self.assertFalse(status_results[rid]["live"])
            self.assertEqual(lineage[rid]["state"], "stopped")
            sess = bridge.session_status({"session_id": sid})["session"]
            self.assertEqual((sess["state"], sess["turns"][0]["state"]), ("idle", "stopped"))

    def test_bounded_epoch_retention_and_eviction_during_delayed_reads_preserve_monotonicity(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        first = bridge.session_start({"engine": "codex", "prompt": "Retained session"})
        first_rid = first["run_id"]
        first_sid = first["session"]["session_id"]

        # Delay BOTH run_status and runs(), confirm stop, churn MAX_RUNS + 16 runs, then release reads.
        st_in, st_go = threading.Event(), threading.Event()
        ls_in, ls_go = threading.Event(), threading.Event()
        client.status_hooks[first_rid] = (
            st_in, st_go,
            {"run_id": first_rid, "engine": "codex", "state": "running", "observed": {"state": "running"}},
        )
        client.list_hook = (
            ls_in, ls_go,
            [{"run_id": first_rid, "engine": "codex", "state": "running", "live": True,
              "observed": {"state": "running"}}],
        )
        st_out: list[dict] = []
        ls_out: list[dict] = []
        t_st = threading.Thread(target=lambda: st_out.append(bridge.run_status({"run_id": first_rid})))
        t_ls = threading.Thread(target=lambda: ls_out.append(bridge.runs()))
        t_st.start()
        t_ls.start()
        try:
            self.assertTrue(st_in.wait(timeout=10))
            self.assertTrue(ls_in.wait(timeout=10))
            self.assertEqual(bridge.stop(first_rid)["state"], "stopped")
            for i in range(MAX_RUNS + 16):
                rid = f"run-churn-{i:04d}"
                client.runs[rid] = {"run_id": rid, "engine": "codex", "state": "running"}
                bridge.run_status({"run_id": rid})
                bridge.stop(rid)
            with bridge._lock:
                self.assertLessEqual(len(bridge._runs), MAX_RUNS)
                self.assertLessEqual(len(bridge._run_epochs), MAX_RUNS)
                self.assertNotIn(first_rid, bridge._runs)
                self.assertNotIn(first_rid, bridge._run_epochs)
        finally:
            st_go.set()
            ls_go.set()
            t_st.join(timeout=10)
            t_ls.join(timeout=10)

        self.assertEqual((st_out[0]["state"], st_out[0]["live"], st_out[0]["observed"]), ("stopped", False, "stopped"))
        self.assertEqual((st_out[0]["trace"]["state"], st_out[0]["trace"]["observed"]["state"]), ("stopped", "stopped"))
        self.assertEqual((ls_out[0]["runs"][0]["state"], ls_out[0]["runs"][0]["live"],
                          ls_out[0]["runs"][0]["observed"]["state"]), ("stopped", False, "stopped"))
        self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[first_rid], "stopped")
        sess = bridge.session_status({"session_id": first_sid})["session"]
        self.assertEqual((sess["state"], sess["turns"][0]["state"]), ("idle", "stopped"))
        # Plain run_start (no bridged turn) also resists 512-run churn during delayed status.
        plain_rid = bridge.run_start({"engine": "codex", "prompt": "Plain run"})["run_id"]
        p_in, p_go = threading.Event(), threading.Event()
        client.status_hooks[plain_rid] = (p_in, p_go, {"run_id": plain_rid, "engine": "codex", "state": "running"})
        p_out: list[dict] = []
        t_p = threading.Thread(target=lambda: p_out.append(bridge.run_status({"run_id": plain_rid})))
        t_p.start()
        try:
            self.assertTrue(p_in.wait(timeout=10))
            self.assertEqual(bridge.stop(plain_rid)["state"], "stopped")
            for i in range(MAX_RUNS + 8):
                rid = f"run-plain-churn-{i:04d}"
                client.runs[rid] = {"run_id": rid, "engine": "codex", "state": "running"}
                bridge.stop(rid)
        finally:
            p_go.set()
            t_p.join(timeout=10)
        self.assertEqual((p_out[0]["state"], p_out[0]["live"]), ("stopped", False))

    def test_terminal_normalization_lost_reboot_and_unhashable_states(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        for label, raw_term, expected in (
            ("lost_reboot", "lost_reboot", "lost_reboot"),
            ("spaced_upper_stopped", "  STOPPED \n", "stopped"),
            ("mixed_case_lost_reboot", " Lost_Reboot ", "lost_reboot"),
        ):
            with self.subTest(label=label):
                started = bridge.run_start({"engine": "codex", "prompt": label})
                rid = started["run_id"]
                client.runs[rid]["state"] = raw_term
                st = bridge.run_status({"run_id": rid})
                self.assertEqual((st["state"], st["live"]), (expected, False))
                client.runs[rid]["state"] = "running"
                reg = bridge.run_status({"run_id": rid})
                self.assertEqual((reg["state"], reg["live"]), (expected, False))

        # Unhashable dict/list and empty/whitespace states never raise TypeError across any read path.
        for bad_state in ({"bad": 1}, ["running"], "", "   ", 42, None):
            with self.subTest(bad_state=repr(bad_state)):
                client.start_hook = (threading.Event(), threading.Event(), {"state": bad_state})
                client.start_hook[1].set()
                started = bridge.run_start({"engine": "claude_code", "prompt": "bad state"})
                rid = started["run_id"]
                self.assertEqual(started["answer"]["run"]["state"], "started")
                client.runs[rid]["state"] = bad_state
                st = bridge.run_status({"run_id": rid})
                self.assertEqual(st["state"], "started")
                listed = {r["run_id"]: r for r in bridge.runs()["runs"]}
                self.assertEqual(listed[rid]["state"], "started")

        # Unknown run with non-string/empty state resolves consistently to "unknown" on status and list.
        client.runs["run-malformed"] = {"run_id": "run-malformed", "engine": "codex", "state": {"bad": 1}}
        listed_ext = {r["run_id"]: r for r in bridge.runs()["runs"]}
        self.assertEqual(listed_ext["run-malformed"]["state"], "unknown")
        st_ext = bridge.run_status({"run_id": "run-malformed"})
        self.assertEqual((st_ext["state"], st_ext["live"]), ("unknown", False))

    def test_delayed_start_response_and_turn_match_confirmed_and_pending_stop(self) -> None:
        for mode, stop_state, sess_state in (
            ("confirmed_stop", "stopped", "idle"),
            ("pending_stop", "pending", "live"),
        ):
            with self.subTest(mode=mode):
                client = _GateClient()
                bridge = WorkspaceBridge(client)
                entered, release = threading.Event(), threading.Event()
                client.start_hook = (entered, release, {"state": "running", "observed": {"state": "running"}})
                out: list[dict] = []
                worker = threading.Thread(
                    target=lambda: out.append(bridge.session_start({"engine": "claude_code", "prompt": mode}))
                )
                worker.start()
                try:
                    self.assertTrue(entered.wait(timeout=10))
                    rid = "run-0001"
                    client.stop_replies[rid] = {"code": stop_state, "run_id": rid, "state": stop_state}
                    stopped = bridge.stop(rid)
                    self.assertEqual(stopped["state"], stop_state)
                finally:
                    release.set()
                    worker.join(timeout=10)

                started = out[0]
                self.assertEqual(started["answer"]["run"]["state"], stop_state)
                self.assertEqual(started["answer"]["run"]["observed"]["state"], stop_state)
                self.assertEqual(started["turn"]["state"], stop_state)
                self.assertEqual(started["session"]["state"], sess_state)
                self.assertEqual(started["session"]["turns"][0]["state"], stop_state)
                self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[started["run_id"]], stop_state)

        # Sibling mirrors on both start and stop answer envelopes stay aligned with reconciled state.
        client_m = _GateClient()
        bridge_m = WorkspaceBridge(client_m)
        s_in, s_go = threading.Event(), threading.Event()
        orig_control = client_m.control

        def start_with_mirrors(method: str, params: dict | None = None) -> dict:
            res = orig_control(method, params)
            if method == "run.start":
                res.update(state="running", live=True, observed={"state": "running"},
                           trace={"state": "running", "observed": {"state": "running"}})
                res["run"].update(live=True, observed={"state": "running"})
            return res

        client_m.control = start_with_mirrors  # type: ignore[method-assign]
        client_m.start_hook = (s_in, s_go, {"state": "running"})
        m_out: list[dict] = []
        t_m = threading.Thread(target=lambda: m_out.append(bridge_m.run_start({"engine": "codex", "prompt": "m"})))
        t_m.start()
        try:
            self.assertTrue(s_in.wait(timeout=10))
            client_m.stop_replies["run-0001"] = {
                "code": "stopped", "run_id": "run-0001", "state": "stopped", "live": True,
                "observed": {"state": "running"},
                "run": {"state": "running", "live": True, "observed": {"state": "running"}},
                "trace": {"state": "running", "observed": {"state": "running"}},
            }
            stop_m = bridge_m.stop("run-0001")
        finally:
            s_go.set()
            t_m.join(timeout=10)

        for env in (stop_m["answer"], m_out[0]["answer"]):
            self.assertEqual((env["state"], env["live"], env["observed"]["state"]), ("stopped", False, "stopped"))
            self.assertEqual((env["run"]["state"], env["run"]["live"], env["run"]["observed"]["state"]),
                             ("stopped", False, "stopped"))
            self.assertEqual((env["trace"]["state"], env["trace"]["observed"]["state"]), ("stopped", "stopped"))

    def test_reconciled_terminal_partial_output_does_not_lock_out_richer_final_answer(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.session_start({"engine": "codex", "prompt": "Produce final answer"})
        rid = started["run_id"]
        sid = started["session"]["session_id"]

        entered, release = threading.Event(), threading.Event()
        partial_line = json.dumps({"method": "item/agentMessage/delta",
                                   "params": {"itemId": "m1", "delta": "Partial streaming chunk"}})
        client.status_hooks[rid] = (
            entered, release,
            {"run_id": rid, "engine": "codex", "state": "running",
             "output": {"lines": [partial_line], "complete": False}},
        )
        late_out: list[dict] = []
        worker = threading.Thread(target=lambda: late_out.append(bridge.run_status({"run_id": rid})))
        worker.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            self.assertEqual(bridge.stop(rid)["state"], "stopped")
        finally:
            release.set()
            worker.join(timeout=10)

        self.assertEqual(late_out[0]["state"], "stopped")
        self.assertEqual(bridge.session_status({"session_id": sid})["session"]["turns"][0]["answer"],
                         "Partial streaming chunk")

        # Subsequent complete terminal snapshot upgrades the bridged turn answer cleanly.
        client.runs[rid]["state"] = "stopped"
        client.runs[rid]["result"] = {"status": "ok", "code": None, "text": "Final answer.", "detail": ""}
        final = bridge.run_status({"run_id": rid})
        self.assertEqual((final["state"], final["live"]), ("stopped", False))
        self.assertEqual(bridge.session_status({"session_id": sid})["session"]["turns"][0]["answer"], "Final answer.")

        # A subsequent complete stream with empty result must not overwrite the richer explicit final result.
        tiny_line = json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "m2", "delta": "tiny"}})
        client.runs[rid].update(result={}, output={"lines": [tiny_line], "complete": True})
        bridge.run_status({"run_id": rid})
        self.assertEqual(bridge.session_status({"session_id": sid})["session"]["turns"][0]["answer"], "Final answer.")

        # Churning 512+ other answered turns must not freeze an earlier retained partial turn.
        s_old = bridge.session_start({"engine": "codex", "prompt": "Earlier partial"})
        old_rid, old_sid = s_old["run_id"], s_old["session"]["session_id"]
        o_in, o_go = threading.Event(), threading.Event()
        client.status_hooks[old_rid] = (o_in, o_go, {"run_id": old_rid, "engine": "codex", "state": "running",
                                                     "output": {"lines": [partial_line], "complete": False}})
        t_old = threading.Thread(target=lambda: bridge.run_status({"run_id": old_rid}))
        t_old.start()
        try:
            self.assertTrue(o_in.wait(timeout=10))
            self.assertEqual(bridge.stop(old_rid)["state"], "stopped")
        finally:
            o_go.set()
            t_old.join(timeout=10)
        for j in range(5):
            churn_s = bridge.session_start({"engine": "codex", "prompt": f"batch {j}"})
            churn_sid = churn_s["session"]["session_id"]
            for k in range(110):
                turn_r = churn_s["run_id"] if k == 0 else bridge.session_turn(
                    {"session_id": churn_sid, "engine": "codex", "prompt": f"t{j}-{k}"})["run_id"]
                client.runs[turn_r].update(state="ended", result={"status": "ok", "code": None, "text": f"ans-{j}-{k}"})
                bridge.run_status({"run_id": turn_r})
        client.runs[old_rid].update(state="stopped", result={"status": "ok", "code": None, "text": "Richer final."})
        bridge.run_status({"run_id": old_rid})
        self.assertEqual(bridge.session_status({"session_id": old_sid})["session"]["turns"][0]["answer"],
                         "Richer final.")

    def test_nested_observed_state_syncs_even_when_raw_top_level_is_already_stopped(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.run_start({"engine": "claude_code", "prompt": "Nested observed parity"})
        rid = started["run_id"]
        client.runs[rid].update(state="stopped", live=True, observed={"state": "running", "pid": 99})

        st = bridge.run_status({"run_id": rid})
        self.assertEqual((st["state"], st["live"], st["observed"]), ("stopped", False, "stopped"))
        self.assertEqual(st["trace"]["observed"], {"state": "stopped", "pid": 99})

        listed = {r["run_id"]: r for r in bridge.runs()["runs"]}[rid]
        self.assertEqual((listed["state"], listed["live"], listed["observed"]),
                         ("stopped", False, {"state": "stopped", "pid": 99}))

    def test_explicit_unknown_stop_reply_does_not_suppress_outstanding_running_poll(self) -> None:
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        started = bridge.session_start({"engine": "codex", "prompt": "Uncertain stop"})
        rid = started["run_id"]
        sid = started["session"]["session_id"]

        entered, release = threading.Event(), threading.Event()
        client.status_hooks[rid] = (
            entered, release,
            {"run_id": rid, "engine": "codex", "state": "running", "observed": {"state": "running"}},
        )
        client.stop_replies[rid] = {"code": "unknown", "run_id": rid, "state": " UNKNOWN "}
        out: list[dict] = []
        worker = threading.Thread(target=lambda: out.append(bridge.run_status({"run_id": rid})))
        worker.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            stop_res = bridge.stop(rid)
            self.assertEqual((stop_res["code"], stop_res["state"]), ("unknown", "unknown"))
        finally:
            release.set()
            worker.join(timeout=10)

        self.assertEqual((out[0]["state"], out[0]["live"]), ("running", True))
        self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[rid], "running")
        sess = bridge.session_status({"session_id": sid})["session"]
        self.assertEqual((sess["state"], sess["turns"][0]["state"]), ("live", "running"))

        # Matching stop reply with code="unknown" (or error) and state="stopped" must not commit stopped.
        for bad_code in ("unknown", " UNKNOWN ", "refused", "error"):
            with self.subTest(bad_code=bad_code):
                client.stop_replies[rid] = {"code": bad_code, "run_id": rid, "state": "stopped"}
                res = bridge.stop(rid)
                self.assertIsNone(res["state"])
                self.assertEqual(res.get("detail"), "unconfirmed_stop_outcome")
                self.assertEqual({r["run_id"]: r["state"] for r in bridge.lineage()}[rid], "running")

    def test_extended_2560_stop_churn_during_delayed_list_and_start_and_evicted_turn_list_sync(self) -> None:
        # Extended churn (>2048 stops) during in-flight runs() and _start_run() preserves confirmed stops.
        client = _GateClient()
        bridge = WorkspaceBridge(client)
        target_rid = bridge.run_start({"engine": "codex", "prompt": "Listed target"})["run_id"]
        ls_in, ls_go = threading.Event(), threading.Event()
        st_in, st_go = threading.Event(), threading.Event()
        client.list_hook = (ls_in, ls_go, [{"run_id": target_rid, "engine": "codex", "state": "running"}])
        client.start_hook = (st_in, st_go, {"state": "running"})
        ls_out, st_out = [], []
        t_ls = threading.Thread(target=lambda: ls_out.append(bridge.runs()))
        t_st = threading.Thread(target=lambda: st_out.append(bridge.run_start({"engine": "codex", "prompt": "Late"})))
        t_ls.start()
        t_st.start()
        try:
            self.assertTrue(ls_in.wait(timeout=10))
            self.assertTrue(st_in.wait(timeout=10))
            late_rid = "run-0002"
            self.assertEqual(bridge.stop(target_rid)["state"], "stopped")
            self.assertEqual(bridge.stop(late_rid)["state"], "stopped")
            for i in range(2560):
                bridge.stop(f"run-ext-{i:04d}")
        finally:
            ls_go.set()
            st_go.set()
            t_ls.join(timeout=10)
            t_st.join(timeout=10)
        self.assertEqual(ls_out[0]["runs"][0]["state"], "stopped")
        self.assertEqual(st_out[0]["answer"]["run"]["state"], "stopped")
        with bridge._lock:
            self.assertEqual(len(bridge._tracker._scan_evicted), 0)

        # Fresh runs() reporting stopped syncs a retained bridged turn even after lineage evicted the run.
        bridged = bridge.session_start({"engine": "claude_code", "prompt": "Evicted bridged"})
        b_rid, b_sid = bridged["run_id"], bridged["session"]["session_id"]
        for i in range(MAX_RUNS + 20):
            bridge.stop(f"run-evict-turn-{i:04d}")
        with bridge._lock:
            self.assertNotIn(b_rid, bridge._runs)
        client.runs[b_rid]["state"] = "stopped"
        bridge.runs()
        sess = bridge.session_status({"session_id": b_sid})["session"]
        self.assertEqual((sess["state"], sess["turns"][0]["state"]), ("idle", "stopped"))
        client.runs[b_rid]["state"] = "running"
        stale = bridge.run_status({"run_id": b_rid})
        self.assertEqual((stale["state"], stale["live"]), ("stopped", False))

    def test_deep_nested_and_cyclic_start_and_stop_envelopes_reconcile_without_cutoff(self) -> None:
        from recursion_core.gui._bridge_state import reconcile_envelope

        def nested_chain(depth: int) -> dict:
            cur: dict = {"state": "running", "live": True, "observed": {"state": "running", "live": True}}
            for idx in range(depth):
                cur = {"state": "running", "live": True, ("trace", "run", "observed")[idx % 3]: cur}
            return cur

        client, s_in, s_go = _GateClient(), threading.Event(), threading.Event()
        bridge, orig_control = WorkspaceBridge(client), client.control

        def deep_start(method: str, params: dict | None = None) -> dict:
            res = orig_control(method, params)
            if method == "run.start": res["trace"] = nested_chain(8)
            return res

        client.control = deep_start  # type: ignore[method-assign]
        client.start_hook = (s_in, s_go, {"state": "running"})
        out: list[dict] = []
        worker = threading.Thread(target=lambda: out.append(bridge.run_start({"engine": "codex", "prompt": "deep"})))
        worker.start()
        try:
            self.assertTrue(s_in.wait(timeout=10))
            client.stop_replies["run-0001"] = {
                "code": "stopped", "run_id": "run-0001", "state": "stopped", "trace": nested_chain(8),
            }
            stop_res = bridge.stop("run-0001")
        finally:
            s_go.set()
            worker.join(timeout=10)
        for envelope in (stop_res["answer"], out[0]["answer"]):
            node = envelope["trace"]
            for idx in range(7, -1, -1):
                self.assertEqual((node["state"], node["live"]), ("stopped", False))
                node = node[("trace", "run", "observed")[idx % 3]]
            self.assertEqual((node["state"], node["live"], node["observed"]),
                             ("stopped", False, {"state": "stopped", "live": False}))
        cyclic: dict = {"state": "running", "live": True, "observed": {"state": "running"}}
        cyclic["trace"] = cyclic
        reconciled = reconcile_envelope(cyclic, "stopped")
        self.assertEqual((reconciled["state"], reconciled["live"], reconciled["observed"]["state"]),
                         ("stopped", False, "stopped"))
        self.assertIs(reconciled["trace"], reconciled)
        self.assertEqual(cyclic["state"], "running")
        root_cycle: dict = {}
        root_cycle["run"] = root_cycle
        rec_root = reconcile_envelope(root_cycle, "stopped")
        self.assertNotIn("state", rec_root)
        self.assertIs(rec_root["run"], rec_root)


if __name__ == "__main__":
    unittest.main()
