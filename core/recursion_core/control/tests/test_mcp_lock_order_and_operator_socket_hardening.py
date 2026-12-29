"""Hardening regression tests for MCP plugin.call lock order, nested admission, and operator reads socket."""

from __future__ import annotations

import gc
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control import operator_reads_socket as transport
from recursion_core.control.mcp import _ext_plugins
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.operator_reads_socket import OperatorReadsServer, SocketUnsafe
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import CoreHealth

CAN_SERVE = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")


class _WorkerGroup:
    def __init__(self, *gates: threading.Event) -> None:
        self.gates, self.threads = gates, []

    def start(self, target) -> threading.Thread:
        th = threading.Thread(target=target, daemon=True)
        self.threads.append(th)
        th.start()
        return th

    def __enter__(self) -> _WorkerGroup:
        return self

    def __exit__(self, *_exc) -> None:
        for ev in self.gates: ev.set()
        for th in self.threads: th.join(timeout=2.0)


class PluginCallLockOrderAndReceiptsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="mcp-lock-order-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        if hasattr(os, "chmod") and os.name != "nt":
            os.chmod(self.tmp_dir, 0o700)

    def test_plugin_call_runs_outside_eventstore_transaction_and_does_not_starve_stop(self) -> None:
        # Use real EventStore on POSIX and FakeStore with lock-order tracking on Windows.
        hooks = control_hooks.Hooks()
        store = events_db.EventStore(Path(self.tmp_dir) / "events.sqlite3") if os.name != "nt" else FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)

        entered, release, observed, call_count = threading.Event(), threading.Event(), {}, [0]

        def slow_plugin(args: dict) -> dict:
            call_count[0] += 1
            observed["events_in_tx"] = events_db.in_transaction()
            observed["store_open_tx"] = getattr(store, "open_transactions", getattr(store, "_open_count", 0))
            events_db.require_no_transaction("daemon")
            entered.set()
            self.assertTrue(release.wait(timeout=5.0))
            return {"echo": args.get("v", "ok")}

        provider.runtime.plugins.register_tool(
            plugin_id="demo", tool_name="slow_op", handler=slow_plugin,
            declaration=polyglot_abi.Declaration(needs=("demo.run",)),
            grant=polyglot_abi.HostGrant(capabilities=("demo.run",)),
        )
        result_box: list[dict] = []
        dispatch = lambda payload: hooks.methods.dispatch(
            "plugin.call", payload, control_hooks.OWNER, lambda m, p=None: {"code": "ok"}
        )
        req_hi = {"command_id": "cmd-lockorder-1", "plugin_id": "demo", "tool_name": "slow_op", "arguments": {"v": "hi"}}
        with _WorkerGroup(release) as wg:
            worker = wg.start(lambda: result_box.append(dispatch(req_hi)))
            self.assertTrue(entered.wait(timeout=5.0))
            # While plugin.call is blocked inside the plugin, a stop-priority transaction commits immediately.
            stop_started = time.monotonic()
            tx_ctx = store.transaction(priority="stop") if hasattr(store, "commit_ready") else store.transaction()
            with tx_ctx as tx:
                tx.receipt_put("install", "plugin.call", "cmd-stop-probe-1", "a" * 64, {"code": "ok"})
            stop_elapsed_ms = (time.monotonic() - stop_started) * 1000.0
            release.set()
            worker.join(timeout=5.0)
        self.assertFalse(observed["events_in_tx"])
        self.assertEqual(observed["store_open_tx"], 0)
        self.assertLess(stop_elapsed_ms, 500.0)
        self.assertEqual((len(result_box), result_box[0]["code"], result_box[0]["result"], call_count[0]), (1, "ok", {"echo": "hi"}, 1))
        # Exact replay returns the committed receipt without re-invoking the plugin; mismatched payload conflicts.
        self.assertEqual((dispatch(req_hi), call_count[0]), (result_box[0], 1))
        self.assertEqual(
            (dispatch({**req_hi, "arguments": {"v": "different"}}), call_count[0]),
            ({"code": "conflict", "detail": "command_id_reused"}, 1),
        )

    def test_transient_busy_timeout_and_rate_limited_refusals_never_poison_receipt(self) -> None:
        hooks, store, provider = self._make_fake_provider()
        responses = iter([
            {"code": "busy", "detail": "pool_full"},
            {"code": "timeout", "detail": "plugin_timeout"},
            {"code": "rate_limited", "detail": "slow_down"},
            {"code": "ok", "result": {"done": True}},
        ])
        calls = [0]
        provider.runtime.plugins = types.SimpleNamespace(
            call=lambda _p: (calls.__setitem__(0, calls[0] + 1) or next(responses))
        )
        req = {"command_id": "cmd-transient-1", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 1}}
        dispatch = lambda p: hooks.methods.dispatch("plugin.call", p, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        for expected_code in ("busy", "timeout", "rate_limited"):
            self.assertEqual((dispatch(req)["code"], store.receipts), (expected_code, {}))
        committed = dispatch(req)
        self.assertEqual((committed, calls[0], dispatch(req), calls[0]), ({"code": "ok", "result": {"done": True}}, 4, committed, 4))

    def test_concurrent_same_command_id_runs_plugin_once_and_rejects_mismatched_payload(self) -> None:
        hooks, _store, provider = self._make_fake_provider()
        entered, release, calls, calls_lock = threading.Event(), threading.Event(), [0], threading.Lock()

        def once_call(params):
            with calls_lock: calls[0] += 1
            entered.set()
            release.wait(timeout=5.0)
            return {"code": "ok", "result": {"v": params["arguments"]["v"]}}

        provider.runtime.plugins = types.SimpleNamespace(call=once_call)
        req_same = {"command_id": "cmd-concurrent-1", "plugin_id": "p", "tool_name": "op", "arguments": {"v": 7}}
        req_diff = {"command_id": "cmd-concurrent-1", "plugin_id": "p", "tool_name": "op", "arguments": {"v": 8}}
        call_one = lambda payload: hooks.methods.dispatch(
            "plugin.call", payload, control_hooks.OWNER, lambda m, p=None: {"code": "ok"}
        )
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(call_one, req_same) for _ in range(5)]
            self.assertTrue(entered.wait(timeout=5.0))
            conflict_fut = pool.submit(call_one, req_diff)
            time.sleep(0.05)
            release.set()
            results = [f.result(timeout=5.0) for f in futs]
            conflict_res = conflict_fut.result(timeout=5.0)
        self.assertEqual(calls[0], 1)
        self.assertEqual(results, [{"code": "ok", "result": {"v": 7}}] * 5)
        self.assertEqual(conflict_res, {"code": "conflict", "detail": "command_id_reused"})

    def _make_fake_provider(self):
        hooks, store = control_hooks.Hooks(), FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)
        return hooks, store, provider

    def test_post_reservation_receipt_recheck_prevents_duplicate_call_and_wakes_waiters(self) -> None:
        for mode, val_a, val_b, val_c, expected_bc in (
            ("replay", 1, 1, 1, {"code": "ok", "result": {"v": 1}}),
            ("conflict", 10, 20, 30, {"code": "conflict", "detail": "command_id_reused"}),
        ):
            with self.subTest(mode=mode):
                hooks, _store, provider = self._make_fake_provider()

                calls, calls_lock = [0], threading.Lock()

                def tracked_call(params):
                    with calls_lock:
                        calls[0] += 1
                    return {"code": "ok", "result": {"v": params["arguments"]["v"]}}

                provider.runtime.plugins = types.SimpleNamespace(call=tracked_call)
                cmd_id = f"cmd-recheck-{mode}"
                req_a = {"command_id": cmd_id, "plugin_id": "p", "tool_name": "op", "arguments": {"v": val_a}}
                req_b = {"command_id": cmd_id, "plugin_id": "p", "tool_name": "op", "arguments": {"v": val_b}}
                req_c = {"command_id": cmd_id, "plugin_id": "p", "tool_name": "op", "arguments": {"v": val_c}}

                b_tid, b_peek_count, c_tid, lock_held_on_peek = [], [0], [], []
                b_after_first_peek, b_resume_reserve = threading.Event(), threading.Event()
                b_in_recheck, b_finish_recheck, c_after_first_peek = threading.Event(), threading.Event(), threading.Event()
                real_peek = provider._peek_plugin_receipt

                def hooked_peek(cid: str):
                    lock_held_on_peek.append(provider._plugin_lock.locked())
                    res = real_peek(cid)
                    tid = threading.get_ident()
                    if b_tid and tid == b_tid[0]:
                        b_peek_count[0] += 1
                        if b_peek_count[0] == 1:
                            b_after_first_peek.set()
                            self.assertTrue(b_resume_reserve.wait(timeout=5.0))
                        elif b_peek_count[0] == 2:
                            b_in_recheck.set()
                            self.assertTrue(b_finish_recheck.wait(timeout=5.0))
                    elif c_tid and tid == c_tid[0] and res is None:
                        c_after_first_peek.set()
                    return res

                provider._peek_plugin_receipt = hooked_peek

                def dispatch(payload):
                    return hooks.methods.dispatch(
                        "plugin.call", payload, control_hooks.OWNER, lambda m, p=None: {"code": "ok"}
                    )

                res_b: list[dict] = []
                res_c: list[dict] = []

                def run_b() -> None:
                    b_tid.append(threading.get_ident())
                    res_b.append(dispatch(req_b))

                def run_c() -> None:
                    c_tid.append(threading.get_ident())
                    res_c.append(dispatch(req_c))

                with _WorkerGroup(b_resume_reserve, b_finish_recheck) as wg:
                    tb = wg.start(run_b)
                    self.assertTrue(b_after_first_peek.wait(timeout=5.0))
                    # Request A executes, commits its receipt, and clears _plugin_inflight while B is paused.
                    self.assertEqual(dispatch(req_a), {"code": "ok", "result": {"v": val_a}})
                    self.assertEqual((calls[0], provider._plugin_inflight), (1, {}))
                    # Resume B: it reserves inflight and enters its post-reservation receipt recheck.
                    b_resume_reserve.set()
                    self.assertTrue(b_in_recheck.wait(timeout=5.0))
                    with provider._plugin_lock:
                        reserved = provider._plugin_inflight.get(cmd_id)
                    self.assertIsNotNone(reserved)
                    c_waiting, real_done_wait = threading.Event(), reserved.done.wait
                    reserved.done.wait = lambda *a, **kw: (c_waiting.set(), real_done_wait(*a, **kw))[1]
                    orig_hooked = provider._peek_plugin_receipt

                    def c_misses_first_peek(cid: str):
                        if c_tid and threading.get_ident() == c_tid[0] and not c_after_first_peek.is_set():
                            c_after_first_peek.set()
                            return None
                        return orig_hooked(cid)

                    provider._peek_plugin_receipt = c_misses_first_peek
                    tc = wg.start(run_c)
                    self.assertTrue(c_waiting.wait(timeout=5.0))
                    b_finish_recheck.set()
                    tb.join(timeout=5.0); tc.join(timeout=5.0)
                    self.assertFalse(tb.is_alive() or tc.is_alive())
                self.assertTrue(reserved.done.is_set() and reserved.committed.is_set())
                self.assertEqual((calls[0], res_b, res_c), (1, [expected_bc], [expected_bc]))
                self.assertEqual((provider._plugin_inflight, lock_held_on_peek), ({}, [False] * len(lock_held_on_peek)))

    def test_post_reservation_recheck_and_deepcopy_errors_release_inflight_and_wake_waiters(self) -> None:
        def hook_wait(entry, entered: threading.Event) -> None:
            orig_wait = entry.done.wait
            entry.done.wait = lambda *a, **kw: (entered.set(), orig_wait(*a, **kw))[1]

        # 1. Pre-execution exception during receipt recheck releases inflight and lets waiter execute once.
        hooks1, _store1, provider1 = self._make_fake_provider()

        calls1, b_tid, b_peeks = [0], [], [0]
        provider1.runtime.plugins = types.SimpleNamespace(
            call=lambda p: (calls1.__setitem__(0, calls1[0] + 1) or {"code": "ok", "result": {"n": 1}})
        )
        in_recheck, release_recheck, real_peek1 = threading.Event(), threading.Event(), provider1._peek_plugin_receipt

        def failing_recheck(cid: str):
            if b_tid and threading.get_ident() == b_tid[0]:
                b_peeks[0] += 1
                if b_peeks[0] == 2:
                    in_recheck.set()
                    self.assertTrue(release_recheck.wait(timeout=5.0))
                    raise RuntimeError("transient_store_read_error")
            return real_peek1(cid)

        provider1._peek_plugin_receipt = failing_recheck
        req1 = {"command_id": "cmd-recheck-err-1", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 1}}
        out_b, out_c = [], []

        def run_b1() -> None:
            b_tid.append(threading.get_ident())
            out_b.append(hooks1.methods.dispatch("plugin.call", req1, control_hooks.OWNER, lambda m, p=None: {"code": "ok"}))

        with _WorkerGroup(release_recheck) as wg1:
            tb1 = wg1.start(run_b1)
            self.assertTrue(in_recheck.wait(timeout=5.0))
            with provider1._plugin_lock:
                res1 = provider1._plugin_inflight["cmd-recheck-err-1"]
            c1_waiting = threading.Event()
            hook_wait(res1, c1_waiting)
            tc1 = wg1.start(lambda: out_c.append(
                hooks1.methods.dispatch("plugin.call", req1, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})
            ))
            self.assertTrue(c1_waiting.wait(timeout=5.0))
            release_recheck.set()
            tb1.join(timeout=5.0); tc1.join(timeout=5.0)
            self.assertFalse(tb1.is_alive() or tc1.is_alive())
        self.assertTrue(res1.done.is_set() and res1.committed.is_set())
        self.assertEqual((out_b[0]["code"], out_c, calls1[0], provider1._plugin_inflight), ("unavailable", [{"code": "ok", "result": {"n": 1}}], 1, {}))

        # 2. Post-call deepcopy RecursionError (600-deep result) fails closed without re-executing plugin.
        hooks2, _store2, provider2 = self._make_fake_provider()
        nested: object = 0
        for _ in range(600): nested = [nested]
        in_call, release_call, calls2 = threading.Event(), threading.Event(), [0]

        def call2(_params):
            calls2[0] += 1
            in_call.set()
            self.assertTrue(release_call.wait(timeout=5.0))
            return {"code": "ok", "result": nested}

        provider2.runtime.plugins = types.SimpleNamespace(call=call2)
        req2 = {"command_id": "cmd-deepcopy-err-1", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 2}}
        out_b2, out_c2 = [], []
        dispatch2 = lambda p: hooks2.methods.dispatch("plugin.call", p, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        with _WorkerGroup(release_call) as wg2:
            tb2 = wg2.start(lambda: out_b2.append(dispatch2(req2)))
            self.assertTrue(in_call.wait(timeout=5.0))
            with provider2._plugin_lock:
                res2 = provider2._plugin_inflight["cmd-deepcopy-err-1"]
            c2_waiting = threading.Event()
            hook_wait(res2, c2_waiting)
            tc2 = wg2.start(lambda: out_c2.append(dispatch2(req2)))
            self.assertTrue(c2_waiting.wait(timeout=5.0))
            release_call.set()
            tb2.join(timeout=5.0); tc2.join(timeout=5.0)
            self.assertFalse(tb2.is_alive() or tc2.is_alive())
        self.assertTrue(res2.done.is_set() and res2.committed.is_set())
        self.assertEqual(out_b2, [{"code": "unavailable", "detail": "tenant:RecursionError"}])
        self.assertEqual(out_c2, [{"code": "unavailable", "detail": "tenant:RecursionError"}])
        self.assertEqual(dispatch2(req2), {"code": "unavailable", "detail": "tenant:RecursionError"})
        self.assertEqual(dispatch2({**req2, "arguments": {"n": 99}}), {"code": "conflict", "detail": "command_id_reused"})
        self.assertEqual(calls2[0], 1)

        # 3. Interrupted inflight.done.set() preserves answer and never runs plugin inside store.transaction().
        hooks3, store3, provider3 = self._make_fake_provider()
        in_call3, release3, calls3, call_in_tx = threading.Event(), threading.Event(), [0], []

        def call3(_params):
            calls3[0] += 1
            open_tx = getattr(store3, "open_transactions", getattr(store3, "_open_count", 0))
            call_in_tx.append((events_db.in_transaction() or open_tx > 0, provider3._plugin_lock.locked()))
            in_call3.set()
            self.assertTrue(release3.wait(timeout=5.0))
            return {"code": "ok", "result": {"v": 42}}

        provider3.runtime.plugins = types.SimpleNamespace(call=call3)
        req3 = {"command_id": "cmd-int-done-1", "plugin_id": "p", "tool_name": "op", "arguments": {"v": 42}}
        b3_exc, out_c3 = [], []

        def run_b3() -> None:
            try: provider3._prepare_plugin_call(control_hooks.OWNER, req3)
            except BaseException as exc: b3_exc.append(exc)

        with _WorkerGroup(release3) as wg3:
            tb3 = wg3.start(run_b3)
            self.assertTrue(in_call3.wait(timeout=5.0))
            with provider3._plugin_lock:
                res3 = provider3._plugin_inflight["cmd-int-done-1"]
            c3_waiting = threading.Event()
            hook_wait(res3, c3_waiting)
            real_set, set_hits = res3.done.set, [0]

            def interrupted_set() -> None:
                set_hits[0] += 1
                if set_hits[0] <= 2: raise KeyboardInterrupt(f"interrupt-{set_hits[0]}")
                real_set()

            res3.done.set = interrupted_set
            tc3 = wg3.start(lambda: out_c3.append(
                hooks3.methods.dispatch("plugin.call", req3, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
            ))
            self.assertTrue(c3_waiting.wait(timeout=5.0))
            release3.set()
            tb3.join(timeout=5.0); tc3.join(timeout=5.0)
            self.assertFalse(tb3.is_alive() or tc3.is_alive())
        self.assertEqual((len(b3_exc), set_hits[0]), (1, 3))
        self.assertIsInstance(b3_exc[0], KeyboardInterrupt)
        self.assertEqual(out_c3, [{"code": "ok", "result": {"v": 42}}])
        self.assertEqual((calls3[0], call_in_tx), (1, [(False, False)]))
        self.assertTrue(res3.done.is_set() and res3.committed.is_set())
        self.assertEqual(provider3._plugin_inflight, {})
        # Direct transactional handle_plugin_call without prepared inflight refuses instead of calling plugin.
        with self.assertRaises(mcp_hooks.NotAccepted) as unprepared:
            provider3.handle_plugin_call(types.SimpleNamespace(after_commit=lambda _fn: None), req3)
        self.assertEqual(unprepared.exception.answer, {"code": "unavailable", "detail": "plugin_not_prepared"})
        self.assertEqual(calls3[0], 1)

    def test_capacity_pressure_post_exec_refusals_and_nontx_guard_prevent_reexecution(self) -> None:
        # 1. Capacity pressure (>1024) never evicts unpersisted deepcopy errors or rolled-back prepared answers.
        hooks, _store, provider = self._make_fake_provider()
        nested: object = 0
        for _ in range(600): nested = [nested]
        counts: dict[str, int] = {}

        def cap_call(params):
            cid = params["command_id"]
            counts[cid] = counts.get(cid, 0) + 1
            return {"code": "ok", "result": nested if cid == "cmd-cap-deep" else {"cid": cid}}

        provider.runtime.plugins = types.SimpleNamespace(call=cap_call)
        dispatch = lambda p: hooks.methods.dispatch("plugin.call", p, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        req_deep = {"command_id": "cmd-cap-deep", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 1}}
        req_rb = {"command_id": "cmd-cap-rb", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 2}}
        self.assertEqual(dispatch(req_deep), {"code": "unavailable", "detail": "tenant:RecursionError"})
        provider._prepare_plugin_call(control_hooks.OWNER, req_rb)
        for i in range(mcp_hooks._MAX_PLUGIN_INFLIGHT - 2):
            provider._prepare_plugin_call(
                control_hooks.OWNER, {"command_id": f"cmd-fill-{i}", "plugin_id": "p", "tool_name": "op", "arguments": {"n": i}}
            )
        self.assertEqual(len(provider._plugin_inflight), mcp_hooks._MAX_PLUGIN_INFLIGHT)
        overflow = dispatch({"command_id": "cmd-overflow", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 9999}})
        self.assertEqual(overflow, {"code": "unavailable", "detail": "plugin_inflight_full"})
        self.assertEqual(dispatch(req_deep), {"code": "unavailable", "detail": "tenant:RecursionError"})
        self.assertEqual(dispatch(req_rb), {"code": "ok", "result": {"cid": "cmd-cap-rb"}})
        self.assertEqual((counts["cmd-cap-deep"], counts["cmd-cap-rb"]), (1, 1))

        # 2. Real registry oversized result (result_too_large) & malformed {} answer never re-execute.
        hooks_ov, _store_ov, prov_ov = self._make_fake_provider()
        ov_calls = [0]
        prov_ov.runtime.plugins.register_tool(
            plugin_id="demo", tool_name="huge",
            handler=lambda _a: (ov_calls.__setitem__(0, ov_calls[0] + 1) or ("x" * (256 * 1024))),
            declaration=polyglot_abi.Declaration(needs=("demo.run",)),
            grant=polyglot_abi.HostGrant(capabilities=("demo.run",)),
        )
        disp_ov = lambda p: hooks_ov.methods.dispatch("plugin.call", p, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        req_ov = {"command_id": "cmd-oversized-1", "plugin_id": "demo", "tool_name": "huge", "arguments": {}}
        r1, r2 = disp_ov(req_ov), disp_ov(req_ov)
        self.assertEqual((r1["code"], r1["reason"]), ("scope_refused", "result_too_large"))
        self.assertEqual(r2, r1)
        self.assertEqual(disp_ov({**req_ov, "arguments": {"k": 1}}), {"code": "conflict", "detail": "command_id_reused"})
        self.assertEqual(ov_calls[0], 1)

        hooks_mf, _store_mf, prov_mf = self._make_fake_provider()
        mf_calls = [0]
        prov_mf.runtime.plugins = types.SimpleNamespace(call=lambda _p: (mf_calls.__setitem__(0, mf_calls[0] + 1) or {}))
        disp_mf = lambda p: hooks_mf.methods.dispatch("plugin.call", p, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        req_mf = {"command_id": "cmd-malformed-1", "plugin_id": "p", "tool_name": "op", "arguments": {}}
        self.assertEqual(disp_mf(req_mf), {"code": "unavailable", "detail": "tenant:TypeError"})
        self.assertEqual(disp_mf(req_mf), {"code": "unavailable", "detail": "tenant:TypeError"})
        self.assertEqual(mf_calls[0], 1)

        # 3. Direct non-transactional handle_plugin_call(None, ...) refuses without dropping prepared/pending entries.
        hooks_nt, _store_nt, prov_nt = self._make_fake_provider()
        nt_calls = [0]
        prov_nt.runtime.plugins = types.SimpleNamespace(
            call=lambda _p: (nt_calls.__setitem__(0, nt_calls[0] + 1) or {"code": "ok", "result": {"n": 7}})
        )
        req_nt = {"command_id": "cmd-nontx-1", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 7}}
        prov_nt._prepare_plugin_call(control_hooks.OWNER, req_nt)
        with self.assertRaises(mcp_hooks.NotAccepted) as nt_exc:
            prov_nt.handle_plugin_call(None, req_nt)
        self.assertEqual(nt_exc.exception.answer, {"code": "unavailable", "detail": "plugin_requires_transaction"})
        self.assertIn("cmd-nontx-1", prov_nt._plugin_inflight)
        prov_nt._plugin_inflight["cmd-nontx-pending"] = mcp_hooks._PluginInflight("d" * 64)
        with self.assertRaises(mcp_hooks.NotAccepted) as pend_exc:
            prov_nt.handle_plugin_call(None, {**req_nt, "command_id": "cmd-nontx-pending"})
        self.assertEqual(pend_exc.exception.answer, {"code": "unavailable", "detail": "plugin_requires_transaction"})
        committed_nt = hooks_nt.methods.dispatch("plugin.call", req_nt, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})
        self.assertEqual((committed_nt, nt_calls[0]), ({"code": "ok", "result": {"n": 7}}, 1))

    def test_real_registry_tracks_handler_entry_across_poison_exceptions_and_pre_dispatch_gil(self) -> None:
        def setup_reg(tool_name: str, handler):
            h, _s, p = self._make_fake_provider()
            p.runtime.plugins.register_tool(
                plugin_id="demo", tool_name=tool_name, handler=handler,
                declaration=polyglot_abi.Declaration(needs=("demo.run",)),
                grant=polyglot_abi.HostGrant(capabilities=("demo.run",)),
            )
            return p, lambda req: h.methods.dispatch("plugin.call", req, control_hooks.OWNER, lambda m, q=None: {"code": "ok"})

        # 1. Post-handler CoreHealth poison (core_poisoned_restart_required) retains outcome even after health rebind.
        c_hp = [0]
        p_hp, d_hp = setup_reg("poison", lambda _a: (c_hp.__setitem__(0, c_hp[0] + 1) or p_hp.runtime.plugins.health.poison("boom") or {"ok": True}))
        req_hp = {"command_id": "cmd-hp-1", "plugin_id": "demo", "tool_name": "poison", "arguments": {}}
        r_hp = d_hp(req_hp)
        self.assertEqual((r_hp["code"], r_hp["reason"]), ("scope_refused", "core_poisoned_restart_required"))
        p_hp.runtime.plugins.set_security(health=CoreHealth())
        self.assertEqual((d_hp(req_hp), c_hp[0]), (r_hp, 1))
        self.assertEqual(d_hp({**req_hp, "arguments": {"x": 1}}), {"code": "conflict", "detail": "command_id_reused"})

        # 2. GIL flip during guarded handler poisons health; post-handler GIL refusal also retains outcome.
        c_gf, gil_state = [0], [False]
        p_gf, d_gf = setup_reg("gilflip", lambda _a: (c_gf.__setitem__(0, c_gf[0] + 1) or gil_state.__setitem__(0, True) or {"ok": True}))
        p_gf.runtime.plugins.set_security(require_free_threaded=True, gil_probe=types.SimpleNamespace(gil_enabled=lambda: gil_state[0]))
        req_gf = {"command_id": "cmd-gf-1", "plugin_id": "demo", "tool_name": "gilflip", "arguments": {}}
        r_gf = d_gf(req_gf)
        self.assertEqual((r_gf["code"], r_gf["reason"]), ("scope_refused", "core_poisoned_restart_required"))
        gil_state[0] = False
        p_gf.runtime.plugins.set_security(health=CoreHealth(), require_free_threaded=False, gil_probe=types.SimpleNamespace(gil_enabled=lambda: False))
        self.assertEqual((d_gf(req_gf), c_gf[0]), (r_gf, 1))

        c_pg, pg_calls = [0], [0]
        def post_only_gil() -> bool:
            pg_calls[0] += 1
            return pg_calls[0] >= 4  # pre-dispatch(1), gil_before(2), gil_after(3) False -> post-call check(4) True
        p_pg, d_pg = setup_reg("postgil", lambda _a: (c_pg.__setitem__(0, c_pg[0] + 1) or {"ok": True}))
        p_pg.runtime.plugins.set_security(require_free_threaded=True, gil_probe=types.SimpleNamespace(gil_enabled=post_only_gil))
        req_pg = {"command_id": "cmd-pg-1", "plugin_id": "demo", "tool_name": "postgil", "arguments": {}}
        r_pg = d_pg(req_pg)
        self.assertEqual((r_pg["code"], r_pg["reason"]), ("scope_refused", "core_poisoned_gil_enabled"))
        p_pg.runtime.plugins.set_security(health=CoreHealth(), require_free_threaded=False, gil_probe=types.SimpleNamespace(gil_enabled=lambda: False))
        self.assertEqual((d_pg(req_pg), c_pg[0]), (r_pg, 1))

        # 3. Post-handler exception-formatting ValueError (10**5000) & encoding KeyboardInterrupt retain outcome.
        c_vf = [0]
        def raise_huge(_a):
            c_vf[0] += 1
            raise ValueError(10**5000)
        _p_vf, d_vf = setup_reg("huge_exc", raise_huge)
        req_vf = {"command_id": "cmd-vf-1", "plugin_id": "demo", "tool_name": "huge_exc", "arguments": {}}
        self.assertEqual(d_vf(req_vf), {"code": "unavailable", "detail": "tenant:ValueError"})
        self.assertEqual((d_vf(req_vf), c_vf[0]), ({"code": "unavailable", "detail": "tenant:ValueError"}, 1))
        self.assertEqual(d_vf({**req_vf, "arguments": {"x": 1}}), {"code": "conflict", "detail": "command_id_reused"})

        c_ki = [0]
        p_ki, d_ki = setup_reg("ki_enc", lambda _a: (c_ki.__setitem__(0, c_ki[0] + 1) or {"ok": True}))
        req_ki = {"command_id": "cmd-ki-1", "plugin_id": "demo", "tool_name": "ki_enc", "arguments": {}}
        with mock.patch.object(_ext_plugins, "_RESULT_ENCODER", types.SimpleNamespace(encode=lambda _v: (_ for _ in ()).throw(KeyboardInterrupt("enc")))):
            with self.assertRaises(KeyboardInterrupt):
                p_ki._prepare_plugin_call(control_hooks.OWNER, req_ki)
        self.assertEqual((d_ki(req_ki), c_ki[0]), ({"code": "unavailable", "detail": "tenant:KeyboardInterrupt"}, 1))

        # 4. Pre-dispatch core_poisoned_gil_enabled & core_poisoned_restart_required release reservation for retry.
        c_pre = [0]
        p_pre, d_pre = setup_reg("pre_ok", lambda a: (c_pre.__setitem__(0, c_pre[0] + 1) or {"v": a.get("v", 1)}))
        p_pre.runtime.plugins.set_security(require_free_threaded=True, gil_probe=types.SimpleNamespace(gil_enabled=lambda: True))
        req_pre = {"command_id": "cmd-pre-gil-1", "plugin_id": "demo", "tool_name": "pre_ok", "arguments": {"v": 9}}
        r_pre1 = d_pre(req_pre)
        self.assertEqual((r_pre1["code"], r_pre1["reason"], c_pre[0]), ("scope_refused", "core_poisoned_gil_enabled", 0))
        self.assertNotIn("cmd-pre-gil-1", p_pre._plugin_inflight)
        r_pre2 = d_pre(req_pre)  # health was poisoned by pre-dispatch GIL check -> pre-dispatch restart_required
        self.assertEqual((r_pre2["code"], r_pre2["reason"], c_pre[0]), ("scope_refused", "core_poisoned_restart_required", 0))
        self.assertNotIn("cmd-pre-gil-1", p_pre._plugin_inflight)
        p_pre.runtime.plugins.set_security(health=CoreHealth(), require_free_threaded=False, gil_probe=types.SimpleNamespace(gil_enabled=lambda: False))
        r_ok = d_pre(req_pre)
        self.assertEqual((r_ok["code"], r_ok["result"], c_pre[0]), ("ok", {"v": 9}, 1))

    def test_16_thread_concurrent_command_id_stress_runs_plugin_once_with_no_hangs(self) -> None:
        hooks, _store, provider = self._make_fake_provider()
        per_cmd_calls, calls_lock = {}, threading.Lock()

        def stress_call(params):
            cid = params["command_id"]
            with calls_lock: per_cmd_calls[cid] = per_cmd_calls.get(cid, 0) + 1
            time.sleep(0.001)
            return {"code": "ok", "result": {"v": params["arguments"]["v"]}}

        provider.runtime.plugins = types.SimpleNamespace(call=stress_call)
        invoke = lambda payload: hooks.methods.dispatch("plugin.call", payload, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})
        for round_idx in range(12):
            cmd_id, barrier = f"cmd-stress-{round_idx}", threading.Barrier(16, timeout=10.0)
            pairs: list[tuple[int, dict] | None] = [None] * 16
            errs: list[BaseException] = []

            def worker(i: int, cid: str = cmd_id, b: threading.Barrier = barrier) -> None:
                try:
                    val = 1 if i < 10 else 2
                    b.wait()
                    pairs[i] = (val, invoke({"command_id": cid, "plugin_id": "p", "tool_name": "op", "arguments": {"v": val}}))
                except BaseException as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(16)]
            for t in threads: t.start()
            deadline = time.monotonic() + 15.0
            for t in threads: t.join(timeout=max(0.0, deadline - time.monotonic()))
            self.assertEqual(([t.name for t in threads if t.is_alive()], errs, per_cmd_calls.get(cmd_id)), ([], [], 1))
            winners = {res["result"]["v"] for _v, res in pairs if res["code"] == "ok"}
            self.assertEqual(len(winners), 1)
            win_val = next(iter(winners))
            for val, res in pairs:
                self.assertEqual(
                    res, {"code": "ok", "result": {"v": win_val}} if val == win_val else {"code": "conflict", "detail": "command_id_reused"},
                )
        self.assertEqual(provider._plugin_inflight, {})

    def test_nested_socket_method_reuses_outer_admission_and_providers_registry_is_thread_safe(self) -> None:
        hooks = control_hooks.Hooks()
        provider, auth_seen = mcp_hooks.install(hooks), []

        def authorizer(_principal, method, _params):
            auth_seen.append(method)
            return ("scope_refused", "denied_nested") if method == "ext.mcp.call" else None

        hooks.set("authorize", authorizer)
        control = types.SimpleNamespace(_hooks=hooks, _answer=lambda m, p, rb=0, pr=None: {"code": "base", "m": m})
        provider._attach_control(control)

        def outer_read(ctx, _params):
            hooks.begin_close()
            return {"code": "ok", "allowed": ctx.call("ext.tools.list", {}), "denied": ctx.call("ext.mcp.call", {})}

        hooks.methods.register("plugin.status", outer_read)
        hooks.freeze()
        self.assertTrue(hooks.gate.enabled and hooks.gate.enter())
        try:
            res = hooks.methods.dispatch(
                "plugin.status", {}, control_hooks.OWNER,
                lambda method, params=None: control._answer(method, params, 0, control_hooks.OWNER),
            )
        finally:
            hooks.gate.leave()
        self.assertEqual((res["code"], res["allowed"]["code"], res["denied"]), ("ok", "ok", {"code": "scope_refused", "detail": "denied_nested"}))
        self.assertTrue({"ext.tools.list", "ext.mcp.call"}.issubset(auth_seen))
        self.assertEqual(control._answer("ext.tools.list", {}, 0, control_hooks.OWNER), {"code": "unavailable", "detail": "daemon_closing"})
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertTrue(all(pool.map(lambda _i: (lambda h: mcp_hooks.install(h) is mcp_hooks.provider_of(h))(control_hooks.Hooks()), range(80))))
        gc.collect()


class OperatorReadsSocketHardeningTests(unittest.TestCase):
    def test_send_all_deadline_enforces_total_write_budget_on_slow_trickle(self) -> None:
        timeouts: list[float] = []

        class _SlowTrickleSocket:
            def __init__(self) -> None: self.sent, self.closed = bytearray(), False
            def settimeout(self, t: float) -> None: timeouts.append(t)
            def sendall(self, _data) -> None: raise AssertionError("sendall must not bypass bounded send loop")
            def send(self, data) -> int:
                time.sleep(0.06)
                self.sent.append(data[0])
                return 1
            def close(self) -> None: self.closed = True

        sock, started = _SlowTrickleSocket(), time.monotonic()
        with self.assertRaises(TimeoutError):
            transport._send_all_deadline(sock, b"x" * 1024, started + 0.18)
        self.assertLess(time.monotonic() - started, 0.8)
        self.assertGreaterEqual(len(timeouts), 2)
        self.assertGreater(timeouts[0], timeouts[-1])
        self.assertLess(len(sock.sent), 20)

        # Server._serve uses the total deadline, closes the socket, and releases the slot.
        server = OperatorReadsServer(OperatorReads(), read_deadline_s=0.15, max_connections=1)
        trickle = _SlowTrickleSocket()
        server._answer = lambda _conn: {"code": "ok", "status_code": "ok", "result": {"pad": "z" * 512}}
        self.assertTrue(server._slots.acquire(blocking=False))
        server._conns.add(trickle)
        t0 = time.monotonic()
        server._serve(trickle)
        self.assertLess(time.monotonic() - t0, 0.8)
        self.assertTrue(trickle.closed)
        self.assertNotIn(trickle, server._conns)
        self.assertTrue(server._slots.acquire(blocking=False))

    def test_getuid_prefers_geteuid_and_falls_back_cleanly(self) -> None:
        with mock.patch.object(transport, "os", types.SimpleNamespace(geteuid=lambda: 2001, getuid=lambda: 1000)):
            self.assertEqual(transport._getuid(), 2001)
        with mock.patch.object(transport, "os", types.SimpleNamespace(getuid=lambda: 1000)):
            self.assertEqual(transport._getuid(), 1000)

    def test_unstarted_worker_base_exception_cleans_slot_and_close_never_crashes(self) -> None:
        server = OperatorReadsServer(OperatorReads(), max_connections=1, peer_uid=lambda _c: 1000)
        server._uid, accepted_conn = 1000, mock.MagicMock()

        class _OneConnListener:
            def __init__(self) -> None: self.called = False
            def accept(self):
                if not self.called:
                    self.called = True
                    return accepted_conn, ""
                server._stop.set()
                raise OSError("closed")

        real_thread = threading.Thread

        class _BaseExcThread(real_thread):
            def start(self) -> None:
                if self.name == "operator-reads-conn": raise KeyboardInterrupt("interrupted before thread start")
                super().start()

        with mock.patch.object(transport.threading, "Thread", _BaseExcThread):
            with self.assertRaises(KeyboardInterrupt):
                server._accept_loop(_OneConnListener())

        self.assertTrue(accepted_conn.close.called)
        self.assertEqual((len(server._conns), len(server._workers)), (0, 0))
        self.assertTrue(server._slots.acquire(blocking=False))
        server.close()

    def test_concurrent_close_waits_for_active_worker_and_retains_lock_if_worker_alive(self) -> None:
        server = OperatorReadsServer(OperatorReads(), max_connections=2)
        worker_started = threading.Event()
        worker_release = threading.Event()

        def active_worker() -> None:
            worker_started.set()
            worker_release.wait(timeout=5.0)

        with _WorkerGroup(worker_release) as wg:
            w = wg.start(active_worker)
            self.assertTrue(worker_started.wait(timeout=2.0))
            server._listener = mock.MagicMock()
            server._workers.append(w)
            c1_done, c2_elapsed, c2_saw_worker_alive = threading.Event(), [], []
            t1 = wg.start(lambda: (server.close(), c1_done.set()))
            time.sleep(0.05)
            def run_c2() -> None:
                t0 = time.monotonic()
                server.close()
                c2_elapsed.append(time.monotonic() - t0)
                c2_saw_worker_alive.append(w.is_alive())
            t2 = wg.start(run_c2)
            time.sleep(0.12)
            self.assertFalse(c1_done.is_set())
            self.assertTrue(t2.is_alive(), "concurrent close returned early while worker was still active")
            worker_release.set()
            t1.join(timeout=3.0); t2.join(timeout=3.0)
        self.assertTrue(c1_done.is_set())
        self.assertGreaterEqual(c2_elapsed[0], 0.08)
        self.assertEqual(c2_saw_worker_alive, [False])

        # A live worker that outlives join keeps _start_lock held until a retry close joins it.
        stuck_server = OperatorReadsServer(OperatorReads(), path="/tmp/fake-stuck.sock", max_connections=1)
        stuck_worker = mock.MagicMock()
        stuck_worker.is_alive.return_value = True
        stuck_server._workers.append(stuck_worker)
        stuck_server._start_lock = (999, (1, 2))
        with mock.patch.object(transport, "_release_start_lock") as rel:
            stuck_server.close()
            rel.assert_not_called()
            self.assertEqual(stuck_server._start_lock, (999, (1, 2)))
            stuck_worker.is_alive.return_value = False
            stuck_server.close()
            rel.assert_called_once_with("/tmp/fake-stuck.sock.lock", (999, (1, 2)))
            self.assertIsNone(stuck_server._start_lock)

    def test_clear_stale_rejects_foreign_owner_or_swapped_inode_and_start_never_mutates_umask(self) -> None:
        self.assertFalse(hasattr(transport, "_UMASK_LOCK"))

        foreign_st = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=9999, st_dev=1, st_ino=10)
        with mock.patch.object(transport.os, "lstat", return_value=foreign_st):
            with mock.patch.object(transport.os, "unlink") as unl:
                with self.assertRaises(SocketUnsafe):
                    transport._clear_stale("/tmp/fake.sock", uid=1000)
                unl.assert_not_called()

        # Swapped inode between initial lstat and post-ConnectionRefusedError check must not unlink.
        first_st = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=1000, st_dev=1, st_ino=10)
        swapped_st = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=1000, st_dev=1, st_ino=11)

        class _RefusedProbe:
            def settimeout(self, _t: float) -> None: pass
            def connect(self, _p: str) -> None: raise ConnectionRefusedError
            def close(self) -> None: pass

        with (
            mock.patch.object(transport.os, "lstat", side_effect=[first_st, swapped_st]),
            mock.patch.object(transport.socket, "socket", return_value=_RefusedProbe()),
            mock.patch.object(transport.os, "unlink") as unl,
        ):
            with self.assertRaises(SocketUnsafe):
                transport._clear_stale("/tmp/fake.sock", uid=1000)
            unl.assert_not_called()

    @unittest.skipUnless(CAN_SERVE, "requires POSIX AF_UNIX and SO_PEERCRED")
    def test_posix_start_does_not_call_umask_and_enforces_0600_socket(self) -> None:
        base = tempfile.mkdtemp(prefix="opreads-hard-")
        self.addCleanup(shutil.rmtree, base, True)
        sock_path = os.path.join(base, "recursion", "operator-reads.sock")
        with mock.patch.object(transport.os, "umask", side_effect=AssertionError("os.umask must not be called")):
            server = OperatorReadsServer(OperatorReads(), sock_path).start()
        self.addCleanup(server.close)
        st = os.lstat(sock_path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

    def test_send_all_deadline_supports_sendall_only_sockets_and_enforces_deadline(self) -> None:
        sent_chunks, seen_timeouts, chunks = [], [], iter([b'{"code":"ok"}\n'])
        conn = types.SimpleNamespace(
            connect=lambda _p: None, settimeout=lambda t: seen_timeouts.append(t),
            sendall=lambda d: sent_chunks.append(bytes(d)),
            recv=lambda _n: next(chunks, b""), close=lambda: None,
        )
        with self.assertRaises(TimeoutError):
            transport._send_all_deadline(conn, b"ping\n", time.monotonic() - 0.1)
        self.assertEqual(sent_chunks, [])
        sock_mod = types.SimpleNamespace(SOCK_STREAM=1, socket=lambda *_a: conn)
        with mock.patch.multiple(transport, socket=sock_mod, _AF_UNIX=1, _SO_PEERCRED=1, _getuid=lambda: 1, _peer_uid=lambda _s: 1):
            reply = transport.OperatorReadsClient("local", timeout_s=2.0).call("operator.positions.inspect")
        self.assertEqual(reply, {"code": "ok"})
        self.assertEqual(len(sent_chunks), 1)
        self.assertTrue(seen_timeouts and all(0 < t <= 2.0 for t in seen_timeouts))


if __name__ == "__main__":
    unittest.main()
