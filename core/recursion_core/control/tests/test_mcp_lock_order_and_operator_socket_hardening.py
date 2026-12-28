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
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.operator_reads_socket import OperatorReadsServer, SocketUnsafe
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_host import polyglot_abi

CAN_SERVE = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "getuid")


class PluginCallLockOrderAndReceiptsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="mcp-lock-order-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        if hasattr(os, "chmod") and os.name != "nt":
            os.chmod(self.tmp_dir, 0o700)

    def test_plugin_call_runs_outside_eventstore_transaction_and_does_not_starve_stop(self) -> None:
        # Use real EventStore on POSIX and FakeStore with lock-order tracking on Windows.
        hooks = control_hooks.Hooks()
        if os.name != "nt":
            store = events_db.EventStore(Path(self.tmp_dir) / "events.sqlite3")
        else:
            store = FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)

        entered = threading.Event()
        release = threading.Event()
        observed: dict[str, object] = {}
        call_count = [0]

        def slow_plugin(args: dict) -> dict:
            call_count[0] += 1
            observed["events_in_tx"] = events_db.in_transaction()
            observed["store_open_tx"] = getattr(store, "open_transactions", getattr(store, "_open_count", 0))
            events_db.require_no_transaction("daemon")
            entered.set()
            self.assertTrue(release.wait(timeout=5.0))
            return {"echo": args.get("v", "ok")}

        provider.runtime.plugins.register_tool(
            plugin_id="demo",
            tool_name="slow_op",
            handler=slow_plugin,
            declaration=polyglot_abi.Declaration(needs=("demo.run",)),
            grant=polyglot_abi.HostGrant(capabilities=("demo.run",)),
        )

        result_box: list[dict] = []

        def invoke() -> None:
            result_box.append(
                hooks.methods.dispatch(
                    "plugin.call",
                    {
                        "command_id": "cmd-lockorder-1",
                        "plugin_id": "demo",
                        "tool_name": "slow_op",
                        "arguments": {"v": "hi"},
                    },
                    control_hooks.OWNER,
                    lambda m, p=None: {"code": "ok"},
                )
            )

        worker = threading.Thread(target=invoke)
        worker.start()
        self.assertTrue(entered.wait(timeout=5.0))

        # While plugin.call is blocked inside the plugin, a stop-priority transaction commits immediately.
        stop_started = time.monotonic()
        if hasattr(store, "commit_ready"):
            with store.transaction(priority="stop") as tx:
                tx.receipt_put("install", "plugin.call", "cmd-stop-probe-1", "a" * 64, {"code": "ok"})
        else:
            with store.transaction() as tx:
                tx.receipt_put("install", "plugin.call", "cmd-stop-probe-1", "a" * 64, {"code": "ok"})
        stop_elapsed_ms = (time.monotonic() - stop_started) * 1000.0
        release.set()
        worker.join(timeout=5.0)

        self.assertFalse(observed["events_in_tx"])
        self.assertEqual(observed["store_open_tx"], 0)
        self.assertLess(stop_elapsed_ms, 500.0)
        self.assertEqual(len(result_box), 1)
        self.assertEqual(result_box[0]["code"], "ok")
        self.assertEqual(result_box[0]["result"], {"echo": "hi"})
        self.assertEqual(call_count[0], 1)

        # Exact replay returns the committed receipt without re-invoking the plugin.
        replay = hooks.methods.dispatch(
            "plugin.call",
            {
                "command_id": "cmd-lockorder-1",
                "plugin_id": "demo",
                "tool_name": "slow_op",
                "arguments": {"v": "hi"},
            },
            control_hooks.OWNER,
            lambda m, p=None: {"code": "ok"},
        )
        self.assertEqual(replay, result_box[0])
        self.assertEqual(call_count[0], 1)

        # Reusing the command_id with different params refuses conflict without invoking the plugin.
        conflict = hooks.methods.dispatch(
            "plugin.call",
            {
                "command_id": "cmd-lockorder-1",
                "plugin_id": "demo",
                "tool_name": "slow_op",
                "arguments": {"v": "different"},
            },
            control_hooks.OWNER,
            lambda m, p=None: {"code": "ok"},
        )
        self.assertEqual(conflict, {"code": "conflict", "detail": "command_id_reused"})
        self.assertEqual(call_count[0], 1)

    def test_transient_busy_timeout_and_rate_limited_refusals_never_poison_receipt(self) -> None:
        hooks = control_hooks.Hooks()
        store = FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)

        responses = iter([
            {"code": "busy", "detail": "pool_full"},
            {"code": "timeout", "detail": "plugin_timeout"},
            {"code": "rate_limited", "detail": "slow_down"},
            {"code": "ok", "result": {"done": True}},
        ])
        calls = [0]

        def scripted_call(_params):
            calls[0] += 1
            return next(responses)

        provider.runtime.plugins = types.SimpleNamespace(call=scripted_call)
        req = {"command_id": "cmd-transient-1", "plugin_id": "p", "tool_name": "op", "arguments": {"n": 1}}

        for expected_code in ("busy", "timeout", "rate_limited"):
            ans = hooks.methods.dispatch("plugin.call", req, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})
            self.assertEqual(ans["code"], expected_code)
            self.assertEqual(store.receipts, {})

        committed = hooks.methods.dispatch("plugin.call", req, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})
        self.assertEqual(committed, {"code": "ok", "result": {"done": True}})
        self.assertEqual(calls[0], 4)

        replayed = hooks.methods.dispatch("plugin.call", req, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})
        self.assertEqual(replayed, committed)
        self.assertEqual(calls[0], 4)

    def test_concurrent_same_command_id_runs_plugin_once_and_rejects_mismatched_payload(self) -> None:
        hooks = control_hooks.Hooks()
        store = FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)

        entered = threading.Event()
        release = threading.Event()
        calls = [0]
        calls_lock = threading.Lock()

        def once_call(params):
            with calls_lock:
                calls[0] += 1
            entered.set()
            release.wait(timeout=5.0)
            return {"code": "ok", "result": {"v": params["arguments"]["v"]}}

        provider.runtime.plugins = types.SimpleNamespace(call=once_call)
        req_same = {"command_id": "cmd-concurrent-1", "plugin_id": "p", "tool_name": "op", "arguments": {"v": 7}}
        req_diff = {"command_id": "cmd-concurrent-1", "plugin_id": "p", "tool_name": "op", "arguments": {"v": 8}}

        def call_one(payload):
            return hooks.methods.dispatch("plugin.call", payload, control_hooks.OWNER, lambda m, p=None: {"code": "ok"})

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

    def test_nested_socket_method_reuses_outer_admission_and_providers_registry_is_thread_safe(self) -> None:
        hooks = control_hooks.Hooks()
        provider = mcp_hooks.install(hooks)
        auth_seen: list[str] = []

        def authorizer(_principal, method, _params):
            auth_seen.append(method)
            if method == "ext.mcp.call":
                return ("scope_refused", "denied_nested")
            return None

        hooks.set("authorize", authorizer)
        control = types.SimpleNamespace(_hooks=hooks, _answer=lambda m, p, rb=0, pr=None: {"code": "base", "m": m})
        provider._attach_control(control)

        def outer_read(ctx, _params):
            hooks.begin_close()
            allowed = ctx.call("ext.tools.list", {})
            denied = ctx.call("ext.mcp.call", {})
            return {"code": "ok", "allowed": allowed, "denied": denied}

        hooks.methods.register("plugin.status", outer_read)
        hooks.freeze()
        self.assertTrue(hooks.gate.enabled)

        # Admitted outer dispatch invokes nested SOCKET_METHODS after begin_close without double gate.enter().
        self.assertTrue(hooks.gate.enter())
        try:
            res = hooks.methods.dispatch(
                "plugin.status",
                {},
                control_hooks.OWNER,
                lambda method, params=None: control._answer(method, params, 0, control_hooks.OWNER),
            )
        finally:
            hooks.gate.leave()

        self.assertEqual(res["code"], "ok")
        self.assertEqual(res["allowed"]["code"], "ok")
        self.assertEqual(res["denied"], {"code": "scope_refused", "detail": "denied_nested"})
        self.assertIn("ext.tools.list", auth_seen)
        self.assertIn("ext.mcp.call", auth_seen)

        # A fresh non-nested call after begin_close is still refused with daemon_closing.
        after_close = control._answer("ext.tools.list", {}, 0, control_hooks.OWNER)
        self.assertEqual(after_close, {"code": "unavailable", "detail": "daemon_closing"})

        # Concurrent install / provider_of lookups stay race-free and keep weakref cleanup intact.
        def register_and_lookup(_i: int) -> bool:
            h = control_hooks.Hooks()
            p = mcp_hooks.install(h)
            return mcp_hooks.provider_of(h) is p

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertTrue(all(pool.map(register_and_lookup, range(80))))
        gc.collect()


class OperatorReadsSocketHardeningTests(unittest.TestCase):
    def test_send_all_deadline_enforces_total_write_budget_on_slow_trickle(self) -> None:
        timeouts: list[float] = []

        class _SlowTrickleSocket:
            def __init__(self) -> None:
                self.sent = bytearray()
                self.closed = False

            def settimeout(self, t: float) -> None:
                timeouts.append(t)

            def send(self, data) -> int:
                time.sleep(0.06)
                self.sent.append(data[0])
                return 1

            def close(self) -> None:
                self.closed = True

        sock = _SlowTrickleSocket()
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            transport._send_all_deadline(sock, b"x" * 1024, started + 0.18)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.8)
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
        fake_os = types.SimpleNamespace(geteuid=lambda: 2001, getuid=lambda: 1000)
        with mock.patch.object(transport, "os", fake_os):
            self.assertEqual(transport._getuid(), 2001)
        fallback_os = types.SimpleNamespace(getuid=lambda: 1000)
        with mock.patch.object(transport, "os", fallback_os):
            self.assertEqual(transport._getuid(), 1000)

    def test_unstarted_worker_base_exception_cleans_slot_and_close_never_crashes(self) -> None:
        server = OperatorReadsServer(OperatorReads(), max_connections=1, peer_uid=lambda _c: 1000)
        server._uid = 1000
        accepted_conn = mock.MagicMock()

        class _OneConnListener:
            def __init__(self) -> None:
                self.called = False

            def accept(self):
                if not self.called:
                    self.called = True
                    return accepted_conn, ""
                server._stop.set()
                raise OSError("closed")

        real_thread = threading.Thread

        class _BaseExcThread(real_thread):
            def start(self) -> None:
                if self.name == "operator-reads-conn":
                    raise KeyboardInterrupt("interrupted before thread start")
                super().start()

        with mock.patch.object(transport.threading, "Thread", _BaseExcThread):
            with self.assertRaises(KeyboardInterrupt):
                server._accept_loop(_OneConnListener())

        self.assertTrue(accepted_conn.close.called)
        self.assertEqual(len(server._conns), 0)
        self.assertEqual(len(server._workers), 0)
        self.assertTrue(server._slots.acquire(blocking=False))
        server.close()

    def test_concurrent_close_waits_for_active_worker_and_retains_lock_if_worker_alive(self) -> None:
        server = OperatorReadsServer(OperatorReads(), max_connections=2)
        worker_started = threading.Event()
        worker_release = threading.Event()

        def active_worker() -> None:
            worker_started.set()
            worker_release.wait(timeout=5.0)

        w = threading.Thread(target=active_worker, daemon=True)
        w.start()
        self.assertTrue(worker_started.wait(timeout=2.0))
        server._listener = mock.MagicMock()
        server._workers.append(w)

        c1_done = threading.Event()
        c2_elapsed: list[float] = []
        c2_saw_worker_alive: list[bool] = []

        def run_c1() -> None:
            server.close()
            c1_done.set()

        def run_c2() -> None:
            t0 = time.monotonic()
            server.close()
            c2_elapsed.append(time.monotonic() - t0)
            c2_saw_worker_alive.append(w.is_alive())

        t1 = threading.Thread(target=run_c1)
        t1.start()
        time.sleep(0.05)
        t2 = threading.Thread(target=run_c2)
        t2.start()
        time.sleep(0.12)
        self.assertFalse(c1_done.is_set())
        self.assertTrue(t2.is_alive(), "concurrent close returned early while worker was still active")
        worker_release.set()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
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
            def settimeout(self, _t: float) -> None:
                pass

            def connect(self, _p: str) -> None:
                raise ConnectionRefusedError

            def close(self) -> None:
                pass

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


if __name__ == "__main__":
    unittest.main()
