"""Adversarial R3 regression suite covering all 5 final GV-5 audit cures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, POPULATED, InMemoryRunRegistry
import recursion_core.daemon as daemon_mod
from recursion_core.daemon import (
    Daemon,
    Run,
    TERMINAL,
    _fleet_compose,
    _fleet_launcher,
    control_adapter,
    launcher as daemon_launcher,
)
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.engines import _loop_helpers, local_uds, recursion_loop as rl
from recursion_core.routes.tests.test_recursion_loop_live import (
    _MockStreamingServer,
    _chunked_bytes,
    _route_req,
    _send_sse_ok,
    _sse_frame,
)


class _InMemoryDaemonRegistry:
    """Minimal exact-interface stand-in for ``daemon.Registry`` on non-Linux hosts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, Run] = {}

    def add(self, run_id: str, boot_id: str | None) -> Run:
        with self._lock:
            if run_id in self._rows:
                raise ValueError(f"duplicate run_id: {run_id}")
            row = Run(run_id, f"recursion-run-{run_id}.service", False, "starting", boot_id, "")
            self._rows[run_id] = row
            return row

    def get(self, run_id: str) -> Run:
        with self._lock:
            if run_id not in self._rows:
                raise KeyError(run_id)
            return self._rows[run_id]

    def all(self) -> list[Run]:
        with self._lock:
            return [self._rows[k] for k in sorted(self._rows)]

    def request_stop(self, run_id: str) -> None:
        with self._lock:
            if run_id not in self._rows:
                raise KeyError(run_id)
            cur = self._rows[run_id]
            nxt = cur.state if cur.state in TERMINAL else "stopping"
            self._rows[run_id] = Run(cur.run_id, cur.unit, True, nxt, cur.boot_id, cur.detail)

    def state(self, run_id: str, value: str, detail: str = "") -> None:
        with self._lock:
            if run_id not in self._rows:
                return
            cur = self._rows[run_id]
            if cur.state in TERMINAL:
                return
            nxt = "stopping" if cur.stop_requested and value == "running" else value
            self._rows[run_id] = Run(cur.run_id, cur.unit, cur.stop_requested, nxt, cur.boot_id, detail[:500])


def _make_daemon(tmp: Path):
    """Build a real SQLite-backed daemon registry on Linux, or exact in-memory stand-in on Windows/macOS."""
    if sys.platform.startswith("linux"):
        from recursion_core.daemon import Registry

        reg = Registry(tmp)
    else:
        reg = _InMemoryDaemonRegistry()

    def _reconcile(run_id: str, **_kw):
        return reg.get(run_id)

    def _forbid_unit_stop(run_id: str, **_kw):
        raise AssertionError(f"unexpected systemd stop for in-process run {run_id}")

    return SimpleNamespace(
        registry=reg,
        manager=SimpleNamespace(cgroup_root=None),
        closed=False,
        boot_id=lambda: "boot-test-1",
        reconcile=_reconcile,
        stop=_forbid_unit_stop,
    )


class R3FinalCureTests(unittest.TestCase):
    """Regression coverage for all 5 Astra R2 -> R3 cures."""

    def test_r3_cure01_control_api_route_starter_unit_kill_tree_run_rows_and_stop(self) -> None:
        stream_started = threading.Event()
        release_stream = threading.Event()
        self.addCleanup(release_stream.set)

        def handler(conn, _req, idx, stop) -> None:
            if idx == 0:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                    + _sse_frame({"choices": [{"index": 0, "delta": {"content": "live-"}, "finish_reason": None}]})
                )
                stream_started.set()
                release_stream.wait(5.0)
                return
            _send_sse_ok(conn, ["normal-done"])

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-r3-ctrl-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        daemon = _make_daemon(tmp)
        if hasattr(daemon.registry, "close"):
            self.addCleanup(daemon.registry.close)

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=daemon, state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        routes = {
            rl.ENGINE: {
                "deadline_s": 15.0,
                "binary": None,
                "route": {
                    "engine": rl.ENGINE,
                    "model": "local-qwen",
                    "endpoint": srv.endpoint,
                    "connection": {"kind": "subscription", "id": "local-sub"},
                },
            }
        }
        service = RouteService({rl.ENGINE: adapter}, ConnectionBreaker(time.monotonic), time.monotonic)
        starter = control_adapter.RouteStarter(service, routes, daemon, tmp, start_timeout_s=5.0, exit_grace_s=0.1)
        if not hasattr(os, "O_NOFOLLOW"):
            starter._record_result = lambda rid, res: starter.results.__setitem__(rid, res)

        ctrl_reg = InMemoryRunRegistry()
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            kill_tree = daemon_launcher.UnitKillTree(daemon)
        ids = iter(["run-r3-stop", "run-r3-ok"])
        api = ControlAPI(ctrl_reg, kill_tree, starter, time.time, confirm_timeout_s=2.0, new_run_id=lambda: next(ids))
        control = control_adapter.DaemonControl(
            api, ctrl_reg, daemon, starter, tmp, routes=routes, wired_engines=control_hooks.compose().engines.names(),
        )

        # (1) Start a live streaming run via real ControlAPI + RouteStarter.
        started = control.call("run.start", {"tenant": "t1", "engine": rl.ENGINE, "prompt": "stream"})
        self.assertEqual(started["code"], "started", started)
        self.assertEqual(started["run"]["run_id"], "run-r3-stop")
        self.assertTrue(stream_started.wait(2.0))

        # Run appears in daemon run rows and DaemonControl status observation.
        daemon_rows = daemon.registry.all()
        self.assertEqual([r.run_id for r in daemon_rows], ["run-r3-stop"])
        self.assertEqual(daemon_rows[0].state, "running")
        self.assertFalse(daemon_rows[0].stop_requested)
        status_live = control.call("run.status", {"run_id": "run-r3-stop"})
        self.assertEqual(status_live["code"], "ok")
        self.assertEqual(status_live["run"]["observed"]["state"], "running")

        # (2) Stop via real ControlAPI -> UnitKillTree -> InProcessLoopLauncher.
        stopped = control.call("run.stop", {"run_id": "run-r3-stop"})
        self.assertEqual((stopped["code"], stopped["state"]), ("stopped", "stopped"), stopped)
        self.assertNotIn("cleanup_error", json.dumps(stopped))
        end_by = time.monotonic() + 3.0
        while starter.active("run-r3-stop") and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertFalse(starter.active("run-r3-stop"))
        self.assertEqual(ln.active_run_ids(), ())
        row_after = daemon.registry.get("run-r3-stop")
        self.assertEqual(row_after.state, "terminated")
        self.assertTrue(row_after.stop_requested)

        # (3) Normal completion also registers row, transitions to terminated, and accepts Stop without KeyError.
        started_ok = control.call("run.start", {"tenant": "t1", "engine": rl.ENGINE, "prompt": "finish"})
        self.assertEqual(started_ok["code"], "started", started_ok)
        end_by = time.monotonic() + 3.0
        while starter.active("run-r3-ok") and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertFalse(starter.active("run-r3-ok"))
        self.assertEqual(daemon.registry.get("run-r3-ok").state, "terminated")
        stop_done = control.call("run.stop", {"run_id": "run-r3-ok"})
        self.assertEqual((stop_done["code"], stop_done["state"]), ("stopped", "stopped"), stop_done)

    def test_r3_cure02_tool_deadline_signals_cancel_event_and_unblocks_cooperative_tool(self) -> None:
        def handler(conn, req, _idx, _stop) -> None:
            has_tool_reply = any(m.get("role") == "tool" for m in req["body"].get("messages", []))
            if not has_tool_reply:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-dl", "function": {"name": "wait_tool", "arguments": "{}"}},
                    ]}, "finish_reason": "tool_calls"}]}),
                    b"data: [DONE]\n\n",
                ]
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + _chunked_bytes(frames)
                )
                return
            _send_sse_ok(conn, ["SHOULD-NOT-RUN"])

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        for mode in ("adapter", "direct_no_caller_event"):
            with self.subTest(mode=mode):
                seen_events: list[object] = []
                tool_exited = threading.Event()
                observed_set = threading.Event()

                def coop_tool(_name: str, _args: dict, *, cancel_event=None) -> dict:
                    seen_events.append(cancel_event)
                    try:
                        if cancel_event is not None and cancel_event.wait(3.0):
                            observed_set.set()
                    finally:
                        tool_exited.set()
                    return {"late": True}

                if mode == "adapter":
                    ln = _fleet_launcher.InProcessLoopLauncher()
                    ad = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {}, tool_executor=coop_tool)
                    res = ad.run(
                        _route_req(srv.endpoint, rid="r-dl-1", kind="subscription", conn_id="s"),
                        time.monotonic() + 0.12,
                    )
                    self.assertEqual(ln.active_run_ids(), ())
                else:
                    res = rl.run_direct_turn(
                        srv.endpoint, "local-m", "deadline-test",
                        tool_executor=coop_tool, cancel_event=None, deadline_s=0.12,
                    )
                self.assertEqual(res["code"], c.DEADLINE_EXCEEDED, res)
                self.assertEqual(len(seen_events), 1)
                self.assertIsNotNone(seen_events[0])
                self.assertTrue(seen_events[0].is_set())
                self.assertTrue(observed_set.wait(1.0))
                self.assertTrue(tool_exited.wait(1.0))

    def test_r3_cure03_uncooperative_worker_keeps_handle_registered_until_worker_exits(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-hung", "function": {"name": "stuck", "arguments": "{}"}},
                    ]}, "finish_reason": "tool_calls"}]}),
                    b"data: [DONE]\n\n",
                ]
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + _chunked_bytes(frames)
                )
                return
            _send_sse_ok(conn, ["SHOULD-NOT-RUN"])

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-r3-hung-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        daemon = _make_daemon(tmp)
        if hasattr(daemon.registry, "close"):
            self.addCleanup(daemon.registry.close)

        entered = threading.Event()
        release_hung = threading.Event()
        self.addCleanup(release_hung.set)

        def stuck_tool(_name: str, _args: dict) -> dict:
            entered.set()
            release_hung.wait(5.0)
            return {"late": "discarded"}

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=daemon, state_dir=tmp)
        ad = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {}, tool_executor=stuck_tool)
        out: dict = {}
        t = threading.Thread(
            target=lambda: out.setdefault("res", ad.run(
                _route_req(srv.endpoint, rid="r-hung-r3", kind="subscription", conn_id="s"),
                time.monotonic() + 10.0,
            )),
            daemon=True,
        )
        t.start()
        self.assertTrue(entered.wait(2.0))
        handle = ln.get_active_handle("r-hung-r3")
        self.assertIsNotNone(handle)

        # First stop returns False truthfully; loop exits cancelled, yet handle stays registered.
        self.assertFalse(ln.stop("r-hung-r3", timeout_s=0.12))
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertEqual((out["res"]["code"], out["res"]["detail"]), (c.ENGINE_EXITED, "cancelled"))
        self.assertTrue(handle.stop_pending)
        self.assertTrue(handle.has_live_workers)
        self.assertFalse(handle.closed)
        self.assertIn("r-hung-r3", ln.active_run_ids())

        # Second stop and UnitKillTree.confirm still reach the live handle until the worker exits.
        fenced_before = len(handle.fenced)
        self.assertFalse(ln.stop("r-hung-r3", timeout_s=0.05))
        self.assertGreater(len(handle.fenced), fenced_before)
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            kt = daemon_launcher.UnitKillTree(daemon)
        cgroup = "/in-process/recursion-run-r-hung-r3.service"
        self.assertEqual(kt.confirm(cgroup, 0.05), POPULATED)

        # Releasing the stuck worker drains the handle cleanly and marks daemon row terminated.
        release_hung.set()
        end_by = time.monotonic() + 2.0
        while "r-hung-r3" in ln.active_run_ids() and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertEqual(ln.active_run_ids(), ())
        self.assertTrue(handle.closed)
        self.assertFalse(handle.has_live_workers)
        self.assertEqual(daemon.registry.get("r-hung-r3").state, "terminated")
        self.assertEqual(kt.confirm(cgroup, 0.1), EMPTY)

    def test_r3_cure04_production_daemon_control_route_list_includes_configured_recursion_loop(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-r3-routes-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        composed = control_hooks.compose()  # Default production hooks, NO include_direct_loop opt-in!
        raw_routes = {
            "routes": {
                "recursion_loop": {
                    "deadline_s": 15.0,
                    "model": "local-qwen",
                    "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
                    "local_engine": "vllm",
                    "connection": {"kind": "subscription", "id": "local-sub"},
                }
            }
        }
        loaded = _fleet_compose.parse_routes_data(
            raw_routes,
            wired_engines=composed.engines.names(),
            default_wired=control_adapter.WIRED_ENGINES,
            error_cls=control_adapter.RoutesUnreadable,
        )
        control = control_adapter.DaemonControl(
            None, None, None, None, tmp, routes=loaded, wired_engines=composed.engines.names(),
        )
        ans = control.call("route.list")
        self.assertEqual(ans["code"], "ok")
        by_engine = {row["engine"]: row for row in ans["routes"] if row["class"] == "engine"}
        self.assertIn(rl.ENGINE, by_engine)
        self.assertTrue(by_engine[rl.ENGINE]["configured"])
        self.assertEqual(by_engine[rl.ENGINE]["model"], "local-qwen")

        # Bare daemon control keeps seeded WIRED_ENGINES only.
        bare_ctrl = control_adapter.DaemonControl(None, None, None, None, tmp, routes=loaded)
        bare_engines = [row["engine"] for row in bare_ctrl.route_records() if row["class"] == "engine"]
        self.assertEqual(tuple(bare_engines), control_adapter.WIRED_ENGINES)

    def test_r3_cure05_invalid_utf8_json_raises_stream_protocol_error_not_launch_refused(self) -> None:
        def bad_utf8_handler(conn, _req, _idx, _stop) -> None:
            body = b'{"\xff"}'
            head = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            conn.sendall(head + body)

        srv = _MockStreamingServer(bad_utf8_handler)
        self.addCleanup(srv.close)

        client = local_uds.LocalUdsClient()
        with self.assertRaises(local_uds.StreamProtocolError) as direct_err:
            list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
        self.assertEqual(str(direct_err.exception), "invalid_utf8_json")

        ln = _fleet_launcher.InProcessLoopLauncher()
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        res = adapter.run(_route_req(srv.endpoint, kind="subscription", conn_id="s"), time.monotonic() + 5.0)
        self.assertEqual((res["code"], res["detail"]), (c.PROTOCOL_ERROR, "invalid_utf8_json"), res)

    def test_r4_cure01_real_daemon_sweep_reconciles_live_stopping_and_drained_in_process_runs(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                frames = [
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-sw", "function": {"name": "hold", "arguments": "{}"}},
                    ]}, "finish_reason": "tool_calls"}]}),
                    b"data: [DONE]\n\n",
                ]
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + _chunked_bytes(frames)
                )
                return
            _send_sse_ok(conn, ["SHOULD-NOT-RUN"])

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-r4-sweep-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        if sys.platform.startswith("linux"):
            reg = daemon_mod.Registry(tmp)
            self.addCleanup(reg.close)
        else:
            reg = _InMemoryDaemonRegistry()

        class _StrictNoSystemdManager:
            cgroup_root = None

            def stop(self, unit: str) -> None:
                raise AssertionError(f"systemd stop must not run for in-process unit {unit}")

            def observe(self, unit: str) -> str:
                raise AssertionError(f"systemd observe must not run for in-process unit {unit}")

            def processes_gone(self, unit: str) -> bool:
                raise AssertionError(f"systemd processes_gone must not run for in-process unit {unit}")

            def owned_units(self) -> set[str]:
                return set()

        if sys.platform.startswith("linux"):
            real_daemon = Daemon(reg, _StrictNoSystemdManager(), boot_id=lambda: "boot-r4")
        else:
            with mock.patch.object(daemon_mod, "require_posix", lambda: None):
                real_daemon = Daemon(reg, _StrictNoSystemdManager(), boot_id=lambda: "boot-r4")

        entered = threading.Event()
        release_hung = threading.Event()
        self.addCleanup(release_hung.set)

        def hold_tool(_name: str, _args: dict) -> dict:
            entered.set()
            release_hung.wait(5.0)
            return {"late": True}

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=real_daemon, state_dir=tmp)
        ad = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {}, tool_executor=hold_tool)
        out: dict = {}
        t = threading.Thread(
            target=lambda: out.setdefault("res", ad.run(
                _route_req(srv.endpoint, rid="run-r4-sweep", kind="subscription", conn_id="s"),
                time.monotonic() + 10.0,
            )),
            daemon=True,
        )
        t.start()
        self.assertTrue(entered.wait(2.0))

        # (a) Live active run stays 'running' across real Daemon.sweep(), never 'unknown'.
        real_daemon.sweep()
        self.assertEqual(real_daemon.registry.get("run-r4-sweep").state, "running")

        # (b) Stopped run with live uncooperative worker stays non-terminated ('stopping'),
        #     consistent with UnitKillTree.confirm() == POPULATED.
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            kt = daemon_launcher.UnitKillTree(real_daemon)
        cgroup = "/in-process/recursion-run-run-r4-sweep.service"
        kt.request_stop(cgroup)
        self.assertEqual(kt.confirm(cgroup, 0.08), POPULATED)
        t.join(2.0)
        self.assertEqual((out["res"]["code"], out["res"]["detail"]), (c.ENGINE_EXITED, "cancelled"))
        real_daemon.sweep()
        row_stopping = real_daemon.registry.get("run-r4-sweep")
        self.assertEqual(row_stopping.state, "stopping")
        self.assertNotIn(row_stopping.state, TERMINAL)
        self.assertEqual(kt.confirm(cgroup, 0.05), POPULATED)

        # (c) Once the worker exits, real Daemon.sweep() transitions cleanly to 'terminated'.
        release_hung.set()
        end_by = time.monotonic() + 2.0
        while "run-r4-sweep" in ln.active_run_ids() and time.monotonic() < end_by:
            time.sleep(0.01)
        real_daemon.sweep()
        row_done = real_daemon.registry.get("run-r4-sweep")
        self.assertEqual(row_done.state, "terminated")
        self.assertTrue(row_done.stop_requested)
        self.assertEqual(kt.confirm(cgroup, 0.1), EMPTY)

    def test_r4_cure02_failed_thread_start_rolls_back_worker_registration(self) -> None:
        # (a) Direct run_tool_cancellable rollback on Thread.start failure.
        handle = _fleet_launcher.InProcessHandle("run-r4-th1", "recursion_loop")
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            with self.assertRaises(RuntimeError):
                _loop_helpers.run_tool_cancellable(
                    lambda _n, _a: {"ok": True}, "echo", {},
                    cancel_event=handle.cancel_event,
                    deadline_at=time.monotonic() + 5.0,
                    clock=time.monotonic,
                    on_worker=handle.track_worker,
                    on_worker_done=handle.worker_done,
                )
        self.assertFalse(handle.has_live_workers)
        self.assertTrue(handle.stop(timeout_s=0.1))

        # (b) End-to-end RecursionLoopAdapter rollback: active_run_ids drains cleanly with zero phantom worker.
        def tool_req_handler(conn, _req, _idx, _stop) -> None:
            frames = [
                _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "tc-fail", "function": {"name": "echo", "arguments": "{}"}},
                ]}, "finish_reason": "tool_calls"}]}),
                b"data: [DONE]\n\n",
            ]
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n" + _chunked_bytes(frames)
            )

        srv = _MockStreamingServer(tool_req_handler)
        self.addCleanup(srv.close)
        captured: list[object] = []

        class _CapturingLauncher(_fleet_launcher.InProcessLoopLauncher):
            def __call__(self, *args, **kwargs):
                h = super().__call__(*args, **kwargs)
                captured.append(h)
                return h

        ln = _CapturingLauncher()
        ad = rl.RecursionLoopAdapter(
            ln, time.monotonic, lambda _c, _e: "", {},
            tool_executor=lambda _n, _a: {"ok": True},
        )
        real_start = threading.Thread.start

        def fail_tool_thread(thread_self) -> None:
            if thread_self.name.startswith("recursion-tool-"):
                raise RuntimeError("can't start new thread")
            real_start(thread_self)

        with mock.patch.object(threading.Thread, "start", autospec=True, side_effect=fail_tool_thread):
            with self.assertRaises(RuntimeError):
                ad.run(_route_req(srv.endpoint, rid="run-r4-th2", kind="subscription", conn_id="s"),
                       time.monotonic() + 5.0)
        self.assertEqual(len(captured), 1)
        h2 = captured[0]
        self.assertFalse(h2.has_live_workers)
        self.assertTrue(h2.closed)
        self.assertTrue(h2.stop(timeout_s=0.1))
        self.assertEqual(ln.active_run_ids(), ())

    def test_r5_cure01_sweep_observe_many_skips_in_process_and_keeps_systemd_units(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-r5-obsmany-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        reg = daemon_mod.Registry(tmp) if sys.platform.startswith("linux") else _InMemoryDaemonRegistry()
        if hasattr(reg, "close"):
            self.addCleanup(reg.close)
        seen_batches: list[list[str]] = []

        class _ObserveManyManager:
            cgroup_root = None
            def observe_many(self, units: list[str]) -> dict[str, str]:
                seen_batches.append(list(units))
                return {u: "running" for u in units}
            def observe(self, unit: str) -> str:
                raise AssertionError(f"unexpected single observe for {unit}")
            def stop(self, unit: str) -> None:
                raise AssertionError(f"unexpected stop for {unit}")
            def owned_units(self) -> set[str]:
                return set()

        ctx_mgr = mock.patch.object(daemon_mod, "require_posix", lambda: None) if not sys.platform.startswith("linux") else mock.MagicMock()
        with ctx_mgr:
            real_daemon = Daemon(reg, _ObserveManyManager(), boot_id=lambda: "boot-r5")
        reg.add("run-r5-sys", "boot-r5")
        reg.state("run-r5-sys", "running", "systemd")
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=real_daemon, state_dir=tmp)
        handle = ln(["recursion_loop"], env={}, shell=False, run_id="run-r5-inproc")
        self.addCleanup(ln.release, "run-r5-inproc")
        handle.enter_loop()
        real_daemon.sweep()
        self.assertEqual(seen_batches, [["recursion-run-run-r5-sys.service"]])
        self.assertEqual((reg.get("run-r5-sys").state, reg.get("run-r5-inproc").state), ("running", "running"))
        handle.exit_loop()
        ln.release("run-r5-inproc")

    def test_r5_cure02_start_interrupt_pre_and_post_entry_windows(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-r5-ki-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        daemon = _make_daemon(tmp)
        if hasattr(daemon.registry, "close"):
            self.addCleanup(daemon.registry.close)
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=daemon, state_dir=tmp)
        real_start = threading.Thread.start

        # (a) Pre-entry spawn-interrupt window: Thread.start raises KeyboardInterrupt before _worker
        #     acquires state_lock; a subsequently running native thread exits without invoking executor
        #     and on_worker_done runs exactly once.
        h_pre = ln(["recursion_loop"], env={}, shell=False, run_id="run-r5-pre")
        h_pre.enter_loop()
        executed_pre = 0
        done_pre = 0
        delayed: list[threading.Thread] = []

        def pre_done(w: threading.Thread) -> None:
            nonlocal done_pre
            done_pre += 1
            h_pre.worker_done(w)

        def pre_tool(_n: str, _a: dict) -> dict:
            nonlocal executed_pre
            executed_pre += 1
            return {"never": True}

        def interrupt_before_entry(thread_self: threading.Thread) -> None:
            delayed.append(thread_self)
            raise KeyboardInterrupt("interrupted in pre-entry window")

        with mock.patch.object(threading.Thread, "start", autospec=True, side_effect=interrupt_before_entry):
            with self.assertRaises(KeyboardInterrupt):
                _loop_helpers.run_tool_cancellable(
                    pre_tool, "hold", {}, cancel_event=h_pre.cancel_event, deadline_at=time.monotonic() + 5.0,
                    clock=time.monotonic, on_worker=h_pre.track_worker, on_worker_done=pre_done,
                )
        h_pre.exit_loop()
        ln.release("run-r5-pre")
        self.assertEqual((done_pre, h_pre.has_live_workers, h_pre.closed, ln.active_run_ids()), (1, False, True, ()))
        # Now let the already-spawned OS thread enter _worker: it must abort without running executor.
        self.assertEqual(len(delayed), 1)
        real_start(delayed[0])
        delayed[0].join(2.0)
        self.assertFalse(delayed[0].is_alive())
        self.assertEqual((executed_pre, done_pre), (0, 1))

        # (b) Post-entry spawn-interrupt window: _worker has entered and started executor before
        #     KeyboardInterrupt unwinds from start(); worker stays registered and POPULATED until exit,
        #     and on_worker_done runs exactly once on completion.
        handle = ln(["recursion_loop"], env={}, shell=False, run_id="run-r5-ki")
        handle.enter_loop()
        worker_entered, release_worker = threading.Event(), threading.Event()
        self.addCleanup(release_worker.set)
        done_post = 0

        def post_done(w: threading.Thread) -> None:
            nonlocal done_post
            done_post += 1
            handle.worker_done(w)

        def slow_tool(_n: str, _a: dict) -> dict:
            worker_entered.set()
            release_worker.wait(5.0)
            return {"done": True}

        def interrupt_after_entry(thread_self: threading.Thread) -> None:
            real_start(thread_self)
            assert worker_entered.wait(2.0)
            raise KeyboardInterrupt("interrupted after worker entry")

        with mock.patch.object(threading.Thread, "start", autospec=True, side_effect=interrupt_after_entry):
            with self.assertRaises(KeyboardInterrupt):
                _loop_helpers.run_tool_cancellable(
                    slow_tool, "hold", {}, cancel_event=handle.cancel_event, deadline_at=time.monotonic() + 5.0,
                    clock=time.monotonic, on_worker=handle.track_worker, on_worker_done=post_done,
                )
        handle.exit_loop()
        ln.release("run-r5-ki")
        self.assertEqual((done_post, handle.has_live_workers, handle.closed), (0, True, False))
        self.assertIn("run-r5-ki", ln.active_run_ids())
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            kt = daemon_launcher.UnitKillTree(daemon)
        cgroup = "/in-process/recursion-run-run-r5-ki.service"
        self.assertEqual(kt.confirm(cgroup, 0.05), POPULATED)
        release_worker.set()
        end_by = time.monotonic() + 2.0
        while "run-r5-ki" in ln.active_run_ids() and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertEqual((done_post, ln.active_run_ids(), handle.has_live_workers, handle.closed), (1, (), False, True))
        self.assertEqual((daemon.registry.get("run-r5-ki").state, kt.confirm(cgroup, 0.1)), ("terminated", EMPTY))


if __name__ == "__main__":
    unittest.main()
