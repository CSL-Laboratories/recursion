"""Additive regression tests for GV-17a: Windows local-serve O1 latency path & O6 flight race."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon._crossos_daemon import CrossOSDaemonRegistry
from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
from recursion_core.daemon._crossos_routes import _CrossOSRouteStarter
from recursion_core.daemon._flight_bridge import _observe_started_run
from recursion_core.daemon._in_process_launcher import InProcessLoopLauncher
from recursion_core.daemon._local_transport import CheckedLocalControlAPI
from recursion_core.daemon.launcher import RunContext, bound_run
from recursion_core.events.db import sqlite_wal_refusal
from recursion_core.routes import ConnectionBreaker, RouteService, contract as route_contract
from recursion_core.routes.engines.local_uds import LocalUdsClient
from recursion_core.routes.engines.recursion_loop import RecursionLoopAdapter
from recursion_core.workspace._flight_handlers import PrelimBundleQueue
from recursion_core.workspace._flight_store import FlightBundleStore


class _DummyFlightService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.in_flight = 0
        self.entered = 0
        self.left = 0

    def enter_flight_op(self) -> bool:
        with self._lock:
            self.in_flight += 1
            self.entered += 1
            return True

    def leave_flight_op(self) -> None:
        with self._lock:
            self.in_flight -= 1
            self.left += 1


class _DummyFlightCtrl:
    def __init__(self) -> None:
        self._service = _DummyFlightService()
        self.calls: list[tuple[str, bool, bool]] = []
        self._lock = threading.Lock()
        self._finalized_runs: dict[str, None] = {}
        self._finalizing_runs: set[str] = set()

    def _build_run_bundle(self, valid_id: str, snapshot: dict, *, failed: bool, skip_if_finalized: bool) -> None:
        with self._lock:
            self.calls.append((valid_id, failed, not skip_if_finalized))


class TestGV17aO6FlightConcurrency(unittest.TestCase):
    def test_flight_store_concurrent_write_bundle_and_list_summaries_zero_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv17a_o6_") as td:
            store = FlightBundleStore(Path(td))
            store.get_or_create_hmac_key()
            payload = b'{"bundle_id":"run-race-1"}\n' + (b" " * 1024)
            ok, reason, _ = store.write_bundle("run-race-1", payload, recorded_seq=1)
            self.assertTrue(ok, reason)
            stop = threading.Event()
            read_errs: list[tuple[str, str]] = []
            write_errs: list[tuple[int, str, str]] = []

            def _reader() -> None:
                while not stop.is_set():
                    try:
                        store.list_summaries()
                        store.total_flight_bytes()
                        store.bundle_count()
                    except Exception as exc:  # noqa: BLE001
                        read_errs.append((type(exc).__name__, str(exc)))

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            try:
                for seq in range(2, 202):
                    try:
                        ok2, reason2, _ = store.write_bundle("run-race-1", payload, recorded_seq=seq)
                        if not ok2:
                            write_errs.append((seq, "WriteFailed", reason2))
                    except Exception as exc:  # noqa: BLE001
                        write_errs.append((seq, type(exc).__name__, str(exc)))
            finally:
                stop.set()
                t.join(timeout=5.0)
            self.assertEqual(read_errs, [])
            self.assertEqual(write_errs, [])

    def test_prelim_bundle_queue_drops_superseded_prelim_and_drains_cleanly(self) -> None:
        ctrl = _DummyFlightCtrl()
        q = PrelimBundleQueue(ctrl, max_pending=32, coalesce_s=2.0, max_defer_s=4.0)
        try:
            self.assertTrue(q.submit("run-a", {"id": "run-a"}, False, finalized=False))
            self.assertTrue(q.submit("run-a", {"id": "run-a", "done": True}, False, finalized=True))
            self.assertTrue(q.submit("run-b", {"id": "run-b"}, False, finalized=False))
            t0 = time.monotonic()
            q.drain(timeout_s=2.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
            self.assertEqual(ctrl.calls, [("run-a", False, True), ("run-b", False, False)])
            self.assertEqual(ctrl._service.in_flight, 0)
            self.assertEqual(ctrl._service.entered, ctrl._service.left)
        finally:
            q.close()
        self.assertEqual(ctrl._service.in_flight, 0)


class TestGV17aO1PrepareAndPersistence(unittest.TestCase):
    def _make_route_request(self, rid: str, *, model: str = "local-vllm", limits: dict | None = None) -> dict:
        route: dict = {
            "engine": "recursion_loop",
            "model": model,
            "connection": {"id": "local-conn", "kind": "subscription"},
            "endpoint": "http://127.0.0.1:9/v1",
            "local_engine": "vllm",
        }
        if limits is not None:
            route["limits"] = limits
        return {
            "contract": route_contract.CONTRACT_VERSION,
            "request_id": rid,
            "tenant": "p",
            "prompt": "hi",
            "deadline_s": 5.0,
            "route": route,
        }

    def test_prepare_in_process_refusal_fallback_and_abort_cleanup(self) -> None:
        clock = time.monotonic
        with tempfile.TemporaryDirectory(prefix="gv17a_prep_") as td:
            launcher = InProcessLoopLauncher("recursion_loop", state_dir=Path(td))
            adapter = RecursionLoopAdapter(
                launcher, clock, lambda _c, _n: "", {}, endpoint="http://127.0.0.1:9/v1",
            )
            breaker = ConnectionBreaker(clock)
            svc = RouteService({"recursion_loop": adapter}, breaker, clock)
            try:
                # 1. Invalid model returns immediate refusal without launching.
                early, fn = svc.prepare_in_process(self._make_route_request("run-bad-model", model="-bad"))
                self.assertIsNone(fn)
                self.assertIsNotNone(early)
                self.assertEqual(early["code"], route_contract.LAUNCH_REFUSED)
                self.assertEqual(launcher.active_run_ids(), ())

                # 2. Fallback limits defer back to async worker path (returns None, None).
                fb_limits = {
                    "on_limit": "fallback",
                    "fallback": [{
                        "engine": "recursion_loop",
                        "model": "backup-vllm",
                        "connection": {"id": "local-conn-2", "kind": "subscription"},
                    }],
                }
                early_fb, fn_fb = svc.prepare_in_process(self._make_route_request("run-fb", limits=fb_limits))
                self.assertIsNone(early_fb)
                self.assertIsNone(fn_fb)
                self.assertEqual(launcher.active_run_ids(), ())

                # 3. Successful prepare + abort=True fences handle, releases launcher, clears unused pre-prep.
                ctx = RunContext("run-abort-1")
                with bound_run(ctx):
                    early_ok, complete_fn = svc.prepare_in_process(self._make_route_request("run-abort-1"))
                self.assertIsNone(early_ok)
                self.assertTrue(callable(complete_fn))
                self.assertIsNotNone(ctx.cgroup)
                self.assertEqual(launcher.active_run_ids(), ("run-abort-1",))
                abort_res = complete_fn(abort=True)
                self.assertEqual(abort_res["code"], route_contract.ENGINE_ERROR)
                self.assertEqual(launcher.active_run_ids(), ())
                self.assertTrue(ctx.process.stopped)
                self.assertFalse((Path(td) / "runs" / "run-abort-1").exists())
            finally:
                adapter.close()

    def test_starter_aborts_prepared_handle_when_worker_pool_closed(self) -> None:
        clock = time.monotonic
        with tempfile.TemporaryDirectory(prefix="gv17a_pool_") as td:
            launcher = InProcessLoopLauncher("recursion_loop", state_dir=Path(td))
            adapter = RecursionLoopAdapter(
                launcher, clock, lambda _c, _n: "", {}, endpoint="http://127.0.0.1:9/v1",
            )
            svc = RouteService({"recursion_loop": adapter}, ConnectionBreaker(clock), clock)
            routes = {
                "recursion_loop": {
                    "deadline_s": 5.0,
                    "route": {
                        "engine": "recursion_loop",
                        "model": "local-vllm",
                        "connection": {"id": "local-conn", "kind": "subscription"},
                        "endpoint": "http://127.0.0.1:9/v1",
                        "local_engine": "vllm",
                    },
                },
            }
            starter = _CrossOSRouteStarter(svc, routes, daemon=None, state_dir=Path(td), inproc_launcher=launcher)
            starter.close()
            try:
                with self.assertRaises(Exception) as ctx_err:
                    starter({"run_id": "run-closed-pool", "tenant": "p", "engine": "recursion_loop", "prompt": "hi"})
                self.assertEqual(getattr(ctx_err.exception, "code", None), "worker_start_failed")
                self.assertEqual(launcher.active_run_ids(), ())
                self.assertFalse(starter.active("run-closed-pool"))
            finally:
                adapter.close()

    @unittest.skipIf(sqlite_wal_refusal() is not None, "SQLite WAL safety required")
    def test_deferred_unkeyed_inproc_coalesces_into_single_durable_sqlite_commit(self) -> None:
        from recursion_core.hostos.persistence import persistence_for

        with tempfile.TemporaryDirectory(prefix="gv17a_reg_") as td:
            checked = persistence_for(sys.platform).verify_state_root(td, create=True, repair=True)
            reg_dir = checked.path
            reg = DurableLocalRunRegistry(reg_dir, defer_ephemeral_runs=True)
            obs_reg = CrossOSDaemonRegistry(reg)
            try:
                rec_start = {
                    "run_id": "run-unkeyed-1", "tenant": "p", "engine": "recursion_loop",
                    "state": "starting", "cgroup": None, "started_at": 1.0, "stop": None, "start_key": None,
                }
                rec_start = reg.put(rec_start)
                rec_run = dict(rec_start, state="running", cgroup="/in-process/recursion-run-run-unkeyed-1.service")
                rec_run = reg.put(rec_run)
                obs_reg.add("run-unkeyed-1", "boot")
                obs_reg.state("run-unkeyed-1", "running", "in_process")
                obs_reg.state("run-unkeyed-1", "terminated", "in_process_ended")
                self.assertEqual(obs_reg.get("run-unkeyed-1").state, "terminated")
                # Keyed in-process run persists immediately on put.
                rec_keyed = {
                    "run_id": "run-keyed-1", "tenant": "p", "engine": "recursion_loop",
                    "state": "running", "cgroup": "/in-process/recursion-run-run-keyed-1.service",
                    "started_at": 2.0, "stop": None,
                    "start_key": {"client_key": "ck-1", "engine": "recursion_loop", "prompt_sha256": "0" * 64},
                }
                reg.put(rec_keyed)
                # Unkeyed run that ends normally commits both crossos_runs and crossos_run_meta together.
                self.assertTrue(obs_reg.persist_in_process_result("run-unkeyed-1", {"code": None, "text": "ok"}))
                # Unkeyed run still active at close() is flushed durably to disk on close().
                rec_still = reg.put({
                    "run_id": "run-active-close", "tenant": "p", "engine": "recursion_loop",
                    "state": "running", "cgroup": "/in-process/recursion-run-run-active-close.service",
                    "started_at": 3.0, "stop": None, "start_key": None,
                })
                self.assertEqual(rec_still["state"], "running")
            finally:
                obs_reg.flush_pending()
                reg.close()

            reopened = DurableLocalRunRegistry(reg_dir)
            try:
                self.assertIsNotNone(reopened.get("run-unkeyed-1"))
                self.assertIsNotNone(reopened.get("run-keyed-1"))
                self.assertIsNotNone(reopened.get("run-active-close"))
                meta = reopened.get_meta("run-unkeyed-1")
                self.assertIsNotNone(meta)
                self.assertEqual(meta["observed"]["state"], "terminated")
                self.assertEqual(meta["result"]["text"], "ok")
                # Attaching result with observed=None must never overwrite a terminal exit_code observation.
                reopened.save_observation(
                    "run-ext-1",
                    observed={"state": "terminated", "detail": "exited:1", "unit": "local-run:run-ext-1",
                              "stop_requested": False, "exit_code": 1},
                    exit_code=1,
                )
                reopened.save_observation("run-ext-1", observed=None, result={"code": "engine_exited", "exit_code": 1})
                ext_meta = reopened.get_meta("run-ext-1")
                self.assertEqual((ext_meta["observed"]["state"], ext_meta["observed"]["exit_code"]), ("terminated", 1))
                self.assertEqual(ext_meta["result"]["code"], "engine_exited")
            finally:
                reopened.close()

    def test_pre_encoded_tools_json_splice_matches_json_dumps(self) -> None:
        from recursion_core.child_env.egress_broker import validate_egress

        tools = [
            {"type": "function", "function": {"name": "read_file", "parameters": {"type": "object", "properties": {"p": {"type": "string"}}}}},
            {"type": "function", "function": {"name": "list_dir", "parameters": {"type": "object"}}},
        ]
        tools_bytes = json.dumps(tools, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        captured: list[bytes] = []
        target = validate_egress("http://127.0.0.1:9/v1")

        class _FakeSock:
            def settimeout(self, _t: float) -> None:
                pass
            def shutdown(self, _how: int) -> None:
                pass
            def close(self) -> None:
                pass

        class _FakeBroker:
            pool = None
            def open_socket(self, *_a, **_kw):
                return _FakeSock(), target

        client = LocalUdsClient(broker=_FakeBroker())

        def _capture_write(_sock, _target, _req_path, _req_headers, body_bytes, **_kw):
            captured.append(body_bytes)
            raise RuntimeError("stop_after_capture")

        client._write_for_stream = _capture_write  # type: ignore[method-assign]
        for arg in (tools, tools_bytes):
            payload = {"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": arg}
            with self.assertRaises(RuntimeError):
                next(client.stream_chat_completion("http://127.0.0.1:9/v1", payload, deadline_at=time.monotonic() + 5.0))
        self.assertEqual(len(captured), 2)
        self.assertEqual(json.loads(captured[0].decode("utf-8")), json.loads(captured[1].decode("utf-8")))

    def test_observe_started_run_fast_path_vs_fallback(self) -> None:
        class _FakeRow:
            state, detail, unit, stop_requested = "running", "in_process", "/in-process/recursion-run-run-fast-1.service", False

        class _FakeHandle:
            _result_written = False
            has_written_output = False

        class _FakeCtrl:
            def __init__(self) -> None:
                self.starter = mock.Mock(results={})
                self.daemon = object()
                self.full_obs_calls = 0

            def _row(self, _rid: str):
                return _FakeRow()

            def _observe(self, run: dict, *, full: bool = True) -> None:
                self.full_obs_calls += 1
                run["observed"] = {"state": "full", "full": full}

        ctrl = _FakeCtrl()
        handle = _FakeHandle()
        run_a = {"run_id": "run-fast-1", "cgroup": "/in-process/recursion-run-run-fast-1.service"}
        with mock.patch("recursion_core.daemon._flight_bridge._find_active_launcher_handle", return_value=(None, handle)):
            _observe_started_run(ctrl, run_a)
            self.assertEqual(ctrl.full_obs_calls, 0)
            self.assertEqual(run_a["observed"]["state"], "running")
            handle.has_written_output = True
            run_b = {"run_id": "run-fast-1", "cgroup": "/in-process/recursion-run-run-fast-1.service"}
            _observe_started_run(ctrl, run_b)
            self.assertEqual(ctrl.full_obs_calls, 1)
            self.assertEqual(run_b["observed"]["state"], "full")

    @unittest.skipIf(sqlite_wal_refusal() is not None, "SQLite WAL safety required")
    def test_live_local_serve_run_start_produces_valid_result_stdout_and_flight(self) -> None:
        chunk = json.dumps({"choices": [{"delta": {"content": "ok"}, "finish_reason": None}]})
        done = json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 16, "completion_tokens": 2}})
        body = f"data: {chunk}\n\ndata: {done}\n\ndata: [DONE]\n\n".encode("utf-8")
        canned = (
            f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {len(body)}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii") + body
        stop_ev = threading.Event()
        listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen.bind(("127.0.0.1", 0))
        listen.listen(8)
        listen.settimeout(0.2)
        port = listen.getsockname()[1]

        def _serve_sse() -> None:
            while not stop_ev.is_set():
                try:
                    conn, _addr = listen.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(0.5)
                    while not stop_ev.is_set():
                        try:
                            head = conn.recv(65536)
                        except TimeoutError:
                            continue
                        except OSError:
                            break
                        if not head:
                            break
                        while b"\r\n\r\n" not in head:
                            more = conn.recv(65536)
                            if not more:
                                break
                            head += more
                        if b"\r\n\r\n" not in head:
                            break
                        hdr, rest = head.split(b"\r\n\r\n", 1)
                        clen = 0
                        for hline in hdr.decode("latin-1").splitlines()[1:]:
                            if hline.lower().startswith("content-length:"):
                                clen = int(hline.split(":", 1)[1].strip())
                        while len(rest) < clen:
                            more = conn.recv(65536)
                            if not more:
                                break
                            rest += more
                        conn.sendall(canned)

        srv_t = threading.Thread(target=_serve_sse, daemon=True)
        srv_t.start()
        try:
            with tempfile.TemporaryDirectory(prefix="gv17a_live_") as td:
                root = Path(td)
                sd, rd = root / "state", root / "runtime"
                sd.mkdir(mode=0o700)
                rd.mkdir(mode=0o700)
                if os.name != "nt":
                    os.chmod(sd, 0o700)
                    os.chmod(rd, 0o700)
                env = dict(os.environ)
                for k in list(env):
                    if k.startswith("RECURSION_"):
                        env.pop(k, None)
                env.update(
                    RECURSION_LOOP_ENDPOINT=f"http://127.0.0.1:{port}/v1",
                    RECURSION_LOOP_LOCAL_ENGINE="vllm",
                    RECURSION_LOOP_MODEL="local-vllm",
                    PYTHONPATH=str(Path(__file__).resolve().parents[3]),
                )
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-m", "recursion_core.daemon.crossos_runtime", "local-serve",
                     "--state-dir", str(sd), "--runtime-dir", str(rd)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True,
                )
                try:
                    line = proc.stdout.readline()
                    if not line:
                        self.fail(f"local-serve failed: {proc.stderr.read()}")
                    ready = json.loads(line)
                    ep = ready["endpoint_path"]
                    real_sd = Path(ready["state_dir"])
                    run_ids: list[str] = []
                    with CheckedLocalControlAPI(ep) as api:
                        for i in range(6):
                            ans = api.call("run.start", {"tenant": "p", "engine": "recursion_loop", "prompt": f"p-{i}"})
                            self.assertEqual(ans.get("code"), "started", ans)
                            rid = ans["run"]["run_id"]
                            run_ids.append(rid)
                            rp = real_sd / "runs" / rid / "result.json"
                            deadline = time.monotonic() + 10.0
                            while not rp.is_file() and time.monotonic() < deadline:
                                time.sleep(0.002)
                            self.assertTrue(rp.is_file(), f"missing result.json for {rid}")
                            raw_res = None
                            for _ in range(10):
                                try:
                                    raw_res = rp.read_text(encoding="utf-8")
                                    break
                                except PermissionError:
                                    time.sleep(0.002)
                            self.assertIsNotNone(raw_res)
                            parsed = json.loads(raw_res)
                            self.assertIsNone(parsed.get("code"))
                            self.assertEqual(parsed.get("text"), "ok")
                        fl = api.call("flight.list", {"limit": 20})
                        self.assertEqual(fl.get("code"), "ok", fl)
                        listed_ids = {b["bundle_id"] for b in fl.get("bundles", ())}
                        self.assertTrue(set(run_ids).issubset(listed_ids), (run_ids, listed_ids))
                finally:
                    if proc.stdin is not None:
                        proc.stdin.close()
                    proc.wait(timeout=10.0)
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()
                    self.assertEqual(proc.returncode, 0)
                reopened = DurableLocalRunRegistry(real_sd)
                try:
                    for rid in run_ids:
                        self.assertIsNotNone(reopened.get(rid))
                finally:
                    reopened.close()
        finally:
            stop_ev.set()
            listen.close()
            srv_t.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
