"""Additive regression tests for GV-18a: Win32 result atomicity, O1/O2/O4/O5 latency cures."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.child_env.egress_broker import EgressRefused, _check_proxy_env
from recursion_core.control.mcp import _ext_plugins, framing
from recursion_core.control.mcp.client import _result_cut, session as mcp_session
from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
from recursion_core.daemon import _crossos_store
from recursion_core.daemon._crossos_store import (
    _win32_atomic_write_result,
    _win32_atomic_write_result_rel,
    _win32_create_result_tmp,
    _win32_delete_and_close,
    _win32_publish_result_file,
    _win32_replace_result_file,
)
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon._local_transport import (
    CheckedLocalControlAPI,
    LocalControlClient,
    LocalControlServer,
    TRANSPORT_LOOPBACK_AUTH,
)
from recursion_core.daemon._local_transport_helpers import _ConnWorkerPool, _read_frame_fast
from recursion_core.events.db import sqlite_wal_refusal
from recursion_core.hostos.persistence import is_native_win32


def _private_dir(root: Path, name: str) -> Path:
    d = root / name
    if is_native_win32():
        from recursion_core.daemon._local_endpoint import win32_open_verified_dir

        real, h, _sid, _sddl, _nat = win32_open_verified_dir(str(d), create=True, repair=True)
        real.release_handle(h)
        return d
    d.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    return d


class Gv18aResultAtomicityTests(unittest.TestCase):
    def test_win32_publish_and_replace_result_file_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv18a-pub-") as td:
            d = Path(td)
            tmp1 = d / "result.json.tmp"
            dst = d / "result.json"
            tmp1.write_bytes(b'{"status":"ok","v":1}')
            _win32_publish_result_file(tmp1, dst)
            self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"status": "ok", "v": 1})
            self.assertFalse(tmp1.exists())

            # Republish over existing dst falls back cleanly to atomic replace with zero leftover tmp.
            tmp2 = d / "result.json.tmp"
            tmp2.write_bytes(b'{"status":"ok","v":2}')
            _win32_publish_result_file(tmp2, dst)
            self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"status": "ok", "v": 2})
            self.assertFalse(tmp2.exists())

            # Direct _win32_replace_result_file updates atomically.
            tmp3 = d / "result.json.tmp"
            tmp3.write_bytes(b'{"status":"ok","v":3}')
            _win32_replace_result_file(tmp3, dst)
            self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"status": "ok", "v": 3})
            self.assertFalse(tmp3.exists())

    @unittest.skipUnless(is_native_win32(), "Native Win32 NTFS sharing-race stress test")
    def test_win32_hardlink_publish_zero_permission_errors_under_spinning_readers(self) -> None:
        from recursion_core.win32 import _api as wapi

        payload = b'{"status":"ok","code":null,"text":"gv18a-hardlink"}'
        errs: list[Exception] = []
        with tempfile.TemporaryDirectory(prefix="gv18a-ntfs-") as td:
            root = Path(td)
            for i in range(60):
                sd = root / f"r{i}"
                sd.mkdir()
                dst = sd / "result.json"
                stop = threading.Event()

                def _reader(p: Path = dst, st: threading.Event = stop) -> None:
                    while not st.is_set():
                        if p.is_file():
                            try:
                                parsed = json.loads(p.read_text(encoding="utf-8"))
                                if parsed.get("status") != "ok":
                                    errs.append(ValueError(f"bad payload {parsed!r}"))
                            except Exception as exc:  # noqa: BLE001
                                errs.append(exc)
                            return

                readers = [threading.Thread(target=_reader, daemon=True) for _ in range(2)]
                for t in readers:
                    t.start()
                try:
                    if i % 2 == 0:
                        _st, dh = wapi._nt_open(
                            None, "\\??\\" + os.path.abspath(str(sd)), 0x00100003,
                            wapi.FILE_OPEN, wapi.FILE_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT,
                            share=wapi.FILE_SHARE_ALL,
                        )
                        self.assertIsNotNone(dh)
                        try:
                            th = _win32_create_result_tmp(dh)
                            ok = _win32_atomic_write_result_rel(
                                dh, payload, preopened_tmp=th, path=dst, publish_hardlink=True,
                            )
                            self.assertTrue(ok)
                        finally:
                            wapi._kernel32.CloseHandle(dh)
                    else:
                        self.assertTrue(_win32_atomic_write_result(dst, payload, publish_hardlink=True))
                finally:
                    for t in readers:
                        t.join(timeout=0.05)
                    stop.set()
                    for t in readers:
                        t.join(timeout=0.5)
                self.assertFalse((sd / "result.json.tmp").exists(), f"leftover tmp in {sd}")
        self.assertEqual(errs, [], f"unexpected reader sharing errors: {errs[:5]!r}")

    @unittest.skipUnless(is_native_win32(), "Native Win32 handle cleanup test")
    def test_win32_delete_and_close_cleans_no_delete_handle(self) -> None:
        from recursion_core.win32 import _api as wapi

        with tempfile.TemporaryDirectory(prefix="gv18a-del-") as td:
            sd = Path(td) / "run1"
            sd.mkdir()
            _st, dh = wapi._nt_open(
                None, "\\??\\" + os.path.abspath(str(sd)), 0x00100003,
                wapi.FILE_OPEN, wapi.FILE_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT,
                share=wapi.FILE_SHARE_ALL,
            )
            self.assertIsNotNone(dh)
            try:
                th = _win32_create_result_tmp(dh)
                self.assertIsNotNone(th)
                self.assertTrue((sd / "result.json.tmp").is_file())
                _win32_delete_and_close(th)
                self.assertFalse((sd / "result.json.tmp").exists())
            finally:
                wapi._kernel32.CloseHandle(dh)

    @unittest.skipUnless(is_native_win32(), "Native Win32 durable vs ephemeral publish dispatch test")
    @unittest.skipIf(sqlite_wal_refusal() is not None, "requires WAL-safe SQLite")
    def test_win32_compose_runtime_routes_durable_runs_to_hardlink_and_ephemeral_to_replace(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        sse_body = (
            'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
            'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
            'data: [DONE]\n\n'
        ).encode("utf-8")

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length", "0"))
                if ln:
                    self.rfile.read(ln)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse_body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(sse_body)
                self.wfile.flush()
            def log_message(self, *_args: object) -> None:
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        ep_url = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"
        pub_calls: list[str] = []
        rep_calls: list[str] = []
        orig_pub = _crossos_store._win32_publish_result_file
        orig_rep = _crossos_store._win32_replace_result_file

        def _spy_pub(tmp_p, dst_p) -> None:
            pub_calls.append(str(dst_p))
            orig_pub(tmp_p, dst_p)

        def _spy_rep(tmp_p, dst_p) -> None:
            rep_calls.append(str(dst_p))
            orig_rep(tmp_p, dst_p)

        try:
            with tempfile.TemporaryDirectory(prefix="gv18a-disp-") as td:
                root = Path(td)
                env = dict(
                    os.environ,
                    RECURSION_LOOP_ENDPOINT=ep_url,
                    RECURSION_LOOP_LOCAL_ENGINE="vllm",
                    RECURSION_LOOP_MODEL="local-vllm",
                )
                with (
                    mock.patch.object(_crossos_store, "_win32_publish_result_file", side_effect=_spy_pub),
                    mock.patch.object(_crossos_store, "_win32_replace_result_file", side_effect=_spy_rep),
                    compose_local_runtime(root / "state", root / "runtime", environ=env) as rt,
                    rt.checked_api() as api,
                ):
                    dur = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "d", "client_key": "k-dur-1"})
                    self.assertEqual(dur["code"], "started", dur)
                    dur_id = dur["run"]["run_id"]
                    ephem = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "e"})
                    self.assertEqual(ephem["code"], "started", ephem)
                    ephem_id = ephem["run"]["run_id"]
                    deadline = time.monotonic() + 5.0
                    for rid in (dur_id, ephem_id):
                        rf = Path(rt.state_dir) / "runs" / rid / "result.json"
                        while not rf.is_file() and time.monotonic() < deadline:
                            time.sleep(0.005)
                        self.assertTrue(rf.is_file(), f"missing {rf}")
                    while (rt.control.starter.active(dur_id) or rt.control.starter.active(ephem_id)) and time.monotonic() < deadline:
                        time.sleep(0.005)
                self.assertTrue(any(dur_id in p for p in pub_calls), f"durable run did not use hardlink publish: {pub_calls}")
                self.assertTrue(any(ephem_id in p for p in rep_calls), f"ephemeral run did not use fast replace: {rep_calls}")
        finally:
            srv.shutdown()
            srv.server_close()


class Gv18aRegistryDecouplingTests(unittest.TestCase):
    @unittest.skipIf(sqlite_wal_refusal() is not None, "requires WAL-safe SQLite")
    @unittest.skipIf(os.name == "nt" and not is_native_win32(), "requires POSIX or native Win32 file locks")
    def test_ephemeral_subagent_deferral_and_durable_inproc_tracking(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv18a-reg-") as td:
            state_dir = _private_dir(Path(td), "state")
            reg = DurableLocalRunRegistry(state_dir, defer_ephemeral_runs=True)
            try:
                # Durable run with caller client_key outside ephemeral_in_process_commit():
                rec_dur = {
                    "run_id": "run-durable0001", "tenant": "t1", "engine": "recursion_loop",
                    "state": "starting", "start_key": {"tenant": "t1", "client_key": "k-user-1"},
                }
                reg._store(rec_dur)
                self.assertTrue(reg.is_durable_inproc("run-durable0001"))
                self.assertNotIn("run-durable0001", reg._deferred_runs)

                # Terminal state clears durable tracking cleanly.
                reg._store({**rec_dur, "state": "stopped"})
                self.assertFalse(reg.is_durable_inproc("run-durable0001"))

                # Scoped ephemeral subagent run (has bridge start_key, inside ephemeral_in_process_commit):
                with reg.ephemeral_in_process_commit():
                    rec_sub = {
                        "run_id": "run-subephem001", "tenant": "t1", "engine": "recursion_loop",
                        "state": "running", "start_key": {"tenant": "t1", "client_key": "bridge:abc:subagent:s1"},
                    }
                    reg._store(rec_sub)
                self.assertFalse(reg.is_durable_inproc("run-subephem001"))
                self.assertIn("run-subephem001", reg._deferred_runs)

                # get_meta / all_meta never block behind _db_lock.
                entered_db = threading.Event()
                release_db = threading.Event()
                read_done = threading.Event()
                read_vals: list[dict] = []

                def _hold_db() -> None:
                    with reg._db_lock:
                        entered_db.set()
                        release_db.wait(timeout=3.0)

                def _reader() -> None:
                    entered_db.wait(timeout=3.0)
                    read_vals.append(reg.all_meta())
                    read_done.set()

                th_db = threading.Thread(target=_hold_db, daemon=True)
                th_rd = threading.Thread(target=_reader, daemon=True)
                th_db.start()
                th_rd.start()
                try:
                    self.assertTrue(read_done.wait(timeout=1.5), "all_meta blocked behind _db_lock")
                    self.assertEqual(len(read_vals), 1)
                finally:
                    release_db.set()
                    th_db.join(timeout=2.0)
                    th_rd.join(timeout=2.0)
            finally:
                reg.close()


class Gv18aTransportAndMcpTests(unittest.TestCase):
    def test_conn_worker_pool_reuses_workers_and_closes_cleanly(self) -> None:
        pool = _ConnWorkerPool(max_idle=2, idle_timeout_s=5.0, name="gv18a-test-pool")
        tids: list[int] = []
        ev = threading.Event()

        def _work() -> None:
            tids.append(threading.get_ident())
            ev.set()

        for _ in range(5):
            ev.clear()
            pool.submit(_work)
            self.assertTrue(ev.wait(timeout=2.0))
            time.sleep(0.005)
        self.assertEqual(len(tids), 5)
        self.assertLessEqual(len(set(tids)), 2)
        threads = pool.close_and_list()
        for t in threads:
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive())
        with self.assertRaises(RuntimeError):
            pool.submit(_work)

    def test_read_frame_fast_preserves_absolute_deadline_across_delayed_partial_chunk(self) -> None:
        from recursion_core.control_transport.framing import encode_frame, read_frame

        frame = encode_frame({"ok": True, "result": {"code": "ok"}}, max_bytes=65536)
        # 1) Direct _read_frame_fast: 2 bytes at 0.28s + rest at 0.56s must time out at 0.45s
        #    rather than resetting the deadline to 0.28s + 0.45s = 0.73s.
        a, b = socket.socketpair()
        try:
            a.settimeout(0.45)
            if b.family == socket.AF_INET:
                b.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            def _slow_peer() -> None:
                time.sleep(0.28)
                try:
                    b.sendall(frame[:2])
                    time.sleep(0.28)
                    b.sendall(frame[2:])
                except OSError:
                    pass

            peer = threading.Thread(target=_slow_peer, daemon=True)
            peer.start()
            with self.assertRaises(TimeoutError):
                _read_frame_fast(a, bytearray(), max_bytes=65536, timeout_s=0.45)
            peer.join(timeout=1.5)
        finally:
            a.close()
            b.close()

        # 2) LocalControlClient._request_encoded small-frame loopback path must likewise preserve
        #    the absolute request deadline across an initial delayed partial chunk.
        ca, cb = socket.socketpair()
        try:
            ca.settimeout(0.45)
            cb.settimeout(2.0)
            if cb.family == socket.AF_INET:
                cb.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client = object.__new__(LocalControlClient)
            client._unix = None
            client._sock = ca
            client._rbuf = bytearray()
            client._lock = threading.Lock()
            client._timeout_s = 0.45
            client._max_frame_bytes = 65536
            client._sock_timeout_dirty = False
            req = {"op": "control", "method": "ping", "params": {}}
            encoded = encode_frame(req, max_bytes=65536)

            def _slow_server() -> None:
                try:
                    read_frame(cb, max_bytes=65536, deadline=time.monotonic() + 2.0)
                    time.sleep(0.28)
                    cb.sendall(frame[:2])
                    time.sleep(0.28)
                    cb.sendall(frame[2:])
                except OSError:
                    pass

            srv_t = threading.Thread(target=_slow_server, daemon=True)
            srv_t.start()
            with self.assertRaises(TimeoutError):
                client._request_encoded(req, encoded, track_first=False)
            srv_t.join(timeout=1.5)
        finally:
            ca.close()
            cb.close()

    @unittest.skipUnless(is_native_win32(), "LoopbackAuthServer is native Win32/non-Linux transport")
    def test_loopback_server_fresh_clients_and_object_new_default(self) -> None:
        raw_client = object.__new__(LocalControlClient)
        self.assertTrue(raw_client._sock_timeout_dirty)

        with tempfile.TemporaryDirectory(prefix="gv18a-lba-") as td:
            rt = _private_dir(Path(td), "runtime")
            srv = LocalControlServer(
                rt,
                lambda msg, _conn: {"ok": True, "result": {"code": "ok", "echo": msg.get("method")}},
                transport=TRANSPORT_LOOPBACK_AUTH,
            )
            srv.start()
            try:
                for i in range(10):
                    with CheckedLocalControlAPI(srv.path) as api:
                        ans = api.call(f"ping.{i}", {})
                    self.assertEqual(ans, {"code": "ok", "echo": f"ping.{i}"})
            finally:
                srv.close()

    def test_decode_line_with_finite_parity_and_reexports(self) -> None:
        # Re-exported symbols from _result_cut remain accessible on mcp_session.
        for sym in ("McpClientError", "McpSessionEnded", "ToolList", "_finite", "_cut_result", "_server_text"):
            self.assertIs(getattr(mcp_session, sym), getattr(_result_cut, sym))

        # Finite JSON short and long payloads.
        fr_ok, fin_ok = framing.decode_line_with_finite(b'{"id":1,"result":{"v":3.5}}\n')
        self.assertIsNotNone(fr_ok)
        self.assertIsNone(fr_ok.error)
        self.assertTrue(fin_ok)

        # Non-finite overflow float (both short and >4300 byte payload).
        for pad in ("", "x" * 4500):
            line = f'{{"id":1,"pad":"{pad}","bad":1e999}}\n'.encode("ascii")
            fr_inf, fin_inf = framing.decode_line_with_finite(line)
            self.assertIsNotNone(fr_inf)
            self.assertIsNone(fr_inf.error)
            self.assertFalse(fin_inf, f"1e999 must be flagged non-finite (pad_len={len(pad)})")

        # NaN / Infinity refused as NOT_JSON.
        for bad in (b'{"v":NaN}\n', b'{"v":Infinity}\n', b'{"v":-Infinity}\n'):
            fr_bad, _ = framing.decode_line_with_finite(bad)
            self.assertIsNotNone(fr_bad)
            self.assertEqual(fr_bad.error, framing.NOT_JSON)

        # >4300 digit integer returns NUMBER_TOO_LONG.
        big_int = ("9" * (framing.MAX_INT_DIGITS + 5)).encode("ascii")
        fr_big, _ = framing.decode_line_with_finite(b'{"n":' + big_int + b'}\n')
        self.assertIsNotNone(fr_big)
        self.assertEqual(fr_big.error, framing.NUMBER_TOO_LONG)

    def test_schema_cache_returns_isolated_clones_and_proxy_env_fastpath(self) -> None:
        raw_schema = {
            "type": "object",
            "properties": {"v": {"type": "string"}},
            "additionalProperties": False,
        }
        val1, adv1, _tpl1 = _ext_plugins._resolve_validated_schema(raw_schema, "plugin_gv18a_echo")
        val1["properties"]["injected"] = {"type": "integer"}
        adv1["properties"]["injected"] = {"type": "integer"}
        val2, adv2, _tpl2 = _ext_plugins._resolve_validated_schema(raw_schema, "plugin_gv18a_echo")
        self.assertNotIn("injected", val2["properties"])
        self.assertNotIn("injected", adv2["properties"])

        # Direct fast-path proxy detection across uppercase, lowercase, and custom dicts.
        self.assertFalse(_check_proxy_env({}, "api.example.com", "https", is_loopback=False))
        self.assertTrue(_check_proxy_env({"HTTPS_PROXY": "http://127.0.0.1:8080"}, "api.example.com", "https", is_loopback=False))
        self.assertTrue(_check_proxy_env({"https_proxy": "http://127.0.0.1:8080"}, "api.example.com", "https", is_loopback=False))
        self.assertTrue(_check_proxy_env({"all_proxy": "socks5://127.0.0.1:1080"}, "api.example.com", "https", is_loopback=False))
        with self.assertRaises(EgressRefused):
            _check_proxy_env({"HTTPS_PROXY": "http://127.0.0.1:8080", "NO_PROXY": "*"}, "api.example.com", "https", is_loopback=False)
        with self.assertRaises(EgressRefused):
            _check_proxy_env({"HTTPS_PROXY": "http://127.0.0.1:8080", "NO_PROXY": "api.example.com"}, "api.example.com", "https", is_loopback=False)
        self.assertFalse(_check_proxy_env({"HTTPS_PROXY": "http://127.0.0.1:8080"}, "127.0.0.1", "http", is_loopback=True))
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9999"}, clear=False):
            self.assertTrue(_check_proxy_env(os.environ, "api.example.com", "https", is_loopback=False))

    def test_flight_control_records_daemon_run_stop_when_run_status_observes_stopped_first(self) -> None:
        from types import SimpleNamespace
        from recursion_core.workspace.hooks import WorkspaceFlightService

        with tempfile.TemporaryDirectory(prefix="gv18a-flight-stop-") as td:
            svc = WorkspaceFlightService()
            ctx = SimpleNamespace(state_dir=Path(td), control=None)
            svc.start(ctx)
            try:
                ctrl = svc._flight
                for rid, state, stop_req, expected_tool in (
                    ("stop-via-status-1", "stopped", True, "daemon.run.stop"),
                    ("stop-pending-term-2", "stop_pending", True, "daemon.run.stop"),
                    ("normal-finish-3", "ended", False, "daemon.run.finish"),
                ):
                    ctrl.on_run_event(
                        "run.start",
                        {"tenant": "t1", "engine": "graceful", "prompt": "p"},
                        {"code": "started", "run": {"run_id": rid, "tenant": "t1", "engine": "graceful", "state": "running"}},
                    )
                    ctrl.on_run_event(
                        "run.status",
                        {"run_id": rid},
                        {
                            "code": "ok",
                            "run": {
                                "run_id": rid,
                                "state": state,
                                "observed": {"state": "terminated", "stop_requested": stop_req},
                            },
                        },
                    )
                    bundle, _r, _m, _sz = ctrl._bundles[rid]
                    tools = [s.tool for s in bundle.steps]
                    self.assertIn(expected_tool, tools, f"{rid}: expected {expected_tool} in {tools}")
                    unexpected = "daemon.run.finish" if expected_tool == "daemon.run.stop" else "daemon.run.stop"
                    self.assertNotIn(unexpected, tools)
            finally:
                svc.stop(ctx)

    def test_surface_project_fast_admission_and_shown_address_cache_parity(self) -> None:
        from recursion_core import shown_address as sa_mod
        from recursion_core.gui import _surface_project as sp
        from recursion_core.gui import surface_ir as ir

        target = {"width": 44, "height": 44}
        doc = {
            "version": "s1.widgets/1",
            "scope": "#workspace",
            "theme": {
                "background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959",
                "ui": "#767676", "large_pt": 18, "large_bold": False,
            },
            "widgets": [
                {
                    "type": "ComparisonTable", "id": "metrics", "title": "Live metrics", "live": "off",
                    "columns": [
                        {"id": "metric", "label": "Metric", "kind": "text", "action_id": "sort_m", "target": target},
                        {"id": "val", "label": "Value", "kind": "number", "action_id": "sort_v", "target": target},
                    ],
                    "sort_key": "val", "direction": "asc",
                    "rows": [{"id": "r1", "cells": ["Frame", 42], "provenance": "https://example.org/frame"}],
                },
            ],
        }
        snap, dig = sp.admit_document_with_digest(doc)
        self.assertEqual(snap, ir.admit_document(doc))
        self.assertEqual(dig, ir.document_digest(doc))
        # Mutating caller input must not mutate private admitted snapshot.
        doc["widgets"][0]["title"] = "Mutated"
        self.assertEqual(snap["widgets"][0]["title"], "Live metrics")

        # Adversarial S0 chrome words, markup, bool-as-int theme, and invalid URL paths must fail identically.
        for bad_title in ("Host Verified", "air-gapped", "S0", "<script>", "line\nbreak"):
            bad = json.loads(json.dumps(snap))
            bad["widgets"][0]["title"] = bad_title
            with self.assertRaises(ir.AdmissionError):
                sp.admit_document_with_digest(bad)

        bad_theme = json.loads(json.dumps(snap))
        bad_theme["theme"]["large_pt"] = True
        with self.assertRaises(ir.AdmissionError):
            sp.admit_document_with_digest(bad_theme)

        bad_url = json.loads(json.dumps(snap))
        bad_url["widgets"][0]["rows"][0]["provenance"] = "http://insecure.example.org/x"
        with self.assertRaises(ir.AdmissionError) as ctx_err:
            sp.admit_document_with_digest(bad_url)
        self.assertIn("$.widgets[0].rows[0].provenance", str(ctx_err.exception))

        # Credential-bearing, query-bearing, and fragment-bearing URLs must NEVER enter _shown_plain_cached.
        sa_mod._shown_plain_cached.cache_clear()
        self.assertEqual(
            sa_mod.shown_address("https://example.org/plain", schemes=("https",), plain_path=True),
            "https://example.org/plain",
        )
        self.assertEqual(sa_mod._shown_plain_cached.cache_info().currsize, 1)
        for sensitive in (
            "https://user:secret@example.org/a",
            "https://example.org/a?token=secret",
            "https://example.org/a#canary_xyz",
            "https://user%40secret.example.org/a",
            "https://example.org/\uff20secret",
        ):
            shown = sa_mod.shown_address(sensitive, schemes=("https",), plain_path=True)
            self.assertNotIn("secret", shown)
            self.assertNotIn("canary_xyz", shown)
        self.assertEqual(sa_mod._shown_plain_cached.cache_info().currsize, 1)

        # _FastEmitter + diff_render_plans_fast aligned fast-path & multiset fallback parity.
        from recursion_core.gui import surface_render_plan as srp
        vp = srp.Viewport(720, 300, 1000)
        p1, _, k1 = sp.compile_surface_plan_admitted(snap, vp, target="canvas2d", scroll_y=0, doc_digest=dig)
        self.assertEqual(p1, srp.compile_surface_plan(snap, vp, target="canvas2d", scroll_y=0))
        snap2 = json.loads(json.dumps(snap))
        snap2["widgets"][0]["rows"][0]["cells"][1] = 43
        snap2_adm, dig2 = sp.admit_document_with_digest(snap2)
        p2, _, k2 = sp.compile_surface_plan_admitted(snap2_adm, vp, target="canvas2d", scroll_y=0, doc_digest=dig2)
        self.assertEqual(p2, srp.compile_surface_plan(snap2_adm, vp, target="canvas2d", scroll_y=0))
        self.assertEqual(sp.diff_render_plans_fast(p1, k1, p2, k2), srp.diff_render_plans(p1, p2))
        self.assertEqual(sp.diff_render_plans_fast(p1, k1, p1, k1), srp.diff_render_plans(p1, p1))
        # Order swap on duplicate-free commands must fall back cleanly to full "order" patch.
        swapped = (k1[1], k1[0], *k1[2:])
        p_swap = sp.diff_render_plans_fast(p1, k1, p2, swapped)
        self.assertTrue(p_swap.full)
        self.assertEqual(p_swap.reason, "order")

        # Zero cyclic-closure garbage or GC runs across 150 steady-state frames (prevents 3.14t STW pauses).
        import gc
        from recursion_core.gui.workspace_widgets import WorkspaceWidgets
        ww = WorkspaceWidgets()
        for w in range(70):
            frame_doc = json.loads(json.dumps(snap))
            frame_doc["widgets"][0]["rows"][0]["cells"][1] = w
            self.assertEqual(ww.compile(frame_doc, {"width": 720, "height": 300, "dpr_milli": 1000}, session_id="s-gc")["code"], "ok")
        gc.collect()
        gc_runs = [0]
        def _on_gc(phase, _info):
            if phase == "start":
                gc_runs[0] += 1
        gc.callbacks.append(_on_gc)
        try:
            for step in range(70, 220):
                frame_doc = json.loads(json.dumps(snap))
                frame_doc["widgets"][0]["rows"][0]["cells"][1] = step
                ans = ww.compile(frame_doc, {"width": 720, "height": 300, "dpr_milli": 1000}, session_id="s-gc")
                self.assertEqual(ans["code"], "ok")
                self.assertFalse(ans["render_patch"]["full"])
        finally:
            gc.callbacks.remove(_on_gc)
        self.assertEqual(gc_runs[0], 0, f"unexpected GC run during 150 steady-state frames: {gc_runs[0]}")
        self.assertEqual(gc.collect(), 0, "unexpected cyclic garbage from steady-state surface.compile frames")


if __name__ == "__main__":
    unittest.main()
