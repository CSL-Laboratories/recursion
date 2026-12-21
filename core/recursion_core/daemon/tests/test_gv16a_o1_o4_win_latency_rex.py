"""GV-16a regression tests: O1/O4 Windows Rex optimizations, buffered framing, CompiledHead, and security parity."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control import _integrity as ctrl_integrity
from recursion_core.control.mcp import framing as mcp_framing
from recursion_core.control.mcp import jsonrpc as mcp_jsonrpc
from recursion_core.control.mcp import replies as mcp_replies
from recursion_core.control.mcp import server as mcp_server
from recursion_core.control.mcp import tools as mcp_tools_mod
from recursion_core.control.mcp._ext_plugins import _default_mcp_name
from recursion_core.control_transport import framing as transport_framing
from recursion_core.control_transport.errors import FrameError
from recursion_core.daemon._crossos_routes import _RouteWorkerPool, _clone_json_value
from recursion_core.daemon._in_process_launcher import _BoundedOutputWriter
from recursion_core.daemon._local_endpoint import (
    is_native_win32,
    win32_read_verified_endpoint,
    win32_write_endpoint,
)
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.plugin_security import (
    CoreHealth,
    Grant,
    PluginLoader,
    Refused as SecurityRefused,
    ReservedEffects,
    TrustStore,
    signing,
)
from recursion_core.plugin_security.canonical import canonical
from recursion_core.plugin_security.loader import _Win32PackageSnapshot, _verify_package
from recursion_core.plugin_security.runtime import GilProbe
from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.engines import recursion_loop as rl_mod
from recursion_core.win32.paths import Win32Refused

_DROP_PFX = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})
_HAS_REAL_OS_LOCK = is_native_win32() or (os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None)


def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if os.name != "nt" else None)


def _clean_env(**extra: str) -> dict[str, str]:
    if os.name == "nt":
        env = {k: v for k, v in os.environ.items() if not k.startswith(_DROP_PFX) and k.upper() not in _DROP_EXACT}
    else:
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update(extra)
    return env


def _sse_http_response(events: list[dict]) -> bytes:
    body = "".join(f"data: {json.dumps(ev, separators=(',', ':'))}\n\n" for ev in events) + "data: [DONE]\n\n"
    raw = body.encode("utf-8")
    head = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        f"Content-Length: {len(raw)}\r\nConnection: keep-alive\r\n\r\n"
    ).encode("ascii")
    return head + raw


class _KeepAliveSseServer:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.accepts = 0
        self._conns: list[socket.socket] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._sock.listen(32)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv16a-sse", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with self._lock:
                self.accepts += 1
                self._conns.append(conn)
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def _serve_conn(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(5.0)
            buf = bytearray()
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    try:
                        chunk = conn.recv(16384)
                    except (TimeoutError, socket.timeout):
                        if self._stop.is_set():
                            return
                        continue
                    if not chunk:
                        return
                    buf.extend(chunk)
                sep = buf.find(b"\r\n\r\n")
                head = bytes(buf[:sep]).decode("latin-1").split("\r\n")
                cl = 0
                for line in head[1:]:
                    if line.lower().startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                end = sep + 4 + cl
                while len(buf) < end:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    buf.extend(chunk)
                del buf[:end]
                conn.sendall(self._payload)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            conns, self._conns = list(self._conns), []
        for conn in conns:
            for fn in (lambda c=conn: c.shutdown(socket.SHUT_RDWR), conn.close):
                try:
                    fn()
                except OSError:
                    pass
        self._thread.join(timeout=2.0)


def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and any(rt.control.starter.active(r) for r in run_ids):
        time.sleep(0.01)
    still = [r for r in run_ids if rt.control.starter.active(r)]
    if still:
        raise AssertionError(f"runs did not settle: {still}")


class Gv16aO1O4WinLatencyRexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(_short_tempdir("gv16a-"))
        self.addCleanup(shutil.rmtree, self._tmp, True)

    def test_route_worker_pool_reuse_close_and_clone_isolation(self) -> None:
        pool = _RouteWorkerPool(max_idle=2, idle_timeout_s=5.0)
        seen_tids: list[int] = []
        ev = threading.Event()

        def _task(idx: int) -> None:
            seen_tids.append(threading.get_ident())
            if idx == 1:
                ev.set()

        pool.submit(_task, 0)
        deadline = time.monotonic() + 2.0
        while not seen_tids and time.monotonic() < deadline:
            time.sleep(0.005)
        time.sleep(0.02)
        pool.submit(_task, 1)
        self.assertTrue(ev.wait(timeout=2.0))
        self.assertEqual(len(seen_tids), 2)
        self.assertEqual(seen_tids[0], seen_tids[1])
        pool.close()
        with self.assertRaises(RuntimeError):
            pool.submit(_task, 2)

        src = {"model": "local", "nested": {"a": [1, {"b": True}]}, "none": None}
        cloned = _clone_json_value(src)
        self.assertEqual(cloned, src)
        cloned["nested"]["a"][1]["b"] = False
        self.assertTrue(src["nested"]["a"][1]["b"])

    def test_compiled_head_cache_parity_and_invalidation(self) -> None:
        profile = sp.PROFILES["vllm_apc_v1"]
        tools = (
            {"name": "alpha", "description": "Alpha tool", "parameters": {"type": "object", "properties": {}}},
            {"name": "beta", "description": "Beta tool", "parameters": {"type": "object", "properties": {}}},
        )
        head_blocks = [
            ("system", "System prompt."),
            ("tool", tools[0]),
            ("tool", tools[1]),
            ("policy", "rule-one"),
            ("policy", "rule-two"),
        ]
        history = ({"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"})
        tail_blocks = (("turn", "next turn"),)
        full_blocks = head_blocks + [("history", h) for h in history] + list(tail_blocks)
        head = pcp.compile_head(head_blocks)
        ref_req = pcp.plan_request(profile, full_blocks)
        fast_req = pcp.plan_request_with_head(profile, head, history=history, tail_blocks=tail_blocks)
        self.assertEqual(fast_req.prompt.data, ref_req.prompt.data)
        self.assertEqual(fast_req.prompt.tiers, ref_req.prompt.tiers)
        self.assertEqual(fast_req.anchors, ref_req.anchors)
        self.assertEqual(fast_req.headers, ref_req.headers)
        self.assertEqual(fast_req.head_sha256, ref_req.head_sha256)

        ref_ledger = pcp.CacheLedger(profile)
        fast_ledger = pcp.CacheLedger(profile)
        for idx in range(3):
            tb = (("turn", f"turn-{idx}"),)
            r1 = pcp.plan_request(profile, head_blocks + [("history", h) for h in history] + list(tb))
            r2 = pcp.plan_request_with_head(profile, head, history=history, tail_blocks=tb)
            self.assertEqual(ref_ledger.observe(r1), fast_ledger.observe_with_head(r2, head))
        self.assertEqual(ref_ledger.report(), fast_ledger.report())

        with self.assertRaises(ValueError):
            pcp.partition_with_head("not-a-head", history=(), tail_blocks=())  # type: ignore[arg-type]

    def test_buffered_frame_roundtrip_coalesced_and_strict_integrity(self) -> None:
        a, b = socket.socketpair()
        try:
            a.settimeout(2.0)
            b.settimeout(2.0)
            f1 = transport_framing.encode_frame({"op": "control", "id": 1, "method": "run.list", "params": {}})
            f2 = transport_framing.encode_frame({"op": "control", "id": "two", "method": "ping", "params": {"k": "v"}})
            a.sendall(f1 + f2)
            buf = bytearray()
            m1 = transport_framing.read_frame_buffered(b, buf, deadline=time.monotonic() + 2.0)
            m2 = transport_framing.read_frame_buffered(b, buf, deadline=time.monotonic() + 2.0)
            self.assertEqual((m1["id"], m2["id"]), (1, "two"))
            self.assertEqual(len(buf), 0)

            oversized = transport_framing.HEADER.pack(transport_framing.MAX_FRAME_BYTES + 1) + b"{}"
            a.sendall(oversized)
            with self.assertRaises(FrameError):
                transport_framing.read_frame_buffered(b, buf, deadline=time.monotonic() + 2.0)
            self.assertEqual(len(buf), 0)

            a.sendall(transport_framing.HEADER.pack(10) + b"{")
            a.shutdown(socket.SHUT_WR)
            with self.assertRaises(FrameError):
                transport_framing.read_frame_buffered(b, buf, deadline=time.monotonic() + 2.0)
        finally:
            a.close()
            b.close()

        for bad in (
            '{"a":1,"a":2}',
            '{"x":NaN}',
            '{"x":Infinity}',
            '{"x":1e999}',
            '{"s":"\\uD800"}',
            '{"s":"\ud800"}',
        ):
            with self.assertRaises((ValueError, UnicodeEncodeError), msg=bad):
                ctrl_integrity.loads(bad)
        self.assertEqual(ctrl_integrity.loads('{"a":1,"b":"ok"}'), {"a": 1, "b": "ok"})

    def test_mcp_preencoded_tools_list_exact_byte_parity_and_large_int_refusal(self) -> None:
        out = io.BytesIO()
        writer = mcp_framing.FrameWriter(out)
        rq = mcp_replies.ReplyQueue(writer)
        rq.start()
        session = mcp_server.LegacySession(
            api=object(),
            write=writer.write,
            reply=rq.offer,
            reply_encoded=rq.offer_encoded,
        )
        session.initialized = True
        ids = [1, 42, 'req-"a\\b\u00e9']
        for req_id in ids:
            session.receive(
                mcp_framing.Frame(message={"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": {}})
            )
        rq.close()
        lines = out.getvalue().splitlines(keepends=True)
        self.assertEqual(len(lines), len(ids))
        for req_id, actual in zip(ids, lines):
            expected = mcp_framing.encode(mcp_jsonrpc.result(req_id, {"tools": session._descriptors}))
            self.assertEqual(actual, expected)

        too_long = b'{"id":' + (b"9" * (mcp_framing.MAX_INT_DIGITS + 1)) + b',"jsonrpc":"2.0","method":"ping"}\n'
        frame = mcp_framing.decode_line(too_long)
        self.assertIsNotNone(frame)
        assert frame is not None
        self.assertEqual(frame.error, mcp_framing.NUMBER_TOO_LONG)

    def test_signed_manifest_cache_invalidation_and_snapshot_security(self) -> None:
        if not signing.backend_available():
            self.skipTest("Ed25519 signing backend unavailable")
        priv_cls, ser = signing.signing_backend()
        priv = priv_cls.generate()
        pub_hex = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
        kid = signing.key_id(pub_hex)

        artifact = b"def run():\n    return 'ok'\n"
        art_hash = hashlib.sha256(artifact).hexdigest()
        manifest = {
            "schema": "csl-plugin-manifest/1",
            "plugin_id": "gv16a_plug",
            "version": "1.0.0",
            "runtime": "python-sandboxed/1",
            "interface": "csl-plugin-api/1",
            "artifact_sha256": art_hash,
            "dependency_lock_sha256": None,
            "install_scripts": [],
            "developer_key": pub_hex,
            "permissions": ["read"],
            "network_destinations": [],
            "credential_refs": [],
            "files": {"plugin.py": art_hash},
        }
        m_bytes = canonical(manifest)
        sig_hex = priv.sign(m_bytes).hex()

        trust = TrustStore({"dev": pub_hex})
        grant = Grant("gv16a_plug", art_hash, kid, ("read",))
        loader = PluginLoader(trust, {"gv16a_plug": grant}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
        parsed, state, found_kid, reason = loader.verify_signed_manifest(m_bytes, sig_hex)
        self.assertEqual((state, found_kid, reason, parsed.plugin_id), ("signed", kid, "signature_valid_trusted_key", "gv16a_plug"))
        # Direct TrustStore.revoke() updates memory before failing closed without a revocation DB;
        # loader's cached verdict must still invalidate immediately.
        with self.assertRaises(SecurityRefused):
            trust.revoke(kid)
        _p2, state2, _k2, reason2 = loader.verify_signed_manifest(m_bytes, sig_hex)
        self.assertNotEqual(state2, "signed")
        self.assertIn("revoked", str(reason2))

        # _Win32PackageSnapshot must refuse missing file, digest mismatch, and unlisted extra file.
        good_snap = _Win32PackageSnapshot(
            {"plugin.py": artifact},
            {"": [("manifest.json", False), ("manifest.sig", False), ("plugin.py", False)]},
        )
        _verify_package(good_snap, parsed.files)

        bad_missing = _Win32PackageSnapshot(
            {},
            {"": [("manifest.json", False), ("manifest.sig", False)]},
        )
        with self.assertRaises(SecurityRefused):
            _verify_package(bad_missing, parsed.files)

        bad_digest = _Win32PackageSnapshot(
            {"plugin.py": b"tampered"},
            {"": [("manifest.json", False), ("manifest.sig", False), ("plugin.py", False)]},
        )
        with self.assertRaises(SecurityRefused):
            _verify_package(bad_digest, parsed.files)

        bad_unlisted = _Win32PackageSnapshot(
            {"plugin.py": artifact},
            {"": [("extra.py", False), ("manifest.json", False), ("manifest.sig", False), ("plugin.py", False)]},
        )
        with self.assertRaises(SecurityRefused):
            _verify_package(bad_unlisted, parsed.files)

        # Preserve strict 2-arg _verify_package(directory, files) call signature for monkeypatched callers.
        from recursion_core.plugin_security import loader as loader_mod
        seen_2arg: list[tuple[object, tuple]] = []

        def _strict_two_arg_verify(directory, files):
            seen_2arg.append((directory, files))
            return loader_mod._REAL_VERIFY_PACKAGE(directory, files)

        ldr2 = PluginLoader(TrustStore({"dev": pub_hex}), {"gv16a_plug": grant}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
        with mock.patch.object(loader_mod, "_verify_package", _strict_two_arg_verify):
            if not getattr(__import__("sys"), "_is_gil_enabled", lambda: True)():
                ldr2.load(m_bytes, sig_hex, artifact, package_dir=good_snap)
                self.assertEqual(len(seen_2arg), 1)
            else:
                # Exercise _verify_admit directly on GIL builds without tripping the GIL gate.
                ldr2.doctor(m_bytes, sig_hex, artifact, package_dir=good_snap)
                self.assertEqual(len(seen_2arg), 1)

    @unittest.skipUnless(is_native_win32(), "native Win32 endpoint cache test")
    def test_win32_endpoint_cache_detects_same_length_inplace_mutation(self) -> None:
        ep_dir = self._tmp / "win_ep"
        ep_dir.mkdir(parents=True)
        tok_a, tok_b = "a" * 64, "b" * 64
        doc_a = {"v": 1, "transport": "loopback_auth", "host": "127.0.0.1", "port": 41234, "token": tok_a, "pid": 1, "started_ns": 10}
        doc_b = {"v": 1, "transport": "loopback_auth", "host": "127.0.0.1", "port": 41234, "token": tok_b, "pid": 1, "started_ns": 10}
        raw_a = json.dumps(doc_a, sort_keys=True, separators=(",", ":")).encode("ascii")
        raw_b = json.dumps(doc_b, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(len(raw_a), len(raw_b))
        win32_write_endpoint(str(ep_dir), "control.endpoint.json", raw_a)
        ep_path = str(ep_dir / "control.endpoint.json")
        read_a, _ = win32_read_verified_endpoint(ep_path)
        self.assertEqual(read_a["token"], tok_a)
        with open(ep_path, "r+b") as fh:
            fh.seek(0)
            fh.write(raw_b)
            fh.flush()
        read_b, _ = win32_read_verified_endpoint(ep_path)
        self.assertEqual(read_b["token"], tok_b)

    def test_p1_and_p2_hardening_invariants(self) -> None:
        # P2 #2: "properties": None must be refused at schema validation time.
        with self.assertRaises(mcp_tools_mod.SchemaUnsupported):
            mcp_tools_mod._require_supported({"type": "object", "properties": None}, "bad_tool")

        # P2 #4: _default_mcp_name strips leading/trailing underscores identically to slow path.
        self.assertEqual(_default_mcp_name("foo_", "_bar_"), "plugin_foo_bar")
        self.assertEqual(_default_mcp_name("alpha", "beta"), "plugin_alpha_beta")

        # P2 #8: compile_prompt validates epoch before head, and _rfc3339_utc matches datetime rounding.
        with self.assertRaises(ValueError):
            sp.compile_prompt(
                system="s", tools=(), facts={}, rules=(), history=(), tail={}, epoch=(-1, 0, 0),
            )
        from datetime import datetime, timezone
        edge_ts = 1700000000.9999999
        expected_ts = datetime.fromtimestamp(edge_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(rl_mod._rfc3339_utc(edge_ts), expected_ts)

        # Native Win32 checks: P2 #1 lone surrogate refusal and P1 64 KiB boundary read safety.
        if is_native_win32():
            from recursion_core.win32 import _api as win32_api

            with self.assertRaises(Win32Refused):
                win32_api._utf16_name("bad\ud800name")
            p64k = self._tmp / "exact_64k_plus1.bin"
            payload = (b"A" * 65536) + b"Z"
            p64k.write_bytes(payload)
            fh = win32_api._kernel32.CreateFileW(
                str(p64k), win32_api.GENERIC_READ, win32_api.FILE_SHARE_ALL, None,
                win32_api.OPEN_EXISTING, win32_api.FILE_ATTRIBUTE_NORMAL, None,
            )
            self.assertNotIn(fh, (None, 0, win32_api._INVALID))
            try:
                got = win32_api.Api().read_handle_bounded(fh, 131072, hint_size=65536, strict_limit=True)
                self.assertEqual(got, payload)
            finally:
                win32_api._release(fh)

    def test_o1_production_run_start_to_result_json_n100_and_zero_ephemeral_fsync(self) -> None:
        if not _HAS_REAL_OS_LOCK:
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(f"native SQLite {sqlite3.sqlite_version} refused WAL")
        canned = _sse_http_response([
            {"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ])
        srv = _KeepAliveSseServer(canned)
        self.addCleanup(srv.close)
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=srv.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        state_dir, rt_dir = self._tmp / "o1_state", self._tmp / "o1_rt"
        orig_fsync = os.fsync
        fsync_calls: list[int] = []

        def _count_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            orig_fsync(fd)

        samples_ms: list[float] = []
        rpc_ms: list[float] = []
        sample_n = 100
        with compose_local_runtime(state_dir, rt_dir, environ=env) as rt:
            grants = rt._engine_mcp_server._grants
            with rt.checked_api() as api:
                for w in range(8):
                    r = api.call("run.start", {"tenant": "gv16a", "engine": "recursion_loop", "prompt": f"w-{w}"})
                    self.assertEqual(r["code"], "started", r)
                    rid = r["run"]["run_id"]
                    rp = rt.state_dir / "runs" / rid / "result.json"
                    dl = time.monotonic() + 3.0
                    while not rp.is_file() and time.monotonic() < dl:
                        time.sleep(0)
                    _wait_runs_settled(rt, rid)

                fsync_calls.clear()
                rids: list[str] = []
                with mock.patch("os.fsync", side_effect=_count_fsync):
                    for i in range(sample_n):
                        t0 = time.perf_counter()
                        r = api.call("run.start", {"tenant": "gv16a", "engine": "recursion_loop", "prompt": f"p-{i}"})
                        t1 = time.perf_counter()
                        self.assertEqual(r["code"], "started", r)
                        rid = r["run"]["run_id"]
                        rids.append(rid)
                        rp = rt.state_dir / "runs" / rid / "result.json"
                        dl = time.monotonic() + 3.0
                        while not rp.is_file() and time.monotonic() < dl:
                            time.sleep(0)
                        t2 = time.perf_counter()
                        self.assertTrue(rp.is_file(), f"result.json missing for {rid}")
                        rpc_ms.append((t1 - t0) * 1000.0)
                        samples_ms.append((t2 - t0) * 1000.0)
                        _wait_runs_settled(rt, rid)
                for rid in rids:
                    self.assertFalse(grants.is_active(rid), f"grant leaked for {rid}")
                last_doc = json.loads((rt.state_dir / "runs" / rids[-1] / "result.json").read_text(encoding="utf-8"))
                self.assertEqual((last_doc["status"], last_doc["text"]), ("ok", "ok"))
                fst = api.call("flight.status", {})
                self.assertEqual(fst["code"], "ok", fst)
                self.assertGreaterEqual(fst["bundle_count"], sample_n)

        self.assertEqual(srv.accepts, 1, f"expected 1 pooled TCP accept, got {srv.accepts}")
        self.assertEqual(fsync_calls, [], "ephemeral in-process run.start->result.json must skip redundant fsync")
        samples_ms.sort()
        rpc_ms.sort()
        p50 = samples_ms[len(samples_ms) // 2]
        p95 = samples_ms[max(0, math.ceil(0.95 * len(samples_ms)) - 1)]
        p99 = samples_ms[max(0, math.ceil(0.99 * len(samples_ms)) - 1)]
        print(
            json.dumps({
                "probe": "gv16a_o1_production_start_rex",
                "p50_ms": round(p50, 3), "p95_ms": round(p95, 3), "p99_ms": round(p99, 3),
                "rpc_p50_ms": round(rpc_ms[len(rpc_ms) // 2], 3), "samples": sample_n,
                "sqlite_version": sqlite3.sqlite_version, "sqlite_stubbed": False,
            }, sort_keys=True),
            flush=True,
        )
        self.assertLessEqual(p95, 25.0, f"O1 p95={p95:.3f}ms exceeded 25.0ms (p50={p50:.3f}ms p99={p99:.3f}ms)")

    def test_signing_positive_verify_cache_rejects_tamper_and_revocation(self) -> None:
        if not signing.backend_available():
            self.skipTest("Ed25519 backend unavailable")
        priv_cls, ser = signing.signing_backend()
        priv = priv_cls.generate()
        pub = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
        msg = b'{"gv16a":"signing-cache-check"}'
        sig = priv.sign(msg).hex()
        self.assertTrue(signing.verify(pub, sig, msg))
        self.assertTrue(signing.verify(pub, sig, msg))
        # Any 1-byte mutation in message, signature, or key must miss cache and return False.
        self.assertFalse(signing.verify(pub, sig, msg + b"!"))
        bad_sig = ("00" if sig[:2] != "00" else "ff") + sig[2:]
        self.assertFalse(signing.verify(pub, bad_sig, msg))
        other_pub = priv_cls.generate().public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
        self.assertFalse(signing.verify(other_pub, sig, msg))
        # Key revocation in TrustStore still rejects even when signing.verify cache is warm.
        art = b"def ok(): return 1\n"
        dig = hashlib.sha256(art).hexdigest()
        mb = canonical({
            "schema": "csl-plugin-manifest/1", "plugin_id": "sig_cache_p", "version": "1.0.0",
            "runtime": "python-sandboxed/1", "interface": "csl-plugin-api/1",
            "artifact_sha256": dig, "dependency_lock_sha256": None, "install_scripts": [],
            "developer_key": pub, "permissions": ["read"],
            "network_destinations": [], "credential_refs": [], "files": {"plugin.py": dig},
        })
        msig = priv.sign(mb).hex()
        trust = TrustStore({"dev": pub})
        ldr = PluginLoader(trust, {}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
        _, state1, kid1, _ = ldr.verify_signed_manifest(mb, msig)
        self.assertEqual(state1, "signed")
        assert kid1 is not None
        with self.assertRaises(SecurityRefused):
            trust.revoke(kid1)
        ldr_rev = PluginLoader(trust, {}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
        _, state2, _, reason2 = ldr_rev.verify_signed_manifest(mb, msig)
        self.assertEqual((state2, reason2), ("unsigned", "signer_key_revoked"))
        untrusted = PluginLoader(TrustStore({}), {}, ReservedEffects(), CoreHealth(), gil_probe=GilProbe())
        _, state3, _, reason3 = untrusted.verify_signed_manifest(mb, msig)
        self.assertEqual((state3, reason3), ("unsigned", "signer_not_on_trusted_list"))

    def test_inproc_output_writer_concurrent_consume_race_and_timeout_cleanup(self) -> None:
        # Reproduce Opus P1: ensure_dir_ready + write_delta racing close() while awaiting _dir_ev.
        for i in range(60):
            run_dir = self._tmp / f"race_{i}"
            run_dir.mkdir(parents=True, exist_ok=True)
            writer = _BoundedOutputWriter(None, state_dir=self._tmp, run_id=f"race_{i}")
            ev = threading.Event()
            fd = os.open(
                str(run_dir / "stdout.jsonl"),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            writer._dir_ev = ev
            writer._dir_res = (run_dir, True, None, fd)
            errors: list[BaseException] = []
            barrier = threading.Barrier(3)

            def _do_ready() -> None:
                try:
                    barrier.wait(timeout=2.0)
                    self.assertTrue(writer.ensure_dir_ready())
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            def _do_delta() -> None:
                try:
                    barrier.wait(timeout=2.0)
                    writer.write_delta("hi")
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            def _do_close() -> None:
                try:
                    barrier.wait(timeout=2.0)
                    writer.close()
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [
                threading.Thread(target=_do_ready),
                threading.Thread(target=_do_delta),
                threading.Thread(target=_do_close),
            ]
            for t in threads:
                t.start()
            ev.set()
            for t in threads:
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [], f"race iteration {i} failed: {errors}")
            self.assertIsNone(writer._fd)
            self.assertIsNone(writer._dir_ev)
            self.assertIsNone(writer._dir_res)
            self.assertFalse(writer.write_delta("after-close"))
            # Verify the pre-opened fd was closed cleanly (no fd leak).
            with self.assertRaises(OSError):
                os.fstat(fd)

        # Timeout-boundary check: _dir_res populated even if ev.wait returns False must still be consumed.
        tdir = self._tmp / "timeout_consume"
        tdir.mkdir(parents=True, exist_ok=True)
        w2 = _BoundedOutputWriter(None, state_dir=self._tmp, run_id="timeout_consume")
        fd2 = os.open(
            str(tdir / "stdout.jsonl"),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )

        class _TimeoutEv:
            def wait(self, _t: float) -> bool:
                w2._dir_res = (tdir, True, None, fd2)
                return False

        w2._dir_ev = _TimeoutEv()
        w2.close()
        self.assertIsNone(w2._fd)
        self.assertIsNone(w2._dir_res)
        with self.assertRaises(OSError):
            os.fstat(fd2)

    def test_begin_pre_prep_thread_start_failure_rolls_back_active_and_prepped(self) -> None:
        from recursion_core.daemon import _in_process_launcher as ipl
        from recursion_core.daemon._crossos_routes import StartRefused, _CrossOSRouteStarter

        state = self._tmp / "prep_fail_state"
        state.mkdir(parents=True, exist_ok=True)
        launcher = ipl.InProcessLoopLauncher(state_dir=state)
        self.addCleanup(launcher.close)
        route_table = {
            "recursion_loop": {
                "deadline_s": 5.0,
                "route": {"engine": "recursion_loop", "model": "stub"},
            }
        }
        starter = _CrossOSRouteStarter(mock.Mock(), route_table, mock.Mock(), state, inproc_launcher=launcher)
        self.addCleanup(starter.close)
        rid = "run-prep-fail-1"
        with mock.patch.object(launcher, "begin_pre_prep", side_effect=RuntimeError("thread_exhausted")):
            with self.assertRaises(StartRefused) as err:
                starter({"run_id": rid, "tenant": "t", "engine": "recursion_loop", "prompt": "hi"})
        self.assertEqual(err.exception.code, "worker_start_failed")
        self.assertFalse(starter.active(rid))
        self.assertNotIn(rid, launcher._prepped)

        # Direct begin_pre_prep rollback when Thread.start raises must leave _prepped and _PREP_Q clean.
        saved_q = ipl._PREP_Q
        try:
            ipl._PREP_Q = None
            with mock.patch.object(ipl, "_HAS_GIL", False), mock.patch.object(ipl, "is_native_win32", return_value=True):
                with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("no_threads")):
                    with self.assertRaises(RuntimeError):
                        launcher.begin_pre_prep("run-prep-fail-2")
            self.assertNotIn("run-prep-fail-2", launcher._prepped)
            self.assertIsNone(ipl._PREP_Q)
        finally:
            ipl._PREP_Q = saved_q


if __name__ == "__main__":
    unittest.main()
