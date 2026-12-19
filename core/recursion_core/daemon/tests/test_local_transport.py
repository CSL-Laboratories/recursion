"""Cross-OS local control transport tests (native Win32 loopback_auth + POSIX)."""

from __future__ import annotations

import json
import os
import socket
import statistics
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.control_transport.errors import (
    FrameError,
    InsecureSocketPath,
    PeerNotAdmitted,
    PeerRefused,
    PlatformNotSupported,
    RemoteBindRefused,
    TransportBusy,
)
from recursion_core.control_transport.framing import HEADER, encode_frame, read_frame, write_frame
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon import _local_transport as local_mod
from recursion_core.daemon._local_transport import (
    CheckedLocalControlAPI,
    LocalControlClient,
    LocalControlServer,
    check_local_endpoint,
    local_endpoint_path,
    select_transport_kind,
)

_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and ep_mod.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


def _echo_handler(message: dict, conn) -> dict:
    if message.get("op") == "control":
        method = message.get("method")
        params = message.get("params") or {}
        if method == "echo":
            return {"ok": True, "result": {"code": "ok", "echo": params, "conn_id": conn.conn_id}}
        if method == "boom":
            raise RuntimeError("handler exploded")
        if method == "huge":
            return {"ok": True, "result": {"code": "ok", "pad": "x" * 2048}}
        if method == "bad_reply":
            return {"ok": True, "result": "not-a-dict"}
        return {"ok": True, "result": {"code": "method_unknown", "method": method}}
    return {"ok": True, "echo": message.get("v"), "conn_id": conn.conn_id}


def _open_raw(endpoint_path: str) -> tuple[socket.socket, dict]:
    info = check_local_endpoint(endpoint_path)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect((info["host"], info["port"]))
    return sock, info


class TestSelectionAndValidation(unittest.TestCase):
    def test_select_transport_kind(self) -> None:
        self.assertEqual(select_transport_kind("loopback_auth"), "loopback_auth")
        self.assertEqual(select_transport_kind("unix"), "unix")
        self.assertEqual(select_transport_kind("auto", platform="win32"), "loopback_auth")
        self.assertEqual(select_transport_kind("auto", platform="cygwin"), "loopback_auth")
        with self.assertRaises(ValueError):
            select_transport_kind("tcp_raw")

    def test_local_endpoint_path_and_refusals(self) -> None:
        base = "C:\\Temp\\rec" if os.name == "nt" else "/tmp/rec"
        self.assertTrue(local_endpoint_path(base, transport="loopback_auth").endswith("control.endpoint.json"))
        self.assertTrue(local_endpoint_path(base, transport="unix").endswith("control.sock"))
        for bad in (("127.0.0.1", 8080), 8080, "tcp://127.0.0.1:8080", "http://localhost:8080", "127.0.0.1:8080", "::1"):
            with self.assertRaises(RemoteBindRefused):
                local_endpoint_path(bad, transport="loopback_auth")
        for bad_unc in ("\\\\server\\share\\rec", "\\\\?\\UNC\\server\\share"):
            with self.assertRaises(RemoteBindRefused):
                local_endpoint_path(bad_unc, transport="loopback_auth")
        for bad_path in ("", "relative/dir", "a\x00b"):
            with self.assertRaises(InsecureSocketPath):
                local_endpoint_path(bad_path, transport="loopback_auth")
        for bad_name in ("", ".", "..", "a/b", "a\\b", "a\x00b"):
            with self.assertRaises(InsecureSocketPath):
                local_endpoint_path(base, transport="loopback_auth", name=bad_name)

    def test_parse_endpoint_payload_validation(self) -> None:
        valid = {
            "v": 1, "transport": "loopback_auth", "host": "127.0.0.1",
            "port": 43210, "token": "a" * 64, "pid": 1234, "started_ns": 1000,
        }
        parsed = ep_mod.parse_endpoint_payload(json.dumps(valid).encode("ascii"))
        self.assertEqual(parsed["port"], 43210)
        for bad_host in ("0.0.0.0", "127.0.0.2", "::1", "localhost", "192.168.1.5"):
            with self.assertRaises(RemoteBindRefused):
                ep_mod.parse_endpoint_payload(json.dumps({**valid, "host": bad_host}).encode("ascii"))
        bad_cases = [
            b"not-json",
            b"[]",
            b"x" * (ep_mod.MAX_ENDPOINT_FILE_BYTES + 1),
            json.dumps({**valid, "extra": 1}).encode("ascii"),
            json.dumps({**valid, "v": 2}).encode("ascii"),
            json.dumps({**valid, "v": True}).encode("ascii"),
            json.dumps({**valid, "transport": "unix"}).encode("ascii"),
            json.dumps({**valid, "port": 0}).encode("ascii"),
            json.dumps({**valid, "port": 70000}).encode("ascii"),
            json.dumps({**valid, "port": True}).encode("ascii"),
            json.dumps({**valid, "token": "short"}).encode("ascii"),
            json.dumps({**valid, "token": "G" * 64}).encode("ascii"),
            json.dumps({**valid, "pid": 0}).encode("ascii"),
            json.dumps({**valid, "started_ns": 0}).encode("ascii"),
        ]
        for raw in bad_cases:
            with self.assertRaises(InsecureSocketPath):
                ep_mod.parse_endpoint_payload(raw)

    def test_posix_unix_socket_ending_in_dot_json_detected_by_lstat_first(self) -> None:
        # Codex P2 regression: filesystem type (S_ISSOCK) MUST win over .json filename suffix.
        import stat as stat_mod

        sock_path = "C:\\tmp\\rt\\custom.json" if os.name == "nt" else "/tmp/rt/custom.json"
        fake_st = mock.Mock(st_mode=stat_mod.S_IFSOCK | 0o600)
        with (
            mock.patch.object(ep_mod, "is_native_win32", return_value=False),
            mock.patch.object(ep_mod.os, "geteuid", return_value=1000, create=True),
            mock.patch.object(ep_mod.os, "lstat", return_value=fake_st),
            mock.patch.object(ep_mod, "_check_unix_endpoint", return_value={"transport": "unix", "path": sock_path}) as chk_unix,
            mock.patch.object(ep_mod, "posix_read_verified_endpoint", side_effect=AssertionError("must not read socket as JSON")),
        ):
            info = check_local_endpoint(sock_path)
        self.assertEqual(info, {"transport": "unix", "path": sock_path})
        chk_unix.assert_called_once_with(sock_path)

    def test_win32_elevated_admin_token_owner_accepted_and_foreign_refused(self) -> None:
        # Elevated Windows CI runners assign TokenOwner (S-1-5-32-544) to os.mkdir/sqlite files.
        from recursion_core.win32.fake import RecordingFake
        from recursion_core.win32.paths import Win32Refused, user_only_dacl

        user_sid = "S-1-5-21-100-200-300-1001"
        admin_owner = "S-1-5-32-544"
        foreign_sid = "S-1-5-21-100-200-300-9999"

        class _ElevatedFake(RecordingFake):
            def current_owner_sid(self) -> str:
                return admin_owner

        fake = _ElevatedFake(user_sid, "C:\\Local")
        fake.plant("C:\\Local\\rt", owner=admin_owner, dacl=f"D:AI(A;;FA;;;{admin_owner})(A;;FA;;;{user_sid})", is_dir=True)
        real, handle, sid, sddl, _native = ep_mod.win32_open_verified_dir(
            "C:\\Local\\rt", create=False, repair=True, api=fake,
        )
        try:
            self.assertEqual(sid, user_sid)
            self.assertIn(f"D:P(A;;FA;;;{user_sid})", sddl)
            seen = real.describe(handle)
            self.assertEqual(seen.owner, admin_owner)
            self.assertTrue(user_only_dacl(seen.dacl, user_sid))
        finally:
            real.release_handle(handle)

        # Client check (repair=False) accepts the repaired TokenOwner dir with user-only DACL.
        real2, handle2, _sid2, _sddl2, _n2 = ep_mod.win32_open_verified_dir(
            "C:\\Local\\rt", create=False, repair=False, api=fake,
        )
        real2.release_handle(handle2)

        # Foreign owner SID is STILL strictly refused without rewriting DACL.
        fake.plant("C:\\Local\\foreign", owner=foreign_sid, dacl=f"D:AI(A;;FA;;;{foreign_sid})", is_dir=True)
        with self.assertRaises(InsecureSocketPath) as ctx:
            ep_mod.win32_open_verified_dir("C:\\Local\\foreign", create=False, repair=True, api=fake)
        self.assertIn("owner_mismatch", str(ctx.exception))
        # Also test direct helper raises Win32Refused on foreign owner.
        allowed = ep_mod.win32_allowed_owners(fake, user_sid, is_native=False)
        self.assertEqual(allowed, frozenset({user_sid.upper(), admin_owner}))
        with self.assertRaises(Win32Refused) as ctx2:
            ep_mod.win32_check_or_repair_owned(
                fake, object(), user_sid, allowed, sddl,
                seen=mock.Mock(is_reparse=False, owner=foreign_sid, dacl=f"D:P(A;;FA;;;{user_sid})"),
                repair=True,
            )
        self.assertEqual(ctx2.exception.reason, "owner_mismatch")


class TestLoopbackAuthTransport(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-lct-")
        self.runtime_dir = os.path.join(self._tmp.name, "rt")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_rpc_roundtrip_latency_and_fast_close(self) -> None:
        srv = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth", idle_timeout_s=30.0)
        srv.start()
        try:
            self.assertEqual(srv.transport_kind, "loopback_auth")
            self.assertIsNotNone(srv.address)
            assert srv.address is not None
            self.assertEqual(srv.address[0], "127.0.0.1")
            self.assertTrue(os.path.isfile(srv.endpoint_path))

            cli = LocalControlClient(srv.endpoint_path)
            try:
                for i in range(10):
                    r = cli.request({"id": f"warm-{i}", "v": i})
                    self.assertEqual(r, {"ok": True, "echo": i, "conn_id": 1, "id": f"warm-{i}"})
                samples_ms: list[float] = []
                for i in range(200):
                    t0 = time.perf_counter()
                    r = cli.request({"id": i, "v": i})
                    samples_ms.append((time.perf_counter() - t0) * 1000.0)
                    self.assertEqual(r["id"], i)
                    self.assertEqual(r["echo"], i)
                samples_ms.sort()
                p50 = statistics.median(samples_ms)
                p95 = samples_ms[int(0.95 * len(samples_ms))]
                self.assertLess(p50, 5.0, f"p50={p50:.3f}ms exceeded 5ms budget")
                self.assertLess(p95, 10.0, f"p95={p95:.3f}ms exceeded 10ms budget")

                # Server close must wake idle keep-alive workers immediately (well under idle_timeout_s).
                t_close = time.perf_counter()
                srv.close()
                close_s = time.perf_counter() - t_close
                self.assertLess(close_s, 1.0, f"close() stalled {close_s:.2f}s with idle keep-alive client")
                self.assertFalse(os.path.exists(srv.endpoint_path))
            finally:
                cli.close()
        finally:
            srv.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_auth_refusals_zero_echo_and_resilience(self) -> None:
        srv = LocalControlServer(
            self.runtime_dir, _echo_handler, transport="loopback_auth", auth_timeout_s=0.15,
        )
        srv.start()
        try:
            real_token = check_local_endpoint(srv.endpoint_path)["token"]
            wrong_token = ("0" if real_token[0] != "0" else "1") + real_token[1:]
            nonce = "0123456789abcdef" * 2
            real_proof = ep_mod.auth_proof(real_token.encode("ascii"), ep_mod.AUTH_CLIENT_DOMAIN, nonce)
            wrong_proof = ep_mod.auth_proof(wrong_token.encode("ascii"), ep_mod.AUTH_CLIENT_DOMAIN, nonce)

            # 1. Wrong HMAC proof and raw legacy token frame: immediate EOF, zero reply, zero secret echo.
            for bad_auth in (
                {"op": "auth", "nonce": nonce, "proof": wrong_proof},
                {"op": "auth", "token": real_token},
            ):
                s, _ = _open_raw(srv.endpoint_path)
                try:
                    write_frame(s, bad_auth)
                    try:
                        reply_bytes = s.recv(1024)
                    except ConnectionResetError:
                        reply_bytes = b""
                    self.assertEqual(reply_bytes, b"")
                finally:
                    s.close()

            # 2. Bad frames: extra field, wrong op, bad nonce, server-domain proof, oversized, zero-len, bad JSON, surrogate.
            srv_domain_proof = ep_mod.auth_proof(real_token.encode("ascii"), ep_mod.AUTH_SERVER_DOMAIN, nonce)
            bad_payloads = [
                encode_frame({"op": "auth", "nonce": nonce, "proof": real_proof, "extra": 1}),
                encode_frame({"op": "control", "nonce": nonce, "proof": real_proof}),
                encode_frame({"op": "auth", "nonce": "short", "proof": real_proof}),
                encode_frame({"op": "auth", "nonce": nonce, "proof": srv_domain_proof}),
                encode_frame({"op": "auth", "nonce": nonce, "proof": 12345}),
                HEADER.pack(local_mod.AUTH_MAX_BYTES + 1) + b"{}",
                HEADER.pack(0),
                HEADER.pack(3) + b"{{{",
                HEADER.pack(len(b'{"op":"auth","nonce":"\\uD800","proof":"0"}')) + b'{"op":"auth","nonce":"\\uD800","proof":"0"}',
            ]
            for raw in bad_payloads:
                s, _ = _open_raw(srv.endpoint_path)
                try:
                    s.sendall(raw)
                    try:
                        reply_bytes = s.recv(1024)
                    except ConnectionResetError:
                        reply_bytes = b""
                    self.assertEqual(reply_bytes, b"")
                finally:
                    s.close()

            # 3. Silent auth timeout drops connection cleanly.
            s, _ = _open_raw(srv.endpoint_path)
            try:
                s.settimeout(1.5)
                self.assertEqual(s.recv(64), b"")
            finally:
                s.close()

            # 4. Legitimate client still works right after all malformed/timeout attempts.
            with LocalControlClient(srv.endpoint_path) as cli:
                self.assertEqual(cli.request({"id": 7, "v": "alive"})["echo"], "alive")

            # Verify zero secret leakage in server.refused.
            joined = " ".join(srv.refused)
            self.assertNotIn(real_token, joined)
            self.assertNotIn(wrong_token, joined)
            self.assertIn("auth_refused", srv.refused)
            self.assertIn("auth_frame_too_large", srv.refused)
            self.assertIn("auth_bad_frame", srv.refused)
            self.assertIn("auth_timeout", srv.refused)
        finally:
            srv.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_stale_endpoint_port_squatter_impersonation_refused(self) -> None:
        # Simulate a crashed daemon leaving control.endpoint.json behind, and a malicious squatter
        # binding the published loopback port trying fixed, reflected, and forged auth replies.
        squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        squatter.bind(("127.0.0.1", 0))
        squatter.listen(8)
        squatter.settimeout(3.0)
        sq_host, sq_port = squatter.getsockname()
        secret_token = "f" * 64
        payload = json.dumps({
            "v": 1, "transport": "loopback_auth", "host": sq_host, "port": sq_port,
            "token": secret_token, "pid": os.getpid(), "started_ns": time.time_ns(),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        if ep_mod.is_native_win32():
            ep_mod.win32_write_endpoint(self.runtime_dir, ep_mod.ENDPOINT_FILE, payload)
        else:
            ep_mod.posix_write_endpoint(self.runtime_dir, ep_mod.ENDPOINT_FILE, payload)
        ep_path = os.path.join(self.runtime_dir, ep_mod.ENDPOINT_FILE)

        captured_frames: list[dict] = []
        leaked_after_auth: list[bytes] = []

        def run_squatter(mode: str) -> None:
            conn, _ = squatter.accept()
            conn.settimeout(2.0)
            try:
                first = read_frame(conn)
                assert first is not None
                captured_frames.append(first)
                if mode == "fixed":
                    write_frame(conn, {"ok": True, "op": "auth"})
                elif mode == "reflect":
                    write_frame(conn, {"ok": True, "op": "auth", "proof": first.get("proof", "")})
                else:
                    write_frame(conn, {"ok": True, "op": "auth", "proof": "0" * 64})
                conn.settimeout(0.25)
                try:
                    extra = conn.recv(4096)
                    if extra:
                        leaked_after_auth.append(extra)
                except (TimeoutError, ConnectionError, OSError):
                    pass
            finally:
                conn.close()

        try:
            for mode in ("fixed", "reflect", "forged"):
                t = threading.Thread(target=run_squatter, args=(mode,), daemon=True)
                t.start()
                with self.assertRaises(PeerRefused) as ctx:
                    LocalControlClient(ep_path, timeout_s=2.0)
                self.assertIn("auth_server_proof_invalid", str(ctx.exception))
                t.join(timeout=3.0)

            # CheckedLocalControlAPI must refuse without ever transmitting the control request/params.
            t = threading.Thread(target=run_squatter, args=("reflect",), daemon=True)
            t.start()
            api = CheckedLocalControlAPI(ep_path, timeout_s=2.0)
            ans = api.call("echo", {"sensitive": "never-send-to-squatter"})
            t.join(timeout=3.0)
            self.assertEqual(ans, {"code": "control_api_unavailable", "delivered": False, "detail": "connect:PeerRefused"})

            # Raw secret token must NEVER appear on the wire and zero post-auth request bytes may leak.
            self.assertEqual(len(captured_frames), 4)
            self.assertNotIn(secret_token, json.dumps(captured_frames))
            self.assertEqual(leaked_after_auth, [])
        finally:
            squatter.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_admit_refusal_and_max_connections_busy(self) -> None:
        with LocalControlServer(
            self.runtime_dir, _echo_handler, transport="loopback_auth", admit=lambda _cred: False,
        ) as srv:
            with self.assertRaises(PeerNotAdmitted):
                LocalControlClient(srv.endpoint_path)
            api = CheckedLocalControlAPI(srv.endpoint_path)
            ans = api.call("echo", {"x": 1})
            self.assertEqual(ans, {"code": "control_api_unavailable", "delivered": False, "detail": "daemon:scope_refused"})

        with LocalControlServer(
            self.runtime_dir, _echo_handler, transport="loopback_auth", max_connections=1,
        ) as srv:
            held = LocalControlClient(srv.endpoint_path)
            try:
                self.assertEqual(held.request({"id": 1, "v": "ok"})["echo"], "ok")
                with self.assertRaises(TransportBusy):
                    LocalControlClient(srv.endpoint_path, timeout_s=2.0)
                api = CheckedLocalControlAPI(srv.endpoint_path, timeout_s=2.0)
                ans = api.call("echo", {"x": 1})
                self.assertEqual(ans, {"code": "control_api_unavailable", "delivered": False, "detail": "busy"})
            finally:
                held.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_reply_id_mismatch_and_checked_api_prevalidation(self) -> None:
        called: list[dict] = []

        def handler(msg: dict, conn) -> dict:
            called.append(msg)
            if msg.get("force_id") is not None:
                return {"ok": True, "id": msg["force_id"]}
            return _echo_handler(msg, conn)

        with LocalControlServer(self.runtime_dir, handler, transport="loopback_auth", max_frame_bytes=512) as srv:
            # Mismatched reply id (including bool vs int: True == 1 in Python!).
            with LocalControlClient(srv.endpoint_path, max_frame_bytes=512) as cli:
                with self.assertRaises(FrameError):
                    cli.request({"id": 1, "force_id": True})
            with LocalControlClient(srv.endpoint_path, max_frame_bytes=512) as cli:
                with self.assertRaises(FrameError):
                    cli.request({"id": "a", "force_id": "b"})

            # CheckedLocalControlAPI pre-validates before opening any socket.
            called.clear()
            api = CheckedLocalControlAPI(srv.endpoint_path, max_frame_bytes=512)
            r_params = api.call("echo", ["not", "mapping"])  # type: ignore[arg-type]
            self.assertEqual(r_params["delivered"], False)
            self.assertIn("params_not_an_object", r_params["detail"])

            r_big = api.call("echo", {"pad": "A" * 600})
            self.assertEqual(r_big["delivered"], False)
            self.assertIn("frame_too_large", r_big["detail"])

            r_unenc = api.call("echo", {"bad": object()})
            self.assertEqual(r_unenc["delivered"], False)
            self.assertIn("frame_unencodable", r_unenc["detail"])

            r_surr = api.call("echo", {"bad": "\ud800"})
            self.assertEqual(r_surr["delivered"], False)
            self.assertIn("frame_unencodable", r_surr["detail"])
            self.assertEqual(called, [], "invalid requests must never touch the server")

            # Valid call succeeds; response_too_large and bad_reply map to delivered=True errors.
            ok = api.call("echo", {"k": "v"})
            self.assertEqual(ok["code"], "ok")
            self.assertEqual(ok["echo"], {"k": "v"})

            too_big = api.call("huge", {})
            self.assertEqual(too_big["code"], "control_api_unavailable")
            self.assertEqual(too_big["delivered"], True)
            self.assertEqual(too_big["detail"], "daemon:reply_too_large")

            bad_rep = api.call("bad_reply", {})
            self.assertEqual(bad_rep["code"], "control_api_unavailable")
            self.assertEqual(bad_rep["delivered"], True)
            self.assertEqual(bad_rep["detail"], "daemon:invalid_reply")

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_stale_teardown_never_unlinks_newer_endpoint(self) -> None:
        srv1 = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
        srv1.start()
        try:
            # Release lock early to simulate a crash/takeover where a newer daemon replaces the endpoint file.
            srv1.release_lock()
            srv2 = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
            srv2.start()
            try:
                newer_info = check_local_endpoint(srv2.endpoint_path)
                srv1.close()
                # Newer endpoint MUST still exist and serve live traffic!
                self.assertTrue(os.path.isfile(srv2.endpoint_path))
                after_info = check_local_endpoint(srv2.endpoint_path)
                self.assertEqual(after_info["token"], newer_info["token"])
                with LocalControlClient(srv2.endpoint_path) as cli:
                    self.assertEqual(cli.request({"id": 1, "v": "newer"})["echo"], "newer")
            finally:
                srv2.close()
                self.assertFalse(os.path.exists(srv2.endpoint_path))
        finally:
            srv1.close()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_deferred_lock_release(self) -> None:
        srv1 = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
        srv1.acquire_lock()
        srv1.start()
        # Second server cannot acquire lock while srv1 is live.
        srv2 = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
        with self.assertRaises(InsecureSocketPath):
            srv2.acquire_lock()
        # Close server but defer lock release: lock MUST remain held.
        srv1.close(release_lock=False)
        self.assertFalse(os.path.exists(srv1.endpoint_path))
        srv3 = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
        with self.assertRaises(InsecureSocketPath):
            srv3.acquire_lock()
        # Releasing lock lets a fresh server start immediately.
        srv1.release_lock()
        with LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth") as srv4:
            with LocalControlClient(srv4.endpoint_path) as cli:
                self.assertEqual(cli.request({"id": 9, "v": "after"})["echo"], "after")

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_concurrent_multi_client_stress_800_rpcs(self) -> None:
        # 16 threads x 50 RPCs = 800 concurrent calls (verifies 3.14t -X gil=0 thread safety).
        n_threads, calls_per_thread = 16, 50
        errors: list[BaseException] = []
        completed = 0
        count_lock = threading.Lock()
        barrier = threading.Barrier(n_threads)

        with LocalControlServer(
            self.runtime_dir, _echo_handler, transport="loopback_auth", max_connections=32,
        ) as srv:
            def worker(tid: int) -> None:
                nonlocal completed
                try:
                    with LocalControlClient(srv.endpoint_path, timeout_s=10.0) as cli:
                        barrier.wait(timeout=10.0)
                        for seq in range(calls_per_thread):
                            req_id = f"t{tid}-{seq}"
                            resp = cli.request({"id": req_id, "v": (tid << 16) | seq})
                            if resp.get("ok") is not True or resp.get("id") != req_id or resp.get("echo") != ((tid << 16) | seq):
                                raise AssertionError(f"mismatch on {req_id}: {resp}")
                            with count_lock:
                                completed += 1
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30.0)
                self.assertFalse(t.is_alive(), "stress worker hung")

        self.assertEqual(errors, [])
        self.assertEqual(completed, n_threads * calls_per_thread)

    def test_simulated_windows_fails_closed(self) -> None:
        fake_path = os.path.join(self.runtime_dir, "control.endpoint.json")
        with (
            mock.patch.object(ep_mod, "is_native_win32", return_value=False),
            mock.patch.object(local_mod, "is_native_win32", return_value=False),
            mock.patch.object(ep_mod, "has_unix_transport", return_value=False),
        ):
            # Hide os.geteuid if running on POSIX so both Windows and Linux exercise the simulated-Windows path.
            orig_geteuid = getattr(os, "geteuid", None)
            if orig_geteuid is not None:
                ctx = mock.patch.object(os, "geteuid", create=True)
            else:
                ctx = mock.MagicMock()
            with ctx:
                if orig_geteuid is not None:
                    delattr(os, "geteuid")
                try:
                    with self.assertRaises(PlatformNotSupported):
                        check_local_endpoint(fake_path)
                    srv = LocalControlServer(self.runtime_dir, _echo_handler, transport="loopback_auth")
                    with self.assertRaises(PlatformNotSupported):
                        srv.start()
                    api = CheckedLocalControlAPI(fake_path)
                    ans = api.call("echo", {})
                    self.assertEqual(ans, {"code": "control_api_unavailable", "delivered": False, "detail": "platform_unsupported"})
                finally:
                    if orig_geteuid is not None:
                        os.geteuid = orig_geteuid  # type: ignore[attr-defined]


@unittest.skipUnless(ep_mod.is_native_win32(), "native Windows ACL/reparse checks")
class TestNativeWin32Security(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-lct-w32-")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_junction_directory_refused(self) -> None:
        import _winapi

        real_dir = os.path.join(self._tmp.name, "real_rt")
        junction_dir = os.path.join(self._tmp.name, "junc_rt")
        os.mkdir(real_dir)
        _winapi.CreateJunction(real_dir, junction_dir)
        try:
            srv = LocalControlServer(junction_dir, _echo_handler, transport="loopback_auth")
            with self.assertRaises(InsecureSocketPath) as ctx:
                srv.start()
            self.assertIn("reparse_point", str(ctx.exception))

            with LocalControlServer(real_dir, _echo_handler, transport="loopback_auth") as live:
                self.assertEqual(check_local_endpoint(live.endpoint_path)["transport"], "loopback_auth")
                junc_ep = os.path.join(junction_dir, "control.endpoint.json")
                with self.assertRaises(InsecureSocketPath) as ctx2:
                    check_local_endpoint(junc_ep)
                self.assertIn("reparse_point", str(ctx2.exception))
                api = CheckedLocalControlAPI(junc_ep)
                ans = api.call("echo", {})
                self.assertEqual(ans["code"], "control_api_unavailable")
                self.assertEqual(ans["delivered"], False)
                self.assertIn("reparse_point", ans["detail"])
        finally:
            if os.path.exists(junction_dir):
                os.rmdir(junction_dir)

    def test_loosened_dacl_refused_without_repair(self) -> None:
        import ctypes
        from recursion_core.win32 import _api as wapi

        rt_dir = os.path.join(self._tmp.name, "rt_dacl")
        calls: list[dict] = []

        def tracked(msg: dict, conn) -> dict:
            calls.append(msg)
            return _echo_handler(msg, conn)

        with LocalControlServer(rt_dir, tracked, transport="loopback_auth") as srv:
            api = CheckedLocalControlAPI(srv.endpoint_path)
            self.assertEqual(api.call("echo", {"n": 1})["code"], "ok")
            calls.clear()

            # Widen endpoint file DACL to include Everyone (WD) using Win32 SetNamedSecurityInfoW.
            real = wapi.Api()
            sid = real.current_user_sid()
            wide_sddl = f"D:P(A;;FA;;;{sid})(A;;FR;;;WD)"
            sd = wapi._sddl_to_sd(wide_sddl)
            try:
                present = ctypes.c_int(0)
                dacl = ctypes.c_void_p()
                defaulted = ctypes.c_int(0)
                ok = wapi._advapi32.GetSecurityDescriptorDacl(
                    sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted),
                )
                self.assertTrue(ok)
                err = wapi._advapi32.SetNamedSecurityInfoW(
                    srv.endpoint_path, 1, 0x00000004 | 0x80000000, None, None, dacl, None,
                )
                self.assertEqual(err, 0)
            finally:
                wapi._kernel32.LocalFree(sd)

            with self.assertRaises(InsecureSocketPath) as ctx:
                check_local_endpoint(srv.endpoint_path)
            self.assertIn("dacl_refused", str(ctx.exception))

            # Client must NOT repair the DACL and must NEVER connect to the server.
            refused = api.call("echo", {"n": 2})
            self.assertEqual(refused["code"], "control_api_unavailable")
            self.assertEqual(refused["delivered"], False)
            self.assertIn("dacl_refused", refused["detail"])
            self.assertEqual(calls, [])

            # Re-checking still refuses (proving zero silent client-side repair).
            with self.assertRaises(InsecureSocketPath):
                check_local_endpoint(srv.endpoint_path)


@unittest.skipIf(os.name == "nt", "POSIX permission/symlink checks")
class TestPosixLocalTransportSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-lct-posix-")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_posix_auto_unix_and_loopback_mode_refusals(self) -> None:
        rt_unix = os.path.join(self._tmp.name, "unix_rt")
        with LocalControlServer(rt_unix, _echo_handler, transport="auto") as srv:
            self.assertEqual(srv.transport_kind, "unix")
            with LocalControlClient(srv.endpoint_path) as cli:
                self.assertEqual(cli.request({"id": 1, "v": "u"})["echo"], "u")

        # Codex P2: AF_UNIX socket with a .json filename must work cleanly on POSIX.
        rt_json_sock = os.path.join(self._tmp.name, "unix_json_rt")
        with LocalControlServer(rt_json_sock, _echo_handler, transport="unix", name="custom.json") as srv:
            self.assertEqual(srv.transport_kind, "unix")
            self.assertTrue(srv.endpoint_path.endswith("custom.json"))
            with LocalControlClient(srv.endpoint_path) as cli:
                self.assertEqual(cli.request({"id": 2, "v": "sock-json"})["echo"], "sock-json")

        rt_lb = os.path.join(self._tmp.name, "lb_rt")
        with LocalControlServer(rt_lb, _echo_handler, transport="loopback_auth") as srv:
            os.chmod(srv.endpoint_path, 0o644)
            with self.assertRaises(InsecureSocketPath):
                check_local_endpoint(srv.endpoint_path)
            os.chmod(srv.endpoint_path, 0o600)
            link = os.path.join(rt_lb, "link.json")
            os.symlink(srv.endpoint_path, link)
            with self.assertRaises(InsecureSocketPath):
                check_local_endpoint(link)


if __name__ == "__main__":
    unittest.main()
