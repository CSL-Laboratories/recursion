"""Regression tests for HTTP framing, local_uds, recursion_loop, cache plan, breaker, limits, and _mcp_fs."""

from __future__ import annotations

import json
import math
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import _mcp_fs, contract as c, limits as route_limits, prompt_cache_plan as pcp
from recursion_core.routes.engines import _http_framing as framing, local_uds, recursion_loop as rl
from recursion_core.routes.tests.fakes import FakeClock


class _RawScriptServer:
    """Minimal loopback TCP server returning scripted raw HTTP responses."""

    def __init__(self, responses: list[bytes]) -> None:
        self._responses = list(responses)
        self._idx = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.requests: list[bytes] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        port = self._sock.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                piece = conn.recv(8192)
                if not piece:
                    break
                buf.extend(piece)
            sep = buf.find(b"\r\n\r\n")
            if sep >= 0:
                head = bytes(buf[:sep]).decode("latin-1")
                cl = 0
                for line in head.split("\r\n")[1:]:
                    if line.lower().startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                while len(buf) - (sep + 4) < cl:
                    piece = conn.recv(8192)
                    if not piece:
                        break
                    buf.extend(piece)
            with self._lock:
                self.requests.append(bytes(buf))
                raw = self._responses[self._idx] if self._idx < len(self._responses) else b""
                self._idx += 1
            if raw:
                conn.sendall(raw)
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
        self._thread.join(2.0)


class HttpFramingAndLocalUdsHardeningTests(unittest.TestCase):
    def test_ctl_bytes_rejected_in_status_headers_and_chunk_size(self) -> None:
        for bad_head in (
            b"HTTP/1.1 200 OK\x00bad\r\nContent-Length: 0",
            b"HTTP/1.1 200 OK\x7f\r\nContent-Length: 0",
            b"HTTP/1.1 200 OK\r\nX-Test: val\x00ue",
            b"HTTP/1.1 200 OK\r\nX-Test: val\x07ue",
            b"HTTP/1.1 200 OK\r\nX-Test: val\x7fue",
        ):
            with self.subTest(raw=bad_head), self.assertRaises(framing.StreamProtocolError):
                framing._parse_response_head(bad_head)
        ver, code, hdrs = framing._parse_response_head(b"HTTP/1.1 200 OK\r\nX-Tab: \ta\tb\t")
        self.assertEqual((ver, code, hdrs["x-tab"]), ("HTTP/1.1", 200, "a\tb"))
        for bad_chunk in (b"10;ext=\x00bad", b"10;ext=\x1f", b"10;ext=\x7f"):
            with self.subTest(chunk=bad_chunk), self.assertRaises(framing.StreamProtocolError):
                framing._chunk_size(bad_chunk)
        self.assertEqual(framing._chunk_size(b"1a;ext=ok\t1"), 0x1A)

    def test_deeply_nested_json_returns_typed_errors_instead_of_recursion_error(self) -> None:
        deep_arr = ("[" * 25000 + "]" * 25000).encode("ascii")
        deep_err = ('{"error":' + "[" * 25000 + "]" * 25000 + "}").encode("ascii")
        resp_200 = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(deep_arr)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + deep_arr
        resp_sse = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            b"data: " + deep_arr + b"\n\n"
        )
        resp_429 = (
            f"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 12\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(deep_err)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + deep_err
        srv = _RawScriptServer([resp_200, resp_sse, resp_429])
        self.addCleanup(srv.close)

        client = local_uds.LocalUdsClient(limits=local_uds.StreamLimits(max_line_bytes=256 * 1024))
        self.addCleanup(client.close)
        for idx in range(2):
            with self.subTest(idx=idx), self.assertRaises(local_uds.StreamProtocolError):
                list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
        with self.assertRaises(local_uds.StreamHttpError) as caught:
            list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
        self.assertEqual(caught.exception.status_code, 429)
        self.assertEqual(caught.exception.retry_after_s, 12.0)

    def test_chunked_trailers_are_bounded_and_validate_crlf(self) -> None:
        payload = json.dumps({"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}).encode("ascii")
        chunk_body = f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n0\r\n"
        huge_trailers = b"X-Trailer: " + b"a" * 80 + b"\r\n"
        resp_over = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + chunk_body + huge_trailers * 20 + b"\r\n"
        )
        resp_bad_nl = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + chunk_body + b"X-Bad: a\nb\r\n\r\n"
        )
        resp_bad_ctl = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + chunk_body + b"X-Bad: a\x00b\r\n\r\n"
        )
        srv = _RawScriptServer([resp_over, resp_bad_nl, resp_bad_ctl])
        self.addCleanup(srv.close)

        client = local_uds.LocalUdsClient(limits=local_uds.StreamLimits(max_header_bytes=512))
        self.addCleanup(client.close)
        with self.assertRaises(local_uds.StreamLimitExceeded):
            list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
        for case in ("bare_lf", "nul_ctl"):
            with self.subTest(case=case), self.assertRaises(local_uds.StreamProtocolError):
                list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))

        # read_crlf_line and aggregate trailer budget refuse irrecoverably oversized incomplete lines on 1st recv.
        for bad_buf in (b"abcd", b"abcde", b"abcd\r", b"abc\n"):
            with self.subTest(crlf_bad=bad_buf):
                calls = 0

                class _OneRecv:
                    def gettimeout(self) -> float: return 0.05
                    def settimeout(self, _v: float) -> None: pass
                    def recv(self, _n: int) -> bytes:
                        nonlocal calls
                        calls += 1
                        if calls > 1:
                            raise AssertionError("read_crlf_line polled recv past limit")
                        return bad_buf

                reader = local_uds._BoundedSocketReader(_OneRecv(), local_uds.StreamLimits(), time.monotonic, None, None)
                with self.assertRaises(local_uds.StreamLimitExceeded):
                    reader.read_crlf_line(3)
                self.assertEqual(calls, 1)

        # Trailer budget of 20 bytes: 20-byte trailer + split final CRLF passes; extra byte refuses without 2nd recv.
        t20 = b"X-1: 1234567890123\r\n"
        self.assertEqual(len(t20), 20)
        pieces = [b"0\r\n" + t20 + b"\r", b"\n"]
        reader_ok = local_uds._BoundedSocketReader(
            type("_S", (), {"gettimeout": lambda s: 0.05, "settimeout": lambda s, v: None,
                            "recv": lambda s, n: pieces.pop(0) if pieces else b""})(),
            local_uds.StreamLimits(max_header_bytes=20), time.monotonic, None, None,
        )
        self.assertEqual(list(reader_ok.iter_body_chunks({"transfer-encoding": "chunked"})), [])
        t_calls = 0

        class _TrailerStop:
            def gettimeout(self) -> float: return 0.05
            def settimeout(self, _v: float) -> None: pass
            def recv(self, _n: int) -> bytes:
                nonlocal t_calls
                t_calls += 1
                if t_calls > 1:
                    raise AssertionError("trailer reader polled recv past aggregate budget")
                return b"0\r\n" + t20 + b"X"

        reader_over = local_uds._BoundedSocketReader(
            _TrailerStop(), local_uds.StreamLimits(max_header_bytes=20), time.monotonic, None, None,
        )
        with self.assertRaises(local_uds.StreamLimitExceeded):
            list(reader_over.iter_body_chunks({"transfer-encoding": "chunked"}))
        self.assertEqual(t_calls, 1)

    def test_interim_1xx_responses_skipped_and_204_304_refused(self) -> None:
        payload = json.dumps({"choices": [{"message": {"content": "after-103"}, "finish_reason": "stop"}]}).encode()
        final_200 = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n".encode("ascii")
            + payload
        )
        resp_103 = b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n" + final_200
        resp_8_interim = b"HTTP/1.1 102 Processing\r\n\r\n" * 8 + final_200
        resp_9_interim = b"HTTP/1.1 102 Processing\r\n\r\n" * 9 + final_200
        resp_101 = b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n"
        resp_204 = b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
        resp_304 = b"HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n"
        srv = _RawScriptServer([resp_103, resp_8_interim, resp_9_interim, resp_101, resp_204, resp_304])
        self.addCleanup(srv.close)

        client = local_uds.LocalUdsClient()
        self.addCleanup(client.close)
        for case in ("103_and_100", "8_interim_boundary"):
            with self.subTest(case=case):
                chunks = list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
                self.assertEqual([ch.text for ch in chunks if ch.kind == "text_delta"], ["after-103"])
        with self.assertRaisesRegex(local_uds.StreamProtocolError, "too many interim http responses"):
            list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))
        for label in ("101", "204", "304"):
            with self.subTest(case=label):
                with self.assertRaisesRegex(local_uds.StreamProtocolError, "unexpected empty http response"):
                    list(client.stream_chat_completion(srv.endpoint, {"model": "m", "messages": []}))

    def test_read_headers_exact_cap_across_all_delimiter_splits(self) -> None:
        class _ChunkedSock:
            def __init__(self, pieces: list[bytes]) -> None:
                self._pieces = list(pieces)

            def gettimeout(self) -> float:
                return 0.05

            def settimeout(self, _val: float) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                return self._pieces.pop(0) if self._pieces else b""

        head_34 = b"HTTP/1.1 200 OK\r\nContent-Length: 0"
        self.assertEqual(len(head_34), 34)
        delim = b"\r\n\r\n"
        for split in range(5):
            with self.subTest(kind="exact_34", split=split):
                first = head_34 + delim[:split]
                rest = [delim[split:]] if split < 4 else []
                reader = local_uds._BoundedSocketReader(
                    _ChunkedSock([first, *rest]),
                    local_uds.StreamLimits(max_header_bytes=34),
                    time.monotonic,
                    None,
                    None,
                )
                status, hdrs = reader.read_headers()
                self.assertEqual((status, hdrs["content-length"]), (200, "0"))
        head_35 = b"HTTP/1.1 200 OK\r\nContent-Length: 00"
        self.assertEqual(len(head_35), 35)
        for split in range(5):
            with self.subTest(kind="over_35", split=split):
                first = head_35 + delim[:split]
                rest = [delim[split:]] if split < 4 else []
                reader = local_uds._BoundedSocketReader(
                    _ChunkedSock([first, *rest]),
                    local_uds.StreamLimits(max_header_bytes=34),
                    time.monotonic,
                    None,
                    None,
                )
                with self.assertRaises(local_uds.StreamLimitExceeded):
                    reader.read_headers()

        # Irrecoverably oversized incomplete headers refuse immediately without polling recv again.
        for suffix in (b"", b"\r", b"\n", b"\r\n", b"\r\r", b"\r\n\r"):
            with self.subTest(kind="no_second_recv", suffix=suffix):
                calls = 0

                class _SingleRecvSock:
                    def gettimeout(self) -> float:
                        return 0.05

                    def settimeout(self, _val: float) -> None:
                        pass

                    def recv(self, _n: int) -> bytes:
                        nonlocal calls
                        calls += 1
                        if calls > 1:
                            raise AssertionError("read_headers polled recv after irrecoverably oversized head")
                        return head_35 + suffix

                reader = local_uds._BoundedSocketReader(
                    _SingleRecvSock(),
                    local_uds.StreamLimits(max_header_bytes=34),
                    time.monotonic,
                    None,
                    None,
                )
                with self.assertRaises(local_uds.StreamLimitExceeded):
                    reader.read_headers()
                self.assertEqual(calls, 1)

    def test_split_delimiters_across_recv_chunks(self) -> None:
        class _ChunkedSock:
            def __init__(self, pieces: list[bytes]) -> None:
                self._pieces = list(pieces)

            def gettimeout(self) -> float:
                return 0.05

            def settimeout(self, _val: float) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                return self._pieces.pop(0) if self._pieces else b""

        reader = local_uds._BoundedSocketReader(
            _ChunkedSock([b"HTTP/1.1 200 OK\r\nX-A: 1\r", b"\n\r", b"\n5\r", b"\nhello\r\n0\r", b"\n\r\n"]),
            local_uds.StreamLimits(),
            time.monotonic,
            None,
            None,
        )
        status, hdrs = reader.read_headers()
        self.assertEqual((status, hdrs["x-a"]), (200, "1"))
        self.assertEqual(reader.read_crlf_line(16), b"5")
        self.assertEqual(reader.read_exact(7), b"hello\r\n")
        self.assertEqual(reader.read_crlf_line(16), b"0")
        self.assertEqual(reader.read_crlf_line(16), b"")

    def test_linear_scan_window_bounds_for_iter_lines_headers_and_crlf(self) -> None:
        class _CountingByteArray(bytearray):
            def __init__(self, *args) -> None:
                super().__init__(*args)
                self.scanned = 0

            def find(self, sub, start=0, end=None):
                lo = 0 if start is None else (max(0, len(self) + start) if start < 0 else min(start, len(self)))
                hi = len(self) if end is None else (max(0, len(self) + end) if end < 0 else min(end, len(self)))
                self.scanned += max(0, hi - lo)
                return super().find(sub, start, end)

        class _OneByteSock:
            def __init__(self, data: bytes) -> None:
                self._data = data
                self._pos = 0

            def gettimeout(self) -> float:
                return 0.05

            def settimeout(self, _val: float) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                if self._pos >= len(self._data):
                    return b""
                out = self._data[self._pos:self._pos + 1]
                self._pos += 1
                return out

        line_len = 2048
        created: list[_CountingByteArray] = []

        def make_buf(*args):
            buf = _CountingByteArray(*args)
            created.append(buf)
            return buf

        with mock.patch.object(local_uds, "bytearray", side_effect=make_buf, create=True):
            out = list(local_uds._iter_lines(iter([b"a"] * line_len + [b"\n"]), max_line_bytes=line_len))
        self.assertEqual((len(out), len(out[0][0]), out[0][1]), (1, line_len, True))
        self.assertLessEqual(created[-1].scanned, 2 * line_len)

        raw_head = b"HTTP/1.1 200 OK\r\nX-Pad: " + b"b" * 2048 + b"\r\n\r\n"
        reader_h = local_uds._BoundedSocketReader(
            _OneByteSock(raw_head), local_uds.StreamLimits(max_header_bytes=4096), time.monotonic, None, None,
        )
        reader_h._buf = _CountingByteArray()
        status, hdrs = reader_h.read_headers()
        self.assertEqual((status, len(hdrs["x-pad"])), (200, 2048))
        self.assertLessEqual(reader_h._buf.scanned, 5 * len(raw_head))

        raw_line = b"c" * 2048 + b"\r\n"
        reader_l = local_uds._BoundedSocketReader(
            _OneByteSock(raw_line), local_uds.StreamLimits(), time.monotonic, None, None,
        )
        reader_l._buf = _CountingByteArray()
        self.assertEqual(len(reader_l.read_crlf_line(4096)), 2048)
        self.assertLessEqual(reader_l._buf.scanned, 3 * len(raw_line))


class RecursionLoopAndCachePlanHardeningTests(unittest.TestCase):
    def test_api_key_route_cannot_redirect_to_different_endpoint(self) -> None:
        cred_calls: list[tuple[str, str]] = []

        def creds(cid: str, env: str) -> str:
            cred_calls.append((cid, env))
            return "secret-api-key"

        adapter = rl.RecursionLoopAdapter(
            None, time.monotonic, creds, {}, endpoint="http://127.0.0.1:8080/v1/chat/completions",
        )
        self.addCleanup(adapter.close)
        for key in ("endpoint", "base_url"):
            req = {
                "contract": c.CONTRACT_VERSION,
                "request_id": f"r-{key}",
                "tenant": "t1",
                "prompt": "hi",
                "deadline_s": 5.0,
                "route": {
                    "engine": rl.ENGINE,
                    "model": "m",
                    "connection": {"kind": "api_key", "id": "k1", "credential_env": "OPENAI_API_KEY"},
                    key: "http://127.0.0.1:9999/v1/chat/completions",
                },
            }
            res = adapter.run(req, time.monotonic() + 5.0)
            self.assertEqual((res["code"], res["detail"]), (c.LAUNCH_REFUSED, "endpoint_not_bound"))
        self.assertEqual(cred_calls, [])

    def test_malformed_max_turns_and_tools_return_launch_refused(self) -> None:
        adapter = rl.RecursionLoopAdapter(
            None, time.monotonic, lambda *_: "", {}, endpoint="http://127.0.0.1:8080/v1/chat/completions",
        )
        self.addCleanup(adapter.close)
        for bad_route in (
            {"max_turns": True},
            {"max_turns": 2.5},
            {"max_turns": float("inf")},
            {"max_turns": "4"},
            {"tools": 123},
            {"tools": ""},
            {"tools": {}},
            {"tools": [None]},
            {"tools": [123]},
            {"tools": ["bad"]},
            {"tools": [{}]},
            {"tools": [{"name": "x", "parameters": None}]},
            {"tools": [{"name": "x", "parameters": 123}]},
            {"tools": [{"name": "x", "parameters": False}]},
            {"tools": [{"name": "x", "parameters": [123]}]},
            {"tools": [{"name": "x", "parameters": []}]},
            {"rules": 456},
            {"rules": "abc"},
            {"rules": ""},
            {"rules": b"abc"},
            {"rules": {"a": 1}},
            {"rules": [None]},
        ):
            with self.subTest(bad_route=bad_route):
                req = {
                    "contract": c.CONTRACT_VERSION,
                    "request_id": "r-bad",
                    "tenant": "t1",
                    "prompt": "hi",
                    "deadline_s": 5.0,
                    "route": {
                        "engine": rl.ENGINE,
                        "model": "m",
                        "connection": {"kind": "subscription", "id": "local"},
                        **bad_route,
                    },
                }
                res = adapter.run(req, time.monotonic() + 5.0)
                self.assertEqual(res["code"], c.LAUNCH_REFUSED)
        valid_cfg = rl.DirectLoopConfig(
            tools=[{"name": "ok", "parameters": {"type": "object"}}], rules=["abc"],
        )
        self.assertEqual(valid_cfg.rules, ("abc",))
        # Assert LAUNCH_REFUSED across all four entrypoints (run, prepare_run, RouteService.handle, prepare_in_process).
        svc = RouteService({"recursion_loop": adapter}, ConnectionBreaker(time.monotonic), time.monotonic)
        for bad_route in ({"tools": [{"name": "x", "parameters": None}]}, {"rules": "abc"}):
            with self.subTest(all_paths=bad_route):
                req = {
                    "contract": c.CONTRACT_VERSION, "request_id": "req-loop-4p", "tenant": "t1",
                    "prompt": "hi", "deadline_s": 5.0,
                    "route": {"engine": "recursion_loop", "model": "local-qwen",
                              "connection": {"kind": "subscription", "id": "local"},
                              "endpoint": "http://127.0.0.1:9999", **bad_route},
                }
                early, exec_fn, _abort = adapter.prepare_run(req, time.monotonic() + 5.0)
                prep_res = early if early is not None else exec_fn()
                self.assertEqual(prep_res["code"], c.LAUNCH_REFUSED)
                self.assertEqual(svc.handle(req)["code"], c.LAUNCH_REFUSED)
                early_s, complete = svc.prepare_in_process(req)
                svc_prep_res = early_s if early_s is not None else complete()
                self.assertEqual(svc_prep_res["code"], c.LAUNCH_REFUSED)

        # Single-pass / mutating accepted container subclasses materialize once before element validation.
        class _Once(list):
            def __iter__(self):
                if not hasattr(self, "_it"):
                    self._it = super().__iter__()
                return self._it

        class _Batch(list):
            def __iter__(self):
                return iter(self.pop(0))

        once_cfg = rl.DirectLoopConfig(tools=_Once([{"name": "ok", "parameters": {"type": "object"}}]), rules=_Once(["abc"]))
        self.assertEqual((once_cfg.tools, once_cfg.rules), (({"name": "ok", "parameters": {"type": "object"}},), ("abc",)))
        batch_tools = _Batch([[{"name": "ok"}], [None]])
        batch_cfg = rl.DirectLoopConfig(tools=batch_tools)
        self.assertEqual((batch_cfg.tools, len(batch_tools)), (({"name": "ok"},), 1))
        for bad_kw in ({"tools": _Once([None])}, {"tools": _Once([{"name": "x", "parameters": None}])},
                       {"tools": _Batch([[None], [{"name": "ok"}]])}, {"rules": _Once([123])}):
            with self.subTest(single_pass_bad=bad_kw), self.assertRaises(ValueError):
                rl.DirectLoopConfig(**bad_kw)

        # Single-pass containers survive intact into outbound payloads across all four adapter/service entrypoints.
        seen: list[dict] = []
        done_chunks = (local_uds.StreamChunk(kind="text_delta", text="ok"), local_uds.StreamChunk(kind="done", finish_reason="stop"))
        with mock.patch.object(adapter._get_shared_client(), "stream_chat_completion",
                               side_effect=lambda _ep, payload, **_kw: (seen.append(payload) or (ch for ch in done_chunks))):
            for mode in ("run", "prepare_run", "handle", "prepare_in_process"):
                with self.subTest(single_pass_mode=mode):
                    seen.clear()
                    req = {
                        "contract": c.CONTRACT_VERSION, "request_id": f"once-{mode}", "tenant": "t1",
                        "prompt": "hi", "deadline_s": 5.0,
                        "route": {"engine": "recursion_loop", "model": "local-qwen",
                                  "connection": {"kind": "subscription", "id": "local"},
                                  "endpoint": "http://127.0.0.1:9999",
                                  "tools": _Once([{"name": "ok", "parameters": {}}]), "rules": _Once(["abc"])},
                    }
                    if mode == "run":
                        out = adapter.run(req, time.monotonic() + 5.0)
                    elif mode == "prepare_run":
                        early, exec_fn, _abort = adapter.prepare_run(req, time.monotonic() + 5.0)
                        out = early if early is not None else exec_fn()
                    elif mode == "handle":
                        out = svc.handle(req)
                    else:
                        early_s, complete = svc.prepare_in_process(req)
                        out = early_s if early_s is not None else complete()
                    self.assertEqual((out["status"], out["code"], len(seen), len(seen[0]["tools"])), ("ok", None, 1, 1))
                    self.assertIn("abc", seen[0]["messages"][0]["content"])

    def test_prompt_cache_plan_blocks_vendor_marks_in_header_names(self) -> None:
        for mark in pcp.VENDOR_CLIENT_MARKS:
            for variant in {mark, mark.replace("_", "-"), mark.replace("-", "_")}:
                with self.subTest(client_name=variant), self.assertRaises(ValueError):
                    pcp.check_settings(pcp.PlanSettings(client_name=variant))
                with self.subTest(header=variant):
                    with self.assertRaises(pcp.HeaderRefused) as caught:
                        pcp.check_headers({f"x-{variant}": "abc"})
                    self.assertEqual(caught.exception.code, pcp.SPOOFED_CLIENT_HEADER_REFUSED)
            hyphen = mark.replace("_", "-")
            with self.subTest(setting=hyphen), self.assertRaises(ValueError):
                pcp.check_settings(pcp.PlanSettings(allowed_headers=pcp.DEFAULT_ALLOWED_HEADERS | {f"x-{hyphen}"}))
        for own in ("recursion-core", "recursion_core"):
            self.assertEqual(pcp.check_settings(pcp.PlanSettings(client_name=own)).client_name, own)


class BreakerLimitsAndMcpFsHardeningTests(unittest.TestCase):
    def test_breaker_rejects_non_finite_bool_and_non_positive_durations(self) -> None:
        clock = FakeClock()
        for kwargs in (
            {"cooldown_s": 0},
            {"cooldown_s": -1},
            {"cooldown_s": True},
            {"cooldown_s": float("nan")},
            {"cooldown_s": float("inf")},
            {"max_open_s": float("inf")},
            {"probe_lease_s": 0},
            {"short_fault_s": False},
            {"probe_grace_s": -1},
            {"probe_grace_s": float("nan")},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ConnectionBreaker(clock, **kwargs)
        breaker = ConnectionBreaker(clock, cooldown_s=10, max_open_s=100, probe_lease_s=20, probe_grace_s=5)
        for bad in (float("nan"), -float("inf"), -5.0, 0, True, "10", 10 ** 400):
            with self.subTest(deadline_s=bad), self.assertRaises(ValueError):
                breaker.probe_lease_s(bad)
        self.assertEqual(breaker.probe_lease_s(float("inf")), sys.float_info.max)
        self.assertEqual(breaker.probe_lease_s(600), 605.0)
        capped = ConnectionBreaker(clock, cooldown_s=10, max_open_s=50, probe_lease_s=200)
        self.assertEqual(capped.probe_lease_s(), 50.0)
        breaker.record("subscription:A", "m", "t1", {"code": c.PLAN_LIMIT, "limit": c.limit_signal("connection", "t")})
        clock.advance(10)
        with self.assertRaises(ValueError):
            breaker.admit("subscription:A", "m", "t1", deadline_s=float("nan"))
        self.assertEqual(breaker.state("subscription:A"), "half_open")

        # RouteService single-probe exclusivity holds when request deadline_s exceeds max_open_s.
        entered, release = threading.Event(), threading.Event()
        calls: list[str] = []

        class _SlowAdapter:
            def run(self, req: dict, _deadline_at: float) -> dict:
                calls.append(req["request_id"])
                entered.set()
                release.wait(2.0)
                return c.result(req["request_id"], None, text="recovered")

        svc = RouteService({"codex": _SlowAdapter()}, breaker, clock)
        route = {"engine": "codex", "model": "m", "connection": {"kind": "subscription", "id": "A"}}
        req1 = {"contract": c.CONTRACT_VERSION, "request_id": "probe-1", "tenant": "t1",
                "prompt": "p1", "deadline_s": 600.0, "route": route}
        req2 = {"contract": c.CONTRACT_VERSION, "request_id": "probe-2", "tenant": "t2",
                "prompt": "p2", "deadline_s": 600.0, "route": route}
        box: dict = {}
        worker = threading.Thread(target=lambda: box.setdefault("res1", svc.handle(req1)), daemon=True)
        worker.start()
        self.assertTrue(entered.wait(2.0))
        clock.advance(100)  # equals max_open_s; probe-1 is still well inside its 600s deadline
        res2 = svc.handle(req2)
        self.assertEqual(res2["code"], c.PROBE_IN_FLIGHT)
        clock.advance(504)  # 604s elapsed < 605s (deadline + grace)
        self.assertEqual(svc.handle(req2)["code"], c.PROBE_IN_FLIGHT)
        release.set()
        worker.join(2.0)
        self.assertEqual(calls, ["probe-1"])
        self.assertEqual((box["res1"]["status"], box["res1"]["breaker_effect"]), ("ok", "closed"))

    def test_breaker_late_limit_preserves_live_probe_and_saturates_overflow(self) -> None:
        clock = FakeClock()
        t0 = clock.now
        breaker = ConnectionBreaker(clock, cooldown_s=1, max_open_s=100, probe_lease_s=20, probe_grace_s=5)
        limit_outcome = {"code": c.PLAN_LIMIT, "limit": c.limit_signal("connection", "test.limit")}
        # Two ordinary requests start while closed; first opens the breaker at t=0.
        self.assertTrue(breaker.admit("subscription:A", "m", "t1")["admitted"])
        self.assertTrue(breaker.admit("subscription:A", "m", "t2")["admitted"])
        self.assertEqual(breaker.record("subscription:A", "m", "t1", limit_outcome), "opened")
        # At t=1 cooldown expires; recovery probe starts with deadline_s=600 (lease until t0 + 606).
        clock.advance(1)
        p1 = breaker.admit("subscription:A", "m", "t3", deadline_s=600)
        self.assertTrue(p1["admitted"] and p1["probe"] is not None)
        self.assertEqual(breaker.admit("subscription:A", "m", "t4")["code"], c.PROBE_IN_FLIGHT)
        # At t=2 older ordinary request reports PLAN_LIMIT (probe=None): breaker reopens until t0 + 4,
        # but p1's active lease is preserved so no overlapping probe is admitted at t0 + 4.
        clock.advance(1)
        self.assertEqual(breaker.record("subscription:A", "m", "t2", limit_outcome), "opened")
        self.assertEqual(breaker.admit("subscription:A", "m", "t4")["code"], c.BREAKER_OPEN)
        clock.advance(2)  # t0 + 4: new cooldown expired, p1 still running until t0 + 606
        refused = breaker.admit("subscription:A", "m", "t4")
        self.assertEqual((refused["code"], refused["retry_at"]), (c.PROBE_IN_FLIGHT, t0 + 606.0))
        # When p1 finishes cleanly, it must NOT close the newer OPEN generation; it releases its lease.
        self.assertEqual(breaker.record("subscription:A", "m", "t3", {"code": None}, p1["probe"]), "probe_released")
        self.assertEqual(breaker.state("subscription:A"), "half_open")
        # Now a fresh probe p2 is admitted with zero overlap, and p2 succeeding closes the breaker.
        p2 = breaker.admit("subscription:A", "m", "t4", deadline_s=10)
        self.assertTrue(p2["admitted"] and p2["probe"] is not None and p2["probe"] != p1["probe"])
        self.assertEqual(breaker.record("subscription:A", "m", "t4", {"code": None}, p2["probe"]), "closed")
        self.assertEqual(breaker.state("subscription:A"), "closed")

        # Overflowing deadline_s + probe_grace_s saturates to finite float max instead of raising through RouteService.
        huge_breaker = ConnectionBreaker(clock, cooldown_s=1, probe_grace_s=1e308)
        huge_breaker.record("subscription:H", "m", "t1", limit_outcome)
        clock.advance(1)
        self.assertTrue(math.isfinite(huge_breaker.probe_lease_s(1e308)))
        svc = RouteService(
            {"codex": type("_Ok", (), {"run": staticmethod(lambda req, _d: c.result(req["request_id"], None, text="ok"))})()},
            huge_breaker,
            clock,
        )
        res = svc.handle({
            "contract": c.CONTRACT_VERSION, "request_id": "huge-1", "tenant": "t1",
            "prompt": "hi", "deadline_s": 1e308,
            "route": {"engine": "codex", "model": "m", "connection": {"kind": "subscription", "id": "H"}},
        })
        self.assertEqual((res["status"], res["code"], res["breaker_effect"]), ("ok", None, "closed"))

        # clock==1e308 + deadline_s==1e308 through RouteService handle() and prepare_in_process() never raises.
        for use_prepare in (False, True):
            with self.subTest(use_prepare=use_prepare):
                big_clock = FakeClock(8e307)
                big_breaker = ConnectionBreaker(big_clock, cooldown_s=1e307, short_fault_s=1e308)
                big_breaker.record("subscription:B", "m", "t1", limit_outcome)
                big_clock.now = 1e308
                ok_adapter = type(
                    "_Ok", (), {
                        "run": staticmethod(lambda req, _d: c.result(req["request_id"], None, text="ok")),
                        "prepare_run": staticmethod(
                            lambda req, _d: (None, lambda: c.result(req["request_id"], None, text="ok"), lambda: None)
                        ),
                    }
                )()
                svc_big = RouteService({"codex": ok_adapter}, big_breaker, big_clock)
                req_big = {
                    "contract": c.CONTRACT_VERSION, "request_id": "big-1", "tenant": "t1",
                    "prompt": "hi", "deadline_s": 1e308,
                    "route": {"engine": "codex", "model": "m", "connection": {"kind": "subscription", "id": "B"}},
                }
                if use_prepare:
                    early_b, done_b = svc_big.prepare_in_process(req_big)
                    res_big = early_b if early_b is not None else done_b()
                else:
                    res_big = svc_big.handle(req_big)
                self.assertEqual((res_big["status"], res_big["code"], res_big["breaker_effect"]), ("ok", None, "closed"))

        # At sys.float_info.max and 1e308, probe exclusivity and short-fault refusals stay active with finite retry_at.
        for now_val in (1e308, sys.float_info.max):
            with self.subTest(now_val=now_val):
                clk = FakeClock(now_val)
                brk = ConnectionBreaker(clk, cooldown_s=1, short_fault_s=1e308)
                brk.record("subscription:M", "m", "t1", limit_outcome)
                self.assertTrue(now_val < brk._keys[("subscription:M",)]["open_until"])
                if now_val < sys.float_info.max:
                    self.assertTrue(math.isfinite(brk._keys[("subscription:M",)]["open_until"]))
                brk._keys[("subscription:M",)]["open_until"] = now_val  # cooldown elapsed
                first = brk.admit("subscription:M", "m", "t1", deadline_s=10.0)
                second = brk.admit("subscription:M", "m", "t2", deadline_s=10.0)
                self.assertTrue(first["admitted"] and first["probe"] is not None)
                self.assertEqual((second["admitted"], second["code"]), (False, c.PROBE_IN_FLIGHT))
                json.dumps(second, allow_nan=False)
                brk.record("subscription:S", "m", "t1", {"code": c.SHORT_FAULT})
                if now_val < sys.float_info.max:
                    self.assertTrue(math.isfinite(brk._next_sweep))
                    self.assertTrue(math.isfinite(brk._short[("subscription:S", "m", "t1")]))
                sf = brk.admit("subscription:S", "m", "t1")
                self.assertEqual((sf["admitted"], sf["code"]), (False, c.SHORT_FAULT))
                json.dumps(sf, allow_nan=False)

    def test_route_limits_rejects_str_subclasses_and_non_str_keys(self) -> None:
        class SubStr(str):
            pass

        class SubList(list):
            pass

        valid_fb = {"engine": "codex", "model": "gpt-5", "connection": {"kind": "subscription", "id": "sub-1"}}
        ok = route_limits.validate_limits({"on_limit": "fallback", "fallback": [valid_fb]})
        self.assertEqual(len(ok["fallback"]), 1)
        nested_sub_fb = {SubStr("engine"): "codex", "model": "gpt-5",
                         "connection": {"kind": "subscription", "id": "sub-1"}}
        cases = (
            ({SubStr("on_limit"): "ask"}, "route.limits"),
            ({"on_limit": SubStr("ask")}, "route.limits.on_limit"),
            ({"on_limit": "ask", "fallback": SubList()}, "route.limits.fallback"),
            ({"on_limit": "ask", "fallback": [nested_sub_fb]}, "route.limits.fallback entry"),
        )
        for bad, expected_detail in cases:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(c.RouteError) as caught:
                    route_limits.validate_limits(bad)
                self.assertEqual((caught.exception.code, caught.exception.detail), (c.REQUEST_INVALID, expected_detail))

    def test_mcp_fs_read_bounded_handles_short_reads_and_enforces_cap(self) -> None:
        with tempfile.TemporaryFile() as fh:
            payload = b"0123456789abcdef" * 100
            fh.write(payload)
            fh.flush()
            fh.seek(0)
            real_read = os.read

            def short_read(fd: int, n: int) -> bytes:
                return real_read(fd, min(n, 7))

            with mock.patch.object(_mcp_fs.os, "read", side_effect=short_read):
                got = _mcp_fs._read_bounded(fh.fileno(), len(payload))
            self.assertEqual(got, payload)
            fh.seek(0)
            with mock.patch.object(_mcp_fs.os, "read", side_effect=short_read):
                with self.assertRaises(c.RouteError) as caught:
                    _mcp_fs._read_bounded(fh.fileno(), len(payload) - 1)
            self.assertEqual(caught.exception.detail, "mcp_config_untrusted")


if __name__ == "__main__":
    unittest.main()
