"""Bounded OpenAI-compatible SSE, NDJSON and JSON streaming through the egress broker."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
import json
import math
import socket
import threading
import time
from types import MappingProxyType
from typing import NamedTuple

from recursion_core.child_env import egress_broker as _broker
from recursion_core.child_env.egress_broker import (
    AuthProvider, EgressBroker, EgressCancelled, EgressTarget, EgressTimeout, Resolver,
    StalePooledWriteError,
)
from recursion_core.routes import contract as c, serving_profile as sp, usage as u
from recursion_core.routes.engines._http_framing import (
    StreamError, StreamProtocolError, _chunk_size, _is_chunked, _parse_response_head, strict_json,
)
from recursion_core.routes.engines._local_uds_helpers import (
    error_details as _error_details, finish_reason as _finish_reason, is_mapping as _is_mapping,
    usage_counts as _usage_counts,
)

__all__ = [
    "DEFAULT_LIMITS", "LLAMA_SERVER_PROFILE", "LOCAL_ENGINE_PROFILES", "LocalEngineProfile",
    "LocalUdsClient", "StreamCancelled", "StreamChunk", "StreamError", "StreamHttpError",
    "StreamLimitExceeded", "StreamLimits", "StreamProtocolError", "StreamTimeout",
    "ToolCallDelta", "resolve_local_profile",
]

LLAMA_SERVER_PROFILE = sp.Profile(
    "llama_server_v1", "vllm_apc", 0, 64, 1800, True,
    min_tokens=16, block_tokens=16, holdback_tokens=1, lookback_blocks=0,
    cache_mode="apc_block", ttl_lifetime="idle_model",
)


@dataclass(frozen=True, slots=True)
class LocalEngineProfile:
    """Local inference server profile bound to a ``serving_profile.Profile``."""

    engine_kind: str
    serving_profile: sp.Profile
    default_path: str = "/v1/chat/completions"
    supports_stream_usage: bool = True
    extra_body: tuple[tuple[str, object], ...] = ()


LOCAL_ENGINE_PROFILES: Mapping[str, LocalEngineProfile] = MappingProxyType({
    "llama_server": LocalEngineProfile("llama_server", LLAMA_SERVER_PROFILE, extra_body=(("cache_prompt", True),)),
    "vllm": LocalEngineProfile("vllm", sp.PROFILES["vllm_apc_v1"]),
    "sglang": LocalEngineProfile("sglang", sp.PROFILES["sglang_radix_v1"]),
})
_LOCAL_ALIASES = {"llama_server": "llama_server", "llama-server": "llama_server",
                  "llamacpp": "llama_server", "vllm": "vllm", "sglang": "sglang"}


def resolve_local_profile(kind: object) -> LocalEngineProfile:
    """Return the ``LocalEngineProfile`` for ``llama_server``, ``vllm``, or ``sglang``."""
    if not isinstance(kind, str) or not kind:
        raise ValueError("local engine kind must be a non-empty string")
    key = _LOCAL_ALIASES.get(kind.strip().lower())
    if key is None:
        raise ValueError(f"unsupported local engine kind: {kind[:64]!r}")
    return LOCAL_ENGINE_PROFILES[key]


@dataclass(frozen=True, slots=True)
class StreamLimits:
    """Hard bounds for streaming HTTP responses and cancellation responsiveness."""

    max_line_bytes: int = 256 * 1024
    max_payload_bytes: int = 8 * 1024 * 1024
    max_header_bytes: int = 64 * 1024
    connect_timeout_s: float = 5.0
    read_poll_s: float = 0.05

    def __post_init__(self) -> None:
        for name in ("max_line_bytes", "max_payload_bytes", "max_header_bytes"):
            val = getattr(self, name)
            if type(val) is not int or val < 1:
                raise ValueError(f"{name} must be a positive integer")
        for name in ("connect_timeout_s", "read_poll_s"):
            val = getattr(self, name)
            if not c.finite_number(val) or not 0 < val <= threading.TIMEOUT_MAX:  # a longer wait overflows settimeout
                raise ValueError(f"{name} must be a finite positive number")


DEFAULT_LIMITS = StreamLimits()


class ToolCallDelta(NamedTuple):
    index: int
    call_id: str | None
    name: str | None
    arguments_delta: str


class StreamChunk(NamedTuple):
    kind: str
    text: str = ""
    tool_call: ToolCallDelta | None = None
    usage: dict[str, int] | None = None
    finish_reason: str | None = None
    error_code: str | None = None
    status_code: int | None = None
    retry_after_s: float | None = None


class StreamCancelled(StreamError):
    """Stream aborted because ``cancel_event`` was set."""


class StreamTimeout(StreamError):
    """Stream aborted because ``deadline_at`` elapsed."""


class StreamLimitExceeded(StreamError):
    """Response exceeded header, line, or total payload byte bounds."""


class StreamHttpError(StreamError):
    """Non-2xx HTTP status returned by the inference endpoint."""

    def __init__(self, status_code: int, error_type: str | None = None,
                 retry_after_s: float | None = None, message: str = "") -> None:
        error_type, message = error_type[:64] if error_type else error_type, message[:256]  # the endpoint's own text
        super().__init__(f"http {status_code}" + (f" ({error_type})" if error_type else ""))
        self.status_code, self.error_type = status_code, error_type
        self.retry_after_s, self.message = retry_after_s, message


def _shut_socket(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        try: sock.close()
        except OSError: pass


def _conn_tokens(raw: str | None) -> frozenset[str]:
    return frozenset(tok.strip().lower() for tok in raw.split(",") if tok.strip()) if raw else frozenset()


def _release_or_shut(broker: object, sock: socket.socket | None, target: EgressTarget | None, *,
                     reusable: bool, ssl_context: _broker.ssl.SSLContext | None, clock: Callable[[], float]) -> None:
    if sock is None: return
    release_fn = getattr(broker, "release_socket", None)
    if target is not None and callable(release_fn):
        try: release_fn(sock, target, reusable=reusable, ssl_context=ssl_context, clock=clock); return
        except OSError: pass
        except BaseException: _shut_socket(sock); raise
    _shut_socket(sock)


def _check_cancel_and_deadline(cancel_event: threading.Event | None, deadline_at: float | None,
                               clock: Callable[[], float], stage: str) -> float | None:
    if cancel_event is not None and cancel_event.is_set():
        raise StreamCancelled(f"stream cancelled {stage}")
    if deadline_at is None:
        return None
    remaining = deadline_at - clock() if c.finite_number(deadline_at) else 0.0
    if not remaining > 0:  # NaN too: a deadline or a clock that bounds nothing has passed, as in base.read_message
        raise StreamTimeout(f"stream deadline exceeded {stage}")
    return remaining


def _current_timeout(sock: socket.socket) -> float | None:
    """``sock``'s finite positive timeout, else None, so ``_fill`` skips a ``settimeout`` that changes nothing."""
    try: current = sock.gettimeout()
    except (OSError, AttributeError): return None
    if isinstance(current, bool) or not isinstance(current, (int, float)): return None
    return float(current) if math.isfinite(current) and current > 0 else None


class _BoundedSocketReader:
    """Poll-friendly raw socket reader enforcing cancel_event, deadlines, and byte caps."""

    def __init__(self, sock: socket.socket, limits: StreamLimits, clock: Callable[[], float],
                 cancel_event: threading.Event | None, deadline_at: float | None) -> None:
        self._sock, self._limits, self._clock = sock, limits, clock
        self._cancel, self._deadline = cancel_event, deadline_at
        self._buf: bytes | bytearray = bytearray()
        self._pos, self._eof = 0, False
        self._last_timeout: float | None = _current_timeout(sock)  # a pooled socket already has read_poll_s
        self.http_version = ""
        self.framed = self.body_complete = self.ambiguous_framing = False

    @property
    def eof(self) -> bool: return self._eof
    @property
    def has_leftover_bytes(self) -> bool: return self._pos < len(self._buf)

    def _check_control(self) -> float:
        remaining = _check_cancel_and_deadline(self._cancel, self._deadline, self._clock, "during read")
        return self._limits.read_poll_s if remaining is None else min(remaining, self._limits.read_poll_s)

    def _fill(self, max_chunk: int = 16384) -> bool:
        if self._eof:
            return False
        while True:
            to = self._check_control()
            if (self._last_timeout is None or to < self._last_timeout or (to - self._last_timeout) > 0.005
                    or to < self._limits.read_poll_s):
                self._sock.settimeout(to)
                self._last_timeout = to
            try:
                data = self._sock.recv(max_chunk)
            except (TimeoutError, socket.timeout):
                continue
            if not data:
                self._eof = True
                return False
            # Use recv's bytes directly. Only split framing fields need a growable buffer.
            if not self._buf:
                self._buf = data
            else:
                if self._pos or type(self._buf) is bytes:
                    self._buf = bytearray(memoryview(self._buf)[self._pos:])
                self._buf.extend(data)
            self._pos = 0
            return True

    def _take(self, count: int, skip: int = 0) -> bytes:
        buf, start = self._buf, self._pos
        end = start + count
        self._pos = end + skip
        if self._pos == len(buf):
            self._buf, self._pos = b"", 0
        return buf[start:end] if type(buf) is bytes else bytes(memoryview(buf)[start:end])

    def read_headers(self) -> tuple[int, dict[str, str]]:
        scan = self._pos
        while (sep := self._buf.find(b"\r\n\r\n", scan)) < 0:
            size = len(self._buf) - self._pos
            if size > self._limits.max_header_bytes:
                raise StreamLimitExceeded("http response headers exceeded limit")
            scan = max(0, size - 3)
            if not self._fill():
                raise StreamProtocolError("eof before http response headers completed")
        raw_head = self._take(sep - self._pos, 4)
        if len(raw_head) > self._limits.max_header_bytes:
            raise StreamLimitExceeded("http response headers exceeded limit")
        self.http_version, status, headers = _parse_response_head(raw_head)
        self._content_length(headers)
        _is_chunked(headers)
        return status, headers

    def _content_length(self, headers: Mapping[str, str]) -> int | None:
        if "content-length" not in headers:
            return None
        ambiguous = "transfer-encoding" in headers
        raw = headers["content-length"]
        value = raw.strip(" \t")
        if not ambiguous:
            if "," in raw:
                values = {part.strip(" \t") for part in raw.split(",")}
                if not all(v.isascii() and v.isdigit() for v in values):
                    raise StreamProtocolError("invalid content-length")
                ambiguous = len(values) > 1
                value = values.pop()
            elif not value.isascii() or not value.isdigit():
                raise StreamProtocolError("invalid content-length")
        self.ambiguous_framing = ambiguous
        if ambiguous:
            raise StreamProtocolError("ambiguous http response framing")
        try:
            return int(value)
        except ValueError:
            raise StreamProtocolError("invalid content-length") from None

    def read_exact(self, count: int) -> bytes:
        if count < 0:
            count = max(0, len(self._buf) - self._pos + count)
        while (missing := count - (len(self._buf) - self._pos)) > 0:
            if not self._fill(min(16384, missing)):
                raise StreamProtocolError("unexpected eof in http body")
        return self._take(count)

    def read_crlf_line(self, max_bytes: int) -> bytes:
        scan = self._pos
        while (pos := self._buf.find(b"\r\n", scan)) < 0:
            size = len(self._buf) - self._pos
            if size > max_bytes + 2:
                raise StreamLimitExceeded("chunk framing line exceeded limit")
            scan = max(0, size - 1)
            if not self._fill():
                raise StreamProtocolError("unexpected eof in chunked stream")
        if pos - self._pos > max_bytes:
            raise StreamLimitExceeded("chunk framing line exceeded limit")
        return self._take(pos - self._pos, 2)

    def _drain_remaining(self, count: int, *, mark_complete: bool = False) -> Iterator[bytes]:
        if count == 0 and mark_complete:
            self.body_complete = True
        while count > 0:
            if not self._buf and not self._fill(min(16384, count)):
                raise StreamProtocolError("unexpected eof in http body")
            take = min(len(self._buf) - self._pos, count)
            piece = self._take(take)
            count -= take
            if count == 0 and mark_complete:
                self.body_complete = True
            yield piece

    def iter_body_chunks(self, headers: Mapping[str, str]) -> Iterator[bytes]:
        if self.ambiguous_framing:
            raise StreamProtocolError("ambiguous http response framing")
        expected = self._content_length(headers)
        max_payload, total = self._limits.max_payload_bytes, 0
        spare = self._limits.max_header_bytes  # for every chunk extension and trailer line of this body together
        self.body_complete = False
        if _is_chunked(headers):
            self.framed = True
            while True:
                line = self.read_crlf_line(1024)
                chunk_len = _chunk_size(line)
                spare -= max(0, len(line) - 16)
                while chunk_len == 0 and spare >= 0 and (line := self.read_crlf_line(4096)):
                    spare -= len(line) + 2
                if spare < 0:
                    raise StreamLimitExceeded("http chunk framing exceeded limit")
                if chunk_len == 0:
                    self.body_complete = True
                    return
                if total + chunk_len > max_payload:
                    raise StreamLimitExceeded("http response payload exceeded limit")
                total += chunk_len
                yield from self._drain_remaining(chunk_len)
                if self.read_exact(2) != b"\r\n":
                    raise StreamProtocolError("missing crlf after chunk body")
        if expected is not None:
            self.framed = True
            if expected > max_payload:
                raise StreamLimitExceeded("http content-length exceeded limit")
            yield from self._drain_remaining(expected, mark_complete=True)
            return
        self.framed = False
        while self.has_leftover_bytes or self._fill():
            piece = self._take(len(self._buf) - self._pos)
            total += len(piece)
            if total > max_payload:
                raise StreamLimitExceeded("http response payload exceeded limit")
            yield piece

    def drain_framed_tail(self, line_iter: Iterator[tuple[bytes, bool]], *, max_bytes: int = 1024, budget_s: float = 0.05) -> bool:
        """Finish consuming terminating chunked/Content-Length framing after ``[DONE]``."""
        if not self.framed:
            return False
        saved_deadline = self._deadline
        short_deadline = self._clock() + budget_s
        self._deadline = short_deadline if saved_deadline is None else min(saved_deadline, short_deadline)
        tail = 0
        try:
            for raw_line, _had_lf in line_iter:
                tail += len(raw_line) + 1
                if tail > max_bytes or raw_line.strip():
                    return False
        except (StreamError, OSError):
            return False
        finally:
            self._deadline = saved_deadline
        return self.body_complete and not self._eof and not self.has_leftover_bytes


def _parse_retry_after(raw: str | None) -> float | None:
    if not raw or "_" in raw:  # float() reads "1_0" as 10
        return None
    try:
        val = float(raw.strip())
    except ValueError:
        return None
    return val if math.isfinite(val) and val > 0 else None


def _extract_usage(raw: object) -> dict[str, int] | None:
    return _usage_counts(raw, u.whole) if _is_mapping(raw) else None


def _collect_block_chunks(block: Mapping[str, object], chunks: list[StreamChunk]) -> None:
    content = block.get("content")
    if isinstance(content, str) and content:
        chunks.append(StreamChunk("text_delta", text=content))
    raw_tcs = block.get("tool_calls")
    if isinstance(raw_tcs, list):
        for pos, tc in enumerate(raw_tcs):
            if not _is_mapping(tc):
                continue
            index, call_id, fn = tc.get("index"), tc.get("id"), tc.get("function")
            name, args = (fn.get("name"), fn.get("arguments")) if _is_mapping(fn) else (None, "")
            call = ToolCallDelta(index if type(index) is int else pos, call_id if isinstance(call_id, str) else None,
                                 name if isinstance(name, str) else None, args if isinstance(args, str) else "")
            chunks.append(StreamChunk("tool_call_delta", tool_call=call))


def _chunks_from_event_object(obj: Mapping[str, object]) -> tuple[list[StreamChunk], str | None, bool]:
    chunks: list[StreamChunk] = []
    choice_reason = None
    err = obj.get("error")
    if _is_mapping(err):
        etype, msg = _error_details(err)
        status = err.get("status")
        raise StreamHttpError(status if type(status) is int and 400 <= status <= 599 else 500, etype, None, msg)
    choices = obj.get("choices")
    if isinstance(choices, list) and choices and _is_mapping(choices[0]):
        first = choices[0]
        for key in ("delta", "message"):
            block = first.get(key)
            if _is_mapping(block):
                _collect_block_chunks(block, chunks)
        choice_reason = first.get("finish_reason")
    elif _is_mapping(message := obj.get("message")):
        _collect_block_chunks(message, chunks)
    elif _is_mapping(delta := obj.get("delta")):
        delta_text = delta.get("text")
        if isinstance(delta_text, str) and delta_text:
            chunks.append(StreamChunk("text_delta", text=delta_text))
    finish_reason = _finish_reason(obj, choice_reason)
    usage = _extract_usage(obj.get("usage"))
    if usage is not None:
        chunks.append(StreamChunk("usage", usage=usage))
    return chunks, finish_reason, obj.get("done") is True or finish_reason is not None


def _iter_lines(body_chunks: Iterator[bytes], max_line_bytes: int) -> Iterator[tuple[bytes, bool]]:
    """Yield ``(line_bytes, terminated_by_lf)`` enforcing ``max_line_bytes``."""
    pending = bytearray()
    for piece in body_chunks:
        if type(piece) is not bytes:
            piece = bytes(piece)
        start = 0
        while (nl := piece.find(b"\n", start)) >= 0:
            if nl - start + len(pending) > max_line_bytes:
                raise StreamLimitExceeded("stream line exceeded limit")
            if pending:
                pending.extend(piece[:nl])
                line = bytes(pending)
                pending.clear()
            else:
                line = piece[start:nl]
            yield (line.rstrip(b"\r"), True) if line else (b"", True)
            start = nl + 1
        if start < len(piece):
            if len(piece) - start + len(pending) > max_line_bytes:
                raise StreamLimitExceeded("stream line exceeded limit")
            pending.extend(piece[start:])
    if pending:
        yield bytes(pending).rstrip(b"\r"), False


def _raise_http_error(status_code: int, headers: Mapping[str, str], reader: _BoundedSocketReader) -> None:
    body = bytearray()
    try:
        for piece in reader.iter_body_chunks(headers):
            if len(body) < 65536:
                body.extend(piece[:65536 - len(body)])
    except (StreamCancelled, StreamTimeout):
        raise
    except (StreamError, OSError):  # a reset inside the body does not undo the status already read
        pass
    err_type, msg = None, ""
    raw_body = body.decode("utf-8", "replace").strip()
    if raw_body.startswith("{"):
        try:
            parsed = strict_json(raw_body)
        except ValueError:
            parsed = None
        if isinstance(parsed, Mapping):
            err = parsed.get("error")
            if _is_mapping(err):
                err_type, msg = _error_details(err)
            elif isinstance(err, str):
                err_type = err
    raise StreamHttpError(status_code, err_type, _parse_retry_after(headers.get("retry-after")), msg)


def _request_path(target: EgressTarget, local_profile: LocalEngineProfile | None) -> str:
    if target.path and target.path != "/":
        if target.path.endswith(("/v1", "/v1/")):
            return target.path.rstrip("/") + "/chat/completions"
        return target.path
    return local_profile.default_path if local_profile is not None else "/v1/chat/completions"


def _apply_stream_usage_option(body_dict: dict[str, object], req_path: str, host: str,
                               local_profile: LocalEngineProfile | None) -> None:
    if body_dict.get("stream") is not True:
        return
    if local_profile is not None:
        want = local_profile.supports_stream_usage
    else:
        clean_path = req_path.split("?", 1)[0].rstrip("/").lower()
        want = clean_path.endswith("/chat/completions") and host.lower() != "api.anthropic.com"
    if not want:
        return
    existing = body_dict.get("stream_options")
    if existing is None:
        body_dict["stream_options"] = {"include_usage": True}
    elif isinstance(existing, Mapping):
        merged = dict(existing)
        merged.setdefault("include_usage", True)
        body_dict["stream_options"] = merged


def _parse_json_frame(data: str) -> tuple[list[StreamChunk], str | None, bool]:
    try:
        parsed = strict_json(data)
    except ValueError:
        raise StreamProtocolError("stream frame is not valid json") from None
    if not _is_mapping(parsed):
        raise StreamProtocolError("stream frame must be a json object")
    return _chunks_from_event_object(parsed)


class LocalUdsClient:
    """Stdlib streaming OpenAI-compatible client over UDS, loopback HTTP, or allowlisted HTTPS."""

    def __init__(self, *, broker: EgressBroker | None = None, limits: StreamLimits = DEFAULT_LIMITS,
                 clock: Callable[[], float] = time.monotonic, ssl_context: _broker.ssl.SSLContext | None = None) -> None:
        if type(limits) is not StreamLimits:
            raise TypeError("limits must be a StreamLimits")
        self._owns_broker = broker is None
        self._broker = broker if broker is not None else EgressBroker()
        self._limits, self._clock, self._ssl_context = limits, clock, ssl_context

    @property
    def broker(self) -> EgressBroker: return self._broker

    def close(self) -> None:
        if self._owns_broker:
            close_fn = getattr(self._broker, "close", None)
            if callable(close_fn): close_fn()

    def __enter__(self) -> LocalUdsClient: return self
    def __exit__(self, *exc: object) -> None: self.close()

    def _open_for_stream(
        self, endpoint: str, *, connect_timeout: float, proxy_env: Mapping[str, str] | None,
        resolver: Resolver | None, cancel_event: threading.Event | None, allow_pooled: bool,
    ) -> tuple[socket.socket, EgressTarget, bool]:
        try:
            sock, target = self._broker.open_socket(
                endpoint, timeout_s=connect_timeout, env=proxy_env, resolver=resolver,
                ssl_context=self._ssl_context, cancel_event=cancel_event, clock=self._clock,
                allow_pooled=allow_pooled,
            )
        except EgressCancelled:
            raise StreamCancelled("stream cancelled during connect") from None
        except (EgressTimeout, TimeoutError, socket.timeout):
            if cancel_event is not None and cancel_event.is_set():
                raise StreamCancelled("stream cancelled during connect") from None
            raise StreamTimeout("stream deadline exceeded during connect") from None
        try:
            take_flag = getattr(self._broker, "take_pooled_flag", None)
            was_pooled = bool(take_flag(sock)) if callable(take_flag) else False
        except BaseException:
            _release_or_shut(self._broker, sock, target, reusable=False, ssl_context=self._ssl_context, clock=self._clock)
            raise
        return sock, target, was_pooled

    def _write_for_stream(
        self, sock: socket.socket, target: EgressTarget, req_path: str, req_headers: dict[str, str],
        body_bytes: bytes, *, auth_provider: AuthProvider | None, cancel_event: threading.Event | None,
        write_timeout: float, track_zero_send: bool,
    ) -> None:
        try:
            self._broker.write_http_request(
                sock, target, "POST", req_path, req_headers, body_bytes,
                auth_provider=auth_provider, cancel_event=cancel_event,
                timeout_s=write_timeout, clock=self._clock, track_zero_send=track_zero_send,
            )
        except EgressCancelled:
            raise StreamCancelled("stream cancelled during write") from None
        except (EgressTimeout, TimeoutError, socket.timeout):
            if cancel_event is not None and cancel_event.is_set():
                raise StreamCancelled("stream cancelled during write") from None
            raise StreamTimeout("stream deadline exceeded during write") from None

    @staticmethod
    def _can_reuse(reader: _BoundedSocketReader, resp_headers: Mapping[str, str],
                   want_keepalive: bool, cancel_event: threading.Event | None) -> bool:
        return (
            want_keepalive and reader.http_version == "HTTP/1.1"
            and "close" not in _conn_tokens(resp_headers.get("connection"))
            and not reader.ambiguous_framing and reader.framed and reader.body_complete
            and not reader.eof and not reader.has_leftover_bytes
            and (cancel_event is None or not cancel_event.is_set())
        )

    def stream_chat_completion(
        self, endpoint: str, payload: Mapping[str, object], *,
        headers: Mapping[str, str] | tuple[tuple[str, str], ...] = (),
        auth_provider: AuthProvider | None = None, cancel_event: threading.Event | None = None,
        deadline_at: float | None = None, proxy_env: Mapping[str, str] | None = None,
        local_engine: str | None = None, resolver: Resolver | None = None,
    ) -> Iterator[StreamChunk]:
        """Validate ``endpoint`` via ``EgressBroker`` and yield typed ``StreamChunk`` items."""
        rem_pre = _check_cancel_and_deadline(cancel_event, deadline_at, self._clock, "before connect")
        local_profile = resolve_local_profile(local_engine) if local_engine is not None else None
        body_dict = dict(payload)
        body_dict.setdefault("stream", True)
        if local_profile is not None:
            for key, val in local_profile.extra_body:
                body_dict.setdefault(key, val)
        req_headers = dict(headers)
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["content-type"] = "application/json"
        broker_has_pool = getattr(self._broker, "pool", None) is not None
        explicit_conn = next((req_headers[k] for k in req_headers if k.lower() == "connection"), None)
        if explicit_conn is None:
            want_keepalive = broker_has_pool
            req_headers["connection"] = "keep-alive" if want_keepalive else "close"
        else:
            want_keepalive = broker_has_pool and "close" not in _conn_tokens(explicit_conn)
        connect_timeout = self._limits.connect_timeout_s if rem_pre is None else min(self._limits.connect_timeout_s, rem_pre)
        sock, target, was_pooled = self._open_for_stream(
            endpoint, connect_timeout=connect_timeout, proxy_env=proxy_env,
            resolver=resolver, cancel_event=cancel_event, allow_pooled=want_keepalive,
        )
        reusable = False
        try:
            rem_post = _check_cancel_and_deadline(cancel_event, deadline_at, self._clock, "after connect")
            write_timeout = self._limits.connect_timeout_s if rem_post is None else min(self._limits.connect_timeout_s, rem_post)
            req_path = _request_path(target, local_profile)
            _apply_stream_usage_option(body_dict, req_path, target.host, local_profile)
            raw_tools = body_dict.get("tools")
            if type(raw_tools) is bytes:
                body_dict = {k: v for k, v in body_dict.items() if k != "tools"}
            body_bytes = json.dumps(body_dict, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
            if type(raw_tools) is bytes:
                body_bytes = b"".join((body_bytes[:-1], b',"tools":' if len(body_bytes) > 2 else b'"tools":', raw_tools, b"}"))
            try:
                self._write_for_stream(
                    sock, target, req_path, req_headers, body_bytes, auth_provider=auth_provider,
                    cancel_event=cancel_event, write_timeout=write_timeout, track_zero_send=was_pooled,
                )
            except StalePooledWriteError:
                _shut_socket(sock)
                sock = None
                rem_retry = _check_cancel_and_deadline(cancel_event, deadline_at, self._clock, "before connect")
                retry_to = self._limits.connect_timeout_s if rem_retry is None else min(self._limits.connect_timeout_s, rem_retry)
                sock, target, _ = self._open_for_stream(
                    endpoint, connect_timeout=retry_to, proxy_env=proxy_env,
                    resolver=resolver, cancel_event=cancel_event, allow_pooled=False,
                )
                rem_w = _check_cancel_and_deadline(cancel_event, deadline_at, self._clock, "after connect")
                write_timeout = self._limits.connect_timeout_s if rem_w is None else min(self._limits.connect_timeout_s, rem_w)
                self._write_for_stream(
                    sock, target, req_path, req_headers, body_bytes, auth_provider=auth_provider,
                    cancel_event=cancel_event, write_timeout=write_timeout, track_zero_send=False,
                )
            reader = _BoundedSocketReader(sock, self._limits, self._clock, cancel_event, deadline_at)
            status_code, resp_headers = reader.read_headers()
            if status_code < 200 or status_code >= 300:
                _raise_http_error(status_code, resp_headers, reader)
            ctype = resp_headers.get("content-type", "").lower()
            is_sse, is_ndjson = "text/event-stream" in ctype, ("ndjson" in ctype or "jsonl" in ctype)
            if not is_sse and not is_ndjson and "application/json" in ctype:
                raw_json = b"".join(reader.iter_body_chunks(resp_headers))
                try:
                    json_text = raw_json.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise StreamProtocolError("invalid_utf8_json") from exc
                chunks, finish, done = _parse_json_frame(json_text)
                if not (chunks or done):  # any other 200 object is no completion: never an empty success
                    raise StreamProtocolError("truncated_stream")
                yield from chunks
                yield StreamChunk("done", finish_reason=finish or "stop")
                reusable = self._can_reuse(reader, resp_headers, want_keepalive, cancel_event)
                return
            ka_cand = want_keepalive and reader.http_version == "HTTP/1.1" and "close" not in _conn_tokens(resp_headers.get("connection"))
            drained_clean = yield from self._parse_event_stream(
                reader, resp_headers, is_sse=is_sse, cancel_event=cancel_event, drain_tail=ka_cand,
            )
            reusable = drained_clean and self._can_reuse(reader, resp_headers, want_keepalive, cancel_event)
        finally:
            _release_or_shut(self._broker, sock, target, reusable=reusable, ssl_context=self._ssl_context, clock=self._clock)

    def _parse_event_stream(self, reader: _BoundedSocketReader, resp_headers: Mapping[str, str], *,
                            is_sse: bool, cancel_event: threading.Event | None,
                            drain_tail: bool = False) -> Iterator[StreamChunk]:
        last_finish: str | None = None
        completed = False
        sse_data: str | list[str] | None = None
        sse_bytes = 0
        line_iter = _iter_lines(reader.iter_body_chunks(resp_headers), self._limits.max_line_bytes)
        for raw_line, had_lf in line_iter:
            if cancel_event is not None and cancel_event.is_set():
                raise StreamCancelled("stream cancelled")
            if not raw_line:
                if sse_data is None:
                    continue
                payload = sse_data if isinstance(sse_data, str) else "\n".join(sse_data)
                sse_data = None
                sse_bytes = 0
                if payload == "[DONE]":
                    yield StreamChunk("done", finish_reason=last_finish or "stop")
                    return reader.drain_framed_tail(line_iter) if drain_tail else False
            else:
                try:
                    line = raw_line.decode("utf-8")
                except UnicodeDecodeError:
                    raise StreamProtocolError("non-utf8 stream line") from None
                if line.startswith("data:"):
                    if not had_lf:
                        raise StreamProtocolError("truncated_stream")
                    piece = line[6:] if line.startswith("data: ") else line[5:]
                    sse_bytes += len(piece) + 1
                    if sse_bytes > self._limits.max_line_bytes:
                        raise StreamLimitExceeded("sse event exceeded limit")
                    if sse_data is None:
                        sse_data = piece
                    elif isinstance(sse_data, str):
                        sse_data = [sse_data, piece]
                    else:
                        sse_data.append(piece)
                    continue
                if line.startswith(":") or (is_sse and line.startswith(("event:", "id:", "retry:"))):
                    continue
                if is_sse or sse_data is not None:
                    raise StreamProtocolError("malformed sse stream line")
                payload = line.strip()
            chunks, finish, done_flag = _parse_json_frame(payload)
            if finish is not None:
                last_finish = finish
            completed = completed or done_flag
            yield from chunks
        if sse_data is not None or not completed:
            raise StreamProtocolError("truncated_stream")
        yield StreamChunk("done", finish_reason=last_finish or "stop")
        return True
