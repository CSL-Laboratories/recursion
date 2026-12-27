"""The MCP client's protocol core over a pair of byte streams (stdio framing: one JSON-RPC message per line).

``McpClient(instream, outstream)`` reads the server's messages from ``instream`` (the server's stdout) and
writes its own to ``outstream`` (the server's stdin). It starts no process and ends none: whoever made the
streams owns them. Lines are read with this client's own bounded read and decoded with ``framing.decode_line``
/ ``framing.decode_line_with_finite``; messages are encoded once with ``framing.encode`` and classified with
``jsonrpc``.

``open``: negotiates ``LATEST_PROTOCOL`` (2026-07-28) falling back once to ``LEGACY_PROTOCOL`` (2025-06-18),
sends ``notifications/initialized``, and fails closed on timeout, refusal, or unsupported version.
``list_tools``: paginates ``tools/list`` up to ``MAX_TOOLS`` / ``MAX_LIST_PAGES`` / ``MAX_TOOL_LIST_BYTES`` /
deadline and handles ``notifications/tools/list_changed`` on a dedicated relist worker.
``begin_call``, ``call_tool``: sends ``tools/call`` with a unique ``progressToken``, tracks deadlines and
``CALL_CEILING_S``, sends ``notifications/cancelled`` once on abandonment/timeout, and cuts results via
``_result_cut._cut_result``.

LIMITS, SERVER TEXT, THREADS, and ENDING enforce all bounds in ``limits.py`` (start timeout, per-call
deadline/ceiling, message size cap, tool-result budget, listing page/tool/time bounds, unsent answer cap,
and breach cut-off). Pure result-cutting, server-text escaping, and error/call types live in ``_result_cut.py``.
"""

from __future__ import annotations

import collections
import hashlib
import heapq
import itertools
import math
import re
import threading
import time
from collections.abc import Callable
from typing import Any, BinaryIO

from recursion_core.control.mcp import jsonrpc
from recursion_core.control.mcp.framing import decode_line, decode_line_with_finite, encode

from ._result_cut import (
    ANSWERS_DROPPED,
    BAD_ANSWER,
    CALL_ABANDONED,
    CALL_CUT_CEILING,
    CALL_TIMEOUT,
    CLIENT_SHUT,
    INITIALIZE_REFUSED,
    LATEST_PROTOCOL,
    LEGACY_PROTOCOL,
    LIST_CUT_BYTES,
    LIST_CUT_PAGES,
    LIST_CUT_TIME,
    MESSAGE_TOO_LARGE,
    OUTPUT_FAILED,
    PROTOCOL_UNSUPPORTED,
    RESULT_CUT,
    SERVER_CUT_OFF,
    SERVER_ERROR,
    SERVER_GONE,
    SERVER_REQUEST_REFUSED,
    SERVER_START_TIMEOUT,
    SESSION_NOT_OPEN,
    TOOL_LIST_CUT,
    McpClientError,
    McpServerError,
    McpSessionEnded,
    ToolCall,
    ToolList,
    _TEXTS,
    _Pending,
    _cut_result,
    _finite,
    _held,
    _ignore,
    _marked_copy,
    _parts_size,
    _server_text,
    _wire_size,
    _without,
)
from .limits import (
    BREACH_WINDOW_S,
    CALL_CEILING_S,
    CALL_DEADLINE_S,
    INITIALIZE_DEADLINE_S,
    MAX_BREACHES,
    MAX_LIST_PAGES,
    MAX_MESSAGE_BYTES,
    MAX_SERVER_TEXT_CHARS,
    MAX_TOOL_LIST_BYTES,
    MAX_TOOL_RESULT_TEXT_BYTES,
    MAX_TOOLS,
    MAX_UNSENT_ANSWER_BYTES,
)

_ACCEPTED = {LATEST_PROTOCOL: (LATEST_PROTOCOL, LEGACY_PROTOCOL), LEGACY_PROTOCOL: (LEGACY_PROTOCOL,)}
_CLIENT_INFO = {"name": "recursion", "version": "0.0.0"}
_MAY_BE_NOT_FINITE = re.compile(rb"[0-9][eE][+-]?[0-9]|(?<![0-9])[0-9]{309}")
_REAL_FINITE = _finite
_REEXPORTED = (CALL_ABANDONED, SERVER_ERROR, _TEXTS, _held, _wire_size, _without, ToolCall)


# Message, answer byte charge, encoded line, request id (only for outgoing requests).
_Entry = tuple[dict, int, bytes, int | None]


class _Outbox:
    """One FIFO under the client's condition, with direct removal of unsent requests."""

    def __init__(self) -> None:
        self._entries: collections.OrderedDict[object, _Entry] = collections.OrderedDict()

    def __iter__(self):
        return iter(self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def append(self, entry: _Entry) -> None:
        # Notices and answers can share wire ids with requests or with each other.
        key = object() if entry[3] is None else entry[3]
        self._entries[key] = entry

    def popleft(self) -> _Entry:
        return self._entries.popitem(last=False)[1]

    def discard(self, request_id: int) -> None:
        self._entries.pop(request_id, None)

    def drop_requests(self) -> None:
        self._entries = collections.OrderedDict(
            (key, entry) for key, entry in self._entries.items() if entry[3] is None
        )


class McpClient:
    def __init__(self, instream: BinaryIO, outstream: BinaryIO, *,
                 on_record: Callable[[dict], Any] = _ignore, on_tools: Callable[[list], Any] = _ignore) -> None:
        self._in, self._out = instream, outstream
        self._on_record, self._on_tools = on_record, on_tools
        self._cond = threading.Condition()
        self._ids = itertools.count(1)
        self._pending: dict[int, _Pending] = {}
        # One timer per cancellable request. Progress only moves a deadline later.
        self._deadlines: list[tuple[float, int]] = []
        self._outbox = _Outbox()
        self._unsent_answer_bytes = 0  # the answers owed and not yet written, the one being written included
        self._answers_dropped = 0  # in the stretch of drops under way
        self._started = False
        self._relisting = self._relist_again = False
        self._relist_at_open = False  # a change notice came after initialized, before open finished
        self._tools = ToolList()
        self._breach_times: collections.deque[float] = collections.deque()  # at most MAX_BREACHES, the newest
        self._timeout_records: collections.deque[dict] = collections.deque()
        self._record_thread: threading.Thread | None = None
        self._open = False  # open() has finished: requests other than initialize may go out
        self.ending: str | None = None
        self.protocol_version: str | None = None
        self.server_capabilities: dict = {}
        self.server_info: dict = {}

    # -- session ----------------------------------------------------------------------------------------
    def open(self, deadline_s: float = INITIALIZE_DEADLINE_S) -> dict:
        """Negotiate the session (see the module text); the server's ``initialize`` result."""

        with self._cond:
            if self._started:
                raise RuntimeError("open is called once")
            self._started = True
        threading.Thread(target=self._read_loop, name="mcp-client-read", daemon=True).start()
        threading.Thread(target=self._write_loop, name="mcp-client-write", daemon=True).start()
        limit_s = min(deadline_s, INITIALIZE_DEADLINE_S)  # the start limit used, named in its record
        deadline = time.monotonic() + limit_s
        start_bound = deadline_s >= INITIALIZE_DEADLINE_S  # equal counts as the start bound
        asked = LATEST_PROTOCOL
        try:
            try:
                result = self._initialize(asked, deadline, start_bound, limit_s)
            except McpServerError:
                asked = LEGACY_PROTOCOL
                try:
                    result = self._initialize(asked, deadline, start_bound, limit_s)
                except McpServerError as exc:
                    self._end(INITIALIZE_REFUSED)
                    raise McpSessionEnded(INITIALIZE_REFUSED, exc.detail) from exc
        except McpSessionEnded:
            raise
        except McpClientError as exc:  # no answer within the deadline, a result that is not an object
            self._end(exc.code)
            raise McpSessionEnded(self.ending or exc.code, exc.detail) from exc
        version = result.get("protocolVersion")
        if not isinstance(version, str) or version not in _ACCEPTED[asked]:
            self._end(PROTOCOL_UNSUPPORTED)
            raise McpSessionEnded(PROTOCOL_UNSUPPORTED, _server_text(version, max_chars=MAX_SERVER_TEXT_CHARS))
        caps, info = result.get("capabilities"), result.get("serverInfo")
        self.protocol_version = version
        self.server_capabilities = caps if isinstance(caps, dict) else {}
        self.server_info = info if isinstance(info, dict) else {}
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        with self._cond:
            ending = self.ending
            if ending is None:
                self._open = True
            relist, self._relist_at_open = self._relist_at_open, False
        if ending is not None:  # the session ended before open could return it open
            raise McpSessionEnded(ending)
        if relist:  # the change notice the server sent once it read initialized is listed now
            self._schedule_relist()
        return result

    def _initialize(self, version: str, deadline: float, start_bound: bool, limit_s: float) -> dict:
        """One ``initialize`` request within the start's budget, never cancelled. The ending names the deadline
        that fired: the start bound ends the session ``SERVER_START_TIMEOUT`` with its record; a shorter
        deadline the caller gave ends it ``CALL_TIMEOUT`` (through ``open``), with no start-timeout record."""

        call = self._request("initialize", self._init_params(version), None,
                             max(0.0, deadline - time.monotonic()), cancel=False)
        if start_bound and not call._pending.done.wait(max(0.0, deadline - time.monotonic())):
            self._end(SERVER_START_TIMEOUT)  # first: an answer that comes from now on is dropped, never returned
            self._dispatch_timeout_records([{"record": SERVER_START_TIMEOUT, "limit_s": limit_s}])
            raise McpSessionEnded(self.ending)
        return call.wait()

    @staticmethod
    def _init_params(version: str) -> dict:
        return {"protocolVersion": version, "capabilities": {}, "clientInfo": dict(_CLIENT_INFO)}

    def close(self) -> None:
        """End the session (``CLIENT_SHUT``) unless it has ended; never waits for the server."""

        self._end(CLIENT_SHUT)
        with self._cond:
            started = self._started
            self._started = True  # a later open is refused
        if not started:  # no writer thread: shut the server's input here (nothing was queued)
            try:
                self._out.close()
            except Exception:  # noqa: BLE001 - already shut, or the owner shut it
                pass

    def _end(self, ending: str) -> None:
        with self._cond:
            if self.ending is not None:
                return
            self.ending = ending
            waiting = list(self._pending.values())
            self._pending.clear()
            self._deadlines.clear()
            # A request not yet written is never written now: its caller is told the session ended. The writer
            # finishes the write under way, sends the notices and answers it holds, then shuts outstream.
            self._outbox.drop_requests()
            self._cond.notify_all()
        for pending in waiting:
            pending.failure = McpSessionEnded(ending)
            pending.done.set()

    def _breach(self, code: str, detail: dict, wake: Callable[[], Any] | None = None) -> None:
        """Record a limit that fired and count it; at ``MAX_BREACHES`` within ``BREACH_WINDOW_S`` in this session
        the server is cut off. Only the times of the newest ``MAX_BREACHES`` breaches are kept. A cut-off ends the
        session first, with or without ``wake``, so a slow ``on_record`` never holds a cut-off session open.
        ``wake``, when given, wakes the breaching caller once the breach is counted (and a cut-off has ended the
        session) and before any record is handed over, so a slow ``on_record`` never holds that caller."""

        with self._cond:
            counted = self.ending is None
            if counted:
                now = time.monotonic()
                times = self._breach_times
                while times and now - times[0] > BREACH_WINDOW_S:  # older than the window: no longer counted
                    times.popleft()
                times.append(now)
                while len(times) > MAX_BREACHES:
                    times.popleft()
            breaches = len(self._breach_times)
            cut_off = counted and breaches >= MAX_BREACHES
            if cut_off:  # before any callback: a listing or a dropped answer stretch has no caller to wake
                self._end(SERVER_CUT_OFF)
            records = [{"record": code, **detail}]
            if cut_off:
                records.append({"record": SERVER_CUT_OFF, "breaches": breaches})
            if code == CALL_TIMEOUT:
                # Counting, wake and enqueue are one transition: another timeout cannot overtake this batch.
                if wake is not None:
                    wake()
                self._dispatch_timeout_records(records)
                return
        if wake is not None:
            wake()
        for record in records:
            self._callback(self._on_record, record)

    def _dispatch_timeout_records(self, records: list[dict]) -> None:
        """Queue the whole breach batch without running user code on a deadline's caller.

        One worker drains all queued batches, including those queued after close. There is no thread per
        timeout while a sink is blocked, no idle worker to shut down, and no callback under the state lock.
        """

        with self._cond:
            self._timeout_records.extend(records)
            if self._record_thread is None:
                worker = threading.Thread(target=self._record_loop, name="mcp-client-record", daemon=True)
                worker.start()
                self._record_thread = worker

    def _record_loop(self) -> None:
        while True:
            with self._cond:
                if not self._timeout_records:
                    self._record_thread = None
                    return
                record = self._timeout_records.popleft()
            try:
                self._callback(self._on_record, record)
            except BaseException:  # a sink must not strand the remaining records or the worker slot
                pass

    # -- tools -------------------------------------------------------------------------------------------
    @property
    def tools(self) -> ToolList:
        """The last full list ``list_tools`` read, with its ``cut`` and ``reason``."""

        with self._cond:
            return _marked_copy(self._tools)

    def list_tools(self, deadline_s: float = CALL_DEADLINE_S) -> ToolList:
        limit_s = min(deadline_s, CALL_DEADLINE_S)
        deadline = time.monotonic() + limit_s  # one deadline for the whole listing
        tools = ToolList()
        listed = pages = list_bytes = 0
        cursor: str | None = None
        seen: set[bytes] = set()  # a digest of each cursor, never the cursor: one can be as long as a message
        while True:
            left = deadline - time.monotonic()
            if pages and left <= 0:  # no page is asked for after the listing's deadline
                tools.reason = LIST_CUT_TIME
                break
            params = {} if cursor is None else {"cursor": cursor}
            try:
                result = self._request("tools/list", params, None, left if pages else deadline_s).wait()
            except McpClientError as exc:
                if pages and exc.code == CALL_TIMEOUT and not isinstance(exc, McpSessionEnded):
                    tools.reason = LIST_CUT_TIME  # a later page ran into the listing's deadline
                    break
                raise
            pages += 1
            page = result.get("tools")
            if not isinstance(page, list):
                raise McpClientError(BAD_ANSWER, "tools/list: tools is not a list")
            listed += len(page)
            room = MAX_TOOLS - len(tools)
            keep = page[:room]
            if keep:
                try:
                    keep_bytes = _parts_size(keep)
                except RecursionError:
                    keep_bytes = MAX_TOOL_LIST_BYTES - list_bytes + 1
                if list_bytes + keep_bytes <= MAX_TOOL_LIST_BYTES:
                    tools.extend(keep)
                    list_bytes += keep_bytes
                else:
                    for item in keep:
                        try:
                            item_bytes = _wire_size(item)
                        except RecursionError:
                            raise McpClientError(BAD_ANSWER, "tools/list: tool cannot be measured") from None
                        if list_bytes + item_bytes > MAX_TOOL_LIST_BYTES:
                            tools.reason = LIST_CUT_BYTES
                            break
                        tools.append(item)
                        list_bytes += item_bytes
                    if tools.reason == LIST_CUT_BYTES:
                        break
            if len(page) > room:  # listed to the limit; no further page is asked for
                tools.cut = TOOL_LIST_CUT
                break
            cursor = result.get("nextCursor")
            if cursor is None:
                break
            digest = hashlib.sha256(cursor.encode("utf-8", "surrogatepass")).digest() if isinstance(cursor, str) else None
            if digest is None or digest in seen:
                raise McpClientError(BAD_ANSWER, "tools/list: nextCursor is not a new string")
            if len(tools) >= MAX_TOOLS:  # at the limit with another page announced; cut without asking for more
                tools.cut = TOOL_LIST_CUT
                break
            if pages >= MAX_LIST_PAGES:  # no further page is asked for
                tools.reason = LIST_CUT_PAGES
                break
            seen.add(digest)
        if tools.reason is not None:
            tools.cut = TOOL_LIST_CUT
        with self._cond:
            self._tools = _marked_copy(tools)
        handed = _marked_copy(tools)
        if tools.reason in (LIST_CUT_PAGES, LIST_CUT_TIME, LIST_CUT_BYTES):
            # Counted, and a cut-off enforced, before on_tools runs (it is the breach's wake): a slow on_tools
            # never holds a cut-off session open.
            if tools.reason == LIST_CUT_PAGES:
                detail = {"reason": LIST_CUT_PAGES, "limit": MAX_LIST_PAGES, "listed": listed}
            elif tools.reason == LIST_CUT_BYTES:
                detail = {"reason": LIST_CUT_BYTES, "limit_bytes": MAX_TOOL_LIST_BYTES, "listed": listed}
            else:
                detail = {"reason": LIST_CUT_TIME, "limit_s": limit_s, "listed": listed}
            self._breach(TOOL_LIST_CUT, detail, wake=lambda: self._callback(self._on_tools, handed))
        else:
            self._callback(self._on_tools, handed)
            if tools.cut is not None:  # mended by the cut: recorded, not counted
                self._callback(self._on_record, {"record": TOOL_LIST_CUT, "limit": MAX_TOOLS, "listed": listed})
        return tools

    def begin_call(self, name: str, arguments: dict | None = None, *,
                   on_progress: Callable[[dict], Any] | None = None, deadline_s: float = CALL_DEADLINE_S) -> ToolCall:
        params: dict = {"name": name, "arguments": {} if arguments is None else arguments}
        return self._request("tools/call", params, on_progress, deadline_s)

    def call_tool(self, name: str, arguments: dict | None = None, *,
                  on_progress: Callable[[dict], Any] | None = None, deadline_s: float = CALL_DEADLINE_S) -> dict:
        return self.begin_call(name, arguments, on_progress=on_progress, deadline_s=deadline_s).wait()

    # -- requests ----------------------------------------------------------------------------------------
    def _request(self, method: str, params: dict, on_progress: Callable[[dict], Any] | None,
                 deadline_s: float, cancel: bool = True) -> ToolCall:
        made = time.monotonic()
        limit_s, ceiling = min(deadline_s, CALL_DEADLINE_S), made + CALL_CEILING_S
        pending = _Pending(on_progress, method, min(made + limit_s, ceiling), limit_s, ceiling,
                           at_limit=deadline_s >= CALL_DEADLINE_S, cancel=cancel)
        with self._cond:
            if self.ending is not None:
                raise McpSessionEnded(self.ending)
            if not self._open and method != "initialize":  # nothing goes out before the initialize exchange
                raise McpClientError(SESSION_NOT_OPEN, f"{method}: open() has not finished")
            request_id = next(self._ids)
            self._pending[request_id] = pending
            if cancel and pending.deadline < math.inf:
                heapq.heappush(self._deadlines, (pending.deadline, request_id))
        if method == "tools/call":  # always: a server may report progress only on a request that carries a token
            params = {**params, "_meta": {"progressToken": request_id}}
        try:
            # Not taken once the session has ended (_end has then answered this call) or once the call has
            # already ended at its deadline (and then it is never sent).
            self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}, request_id)
        except BaseException:  # a message JSON cannot hold: nothing was sent
            with self._cond:
                self._pop_pending(request_id)
            raise
        return ToolCall(self, request_id, pending)

    def _pop_pending(self, request_id: int) -> _Pending | None:
        """Under the lock, retire a request and bound stale timers even with a stalled writer."""

        pending = self._pending.pop(request_id, None)
        if not self._pending:
            self._deadlines.clear()
        elif len(self._deadlines) > 2 * len(self._pending) + 32:
            self._deadlines = [pair for pair in self._deadlines if pair[1] in self._pending]
            heapq.heapify(self._deadlines)
        return pending

    def _time_out(self, request_id: int) -> bool:
        """End a call whose deadline has passed (``CALL_TIMEOUT``), from whichever path sees it first: its
        caller's ``wait``, the writer's thread or the reader. ``False`` only while the call is in flight and its
        deadline, which a progress report may have moved, has not passed."""

        return self._abandon(request_id, CALL_TIMEOUT, due=True) is not None

    def _abandon(self, request_id: int, code: str, *, due: bool = False) -> bool | None:
        """Answer the call with ``code`` now; whether this ended it (``None``: ``due`` and not yet due). A call
        ended before its request was written is taken out of the outbox and never sent, and
        no cancel goes out for it; a timeout at the client's own deadline or at the ceiling is a breach."""

        with self._cond:
            pending = self._pending.get(request_id)
            if pending is None:  # answered, abandoned or ended already
                return False
            if due and pending.deadline > time.monotonic():
                return None
            self._pop_pending(request_id)
            ceiling = pending.method == "tools/call" and pending.deadline >= pending.ceiling
            unsent = not pending.written
            if unsent:  # the server never saw it: nothing of it goes out
                self._outbox.discard(request_id)
        pending.failure = McpClientError(code, f"request {request_id}")
        if pending.cancel and not unsent:
            self._send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": request_id, "reason": code}})
        if code == CALL_TIMEOUT and (pending.at_limit or ceiling):  # counted, then the caller woken, then the record
            self._breach(CALL_TIMEOUT, {"request": request_id, **({"reason": CALL_CUT_CEILING} if ceiling else {})},
                         wake=pending.done.set)
        else:
            pending.done.set()
        return True

    def _send(self, message: dict, request_id: int | None = None) -> bool:
        data = encode(message)  # once, on the caller's thread: a value JSON cannot hold raises here
        with self._cond:
            if self.ending is not None or (request_id is not None and request_id not in self._pending):
                return False
            self._outbox.append((message, 0, data, request_id))
            self._cond.notify()
            return True

    def _answer(self, message: dict) -> None:
        """Hand over an answer the client owes the server, or drop it (the module text, LIMITS: unsent answers)."""

        data = encode(message)
        size = len(data)
        started = resumed = 0
        with self._cond:
            if self.ending is not None:
                return
            if self._unsent_answer_bytes and self._unsent_answer_bytes + size > MAX_UNSENT_ANSWER_BYTES:
                self._answers_dropped += 1
                if self._answers_dropped == 1:
                    started = self._unsent_answer_bytes
            else:
                if not self._unsent_answer_bytes:  # taken with none held: the server read all, the stretch ends
                    resumed, self._answers_dropped = self._answers_dropped, 0
                self._unsent_answer_bytes += size
                self._outbox.append((message, size, data, None))
                self._cond.notify()
        if started:
            self._breach(ANSWERS_DROPPED, {"pending_bytes": started, "limit_bytes": MAX_UNSENT_ANSWER_BYTES})
        elif resumed:
            self._callback(self._on_record, {"record": ANSWERS_DROPPED, "dropped": resumed})

    def _write_loop(self) -> None:
        try:
            while True:
                with self._cond:
                    due, entry = self._next_job()
                if due:
                    for request_id in due:
                        self._time_out(request_id)
                    continue
                if entry is None:
                    break
                _message, size, data, _request = entry
                written = self._write(data)
                if size:
                    with self._cond:
                        self._unsent_answer_bytes -= size
                if not written:
                    self._end(OUTPUT_FAILED)
                    break
        except BaseException:  # the stream raised what is not an Exception: the session still ends, typed
            self._end(OUTPUT_FAILED)
            raise
        finally:
            try:
                self._out.close()
            except Exception:  # noqa: BLE001 - a failed or already shut stream
                pass

    def _next_job(self) -> tuple[list, tuple | None]:
        """Under the lock, waiting for the first of them: the ids of the calls whose deadline has passed, or the
        next message to write, or ``([], None)`` once the session has ended and the outbox is empty."""

        while True:
            now, first, due = time.monotonic(), math.inf, []
            while self._deadlines:
                deadline, request_id = self._deadlines[0]
                pending = self._pending.get(request_id)
                if pending is None:
                    heapq.heappop(self._deadlines)
                elif deadline > now:
                    first = deadline
                    break
                elif pending.deadline > now:  # extended by progress since it was queued
                    heapq.heapreplace(self._deadlines, (pending.deadline, request_id))
                else:
                    heapq.heappop(self._deadlines)
                    due.append(request_id)
            if due:
                due.sort()  # preserve request order for cancellations and breach records
                return due, None
            if self._outbox:
                entry = self._outbox.popleft()
                taken = self._pending.get(entry[3]) if entry[3] is not None else None
                if taken is not None:
                    taken.written = True
                return [], entry
            if self.ending is not None:
                return [], None
            self._cond.wait(None if first == math.inf else first - now)

    def _write(self, data: bytes) -> bool:
        """The bytes of one message, whole (a short write is given the rest), then flushed; ``False`` when the
        stream failed (a write took nothing, or raised): the rule of the Control MCP server's ``FrameWriter``."""

        try:
            view = memoryview(data)
            while view:
                taken = self._out.write(view)
                if not taken or taken < 0:  # 0, None (a raw stream that would block) or a negative count
                    return False
                view = view[taken:]
            self._out.flush()
            return True
        except Exception:  # noqa: BLE001 - a pipe the server stopped reading, a stream already shut
            return False

    # -- reading -----------------------------------------------------------------------------------------
    def _read_loop(self) -> None:
        ending = SERVER_GONE
        try:
            while self.ending is None:
                line = self._in.readline(MAX_MESSAGE_BYTES + 1)
                if not line or self.ending is not None:  # end of input, or a line read after the ending
                    break
                if len(line) > MAX_MESSAGE_BYTES:
                    ending = MESSAGE_TOO_LARGE
                    self._end(ending)  # first: a slow on_record never holds the session open
                    self._callback(self._on_record, {"record": MESSAGE_TOO_LARGE, "limit_bytes": MAX_MESSAGE_BYTES})
                    break
                if _finite is _REAL_FINITE:
                    frame, is_finite = decode_line_with_finite(line)
                    if frame is not None and frame.error is None:
                        if is_finite:
                            self._receive(frame.message, len(line))
                        else:
                            self._not_finite(frame.message)
                else:
                    frame = decode_line(line)
                    if frame is not None and frame.error is None:
                        if _MAY_BE_NOT_FINITE.search(line) is None or _finite(frame.message):
                            self._receive(frame.message, len(line))
                        else:
                            self._not_finite(frame.message)
        finally:  # end of input, a read that raised, or a line over the bound: every waiting call is answered
            self._end(ending)

    def _receive(self, message: Any, line_bytes: int = -1) -> None:
        kind = jsonrpc.classify(message)
        if isinstance(kind, jsonrpc.Response):
            self._response(message, line_bytes)
        elif isinstance(kind, jsonrpc.Request):
            if kind.method == "ping":
                self._answer(jsonrpc.result(kind.id, {}))
            else:
                self._answer(jsonrpc.error(kind.id, jsonrpc.METHOD_NOT_FOUND, "Method not found"))
                self._callback(self._on_record, self._refused_record(kind.method))
        elif isinstance(kind, jsonrpc.Notification):
            if kind.method == "notifications/progress":
                self._progress(kind.params)
            elif kind.method == "notifications/tools/list_changed":
                self._schedule_relist()
        else:
            self._answer(jsonrpc.error(kind.id, kind.code, kind.message))

    def _not_finite(self, message: Any) -> None:
        """A message holding a number that is not finite is dropped; one that answers a request in flight
        fails that request ``BAD_ANSWER``, so its caller gets no value (a late reply past the call's
        deadline still ends as a timeout)."""

        if not isinstance(jsonrpc.classify(message), jsonrpc.Response):
            return
        request_id = message.get("id")
        if not jsonrpc.valid_id(request_id):
            return
        with self._cond:
            pending = self._pending.get(request_id)
            if pending is None or not pending.written:
                return
            late = pending.cancel and pending.deadline <= time.monotonic()
            if not late:
                pending = self._pop_pending(request_id)
        if late:  # its deadline passed before the timer saw it: the call ends as a timeout, the answer dropped
            self._time_out(request_id)
            return
        if pending is not None:
            pending.failure = McpClientError(BAD_ANSWER, "a number that is not finite")
            pending.done.set()

    @staticmethod
    def _refused_record(method: Any) -> dict:
        excerpt = _server_text(method, max_chars=MAX_SERVER_TEXT_CHARS)
        record = {"record": SERVER_REQUEST_REFUSED, "method": excerpt}
        if excerpt != method:  # long, escaped or not text: the reader of the record sees it is a server's, marked
            length = len(method) if isinstance(method, str) else None
            record["method_excerpt"] = {"length": length, "cut": length is None or length > MAX_SERVER_TEXT_CHARS}
        return record

    def _response(self, message: dict, line_bytes: int = -1) -> None:
        request_id = message.get("id")
        if not jsonrpc.valid_id(request_id):
            return
        with self._cond:
            pending = self._pending.get(request_id)
            if pending is None or not pending.written:
                return
            late = pending.cancel and pending.deadline <= time.monotonic()
            if not late:
                pending = self._pop_pending(request_id)
        if late:  # its deadline passed before the timer saw it: the call ends as a timeout, the answer dropped
            self._time_out(request_id)
            return
        if pending is None:  # a late answer to an abandoned call, or one never asked for: dropped
            return
        record: dict | None = None
        try:
            if "error" in message:
                error = message["error"]
                pending.failure = McpServerError(error if isinstance(error, dict) else {})
            elif isinstance(message.get("result"), dict):
                pending.result = message["result"]
                content = pending.result.get("content", [])
                if pending.method == "tools/call" and not isinstance(content, (list, str)):
                    pending.result = None
                    pending.failure = McpClientError(BAD_ANSWER, "tools/call: content is neither a list nor a string")
                elif pending.method == "tools/call":
                    meta = pending.result.get("_meta")
                    if isinstance(meta, dict) and RESULT_CUT in meta:  # a server's look-alike is never the client's mark
                        meta = {key: value for key, value in meta.items() if key != RESULT_CUT}
                        pending.result = {key: value for key, value in pending.result.items() if key != "_meta"}
                        if meta:  # a _meta that held only the look-alike is gone with it
                            pending.result["_meta"] = meta
                    if 0 <= line_bytes and line_bytes * 8 <= MAX_TOOL_RESULT_TEXT_BYTES:
                        cut = None
                    else:
                        cut = _cut_result(pending.result, limit_bytes=MAX_TOOL_RESULT_TEXT_BYTES)
                    if cut is not None:  # record snapshotted before wake, caller woken before on_record
                        record = {"record": RESULT_CUT, **cut["_meta"][RESULT_CUT]}
                        if "left_out" in record:
                            record["left_out"] = list(record["left_out"])
                        pending.result = cut
            else:
                pending.failure = McpClientError(BAD_ANSWER, "result is not an object")
        except Exception:  # noqa: BLE001 - never leave a popped call unanswered
            pending.result = None
            pending.failure = McpClientError(BAD_ANSWER, f"{pending.method}: result cannot be measured")
            record = None
        pending.done.set()
        if record is not None:
            self._callback(self._on_record, record)

    def _progress(self, params: dict) -> None:
        token = params.get("progressToken")
        if not jsonrpc.valid_id(token):
            return
        value = params.get("progress")
        with self._cond:
            pending = self._pending.get(token)
            if pending is None or not pending.written:
                return
            late = pending.cancel and pending.deadline <= time.monotonic()
            sound = (isinstance(value, (int, float)) and not isinstance(value, bool)
                     and (pending.progress is None or value > pending.progress))
            if sound:
                pending.progress = value
            if not late and sound and pending.method == "tools/call":  # never past the ceiling
                pending.deadline = max(pending.deadline, min(time.monotonic() + pending.limit_s, pending.ceiling))
        if late:  # its deadline passed before the timer saw it: no more time, it ends as a timeout here
            self._time_out(token)
            return
        if sound and pending.on_progress is not None:
            self._callback(pending.on_progress, params)

    def _schedule_relist(self) -> None:
        with self._cond:
            if self.protocol_version is None or self.ending is not None:
                return
            if not self._open:  # open has not finished: a listing now would be refused, so it waits for open
                self._relist_at_open = True
                return
            if self._relisting:
                self._relist_again = True
                return
            self._relisting = True
        try:
            threading.Thread(target=self._relist_loop, name="mcp-client-relist", daemon=True).start()
        except RuntimeError:  # no thread: the next notice tries again
            with self._cond:
                self._relisting = False

    def _relist_loop(self) -> None:
        while True:
            try:
                self.list_tools()
            except McpClientError:
                pass
            with self._cond:
                if not self._relist_again or self.ending is not None:
                    self._relisting = False
                    return
                self._relist_again = False

    @staticmethod
    def _callback(callback: Callable[[Any], Any], value: Any) -> None:
        try:
            callback(value)
        except Exception:  # noqa: BLE001 - a caller's callback never stops the reader
            pass
