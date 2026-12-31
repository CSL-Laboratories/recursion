"""Pure MCP client types, server-text escaping, finiteness check, and tool-result budget cutting.

Split from ``control/mcp/client/session.py`` to keep both modules concise and readable.

SERVER TEXT. A server's text is untrusted: it may be long, not text at all, or shaped to mislead
whoever reads it. ``_server_text`` makes every excerpt of it the client keeps: only a ``str`` is
taken (any other value is ``(not text: <its type>)``), it is cut to ``MAX_SERVER_TEXT_CHARS``
characters first, and only then is each character that is not printable written as its backslash
escape (``\\x1b``, ``\\t``, ``\\udfff``).

ONE TOOL RESULT. Everything a model reads of a tool result shares ``MAX_TOOL_RESULT_TEXT_BYTES``.
Its text comes first (UTF-8, cut on a whole character where the budget ends; an item whose every
text finds the budget spent is left out). Then ``structuredContent``, annotations, and ``_meta``
are measured as compact UTF-8 JSON and left out whole when what is left does not hold them, or when
they are nested deeper than the encoder can measure (a decoder can take more than an encoder does).
"""

from __future__ import annotations

import json
import math
import threading
import time
from collections.abc import Callable
from typing import Any

from .limits import MAX_SERVER_TEXT_CHARS, MAX_TOOL_RESULT_TEXT_BYTES, whole_limit

LATEST_PROTOCOL = "2026-07-28"
LEGACY_PROTOCOL = "2025-06-18"
SERVER_REQUEST_REFUSED = "server_request_refused"

# How a session ends (``McpClient.ending``, ``McpSessionEnded.code``).
MESSAGE_TOO_LARGE = "mcp_message_too_large"
SERVER_GONE = "mcp_server_gone"
OUTPUT_FAILED = "mcp_output_failed"
CLIENT_SHUT = "mcp_client_shut"
PROTOCOL_UNSUPPORTED = "mcp_protocol_unsupported"
INITIALIZE_REFUSED = "mcp_initialize_refused"
SERVER_START_TIMEOUT = "mcp_server_start_timeout"
SERVER_CUT_OFF = "mcp_server_cut_off"

# How one request fails while the session goes on (``McpClientError.code``).
CALL_TIMEOUT = "mcp_call_timeout"
CALL_ABANDONED = "mcp_call_abandoned"
SERVER_ERROR = "mcp_server_error"
BAD_ANSWER = "mcp_bad_answer"
SESSION_NOT_OPEN = "mcp_session_not_open"

# A limit that cut what the server sent while the session goes on.
RESULT_CUT = "mcp_result_cut"
TOOL_LIST_CUT = "mcp_tool_list_cut"
LIST_CUT_PAGES = "pages"
LIST_CUT_TIME = "time"
CALL_CUT_CEILING = "ceiling"
ANSWERS_DROPPED = "mcp_answers_dropped"


def _server_text(value: Any, *, max_chars: int | None = None) -> str:
    """The excerpt of a server-chosen value that the client keeps (SERVER TEXT)."""

    if not isinstance(value, str):
        return f"(not text: {'null' if value is None else type(value).__name__})"
    limit = whole_limit(MAX_SERVER_TEXT_CHARS if max_chars is None else max_chars)
    cut = str.__getitem__(value, slice(limit))  # first: nothing longer is ever escaped or printed
    if cut.isprintable():
        return cut
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in cut)


class McpClientError(Exception):
    """A request that did not get a usable answer; ``code`` says why."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class McpSessionEnded(McpClientError):
    """The session is over; ``code`` is its ending."""


class McpServerError(McpClientError):
    """The server answered the request with a JSON-RPC error, kept as sent as ``error`` (nothing prints it);
    ``detail`` is the excerpt of its ``message``."""

    def __init__(self, error: dict) -> None:
        super().__init__(SERVER_ERROR, _server_text(error.get("message", "")))
        self.error = error


def _ignore(_value: Any) -> None:
    pass


class ToolList(list):
    """The tools ``list_tools`` read; ``cut`` is ``TOOL_LIST_CUT`` when the list was listed to ``MAX_TOOLS`` or
    the listing was ended by one of its bounds, which ``reason`` then names (``LIST_CUT_PAGES``, ``LIST_CUT_TIME``)."""

    cut: str | None = None
    reason: str | None = None


def _own_copy(value: Any) -> Any:
    """A copy of a decoded JSON value that shares no object or array with it, at any depth (no recursion)."""

    if not isinstance(value, (dict, list)):
        return value
    top: Any = {} if isinstance(value, dict) else []
    stack = [(value, top)]
    while stack:
        source, copy = stack.pop()
        keyed = isinstance(source, dict)
        for key, item in source.items() if keyed else enumerate(source):
            if isinstance(item, (dict, list)):
                inner: Any = {} if isinstance(item, dict) else []
                stack.append((item, inner))
                item = inner
            if keyed:
                copy[key] = item
            else:
                copy.append(item)
    return top


def _marked_copy(tools: ToolList) -> ToolList:
    copy = ToolList(_own_copy(tools))
    copy.cut, copy.reason = tools.cut, tools.reason
    return copy


class _Pending:
    __slots__ = ("done", "result", "failure", "on_progress", "method", "deadline", "limit_s", "ceiling",
                 "at_limit", "cancel", "written", "progress")

    def __init__(self, on_progress: Callable[[dict], Any] | None, method: str = "", deadline: float = math.inf,
                 limit_s: float = 0.0, ceiling: float = math.inf, at_limit: bool = False,
                 cancel: bool = True) -> None:
        self.done = threading.Event()
        self.result: dict | None = None
        self.failure: McpClientError | None = None
        self.on_progress = on_progress
        self.method = method
        self.deadline = deadline  # moved only by a progress report on a tools/call, never past the ceiling
        self.limit_s = limit_s  # what each progress report gives the call again
        self.ceiling = ceiling  # CALL_CEILING_S after the call was made
        self.at_limit = at_limit  # the deadline is the client's own limit, not a shorter one asked for
        self.cancel = cancel  # False for initialize: never cancelled, and its deadline is kept by open
        self.written = False  # the writer has taken its bytes
        self.progress: int | float | None = None  # the last sound progress value reported for it


class ToolCall:
    """One request in flight: ``wait`` for its result, or ``abandon`` it. The session holds its deadline: the
    call ends at it whether or not anyone waits."""

    def __init__(self, client: Any, request_id: int, pending: _Pending) -> None:
        self._client, self._id, self._pending = client, request_id, pending

    def wait(self) -> dict:
        """The result object; raises ``McpClientError`` (a subclass for a server error or an ended session)."""

        pending = self._pending
        while not pending.done.wait(max(0.0, pending.deadline - time.monotonic())):
            if self._client._time_out(self._id):  # ended here, or already settled; else a report moved it
                break
        pending.done.wait()  # set by the answer, the abandonment or the session's end, whichever was first
        if self._pending.failure is not None:
            raise self._pending.failure
        return self._pending.result

    def abandon(self) -> None:
        """Answer the call with ``CALL_ABANDONED`` now, send ``notifications/cancelled`` and drop its answer."""

        self._client._abandon(self._id, CALL_ABANDONED)


def _finite(value: Any) -> bool:
    """Whether every number in a decoded message is finite (the decoder reads ``1e999`` as infinity)."""

    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            if not math.isfinite(item):
                return False
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return True


def _wire_size(value: Any) -> int:
    """The bytes of a part that is not text, as it is on the wire: its compact JSON, UTF-8."""

    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass"))


def _parts_size(parts: list) -> int:
    """Measure separate JSON values in small batches, excluding brackets and commas."""

    if len(parts) == 1:
        return _wire_size(parts[0])
    total = 0
    for start in range(0, len(parts), 64):
        batch = parts[start:start + 64]
        try:
            total += _wire_size(batch) - len(batch) - 1
        except RecursionError:  # the extra list may cross the encoder's depth limit
            total += sum(map(_wire_size, batch))
    return total


def _held(content: Any, name: str) -> list:
    """The ``name`` values (``annotations``, ``_meta``) of a result's items and of their resources (one part of
    the budget each)."""

    found = []
    for item in content if isinstance(content, list) else ():
        if isinstance(item, dict):
            resource = item.get("resource")
            if name in item:
                found.append(item[name])
            if isinstance(resource, dict) and name in resource:
                found.append(resource[name])
    return found


def _without(content: list, name: str) -> list:
    kept = []
    for item in content:
        if isinstance(item, dict):
            item = {key: value for key, value in item.items() if key != name}
            resource = item.get("resource")
            if isinstance(resource, dict) and name in resource:
                item["resource"] = {key: value for key, value in resource.items() if key != name}
        kept.append(item)
    return kept


def _text_head(data: bytes, budget: int) -> str:
    """The whole characters in the first ``budget`` bytes of ``data`` (UTF-8, a lone surrogate kept as sent)."""

    end = min(budget, len(data))
    while 0 < end < len(data) and data[end] & 0xC0 == 0x80:  # inside a character: back to its first byte
        end -= 1
    return data[:end].decode("utf-8", "surrogatepass")


# The texts of a content item, in the order they take the budget: (whose, key), ``whose`` the item or its resource.
_TEXTS = (("item", "text"), ("resource", "text"), ("item", "name"), ("item", "title"), ("item", "description"))


def _cut_result(result: dict, *, limit_bytes: int | None = None) -> dict | None:
    """``result`` with all a model reads of it held to ``MAX_TOOL_RESULT_TEXT_BYTES`` and the cut marked; ``None``
    if whole (LIMITS: one tool result). Text first: every string ``text`` of an item, whatever its ``type``, the
    string ``text`` of its ``resource``, its string ``name``, ``title`` and ``description``, an item that is a
    bare string, or a ``content`` that is one string; then ``structuredContent``, the annotations and the ``_meta``
    of the result, its items and their resources, each left out whole when the rest does not hold it."""

    limit = whole_limit(MAX_TOOL_RESULT_TEXT_BYTES if limit_bytes is None else limit_bytes)
    content = result.get("content")
    budget, total, cut = limit, 0, False
    if isinstance(content, str):
        data = content.encode("utf-8", "surrogatepass")
        total = len(data)
        if total > budget:
            content, budget, cut = _text_head(data, budget), 0, True
        else:
            budget -= total
    elif isinstance(content, list):
        kept = []
        for item in content:
            if isinstance(item, str):  # a bare string is a text
                data = item.encode("utf-8", "surrogatepass")
                total += len(data)
                if len(data) <= budget:
                    budget -= len(data)
                    kept.append(item)
                    continue
                cut = True
                if budget:  # else the budget was spent before it: left out
                    kept.append(_text_head(data, budget))
                budget = 0
                continue
            if not isinstance(item, dict):
                kept.append(item)
                continue
            resource = item.get("resource")
            # Scan in budget order without constructing a holders dict and a
            # list of locations for every item. Copy only on the first cut.
            new, has_text, keep_text = item, False, False
            for whose, key in _TEXTS:
                holder = item if whose == "item" else resource
                if not isinstance(holder, dict):
                    continue
                text = holder.get(key)
                if not isinstance(text, str):
                    continue
                has_text = True
                data = text.encode("utf-8", "surrogatepass")
                total += len(data)
                if len(data) <= budget:
                    keep_text = True  # includes an empty string at zero budget
                    budget -= len(data)
                    continue
                cut = True
                if budget:
                    keep_text = True
                part = _text_head(data, budget)
                budget = 0
                if new is item:
                    new = {**item}
                if whose == "item":
                    new[key] = part
                else:
                    new["resource"] = {**resource, key: part}
            if not has_text or keep_text:
                kept.append(new)
        content = kept
    notes, metas = _held(content, "annotations"), _held(content, "_meta")
    parts = (("structuredContent", "structuredContent" in result, lambda: _wire_size(result["structuredContent"])),
             ("annotations", bool(notes), lambda: _parts_size(notes)),
             ("_meta", "_meta" in result or bool(metas),
              lambda: (_wire_size(result["_meta"]) if "_meta" in result else 0) + _parts_size(metas)))
    left_out = []
    for name, present, size in parts:
        if present:
            try:
                needed = size()
            except RecursionError:  # deeper than the encoder goes: it cannot be shown to fit
                needed = budget + 1
            if needed <= budget:
                budget -= needed
            else:  # left out whole: a part cut in the middle would not stay valid
                left_out.append(name)
    if not cut and not left_out:
        return None
    new_result = dict(result)
    if "content" in result:
        for name in ("annotations", "_meta"):
            if name in left_out and isinstance(content, list):
                content = _without(content, name)
        new_result["content"] = content
    if "structuredContent" in left_out:
        del new_result["structuredContent"]
    meta = result.get("_meta")
    meta = dict(meta) if isinstance(meta, dict) and "_meta" not in left_out else {}
    mark: dict = {"limit_bytes": limit, "text_bytes": total}
    if left_out:
        mark["left_out"] = left_out
    meta[RESULT_CUT] = mark
    new_result["_meta"] = meta
    return new_result


def _settle(pending: _Pending, message: dict, line_bytes: int, *, limit_bytes: int) -> dict | None:
    """Read a server's answer into ``pending``; the record of a cut result, made before its caller can change it.
    ``line_bytes`` is the length of the answer's line (negative: not known)."""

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
            if 0 <= line_bytes and line_bytes * 8 <= limit_bytes:
                cut = None
            else:
                cut = _cut_result(pending.result, limit_bytes=limit_bytes)
            if cut is not None:
                pending.result = cut
                return {"record": RESULT_CUT, **_own_copy(cut["_meta"][RESULT_CUT])}
    else:
        pending.failure = McpClientError(BAD_ANSWER, "result is not an object")
    return None
