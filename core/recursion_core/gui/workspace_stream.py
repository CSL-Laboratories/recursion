"""What the workspace reads out of one run: its streamed text, its tool calls and its reported usage.

``run.status`` carries the tail of the engine's stdout (``run.output.lines``, JSON lines) and, once
there is one, the route result (``run.result``: ``text``, ``events``). ``read_stream`` takes the
common engine stream shapes (Claude Code ``stream-json``, Codex ``exec --json``, a generic
``{"type": "text"}`` line) and returns the answer text seen so far and the tool calls with their
results. ``usage_of`` reads the figures the engine REPORTED (route ``usage`` events, a stream's
``result`` or ``turn.completed`` line): a figure that was not reported is None, never 0.

Every value returned is plain JSON with bounded text. Nothing is interpreted as markup here; the
client shows it with ``textContent``. Standard library only; no I/O.
"""

from __future__ import annotations

import hashlib
import json

__all__ = ["MAX_TEXT", "MAX_TOOLS", "StreamAccumulator", "read_stream", "usage_of"]

MAX_TEXT = 65536
MAX_TOOLS = 64
MAX_TOOL_TEXT = 4096
MAX_TEXT_CHUNKS = 256
MAX_DELTA_KEYS = 256
MAX_INGEST_LINES = 4096
_TAIL_LINES = 50  # daemon.control_adapter.OUTPUT_TAIL_LINES
MAX_TAIL_WINDOW = 256
_MAX_PREV_LINE_CHARS = 512
_COUNT_MAX = 2 ** 53 - 1


def _line_key(raw: str):
    if len(raw) <= _MAX_PREV_LINE_CHARS:
        return raw
    return (len(raw), hashlib.sha256(raw.encode("utf-8", "replace")).digest())


def _clip(value, limit=MAX_TOOL_TEXT) -> str:
    if type(value) is not str:
        try:
            value = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False)
        except (TypeError, ValueError):
            value = repr(type(value).__name__)
    return value if len(value) <= limit else value[:limit] + "\n[... %d more characters]" % (len(value) - limit)


def _count(value):
    if type(value) is dict:
        value = value.get("value")
    if type(value) is int and 0 <= value <= _COUNT_MAX:
        return value
    if type(value) is float and value >= 0 and value == value and value != float("inf"):
        return value
    return None


class _Reader:
    def __init__(self):
        self.text, self.tools, self.by_id, self.usage, self.lines = [], [], {}, {}, 0
        self.deltas, self._text_chars = {}, 0

    @property
    def delta_order(self) -> list[str]:
        return list(self.deltas)

    def _append_text(self, chunk: str) -> None:
        if not chunk:
            return
        sep = 2 if self.text else 0
        room = (MAX_TEXT + 4) - self._text_chars - sep
        if room <= 0:
            return
        piece = chunk if len(chunk) <= room else chunk[:room]
        self.text.append(piece)
        self._text_chars += sep + len(piece)
        if len(self.text) >= MAX_TEXT_CHUNKS:
            self.text[:] = ["\n\n".join(self.text)]

    def _append_delta(self, key: str, chunk: str) -> None:
        if not chunk:
            return
        room = (MAX_TEXT + 4) - self._text_chars
        if room <= 0:
            return
        chunks = self.deltas.get(key)
        if chunks is None:
            if len(self.deltas) >= MAX_DELTA_KEYS:
                return
            chunks = []
            self.deltas[key] = chunks
        piece = chunk if len(chunk) <= room else chunk[:room]
        chunks.append(piece)
        self._text_chars += len(piece)
        if len(chunks) >= MAX_TEXT_CHUNKS:
            chunks[:] = ["".join(chunks)]

    def tool(self, ident, name, given):
        if len(self.tools) >= MAX_TOOLS:
            return None
        entry = {"id": ident if type(ident) is str else "", "name": name if type(name) is str else "tool",
                 "input": _clip(given), "output": "", "status": "running"}
        self.tools.append(entry)
        if entry["id"]:
            self.by_id[entry["id"]] = entry
        return entry

    def claude(self, line):
        kind = line.get("type")
        message = line.get("message") if type(line.get("message")) is dict else {}
        content = message.get("content") if type(message.get("content")) is list else []
        if kind == "assistant":
            for block in content:
                if type(block) is not dict:
                    continue
                if block.get("type") == "text" and type(block.get("text")) is str:
                    self._append_text(block["text"])
                elif block.get("type") == "tool_use":
                    self.tool(block.get("id"), block.get("name"), block.get("input"))
        elif kind == "user":
            for block in content:
                if type(block) is dict and block.get("type") == "tool_result":
                    entry = self.by_id.get(block.get("tool_use_id"))
                    if entry is not None:
                        entry["output"] = _clip(block.get("content"))
                        entry["status"] = "error" if block.get("is_error") is True else "done"
        elif kind == "result":
            usage = line.get("usage") if type(line.get("usage")) is dict else {}
            self.usage.update({
                "input_tokens": _count(usage.get("input_tokens")),
                "output_tokens": _count(usage.get("output_tokens")),
                "cache_read_tokens": _count(usage.get("cache_read_input_tokens")),
                "cache_write_tokens": _count(usage.get("cache_creation_input_tokens")),
                "cost_usd": _count(line.get("total_cost_usd")),
                "duration_ms": _count(line.get("duration_ms")),
            })
            if not self.text and type(line.get("result")) is str:
                self._append_text(line["result"])

    def _codex_item(self, completed: bool, item):
        if type(item) is not dict:
            return
        sort = item.get("type")
        ident = item.get("id") if type(item.get("id")) is str else ""
        if sort in ("agent_message", "agentMessage"):
            if completed and type(item.get("text")) is str:
                if ident in self.deltas:
                    removed = self.deltas.pop(ident, ())
                    self._text_chars = max(0, self._text_chars - sum(len(s) for s in removed))
                self._append_text(item["text"])
        elif sort in ("command_execution", "commandExecution", "mcp_tool_call", "mcpToolCall",
                      "file_change", "fileChange", "web_search", "webSearch"):
            entry = self.by_id.get(ident) if ident else None
            if entry is None:
                given = (item.get("command") or item.get("arguments") or item.get("changes")
                         or item.get("query") or item.get("args"))
                entry = self.tool(ident, item.get("tool") or item.get("name") or sort, given)
            if entry is not None and completed:
                out = item.get("aggregated_output")
                if out is None:
                    out = item.get("aggregatedOutput")
                if out is None:
                    out = item.get("result")
                entry["output"] = _clip(out if out is not None else "")
                exit_code = item.get("exit_code") if "exit_code" in item else item.get("exitCode")
                failed = item.get("status") == "failed" or (type(exit_code) is int and exit_code != 0)
                entry["status"] = "error" if failed else "done"

    def codex(self, line):
        kind, item = line.get("type"), line.get("item")
        if type(item) is dict:
            self._codex_item(kind == "item.completed", item)
        elif kind == "turn.completed" and type(line.get("usage")) is dict:
            usage = line["usage"]
            self.usage.update({"input_tokens": _count(usage.get("input_tokens")),
                               "output_tokens": _count(usage.get("output_tokens")),
                               "cache_read_tokens": _count(usage.get("cached_input_tokens"))})

    def codex_rpc(self, method: str, params):
        if type(params) is not dict:
            return
        if method in ("item/started", "item/completed"):
            self._codex_item(method == "item/completed", params.get("item"))
        elif method == "item/agentMessage/delta" and type(params.get("delta")) is str:
            key = params.get("itemId") if type(params.get("itemId")) is str else ""
            self._append_delta(key, params["delta"])
        elif method == "thread/tokenUsage/updated":
            token_usage = params.get("tokenUsage") if type(params.get("tokenUsage")) is dict else {}
            span = token_usage.get("last") if type(token_usage.get("last")) is dict else token_usage.get("total")
            if type(span) is dict:
                self.usage.update({
                    "input_tokens": _count(span.get("inputTokens")),
                    "output_tokens": _count(span.get("outputTokens")),
                    "cache_read_tokens": _count(span.get("cachedInputTokens")),
                    "cache_write_tokens": _count(span.get("cacheWriteInputTokens")),
                })

    def feed(self, raw):
        try:
            line = json.loads(raw)
        except (TypeError, ValueError, RecursionError):
            return
        if type(line) is not dict:
            return
        self.lines += 1
        kind = line.get("type")
        method = line.get("method")
        if kind in ("assistant", "user", "result", "system"):
            self.claude(line)
        elif type(kind) is str and (kind.startswith("item.") or kind.startswith("turn.")):
            self.codex(line)
        elif type(method) is str and (method.startswith("item/") or method.startswith("turn/")
                                      or method == "thread/tokenUsage/updated"):
            self.codex_rpc(method, line.get("params"))
        elif kind == "text" and type(line.get("text")) is str:
            self._append_text(line["text"])

    def full_text(self) -> str:
        parts = [t for t in self.text if t]
        for chunks in self.deltas.values():
            if chunks:
                joined = "".join(chunks)
                if joined:
                    parts.append(joined)
        return "\n\n".join(parts)


    def snapshot(self, complete: bool) -> dict:
        text = self.full_text()
        if len(text) > MAX_TEXT:
            text = text[:MAX_TEXT] + "\n[... answer shortened by the workspace]"
        return {
            "text": text,
            "tools": [dict(t) for t in self.tools],
            "lines": self.lines,
            "complete": complete,
            "usage": {k: v for k, v in self.usage.items() if v is not None},
        }


def _byte_count(output):
    size = output.get("bytes") if type(output) is dict else None
    return size if type(size) is int and size >= 0 else None


def _new_lines(lines, advance, complete, ending):
    """Match a suffix of whole LF or CRLF records, allowing a final record without its terminator."""
    widths = (ending,) if ending else (1, 2)
    size = 0
    for count, raw in enumerate(reversed(lines), 1):
        size += len(raw.encode("utf-8", "replace"))
        for width in widths:
            if advance == size + count * width or (complete and advance == size + (count - 1) * width):
                return count
        if size + count > advance:
            break
    # The byte count may include part of the next record.
    return 0


class StreamAccumulator:
    """Bounded per-run stream state that deduplicates overlapping 50-line output tails across polls."""

    def __init__(self) -> None:
        self._reader = _Reader()
        self._prev_lines: list[str] = []
        self._complete = False
        self._bytes = None       # Largest file size observed, including any unfinished record.
        self._line_bytes = None  # Byte offset through the last lines consumed.
        self._ending = None      # Bytes per terminator, when the initial lines account for the file.

    def stale(self, output) -> bool:
        size = _byte_count(output)
        return size is not None and self._bytes is not None and size < self._bytes

    @property
    def line_count(self) -> int:
        return self._reader.lines

    def snapshot(self) -> dict:
        return self._reader.snapshot(self._complete)

    def _record_progress(self, lines, overlap, size):
        if self._line_bytes is None and size is not None:
            # Assume consistent endings when the whole file fits. A split CRLF can look like LF.
            extra = size - sum(len(raw.encode("utf-8", "replace")) for raw in lines)
            self._ending = extra // len(lines) if extra in (len(lines), 2 * len(lines)) else None
        elif overlap and self._ending and size is not None:
            # Even a visibly new line may be followed by an unfinished one in the same poll.
            consumed = sum(len(raw.encode("utf-8", "replace")) + self._ending for raw in lines[overlap:])
            end = self._line_bytes + consumed
            if end <= size:
                self._line_bytes = end
                return
            self._ending = None
        self._line_bytes = size

    def ingest(self, output) -> dict:
        if self.stale(output):
            return self.snapshot()
        size = _byte_count(output)
        complete = type(output) is dict and output.get("complete") is True
        raw_lines = output.get("lines") if type(output) is dict else None
        if type(raw_lines) is list:
            window = raw_lines[-MAX_INGEST_LINES:] if len(raw_lines) > MAX_INGEST_LINES else raw_lines
            lines = [raw for raw in window if type(raw) is str]
        else:
            lines = []
        line_keys = [raw if len(raw) <= _MAX_PREV_LINE_CHARS else _line_key(raw) for raw in lines]
        overlap = 0
        if self._prev_lines and line_keys:
            max_k = min(len(self._prev_lines), len(line_keys))
            if (len(lines) >= _TAIL_LINES and self._line_bytes is not None
                    and size is not None and size > self._line_bytes):
                fresh = _new_lines(lines, size - self._line_bytes, complete, self._ending)
                # A partial write can have exactly the size of an old record. The overlap must agree.
                kept = len(lines) - fresh
                if fresh and (kept == 0 or self._prev_lines[-kept:] == line_keys[:kept]):
                    max_k = kept
            for k in range(max_k, 0, -1):
                if self._prev_lines[-k:] == line_keys[:k]:
                    overlap = k
                    break
        for raw in lines[overlap:]:
            self._reader.feed(raw)
        if lines:
            # Seed the baseline if earlier polls omitted bytes. Otherwise keep it across partial writes.
            if overlap < len(lines) or self._line_bytes is None:
                self._record_progress(lines, overlap, size)
            self._prev_lines = line_keys[-MAX_TAIL_WINDOW:]
        if size is not None:
            self._bytes = size
        if complete:
            self._complete = True
        return self.snapshot()


def read_stream(output) -> dict:
    """``run.output`` -> ``{"text", "tools", "lines", "complete", "usage"}`` (bounded, JSON only)."""
    return StreamAccumulator().ingest(output)


def usage_of(result, streamed=None) -> dict:
    """The usage the run reported: route ``usage`` events first (turn, then session total), then the stream."""
    fields = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "cost_usd", "duration_ms")
    out = dict.fromkeys(fields)
    out.update(source=None, span=None)
    events = result.get("events") if type(result) is dict else None
    for event in reversed(events) if type(events) is list else ():
        if type(event) is not dict or event.get("kind") != "usage" or type(event.get("data")) is not dict:
            continue
        spans = event["data"].get("spans")
        if type(spans) is not dict:
            continue
        for label in ("turn", "session_total"):
            span = spans.get(label)
            if type(span) is not dict:
                continue
            values = {key: _count(span.get(key)) for key in fields}
            if any(value is not None for value in values.values()):
                out.update(values, source="route usage event", span=label)
                break
        if out["span"] is not None:
            break
    for key, value in ((streamed or {}).get("usage") or {}).items():
        if key in fields and out[key] is None and value is not None:
            out[key] = value
            out["source"] = out["source"] or "engine stream"
    given, cached = out["input_tokens"], out["cache_read_tokens"]
    out["cache_hit_pct"] = (round(100.0 * cached / (given + cached), 1)
                            if given is not None and cached is not None and given + cached > 0 else None)
    return out
