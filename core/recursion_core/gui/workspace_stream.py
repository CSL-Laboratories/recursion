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

import json

__all__ = ["MAX_TEXT", "MAX_TOOLS", "read_stream", "usage_of"]

MAX_TEXT = 65536
MAX_TOOLS = 64
MAX_TOOL_TEXT = 4096
_COUNT_MAX = 2 ** 53 - 1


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
        self.deltas, self.delta_order = {}, []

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
                    self.text.append(block["text"])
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
                self.text.append(line["result"])

    def _codex_item(self, completed: bool, item):
        if type(item) is not dict:
            return
        sort = item.get("type")
        ident = item.get("id") if type(item.get("id")) is str else ""
        if sort in ("agent_message", "agentMessage"):
            if completed and type(item.get("text")) is str:
                if ident in self.deltas:
                    self.deltas.pop(ident, None)
                self.text.append(item["text"])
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
            if key not in self.deltas:
                self.deltas[key] = []
                self.delta_order.append(key)
            self.deltas[key].append(params["delta"])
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
            self.text.append(line["text"])

    def full_text(self) -> str:
        parts = [t for t in self.text if t]
        for key in self.delta_order:
            chunks = self.deltas.get(key)
            if chunks:
                joined = "".join(chunks)
                if joined:
                    parts.append(joined)
        return "\n\n".join(parts)


def read_stream(output) -> dict:
    """``run.output`` -> ``{"text", "tools", "lines", "complete", "usage"}`` (bounded, JSON only)."""
    reader = _Reader()
    lines = output.get("lines") if type(output) is dict else None
    for raw in lines if type(lines) is list else ():
        if type(raw) is str:
            reader.feed(raw)
    text = reader.full_text()
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + "\n[... answer shortened by the workspace]"
    complete = type(output) is dict and output.get("complete") is True
    return {"text": text, "tools": reader.tools, "lines": reader.lines, "complete": complete,
            "usage": {k: v for k, v in reader.usage.items() if v is not None}}


def usage_of(result, streamed=None) -> dict:
    """The usage the run reported: route ``usage`` events first (turn, then session total), then the stream."""
    out = {"input_tokens": None, "output_tokens": None, "cache_read_tokens": None,
           "cache_write_tokens": None, "cost_usd": None, "duration_ms": None, "source": None}
    events = result.get("events") if type(result) is dict else None
    for event in events if type(events) is list else ():
        if type(event) is not dict or event.get("kind") != "usage" or type(event.get("data")) is not dict:
            continue
        spans = event["data"].get("spans")
        if type(spans) is not dict:
            continue
        span = spans.get("turn") if type(spans.get("turn")) is dict else spans.get("session_total")
        if type(span) is not dict:
            continue
        for key in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "cost_usd"):
            got = _count(span.get(key))
            if got is not None:
                out[key] = got
        out["source"] = "route usage event"
    for key, value in ((streamed or {}).get("usage") or {}).items():
        if key in out and out[key] is None and value is not None:
            out[key] = value
            out["source"] = out["source"] or "engine stream"
    given, cached = out["input_tokens"], out["cache_read_tokens"]
    out["cache_hit_pct"] = (round(100.0 * cached / (given + cached), 1)
                            if given is not None and cached is not None and given + cached > 0 else None)
    return out
