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

import copy
import json
import math
import unicodedata
from typing import NamedTuple

from ._text_scan import decode_strict, deeper_than, well_formed

__all__ = ["MAX_TEXT", "MAX_TOOLS", "StreamAccumulator", "read_stream", "usage_of"]

MAX_TEXT = 65536
MAX_TOOLS = 64
MAX_TOOL_TEXT = 4096
MAX_INDENTED = 16  # Deeper tool JSON is not indented: that can make a small record huge.
MAX_IDENT = 256  # Longest tool or item id, and tool name, that is kept.
_TAIL_LINES = 50  # daemon.control_adapter.OUTPUT_TAIL_LINES
_TAIL_BYTES = 64 * 1024  # daemon.control_adapter.OUTPUT_TAIL_BYTES
_MAX_READINGS = 256  # Give up on a doubt that stays open with more readings than this.
_COUNT_MAX = 2 ** 53 - 1
_FLOAT_USAGE_FIELDS = frozenset(("cost_usd", "duration_ms"))
_MISSING = object()


def _clip(value, limit=MAX_TOOL_TEXT) -> str:
    """Clip text to at most ``limit`` prefix characters, appending an omission marker outside ``limit``."""
    if type(value) is not str:
        try:
            value = json.dumps(value, sort_keys=True, ensure_ascii=False,
                               indent=None if deeper_than(value, MAX_INDENTED) else 2)
        except (TypeError, ValueError, RecursionError):
            value = repr(type(value).__name__)
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative int")
    if len(value) <= limit:
        return value
    cut = limit
    while cut > 0 and (unicodedata.combining(value[cut]) or unicodedata.category(value[cut]) in ("Mn", "Me")):
        cut -= 1
    head = value[:cut]
    sep = "" if not head or head.endswith("\n") else "\n"
    return f"{head}{sep}[... {len(value) - cut} more characters]"


def _count(value, *, allow_float: bool = False):
    if type(value) is dict:
        value = value.get("value")
    if type(value) is int and 0 <= value <= _COUNT_MAX:
        return value
    if allow_float and type(value) is float and math.isfinite(value) and 0.0 <= value <= float(_COUNT_MAX):
        return 0.0 if value == 0.0 else value
    return None


def _ident(value) -> str:
    """An id to match records by. One too long to keep is no id, as a missing one is."""
    return value if type(value) is str and len(value) <= MAX_IDENT else ""


def _usage_value(key: str, value):
    return _count(value, allow_float=key in _FLOAT_USAGE_FIELDS)


class _Reader:
    def __init__(self):
        self.text, self.tools, self.by_id, self.usage, self.lines = [], [], {}, {}, 0
        self.deltas, self._text_chars = {}, 0
        self._delta_links = {}
        self._delta_head = _MISSING
        self._delta_tail = _MISSING
        self._tx_active = False
        self._rollback_pending = False
        self._delta_order_dirty = False
        self._rollback_text_len = 0
        self._rollback_tools_len = 0
        self._rollback_text_chars = 0
        self._rollback_usage = None
        self._undo_by_id = None
        self._undo_tool = None
        self._undo_deltas = None

    def copy(self) -> _Reader:
        return copy.deepcopy(self, {id(_MISSING): _MISSING})  # links are compared with _MISSING by identity

    def _link_delta_tail(self, key: str, node: list) -> None:
        self._delta_links[key] = node
        tail = self._delta_tail
        if tail is _MISSING:
            self._delta_head = key
        else:
            self._delta_links[tail][1] = key
        self._delta_tail = key

    def _unlink_delta(self, key: str) -> None:
        prev_k, next_k = self._delta_links.pop(key)
        if prev_k is _MISSING:
            self._delta_head = next_k
        else:
            self._delta_links[prev_k][1] = next_k
        if next_k is _MISSING:
            self._delta_tail = prev_k
        else:
            self._delta_links[next_k][0] = prev_k

    def _restore_delta_link(self, key: str, prev_k, next_k) -> None:
        self._delta_links[key] = [prev_k, next_k]
        if prev_k is _MISSING:
            self._delta_head = key
        else:
            self._delta_links[prev_k][1] = key
        if next_k is _MISSING:
            self._delta_tail = key
        else:
            self._delta_links[next_k][0] = key

    def _pop_delta(self, key: str) -> list[str]:
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        removed = self.deltas[key]
        prev_k, next_k = self._delta_links[key]
        if self._tx_active:
            self._undo_deltas.append(("pop", key, removed, (prev_k, next_k)))
        self.deltas.pop(key)
        self._unlink_delta(key)
        return removed

    def _set_tool_result(self, entry: dict, output: str, status: str) -> None:
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if self._tx_active:
            self._undo_tool.append((entry, entry["output"], entry["status"]))
        entry["output"] = output
        entry["status"] = status

    def _append_text(self, chunk: str) -> None:
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if not chunk or self._text_chars > MAX_TEXT + 4096:
            return
        cap = MAX_TEXT + 4096 - self._text_chars + 1
        if len(chunk) > cap:
            chunk = chunk[:cap]
        self.text.append(chunk)
        self._text_chars += len(chunk)

    def _append_delta(self, key: str, chunk: str) -> None:
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if not chunk or self._text_chars > MAX_TEXT + 4096:
            return
        cap = MAX_TEXT + 4096 - self._text_chars + 1
        if len(chunk) > cap:
            chunk = chunk[:cap]
        if key not in self.deltas:
            buf = [chunk]
            node = [self._delta_tail, _MISSING]
            if self._tx_active:
                self._undo_deltas.append(("new", key, None, None))
            self.deltas[key] = buf
            self._link_delta_tail(key, node)
        else:
            buf = self.deltas[key]
            if self._tx_active:
                self._undo_deltas.append(("append", key, len(buf), None))
            buf.append(chunk)
        self._text_chars += len(chunk)

    def tool(self, ident, name, given):
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if len(self.tools) >= MAX_TOOLS:
            return None
        entry = {"id": _ident(ident), "name": name[:MAX_IDENT] if type(name) is str else "tool", "input": _clip(given),
                 "output": "", "status": "running"}
        self.tools.append(entry)
        if entry["id"]:
            if self._tx_active:
                self._undo_by_id.append((entry["id"], self.by_id.get(entry["id"], _MISSING)))
            self.by_id[entry["id"]] = entry
        return entry

    def claude(self, line):
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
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
                    if (entry := self.by_id.get(_ident(block.get("tool_use_id")))) is not None:
                        status = "error" if block.get("is_error") is True else "done"
                        self._set_tool_result(entry, _clip(block.get("content")), status)
        elif kind == "result":
            usage = line.get("usage") if type(line.get("usage")) is dict else {}
            self.usage.update({
                "input_tokens": _count(usage.get("input_tokens")),
                "output_tokens": _count(usage.get("output_tokens")),
                "cache_read_tokens": _count(usage.get("cache_read_input_tokens")),
                "cache_write_tokens": _count(usage.get("cache_creation_input_tokens")),
                "cost_usd": _count(line.get("total_cost_usd"), allow_float=True),
                "duration_ms": _count(line.get("duration_ms"), allow_float=True),
            })
            if not self.text and type(line.get("result")) is str:
                self._append_text(line["result"])

    def _codex_item(self, completed: bool, item):
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if type(item) is not dict:
            return
        sort = item.get("type")
        ident = _ident(item.get("id"))
        if sort in ("agent_message", "agentMessage"):
            if completed and type(item.get("text")) is str:
                if ident in self.deltas:
                    removed = self._pop_delta(ident)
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
                exit_code = item.get("exit_code") if "exit_code" in item else item.get("exitCode")
                failed = item.get("status") == "failed" or (type(exit_code) is int and exit_code != 0)
                self._set_tool_result(entry, _clip(out if out is not None else ""), "error" if failed else "done")

    def codex(self, line):
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        kind, item = line.get("type"), line.get("item")
        if type(item) is dict:
            self._codex_item(kind == "item.completed", item)
        elif kind == "turn.completed" and type(line.get("usage")) is dict:
            usage = line["usage"]
            self.usage.update({"input_tokens": _count(usage.get("input_tokens")),
                               "output_tokens": _count(usage.get("output_tokens")),
                               "cache_read_tokens": _count(usage.get("cached_input_tokens"))})

    def codex_rpc(self, method: str, params):
        if self._rollback_pending and not self._tx_active:
            self._finish_rollback()
        if type(params) is not dict:
            return
        if method in ("item/started", "item/completed"):
            self._codex_item(method == "item/completed", params.get("item"))
        elif method == "item/agentMessage/delta" and type(params.get("delta")) is str:
            self._append_delta(_ident(params.get("itemId")), params["delta"])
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

    def _rebuild_delta_order(self) -> None:
        rebuilt = {}
        cur = self._delta_head
        while cur is not _MISSING:
            rebuilt[cur] = self.deltas[cur]
            cur = self._delta_links[cur][1]
        self.deltas = rebuilt

    def _finish_rollback(self) -> None:
        if len(self.text) > self._rollback_text_len:
            del self.text[self._rollback_text_len:]
        if len(self.tools) > self._rollback_tools_len:
            del self.tools[self._rollback_tools_len:]
        self._text_chars = self._rollback_text_chars
        if self._rollback_usage is not None:
            self.usage = self._rollback_usage
            self._rollback_usage = None
        while self._undo_by_id:
            key, prev = self._undo_by_id[-1]
            if prev is _MISSING:
                self.by_id.pop(key, None)
            else:
                self.by_id[key] = prev
            self._undo_by_id.pop()
        while self._undo_tool:
            entry, prev_out, prev_status = self._undo_tool[-1]
            entry["output"] = prev_out
            entry["status"] = prev_status
            self._undo_tool.pop()
        while self._undo_deltas:
            op, key, val, extra = self._undo_deltas[-1]
            if op == "append":
                if key in self.deltas and len(self.deltas[key]) > val:
                    del self.deltas[key][val:]
            elif op == "new":
                if key in self._delta_links:
                    self._unlink_delta(key)
                self.deltas.pop(key, None)
            elif op == "pop":
                prev_k, next_k = extra
                if key not in self.deltas:
                    self.deltas[key] = val
                if key not in self._delta_links:
                    self._restore_delta_link(key, prev_k, next_k)
                if next_k is not _MISSING:
                    self._delta_order_dirty = True
            self._undo_deltas.pop()
        if self._delta_order_dirty:
            self._rebuild_delta_order()
            self._delta_order_dirty = False
        self._undo_by_id = None
        self._undo_tool = None
        self._undo_deltas = None
        self._rollback_pending = False

    def feed(self, raw):
        if self._rollback_pending:
            self._finish_rollback()
        try:
            line = decode_strict(raw)
        except (TypeError, ValueError, RecursionError):
            return
        if type(line) is not dict:
            return
        text_len = len(self.text)
        tools_len = len(self.tools)
        text_chars = self._text_chars
        usage_prev = dict(self.usage)
        undo_by_id = []
        undo_tool = []
        undo_deltas = []
        self._undo_by_id = undo_by_id
        self._undo_tool = undo_tool
        self._undo_deltas = undo_deltas
        self._tx_active = True
        try:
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
        except BaseException:
            self._tx_active = False
            self._rollback_text_len = text_len
            self._rollback_tools_len = tools_len
            self._rollback_text_chars = text_chars
            self._rollback_usage = usage_prev
            self._rollback_pending = True
            self._finish_rollback()
            raise
        self._tx_active = False
        self._undo_by_id = None
        self._undo_tool = None
        self._undo_deltas = None
        self.lines += 1

    def full_text(self) -> str:
        if self._rollback_pending:
            self._finish_rollback()
        parts = [t for t in self.text if t]
        for chunks in self.deltas.values():
            if chunks:
                joined = "".join(chunks)
                if joined:
                    parts.append(joined)
        return "\n\n".join(parts)

    def snapshot(self, complete: bool) -> dict:
        if self._rollback_pending:
            self._finish_rollback()
        text = well_formed(self.full_text())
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


def _new_lines(lines, advance, complete, width):
    """Match a suffix of whole records, allowing a final record without its ``width``-byte terminator."""
    size = 0
    for count, raw in enumerate(reversed(lines), 1):
        size += len(raw.encode("utf-8", "replace"))
        if advance == size + count * width or (complete and advance == size + (count - 1) * width):
            return count
        if size + count > advance:
            break
    # The byte count may include part of the next record.
    return 0


class _End(NamedTuple):
    """One reading of the file: ``width`` bytes per terminator put the last record consumed at offset ``end``.

    ``end`` never includes an unfinished record.
    """

    width: int
    end: int
    hits: int = 0        # Polls whose growth this reading explained as whole records; 2 for a whole file.
    exact: bool = False  # One of them ended right after a record, so nothing about ``end`` is assumed.
    first: bool = False  # The very first poll did, so ``width`` was never in question.
    counted: bool = False  # ``end`` was counted from the start of the file, not taken from a file size.


def _agrees(base_lines, lines, fresh) -> bool:
    kept = len(lines) - fresh
    return kept == 0 or (kept <= len(base_lines) and base_lines[-1] == lines[kept - 1]
                         and base_lines[-kept:] == lines[:kept])


def _possible_ends(base_lines, lines, ref_bytes, ends):
    """``ends`` less each reading whose unfinished record was already as long as that record turned out to be.

    Only while ``base_lines`` held the whole file: every complete record was consumed then, so the next one is new.
    """
    if not ends or ref_bytes > _TAIL_BYTES or not len(base_lines) < min(len(lines), _TAIL_LINES):
        return ends
    # A full tail may have moved: the record is one of its lines, but not which one.
    shown = lines if len(lines) >= _TAIL_LINES else lines[len(base_lines):][:1]
    longest = max(len(raw.encode("utf-8", "replace")) for raw in shown)
    return tuple(item for item in ends if ref_bytes - item.end < longest + item.width) or ends


def _fresh_lines(base_lines, lines, size, complete, ref_bytes, ends):
    """``(new records in a full tail, ends with this poll's evidence, whether the bytes fit)``; 0 when nothing tells.

    LF and CRLF can both explain the same bytes: a CRLF file read as LF only seems to have a longer unfinished
    record. The readings that explained the most polls decide. On a tie each of them must confirm new records, and
    the fewest are taken. Whatever is not taken stays beyond ``end``, so a later poll still counts it.

    When no reading fits, growth since the last poll that is as long as whole records in either width is a weaker
    clue. It must leave room for the records after ``end``, and says nothing when the width was never in question.
    Nor is it asked when ``base_lines`` held the whole file and the records that differ from it already leave an
    unfinished record no longer than one that is shown.
    """
    def claim(item, start):
        fresh = _new_lines(lines, size - start, complete, item.width) if size > start else 0
        # A partial write can have exactly the size of an old record. The overlap must agree.
        return fresh if fresh and _agrees(base_lines, lines, fresh) else 0

    lead = max(item.hits for item in ends)
    claims, weighed = [], []
    for item in ends:
        fresh = claim(item, item.end)
        exact = item.exact or fresh > 0
        if not exact and item.hits == lead:  # nothing better is known: the unfinished record may be as long as before
            fresh = claim(item, ref_bytes)
        claims.append(fresh)
        weighed.append(item._replace(hits=item.hits + (fresh > 0), exact=exact))
    lead = max(item.hits for item in weighed)
    leaders = [fresh for fresh, item in zip(claims, weighed) if item.hits == lead]
    fits = any(fresh and item.exact for fresh, item in zip(claims, weighed) if item.hits == lead)
    if complete:  # no unfinished record is left to explain a reading that does not add up
        leaders = [fresh for fresh in leaders if fresh]
    fresh = min(leaders, default=0)
    if fresh or any(item.first for item in weighed):
        return fresh, tuple(weighed), fresh > 0 and fits
    grown = [claim(_End(width, ref_bytes), ref_bytes) for width in (1, 2)]
    roomy = [fresh for fresh in grown if fresh and any(
        sum(len(raw.encode("utf-8", "replace")) + item.width for raw in lines[-fresh:]) <= size - item.end
        for item in weighed)]
    if len(base_lines) < _TAIL_LINES:
        fewest = next(fresh for fresh in range(len(lines) + 1) if _agrees(base_lines, lines, fresh))
        sizes = [len(raw.encode("utf-8", "replace")) for raw in lines]
        shown = sum(sizes[len(lines) - fewest:])
        if fewest and all(0 <= size - item.end - shown - fewest * item.width < max(sizes) + item.width
                          for item in weighed):
            return 0, tuple(weighed), False
    return min(roomy, default=0), tuple(weighed), False


class _Past:
    """Records already read that every reading sharing this object agrees on."""

    def __init__(self, reader, base, count=0) -> None:
        self.reader = reader
        self.base = base[-_TAIL_LINES:]  # The last of them.
        self.count = count

    def copy(self) -> _Past:
        return _Past(self.reader.copy(), self.base, self.count)

    def feed(self, lines) -> None:
        for raw in lines:
            self.reader.feed(raw)
        self.base = (self.base + list(lines[-_TAIL_LINES:]))[-_TAIL_LINES:]
        self.count += len(lines)


class _Reading(NamedTuple):
    """One possible account of the polls since the doubt began."""

    end: _End
    part: int     # Bytes of the unfinished record after ``end``.
    past: _Past
    lines: tuple  # Records after ``past``.


class _Doubt(NamedTuple):
    """What it takes to correct the answer once later bytes rule out the records that were shown."""

    readings: list
    past: _Past   # The live reader was fed this and then ``shown``.
    shown: tuple


def _condense(readings) -> list:
    """``readings`` in the same order, holding at most ``_TAIL_LINES`` records each.

    What the readings of one ``past`` agree on is read into it. Readings that stay apart for longer get a ``past``
    each: a reader is bounded, the records after the point where they part are not.
    """
    readings, groups = list(readings), {}
    for at, item in enumerate(readings):
        groups.setdefault(id(item.past), []).append(at)
    todo = list(groups.values())
    while todo:
        group = todo.pop()
        past, rows = readings[group[0]].past, [readings[at].lines for at in group]
        low, high = min(rows), max(rows)
        sure = next((at for at, (one, other) in enumerate(zip(low, high)) if one != other), len(low))
        past.feed(low[:sure])
        branches = {}
        for at, row in zip(group, rows):
            readings[at] = readings[at]._replace(lines=row[sure:])
            branches.setdefault(row[sure:sure + 1], []).append(at)
        if max(map(len, rows)) - sure > _TAIL_LINES:
            for branch in list(branches.values())[1:]:
                own = past.copy()
                for at in branch:
                    readings[at] = readings[at]._replace(past=own)
            todo += branches.values()
    return readings


def _readings(readings, lines, size, complete):
    """Every way to extend ``readings`` by a poll. The right one is never dropped while no poll misses a record."""
    sizes = [len(raw.encode("utf-8", "replace")) for raw in lines]
    found = {}
    for end, part, past, since in readings:
        known, taken = (past.base + list(since))[-_TAIL_LINES:], 0
        for fresh in range(len(lines) + 1):
            record = sizes[-fresh] + end.width if fresh else 0
            taken += record
            rest = size - end.end - taken
            if rest < 0 and not (complete and fresh and rest == -end.width):  # the last one may lack its terminator
                break
            # Completion leaves no unfinished record, and one that was already longer did not become this record.
            if (complete and rest > 0) or (fresh and part >= record) or not _agrees(known, lines, fresh):
                continue
            moved = end._replace(end=end.end + taken)
            new = since + tuple(lines[len(lines) - fresh:])
            found[moved.width, moved.end, id(past), new] = _Reading(moved, max(rest, 0), past, new)
    return list(found.values())


class StreamAccumulator:
    """Bounded per-run stream state that deduplicates overlapping 50-line output tails across polls."""

    def __init__(self) -> None:
        self._reader = _Reader()
        self._prev_lines: list[str] = []
        self._complete = False
        self._bytes = None       # Largest file size observed, including any unfinished record.
        self._line_bytes = None  # File size when lines were last consumed, including any unfinished record.
        self._ends = ()          # The ``_End`` readings no poll has ruled out.
        self._pending = None     # (lines, consumed, line_bytes, ends) when a poll fails mid-batch.
        self._doubt = None       # A ``_Doubt`` while the bytes also allow other records than those shown.

    def stale(self, output) -> bool:
        size = _byte_count(output)
        return size is not None and self._bytes is not None and size < self._bytes

    @property
    def line_count(self) -> int:
        return self._reader.lines

    def snapshot(self) -> dict:
        return self._reader.snapshot(self._complete)

    @staticmethod
    def _advance_progress(lines, base_overlap, size, ref_bytes, ref_ends):
        """``(file size, possible ends of the last whole line)`` once ``lines`` are consumed.

        The file size may include an unfinished record, so each end is counted from the lines themselves. A
        reading is dropped only when its end is past the end of the file.
        """
        if ref_bytes is not None and base_overlap == len(lines):
            return ref_bytes, ref_ends
        if size is None:
            return None, ()
        whole = len(lines) < _TAIL_LINES and size <= _TAIL_BYTES  # no earlier record is cut off
        from_start = whole or ref_bytes is None
        if not from_start and not base_overlap:  # the tail moved past every known line
            return size, tuple(item._replace(end=size) for item in ref_ends)
        new = lines if from_start else lines[base_overlap:]
        text = sum(len(raw.encode("utf-8", "replace")) for raw in new)

        def moved(items):
            grown = [(item, (0 if from_start else item.end) + text + len(new) * item.width) for item in items]
            return [(item, item._replace(end=end)) for item, end in grown if end <= size]

        either = (_End(1, 0, counted=True), _End(2, 0, counted=True))
        pairs = moved(ref_ends or either) or (moved(either) if whole else [])
        if from_start and any(item.end == size for _, item in pairs):
            # The file ends right after a record in one reading. In the other an unfinished record of the same length
            # as before explains the growth just as well, and gets the same credit.
            pairs = [(old, item._replace(hits=item.hits + 2, exact=item.exact or item.end == size,
                                         first=item.first or ref_bytes is None))
                     if item.end == size or (ref_bytes is not None and size - item.end == ref_bytes - old.end)
                     else (old, item) for old, item in pairs]
        elif from_start and not whole:
            pairs = []  # the start of the file is cut off
        ends = tuple(item for _, item in pairs)
        return size, ends or (_End(1, size), _End(2, size))

    def _settle(self, doubt, size) -> None:
        """Keep, close or act on ``doubt`` after its poll was shown. Only what the bytes rule out is replaced."""
        self._doubt = None  # an error below leaves the answer as it was shown
        readings = doubt.readings
        if not 0 < len(readings) <= _MAX_READINGS:
            return
        same = [item.past is doubt.past and item.lines == doubt.shown for item in readings]
        if all(same):
            return
        right = any(same)
        if right:
            at = same.index(True)
        else:  # a file that ends right after a record is the best guess, then the fewest records
            at = min(range(len(readings)), key=lambda at: (
                readings[at].part > 0, readings[at].past.count + len(readings[at].lines)))
        readings = _condense(readings)
        _, _, past, shown = readings[at]
        same = [item for item in readings if item.past is past and item.lines == shown]
        if not right:
            live = past.reader.copy()
            for raw in shown:
                live.feed(raw)
            self._reader, self._line_bytes = live, size
            self._ends = tuple(item.end for item in same)
        if len(same) < len(readings):
            self._doubt = _Doubt(readings, past, shown)

    def ingest(self, output) -> dict:
        if self.stale(output):
            return self.snapshot()
        size = _byte_count(output)
        complete = type(output) is dict and output.get("complete") is True
        raw_lines = output.get("lines") if type(output) is dict else None
        lines = [raw for raw in raw_lines if type(raw) is str] if type(raw_lines) is list else []
        if self._pending is not None:
            base_lines, base_consumed, ref_bytes, ref_ends = self._pending
        else:
            base_lines = self._prev_lines
            base_consumed = len(base_lines)
            ref_bytes, ref_ends = self._line_bytes, self._ends
        base_overlap = 0
        grew = self._bytes is None or size is None or size > self._bytes or (complete and not self._complete)
        retry = self._pending is not None
        doubt = None if size is None else self._doubt
        known, start = False, ()
        if doubt is not None and grew:
            doubt = doubt._replace(readings=_readings(doubt.readings, lines, size, complete))
        if base_lines and lines:
            max_k = min(len(base_lines), len(lines))
            ref_ends = _possible_ends(base_lines, lines, ref_bytes, ref_ends)
            if len(lines) >= _TAIL_LINES and ref_bytes is not None and size is not None:
                if grew:  # the same bytes are no new evidence
                    start = [item for item in ref_ends if item.counted or item.exact]
                    fresh, ref_ends, known = _fresh_lines(base_lines, lines, size, complete, ref_bytes, ref_ends)
                    if fresh:
                        max_k = len(lines) - fresh
            for k in range(max_k, 0, -1):
                if base_lines[-1] == lines[k - 1] and base_lines[-k:] == lines[:k]:
                    base_overlap = k
                    break
        slid = len(base_lines) - base_overlap
        overlap = max(0, base_consumed - slid) if lines else 0
        consumed = overlap
        if doubt is None and start and not known and not retry:
            past = _Past(self._reader, base_lines)
            readings = _readings([_Reading(item, ref_bytes - item.end, past, ()) for item in start],
                                 lines, size, complete)
            if any(item.lines != tuple(lines[overlap:]) for item in readings):
                past.reader = self._reader.copy()
                doubt = _Doubt(readings, past, ())
        try:
            for raw in lines[overlap:]:
                self._reader.feed(raw)
                consumed += 1
        finally:
            if doubt is not None:
                doubt = doubt._replace(shown=doubt.shown + tuple(lines[overlap:consumed]))
            self._doubt = doubt
            if size is not None:
                self._bytes = size
            if lines:
                end_bytes, ends = self._advance_progress(lines, base_overlap, size, ref_bytes, ref_ends)
                if consumed == len(lines):
                    self._pending = None
                    self._line_bytes, self._ends = end_bytes, ends
                    self._prev_lines = lines  # all of them: a shorter copy would not match the same tail again
                else:
                    self._pending = (list(lines), consumed, end_bytes, ends)
        if doubt is not None and (grew or retry):
            self._settle(doubt, size)
        elif overlap < len(lines):
            self._doubt = None  # new records in a file of the same size
        if complete and self._pending is None:
            self._complete, self._doubt = True, None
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
            values = {key: _usage_value(key, span.get(key)) for key in fields}
            if any(value is not None for value in values.values()):
                out.update(values, source="route usage event", span=label)
                break
        if out["span"] is not None:
            break
    stream_usage = streamed.get("usage") if type(streamed) is dict else None
    for key, value in (stream_usage.items() if type(stream_usage) is dict else ()):
        if key in fields and out[key] is None:
            checked = _usage_value(key, value)
            if checked is not None:
                out[key] = checked
                out["source"] = out["source"] or "engine stream"
    given, cached = out["input_tokens"], out["cache_read_tokens"]
    if type(given) is int and type(cached) is int and given + cached > 0:
        out["cache_hit_pct"] = round((cached / (given + cached)) * 100.0, 1)
    else:
        out["cache_hit_pct"] = None
    return out
