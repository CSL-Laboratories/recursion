"""Reconcile what a CLI streamed with the messages its ``agent_end`` frame repeats.

A message may be reported twice: in the stream, and again in ``agent_end``. These helpers decide which final
messages the stream already carried, so that no text or usage is lost and none is counted twice. Message
text is only compared and joined, never interpreted.
"""

from __future__ import annotations

import json
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable, Mapping
from heapq import heappop, heappush
from typing import NamedTuple

_TOOL_CALLS = frozenset({"toolCall", "tool_call", "toolUse", "tool_use", "functionCall", "function_call"})


def _extract_content_text(content: object) -> list[str]:
    if isinstance(content, str):
        return [content] if content else []
    if isinstance(content, list):
        out: list[str] = []
        for block in content:
            if isinstance(block, Mapping) and block.get("type") == "text" and isinstance(block.get("text"), str):
                out.append(block["text"])
        return out
    return []


def _message_text(message: Mapping) -> str:
    return "".join(_extract_content_text(message.get("content")))


def _tool_calls(message: Mapping) -> tuple[str, ...]:
    """A fingerprint (id, name and arguments) of every tool call in a message."""
    content, listed = message.get("content"), message.get("tool_calls")
    calls = [block for block in content if isinstance(block, Mapping) and isinstance(block.get("type"), str)
             and block["type"] in _TOOL_CALLS] if isinstance(content, list) else []
    calls += [call for call in listed if isinstance(call, Mapping)] if isinstance(listed, list) else []
    out = []
    for call in calls:
        fields = [call.get(name) for name in ("id", "name", "arguments", "input", "args", "function")]
        try:
            out.append(json.dumps(fields, sort_keys=True))
        except (ValueError, RecursionError):  # arguments nested too deep to write: the id and name must do
            out.append(json.dumps([value if isinstance(value, str) else None for value in fields[:2]]))
    return tuple(out)


class _Report(NamedTuple):
    """One usage report and the message it is for. A ``usage`` frame names no message: ``frame`` is true."""

    usage: tuple
    message_id: str = ""
    text: str = ""
    tools: tuple[str, ...] = ()
    frame: bool = False


def _report(data: Mapping, message: Mapping | None = None) -> _Report:
    usage = tuple((span, name, tuple(value.items()) if isinstance(value, dict) else value)
                  for span, payload in data["spans"].items() for name, value in payload.items())
    if message is None:
        return _Report(usage, frame=True)
    message_id = message.get("id")
    return _Report(usage, message_id if isinstance(message_id, str) else "", _message_text(message),
                   _tool_calls(message))


def _message_keys(report: _Report, seen: bool) -> list[tuple]:
    """What a report and a final message share when they are one message, surest first.

    Text and tool calls must both agree. A side that lacks one of them is matched on the other: a final
    message files itself under what it has, and a seen report asks for what it lacks.
    """
    text, tools = report.text, report.tools
    keys: list[tuple] = [("whole", text, tools)] if text or tools else []
    if text:
        keys.append(("text", text, bool(tools) is not seen))
    if tools:
        keys.append(("tools", tools, bool(text) is not seen))
    return keys


def _call_keys(report: _Report, seen: bool) -> list[tuple]:
    """The message keys that hold a tool call, when the vendor gave every call an id: a sure identity."""
    if not all(call.startswith('["') and not call.startswith('["",') for call in report.tools):
        return []
    return [key for key in _message_keys(report, seen) if key[0] != "text" and report.tools]


def _id_keys(keys: list[tuple], report: _Report, seen: bool) -> list[tuple]:
    """The keys, each with a message id: two messages with different ids never share one."""
    ids = (None, report.message_id) if not seen else (report.message_id, "") if report.message_id else (None,)
    return [(key, message_id) for key in keys for message_id in ids]


def _lone_keys(seen: list[_Report], finals: list[_Report],
               pairs: dict[int, int]) -> Callable[[_Report, bool], list[tuple]]:
    """Message keys for the reports and messages that have exactly one possible partner left."""
    taken = set(pairs.values())
    asked = Counter(key for i, r in enumerate(seen) if i not in pairs
                    for key in _id_keys(_message_keys(r, True), r, True))
    filed = Counter(key for j, r in enumerate(finals) if j not in taken
                    for key in _id_keys(_message_keys(r, False), r, False))

    def keys(report: _Report, is_seen: bool) -> list[tuple]:
        found, others = _message_keys(report, is_seen), filed if is_seen else asked
        return found if sum(others[key] for key in _id_keys(found, report, is_seen)) == 1 else []

    return keys


def _usage_keys(report: _Report, seen: bool) -> list[tuple]:
    """Equal figures alone make a match only when one side has no text and no tool call to compare."""
    blank = not (report.text or report.tools)
    if seen:
        return [("any" if blank else "blank", report.usage)]
    return [("any", report.usage), *([("blank", report.usage)] if blank else [])]


def _pair_reports(seen: list[_Report], finals: list[_Report], pairs: dict[int, int],
                  keys: Callable[[_Report, bool], list[tuple]], *, in_order: bool) -> None:
    """Pair each seen report with the first free final message that shares a key, in ``O(N + M)``.

    Messages with different ids are never paired. The message is looked for after those of the reports
    before it. ``in_order`` also keeps it before those of the reports after it; otherwise an earlier free
    message is taken when there is no later one.
    """
    taken = set(pairs.values())
    ahead: dict[tuple, deque[int]] = {}
    passed: dict[tuple, deque[int]] = {}
    for j, final in enumerate(finals):
        if j not in taken:
            for key in _id_keys(keys(final, False), final, False):
                ahead.setdefault(key, deque()).append(j)
    before = [len(finals)] * len(seen)  # the first message already paired with a later report
    for i in range(len(seen) - 1, 0, -1):
        before[i - 1] = min(before[i], pairs.get(i, len(finals)))
    last = -1
    for i, report in enumerate(seen):
        for key in () if i in pairs else _id_keys(keys(report, True), report, True):
            later, earlier = ahead.get(key, deque()), passed.setdefault(key, deque())
            while later and (later[0] <= last or later[0] in taken):
                earlier.append(later.popleft())
            while earlier and earlier[0] in taken:
                earlier.popleft()
            if later and (not in_order or later[0] < before[i]):
                pairs[i] = later.popleft()
            elif earlier and not in_order:
                pairs[i] = earlier.popleft()
            else:
                continue
            taken.add(pairs[i])
            break
        last = max(last, pairs.get(i, -1))


def _known_keys(seen: list[_Report]) -> Callable[[_Report, bool], list[tuple]]:
    """Message keys with the figures a seen report gave: a final message may add figures, but not change them."""
    def known(report: _Report) -> tuple:
        return tuple(k for k, item in enumerate(report.usage)
                     if not isinstance(item[2], tuple) or ("value", None) not in item[2])

    shapes = {known(report) for report in seen}  # which figures were given: a few combinations of the fields

    def keys(report: _Report, is_seen: bool) -> list[tuple]:
        given = known(report)
        used = [given] if is_seen else [shape for shape in shapes if set(shape) <= set(given)]
        return [(*key, shape, tuple(report.usage[k] for k in shape))
                for key in _message_keys(report, is_seen) for shape in used]

    return keys


def _unrecorded_usage(messages: list, recorded: list[_Report],
                      read: Callable[[object], dict | None]) -> set[int]:
    """The indexes of the ``agent_end`` messages whose usage no earlier frame reported.

    ``read`` turns a raw usage object into a usage event. The surest matches are made first, as they bound
    where the others may be: one message id, then the same identified tool calls, then content that only one
    message on each side has, then repeated content, then equal figures alone. Repeated content prefers equal
    figures, then added ones, then corrected ones, but any free message of that content will do: the figures
    choose which message is left over, never whether a report has one. A ``usage`` frame that matches no
    message may be a total of several, so then nothing is added: a count is never taken twice.
    """
    indexes: list[int] = []
    finals: list[_Report] = []
    for index, entry in enumerate(messages):
        if isinstance(entry, Mapping) and entry.get("role") == "assistant":
            ev = read(entry.get("usage"))
            if ev is not None:
                indexes.append(index)
                finals.append(_report(ev["data"], entry))
    pairs: dict[int, int] = {}  # seen report -> final message
    _pair_reports(recorded, finals, pairs, lambda r, _seen: [(r.message_id,)] if r.message_id else [], in_order=False)
    _pair_reports(recorded, finals, pairs, lambda r, seen: [(*key, r.usage) for key in _call_keys(r, seen)],
                  in_order=False)
    _pair_reports(recorded, finals, pairs, _call_keys, in_order=False)
    _pair_reports(recorded, finals, pairs, _lone_keys(recorded, finals, pairs), in_order=False)
    _pair_reports(recorded, finals, pairs, lambda r, seen: [(*key, r.usage) for key in _message_keys(r, seen)],
                  in_order=False)
    _pair_reports(recorded, finals, pairs, _known_keys(recorded), in_order=False)
    _pair_reports(recorded, finals, pairs, _message_keys, in_order=False)
    _pair_reports(recorded, finals, pairs, _usage_keys, in_order=True)
    figures = {final.usage for final in finals}
    if any(report.frame and i not in pairs and report.usage not in figures for i, report in enumerate(recorded)):
        return set()
    return set(indexes) - {indexes[j] for j in pairs.values()}


class _FinalTexts:
    """The texts of the final messages, indexed so that a streamed piece is placed without trying them all."""

    def __init__(self, texts: list[str]) -> None:
        self.texts = texts
        self.places: dict[str, list[int]] = {}
        for j, text in enumerate(texts):
            self.places.setdefault(text, []).append(j)
        self.lengths: dict[str, list[int]] = {}  # first character -> the lengths of the texts it begins
        for first, length in dict.fromkeys((text[:1], len(text)) for text in self.places):
            self.lengths.setdefault(first, []).append(length)

    def following(self, text: str, at: int) -> int | None:
        """The first message from ``at`` on that has this text."""
        places = self.places.get(text, ())
        k = bisect_left(places, at)
        return places[k] if k < len(places) else None

    def reached(self, piece: str, at: int) -> dict[int, int]:
        """Every offset inside the piece that whole messages from ``at`` on can account for, in ascending
        order, with the first message that may come next."""
        found: dict[int, int] = {}
        earliest = {0: at}
        waiting = [0]
        while waiting:
            o = heappop(waiting)
            after = found[o] = earliest.pop(o)  # final: every way to this offset is from a smaller one
            for length in self.lengths.get(piece[o], ()):
                end = o + length
                if end < len(piece) and (j := self.following(piece[o:end], after)) is not None:
                    if end not in earliest:
                        heappush(waiting, end)
                        earliest[end] = j + 1
                    elif j < earliest[end]:
                        earliest[end] = j + 1
        return found

    def after_piece(self, piece: str, at: int) -> int | None:
        """The message after the first one that can end the piece, which may be cut short in it."""
        found = self.reached(piece, at)
        offsets = list(found)
        ready: dict[str, int] = {}  # text -> the first message from which it can end the piece
        for j in range(at, len(self.texts)):
            text = self.texts[j]
            if text not in ready:
                tail = offsets[bisect_left(offsets, len(piece) - len(text)):]
                ready[text] = min((found[o] for o in tail if text.startswith(piece[o:])), default=len(self.texts))
            if ready[text] <= j:
                return j + 1
        return None


def _in_message_order(streamed: list[tuple[str, bool]], finals: list[str]) -> bool:
    """Whether every streamed piece is made of whole final messages, in order, whatever messages between
    them the stream lacked. A piece known to be one complete message must equal a final message; the last
    message of any other piece may be cut short.

    The answer is exact. Each offset of a piece is visited once, with the earliest message that reaches it,
    and tries one text for each length a message has: repeated messages add no work.
    """
    texts = _FinalTexts(finals)
    at: int | None = 0
    for piece, complete in streamed:
        if complete:
            whole = texts.following(piece, at)
            at = None if whole is None else whole + 1
        else:
            at = texts.after_piece(piece, at)
        if at is None:
            return False
    return True


def _message_bound(message: object, text_parts: list[str], bounds: list[tuple[int, bool]]) -> tuple[int, bool]:
    """Where the piece a finished message ends, and whether that piece is the complete message: it is not
    when the message is another role's, or its own text differs from what was streamed."""
    if not isinstance(message, Mapping) or message.get("role") != "assistant":
        return len(text_parts), False
    piece = "".join(text_parts[bounds[-1][0] if bounds else 0:])
    text = _message_text(message)
    return len(text_parts), not text or text == piece


def _reconcile_agent_end_text(messages: list, text_parts: list[str], bounds: list[tuple[int, bool]]) -> None:
    """Take the text of every assistant message in ``agent_end`` when it accounts for all streamed text.

    Streamed text is not repeated; text the stream lacked (all of it, or some messages) is added in its
    place. A payload that does not account for the streamed text leaves that text as it is. ``bounds``
    holds the positions in ``text_parts`` where a streamed piece ends, and whether it is a complete message.
    """
    finals = [text for entry in messages if isinstance(entry, Mapping) and entry.get("role") == "assistant"
              if (text := _message_text(entry))]
    streamed: list[tuple[str, bool]] = []
    start = 0
    for end, complete in (*bounds, (len(text_parts), False)):
        if piece := "".join(text_parts[start:end]):
            streamed.append((piece, complete))
        start = end
    loose = not any(complete for _piece, complete in streamed)
    if (loose and "".join(text_parts) in "".join(finals)) or _in_message_order(streamed, finals):
        text_parts[:] = ["".join(finals)]
