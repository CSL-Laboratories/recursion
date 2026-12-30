"""Reconcile what a CLI streamed with the messages its ``agent_end`` frame repeats.

A message may be reported twice: in the stream, and again in ``agent_end``. These helpers decide which final
messages the stream already carried, so that no text or usage is lost and none is counted twice. Message
text is only compared and joined, never interpreted.

A vendor chooses the size and shape of both sides, so every long loop calls ``check`` as it goes: the driver
passes one that raises when the request's deadline is past. Work too small to matter never calls it.
"""

from __future__ import annotations

import json
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterator, Mapping
from heapq import heappop, heappush
from typing import NamedTuple

_TOOL_CALLS = frozenset({"toolCall", "tool_call", "toolUse", "tool_use", "functionCall", "function_call"})
_CHECK_EVERY = 256  # steps between two looks at the deadline
_NAMED = 0  # in place of a message id: any message that has one
_FEW = 8  # offsets that are cheaper to compare one by one than all at once
_MEMO_BYTES = 4 << 20  # what the remembered comparisons of one piece may hold

_Keys = Callable[["_Report", bool], list[tuple]]


def _no_check() -> None:
    """The ``check`` of a caller that has no deadline."""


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
    """One usage report and the message it is for. A ``usage`` frame names no message: ``frame`` is true.

    ``figures`` are the numbers of ``usage`` as the vendor gave them, ``None`` where it gave none.
    """

    usage: tuple
    message_id: str = ""
    text: str = ""
    tools: tuple[str, ...] = ()
    frame: bool = False
    figures: tuple = ()


def _figures(data: Mapping) -> tuple:
    """The figures the vendor gave. An output count holds the reasoning count once that is given, so the two
    are taken apart again: adding a reasoning count does not change the output count that was reported."""
    out: list[object] = []
    for payload in data["spans"].values():
        given = {name: value["value"] if isinstance(value, dict) else value for name, value in payload.items()}
        total, reasoning = given["output_tokens"], given["reasoning_tokens"]
        if total is not None and reasoning is not None:
            only_reasoning = total and payload["output_tokens"]["quality"] == "lower_bound"
            given["output_tokens"] = None if only_reasoning else total - reasoning
        out.extend(given.values())
    return tuple(out)


def _report(data: Mapping, message: Mapping | None = None) -> _Report:
    usage = tuple((span, name, tuple(value.items()) if isinstance(value, dict) else value)
                  for span, payload in data["spans"].items() for name, value in payload.items())
    if message is None:
        return _Report(usage, frame=True, figures=_figures(data))
    message_id = message.get("id")
    return _Report(usage, message_id if isinstance(message_id, str) else "", _message_text(message),
                   _tool_calls(message), figures=_figures(data))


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
    if report.message_id:
        ids = (report.message_id, "") if seen else (None, report.message_id, _NAMED)
    else:
        ids = (None,) if seen else (None, "")
    return [(key, message_id) for key in keys for message_id in ids]


def _lone_keys(seen: list[_Report], finals: list[_Report],
               pairs: dict[int, int]) -> _Keys:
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


def _pair_reports(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], keys: _Keys, *,
                  in_order: bool, check: Callable[[], None] = _no_check) -> None:
    """Pair each seen report with the first free final message that shares a key, in ``O(N + M)``.

    Messages with different ids are never paired. The message is looked for after those of the reports
    before it. ``in_order`` also keeps it before those of the reports after it; otherwise an earlier free
    message is taken when there is no later one, and a report without an id leaves a message without one to
    a report that can take no other, when both can then be paired.
    """
    if len(pairs) == len(seen):
        return
    taken = set(pairs.values())
    ahead: dict[tuple, deque[int]] = {}
    # Content -> how many free reports with and without an id, and free messages without and with one.
    room: defaultdict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for j, final in enumerate(finals):
        if j % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if j not in taken:
            room[final.text, final.tools][3 if final.message_id else 2] += 1
            for key in _id_keys(keys(final, False), final, False):
                ahead.setdefault(key, deque()).append(j)
    for i, report in enumerate(seen):
        if i not in pairs:
            room[report.text, report.tools][0 if report.message_id else 1] += 1
    passed: dict[tuple, deque[int]] = {}
    before = [len(finals)] * len(seen)  # the first message already paired with a later report
    for i in range(len(seen) - 1, 0, -1):
        before[i - 1] = min(before[i], pairs.get(i, len(finals)))
    last = -1
    for i, report in enumerate(seen):
        if i % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        free = room[report.text, report.tools]
        spare = not in_order and not report.message_id and free[2] <= free[0] and free[1] <= free[3]
        for key in () if i in pairs else _id_keys(keys(report, True), report, True):
            if spare and key[0][0] == "whole":
                key = (key[0], _NAMED)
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
            final = finals[pairs[i]]
            free[0 if report.message_id else 1] -= 1
            room[final.text, final.tools][3 if final.message_id else 2] -= 1
            break
        last = max(last, pairs.get(i, -1))


def _shape(report: _Report) -> tuple[int, ...]:
    """Which figures a report gives."""
    return tuple(k for k, value in enumerate(report.figures) if value is not None)


def _supplements(seen: _Report, final: _Report) -> bool:
    """Whether a final message has every figure the seen report gave: it may add some, but not change them."""
    return all(value is None or value == other for value, other in zip(seen.figures, final.figures))


def _known_keys(seen: list[_Report], pairs: dict[int, int], keys: _Keys) -> Iterator[_Keys]:
    """The keys with the figures that a seen report gave, for the reports that gave the most of them first.

    A final message is filed only under figures that a free report with its content asks for, so what is
    held grows with the reports and the messages, not with the combinations of their fields.
    """
    asked: dict[int, dict[tuple, dict[tuple, set[tuple]]]] = {}  # size -> key -> shape -> figures
    for i, report in enumerate(seen):
        if i not in pairs:
            shape = _shape(report)
            for key in keys(report, True):
                shapes = asked.setdefault(len(shape), {}).setdefault(key, {})
                shapes.setdefault(shape, set()).add(tuple(report.figures[k] for k in shape))

    def sized(size: int) -> _Keys:
        def known(report: _Report, is_seen: bool) -> list[tuple]:
            if is_seen:
                shape = _shape(report)
                given = tuple(report.figures[k] for k in shape)
                return [(*key, shape, given) for key in keys(report, True)] if len(shape) == size else []
            return [(*key, shape, given) for key in keys(report, False)
                    for shape, wanted in asked[size].get(key, {}).items()
                    if (given := tuple(report.figures[k] for k in shape)) in wanted]

        return known

    return (sized(size) for size in sorted(asked, reverse=True))


def _pair_by_figures(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], keys: _Keys,
                     check: Callable[[], None]) -> None:
    """Pair on the keys, preferring equal figures, then supplemented ones, then corrected ones."""
    _pair_reports(seen, finals, pairs, lambda r, is_seen: [(*key, r.usage) for key in keys(r, is_seen)],
                  in_order=False, check=check)
    for known in _known_keys(seen, pairs, keys):
        _pair_reports(seen, finals, pairs, known, in_order=False, check=check)
    _pair_reports(seen, finals, pairs, keys, in_order=False, check=check)


def _pair_the_rest(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], fixed: set[int],
                   check: Callable[[], None]) -> None:
    """Pair every report that can still be paired on its content when others take another message.

    Each search follows augmenting paths, so afterwards no larger pairing exists. The messages in ``fixed``
    stay with their reports. What a failed search visited can never help a later one, and is not visited again.
    """
    owner = {j: i for i, j in pairs.items()}
    if len(pairs) == len(seen) or len(owner) == len(finals):
        return
    filed: dict[tuple, list[int]] = {}
    for j, final in enumerate(finals):
        if j not in fixed:
            for key in _id_keys(_message_keys(final, False), final, False):
                filed.setdefault(key, []).append(j)
    dead: set[tuple] = set()
    for i in range(len(seen)):
        if i in pairs:
            continue
        done: set[tuple] = set()
        reached: dict[int, int] = {}  # final message -> the report that may take it
        waiting, free = deque([i]), None
        while waiting and free is None:
            check()
            at = waiting.popleft()
            for key in _id_keys(_message_keys(seen[at], True), seen[at], True):
                if key in done or key in dead:
                    continue
                done.add(key)
                fresh = [j for j in filed.get(key, ()) if j not in reached]
                reached.update(dict.fromkeys(fresh, at))
                waiting.extend(owner[j] for j in fresh if j in owner)
                spare = [j for j in fresh if j not in owner]
                if spare:
                    free = min(spare, key=lambda j: (seen[at].usage != finals[j].usage,
                                                     not _supplements(seen[at], finals[j])))
                    break
        if free is None:
            dead |= done
        while free is not None:
            at = owner[free] = reached[free]
            pairs[at], free = free, pairs.get(at)


def _unrecorded_usage(messages: list, recorded: list[_Report],
                      read: Callable[[object], dict | None], check: Callable[[], None] = _no_check) -> set[int]:
    """The indexes of the ``agent_end`` messages whose usage no earlier frame reported.

    ``read`` turns a raw usage object into a usage event. The surest matches are made first, as they bound
    where the others may be: one message id, then the same identified tool calls, then content that only one
    message on each side has, then repeated content, then equal figures alone. Repeated content prefers equal
    figures, then added ones, then corrected ones, but any free message of that content will do: the figures
    choose which message is left over, never whether a report has one, and no report is left without one that
    another choice would have given it. A ``usage`` frame that matches no
    message may be a total of several, so then nothing is added: a count is never taken twice.
    """
    indexes: list[int] = []
    finals: list[_Report] = []
    for index, entry in enumerate(messages):
        if index % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if isinstance(entry, Mapping) and entry.get("role") == "assistant":
            ev = read(entry.get("usage"))
            if ev is not None:
                indexes.append(index)
                finals.append(_report(ev["data"], entry))
    pairs: dict[int, int] = {}  # seen report -> final message
    _pair_reports(recorded, finals, pairs, lambda r, _seen: [(r.message_id,)] if r.message_id else [],
                  in_order=False, check=check)
    fixed = set(pairs.values())
    _pair_by_figures(recorded, finals, pairs, _call_keys, check)
    _pair_reports(recorded, finals, pairs, _lone_keys(recorded, finals, pairs), in_order=False, check=check)
    _pair_by_figures(recorded, finals, pairs, _message_keys, check)
    _pair_the_rest(recorded, finals, pairs, fixed, check)
    _pair_reports(recorded, finals, pairs, _usage_keys, in_order=True, check=check)
    figures = {final.usage for final in finals}
    if any(report.frame and i not in pairs and report.usage not in figures for i, report in enumerate(recorded)):
        return set()
    return set(indexes) - {indexes[j] for j in pairs.values()}


class _Piece:
    """A streamed piece as sets of its offsets, each set one integer: bit ``o`` stands for offset ``o``.

    One operation on such a set handles every offset at once, however many ways the piece repeats itself.
    """

    def __init__(self, piece: str, check: Callable[[], None]) -> None:
        self.piece, self.check = piece, check
        self.every = (1 << len(piece)) - 1
        self.memo: dict[str, int] = {}
        self.room = _MEMO_BYTES

    def agreeing(self, offsets: int, text: str) -> int:
        """The offsets from which the piece and the text are the same up to where the shorter one ends."""
        if offsets.bit_count() > _FEW:
            return offsets ^ (offsets & self._differing(text))
        piece, found = self.piece, 0
        while offsets:
            o = offsets.bit_length() - 1
            offsets ^= 1 << o
            fits = o + len(text) <= len(piece)
            if piece.startswith(text, o) if fits else text.startswith(piece[o:]):
                found |= 1 << o
        return found

    def _differing(self, text: str) -> int:
        """The offsets of the whole piece that do not agree with the text. Halves of a power of two in length
        are remembered: a repetitive text has few different ones, and any other text soon has few offsets left."""
        found = self.memo.get(text)
        if found is not None:
            return found
        self.check()
        if len(text) == 1:
            found = self._without(text)
        else:
            half = 1 << ((len(text) - 1).bit_length() - 1)
            found = self._differing(text[:half])
            left = self.every ^ found
            if left.bit_count() <= _FEW:
                found = self.every ^ self.agreeing(left, text)
            else:
                found |= self._differing(text[half:]) >> half
        self.room -= len(self.piece) // 7 + 4 * len(text) + 200
        if self.room < 0:
            self.memo.clear()
            self.room = _MEMO_BYTES
        self.memo[text] = found
        return found

    def _without(self, char: str) -> int:
        """The offsets that hold another character."""
        try:
            raw = self.piece.encode("latin-1")
        except UnicodeEncodeError:
            return int("0".join(["1" * len(gap) for gap in self.piece.split(char)])[::-1], 2)
        if ord(char) > 255:
            return self.every
        return int(raw.translate(b"1" * ord(char) + b"0" + b"1" * (255 - ord(char)))[::-1], 2)


class _FinalTexts:
    """The texts of the final messages, indexed so that a streamed piece is placed without trying them all."""

    def __init__(self, texts: list[str], check: Callable[[], None] = _no_check) -> None:
        self.texts, self.check = texts, check
        self.places: dict[str, list[int]] = {}
        for j, text in enumerate(texts):
            self.places.setdefault(text, []).append(j)
        self.lengths: dict[str, list[int]] = {}  # first character -> the lengths of the texts it begins
        for first, length in dict.fromkeys((text[:1], len(text)) for text in self.places):
            self.lengths.setdefault(first, []).append(length)
        # In steps of about 0.2 us: trying a text of each length at one offset, and every text's own offsets.
        self.trying = {first: sum(1 + length / 300 for length in lengths) for first, lengths in self.lengths.items()}
        self.most = max(self.trying.values(), default=0)
        self.ending = sum(len(text) * (1 + len(text) / 8000) for text in self.places)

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
            if len(found) % _CHECK_EVERY == _CHECK_EVERY - 1:
                self.check()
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
        """The message after the first one that can end the piece, which may be cut short in it.

        There are two exact ways. One goes by offset and is best for many messages of few lengths; the other
        goes by message and is best for many lengths. The one with the smaller bound is taken.
        """
        by_message = 10_000 + len(piece) + (len(self.texts) - at) * (8 + len(piece) / 2000)
        if self.ending + len(piece) * self.most > by_message:
            by_offset = self.ending + sum(n * self.trying.get(char, 0) for char, n in Counter(piece).items())
            if by_offset > by_message:
                return self.after_piece_by_message(piece, at)
        found = self.reached(piece, at)
        offsets = list(found)
        ready: dict[str, int] = {}  # text -> the first message from which it can end the piece
        for j in range(at, len(self.texts)):
            if j % _CHECK_EVERY == _CHECK_EVERY - 1:
                self.check()
            text = self.texts[j]
            if text not in ready:
                tail = offsets[bisect_left(offsets, len(piece) - len(text)):]
                ready[text] = min((found[o] for o in tail if text.startswith(piece[o:])), default=len(self.texts))
            if ready[text] <= j:
                return j + 1
        return None

    def after_piece_by_message(self, piece: str, at: int) -> int | None:
        """``after_piece``, with the set of reached offsets kept as one integer from message to message."""
        offsets, places = 1, _Piece(piece, self.check)
        for j in range(at, len(self.texts)):
            self.check()
            text = self.texts[j]
            agreeing = places.agreeing(offsets, text)
            if agreeing and agreeing.bit_length() + len(text) > len(piece):
                return j + 1
            offsets |= agreeing << len(text)
        return None


def _in_message_order(streamed: list[tuple[str, bool]], finals: list[str],
                      check: Callable[[], None] = _no_check) -> bool:
    """Whether every streamed piece is made of whole final messages, in order, whatever messages between
    them the stream lacked. A piece known to be one complete message must equal a final message; the last
    message of any other piece may be cut short.

    The answer is exact: every way to place the pieces is covered, without trying them one by one.
    """
    texts = _FinalTexts(finals, check)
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


def _reconcile_agent_end_text(messages: list, text_parts: list[str], bounds: list[tuple[int, bool]],
                              check: Callable[[], None] = _no_check) -> None:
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
    if (loose and "".join(text_parts) in "".join(finals)) or _in_message_order(streamed, finals, check):
        text_parts[:] = ["".join(finals)]
