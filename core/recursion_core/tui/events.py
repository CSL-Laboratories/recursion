"""The TUI's one ordered event log (CSL-799, candidate). Toolkit-neutral: plain data, no terminal.

Every request, answer, state change, condition edge, engine output chunk and error the TUI shows is
an ``Event`` appended here first. The full-screen view and the linear (screen-reader) renderer both
read this log; neither renders from the other's frame or strings. ``to_jsonl`` writes it as JSON Lines,
one event per line, which is the CI form of O7's TUI transcript evidence.

Fields: ``seq`` (1, 2, ...), ``time_rel_ms`` (from the app's injected clock, so fake-clock goldens are
stable), ``event_type``, ``source`` (``operator``, ``recursion`` or ``engine``), ``trust``
(``trusted``, or ``untrusted`` for engine text), ``state`` (``live``, ``watch_only`` or ``closed``),
``text`` (the full transcript line; engine text is already sanitized), ``speech`` (what the linear
renderer says; empty means it says nothing) and ``focus`` (where keyboard focus is).

An ``Event`` that breaks any of these is a ValueError, made here or read back: a time that is not a whole number, a
source or type not listed, or engine text marked ``trusted``.
"""

from __future__ import annotations

import collections
import json
import re
import threading
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from recursion_core.tui.view import inert

FIELDS = ("seq", "time_rel_ms", "event_type", "source", "trust", "state", "text", "speech", "focus")
EVENT_TYPES = ("open", "attach", "close", "request", "answer", "condition", "conditions", "notice", "error", "output",
               "help", "sessions", "transcript")
SOURCES = ("operator", "recursion", "engine")
STATES = ("live", "watch_only", "closed")
MAX_COUNT = 2**63 - 1
_TYPE_SET, _FIELD_SET = frozenset(EVENT_TYPES), frozenset(FIELDS)
LOG_CAP = 20_000  # events kept for renderers that fall behind; seq keeps counting past it


def _count(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_COUNT


def _text(name: str, value: object) -> str:
    """``value`` as a plain ``str``: a subclass could compare as one source and be written as another."""

    if type(value) is str:
        return value
    if not issubclass(type(value), str):
        raise ValueError(f"event {name} is not text")
    return str.__str__(value)


def _trust(source: str) -> str:
    return "untrusted" if source == "engine" else "trusted"


@dataclass(frozen=True, slots=True)
class Event:
    seq: int
    time_rel_ms: int
    event_type: str
    source: str
    trust: str
    state: str
    text: str
    speech: str
    focus: str

    def __post_init__(self) -> None:
        if not (_count(self.seq) and _count(self.time_rel_ms)):
            raise ValueError("event seq or time_rel_ms is not a whole number, 0 or more")
        if not (type(self.event_type) is type(self.source) is type(self.trust) is type(self.state)
                is type(self.text) is type(self.speech) is type(self.focus) is str):
            for name in FIELDS[2:]:
                object.__setattr__(self, name, _text(name, getattr(self, name)))
        if self.event_type not in _TYPE_SET or self.source not in SOURCES or self.state not in STATES:
            raise ValueError("event event_type, source or state is not a known one")
        if self.trust != _trust(self.source):
            raise ValueError("event trust does not match its source")

    def as_dict(self) -> dict:
        return {name: getattr(self, name) for name in FIELDS}


class EventLog:
    """Append-only, bounded. Readers keep the last ``seq`` they rendered and ask for what is newer.

    ``append_last`` appends the final event and seals the log in one step: any append after it, even one
    that a busy thread had already started, is refused (it returns None), so the final event stays last."""

    def __init__(self, cap: int = LOG_CAP) -> None:
        if not _count(cap) or not cap:  # a cap of None would keep every event
            raise ValueError("cap is not a whole number of events, 1 or more")
        self._events: collections.deque[Event] = collections.deque(maxlen=cap)
        self.last_seq = 0
        self.sealed = False
        self._lock = threading.Lock()

    def append(self, time_rel_ms: int, event_type: str, source: str, state: str, text: str, speech: str,
               focus: str) -> Event | None:
        with self._lock:
            return self._append(time_rel_ms, event_type, source, state, text, speech, focus)

    def append_last(self, time_rel_ms: int, event_type: str, source: str, state: str, text: str, speech: str,
                    focus: str) -> Event | None:
        with self._lock:
            event = self._append(time_rel_ms, event_type, source, state, text, speech, focus)
            self.sealed = True
            return event

    def _append(self, time_rel_ms, event_type, source, state, text, speech, focus) -> Event | None:
        if self.sealed:
            return None
        source = _text("source", source)
        event = Event(self.last_seq + 1, time_rel_ms, event_type, source, _trust(source), state, text, speech, focus)
        self.last_seq = event.seq  # only now: an event that could not be made leaves no gap in seq
        self._events.append(event)
        return event

    def __iter__(self) -> Iterator[Event]:
        with self._lock:
            return iter(tuple(self._events))

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    def since(self, seq: int) -> tuple[list[Event], int]:
        """Events after ``seq``, oldest first, and how many of them already left the bounded log."""

        events, skipped, _ = self.since_cursor(seq)
        return events, skipped

    def since_cursor(self, seq: int) -> tuple[list[Event], int, int]:
        """``since(seq)`` and ``last_seq``, read together under the lock: a reader that moves to that cursor
        skips nothing appended meanwhile."""

        if not _count(seq):
            raise ValueError("seq is not a whole number, 0 or more")
        with self._lock:
            newer: list[Event] = []
            for event in reversed(self._events):  # O(new events), not O(log)
                if event.seq <= seq:
                    break
                newer.append(event)
            newer.reverse()
            first = newer[0].seq if newer else self.last_seq + 1
            return newer, max(0, first - seq - 1), self.last_seq

    def latest(self, event_type: str) -> Event | None:
        with self._lock:
            for event in reversed(self._events):
                if event.event_type == event_type:
                    return event
        return None


# What JSON lets through raw and a terminal or a reader of the file would act on: DEL and the C1 controls (NEL and the
# one-character CSI among them), zero-width and bidi controls, and lone surrogates, which no UTF-8 file can hold.
_UNSAFE = re.compile(r"[\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ud800-\udfff]")


# Escape those and the two other non-ASCII line breaks recognised by str.splitlines.
def _escape_line(line: str) -> str:
    if line.isascii():
        return (line.replace("\x7f", r"\u007f") if "\x7f" in line else line) + "\n"
    line = line.replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    if not line.isprintable():  # none of ``_UNSAFE`` is printable, and this is the faster scan
        line = _UNSAFE.sub(lambda found: f"\\u{ord(found.group()):04x}", line)
    return line + "\n"


def to_jsonl(events: Iterable[Event]) -> str:
    return "".join(_escape_line(json.dumps(e.as_dict(), ensure_ascii=False)) for e in events)


def _pairs(items: list) -> dict:
    record = dict(items)
    if len(record) != len(items):  # the last one would win, unseen by a reader that takes the first
        raise ValueError("an event line has a duplicate key")
    return record


def _event(line: str) -> Event:
    try:
        record = json.loads(line, object_pairs_hook=_pairs)
    except RecursionError:
        raise ValueError("an event line is nested too deep") from None
    if type(record) is not dict or record.keys() != _FIELD_SET:
        raise ValueError("an event line is not an object of exactly the event fields")
    return Event(**record)


def from_jsonl(text: str) -> list[Event]:
    """One event per LF-ended line. Only LF ends a record, so a log written before the writer escaped
    U+2028 and U+2029 still reads back whole. A line that is not exactly one event is a ValueError."""

    return [_event(line) for line in text.split("\n") if line]


def speech_lines(events: Iterable[Event]) -> list[str]:
    """The linear renderer: each event's speech, in log order, appended once and never redrawn. Its lines go to a
    terminal as they are, so they hold only what ``view.inert`` lets through."""

    out: list[str] = []
    for event in events:
        if event.speech:
            out.extend(map(inert, event.speech.split("\n")))
    return out
