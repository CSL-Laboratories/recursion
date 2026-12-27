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
"""

from __future__ import annotations

import collections
import json
import threading
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass

FIELDS = ("seq", "time_rel_ms", "event_type", "source", "trust", "state", "text", "speech", "focus")
EVENT_TYPES = ("open", "attach", "close", "request", "answer", "condition", "conditions", "notice", "error", "output",
               "help", "sessions", "transcript")
SOURCES = ("operator", "recursion", "engine")
LOG_CAP = 20_000  # events kept for renderers that fall behind; seq keeps counting past it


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

    def as_dict(self) -> dict:
        return asdict(self)


class EventLog:
    """Append-only, bounded. Readers keep the last ``seq`` they rendered and ask for what is newer.

    ``append_last`` appends the final event and seals the log in one step: any append after it, even one
    that a busy thread had already started, is refused (it returns None), so the final event stays last."""

    def __init__(self, cap: int = LOG_CAP) -> None:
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
        event = Event(self.last_seq + 1, time_rel_ms, event_type, source,
                      "untrusted" if source == "engine" else "trusted", state, text, speech, focus)
        self._events.append(event)
        self.last_seq = event.seq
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


# Escape the three non-ASCII line breaks recognised by str.splitlines.
def _escape_line(line: str) -> str:
    if line.isascii():
        return line + "\n"
    line = line.replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    if "\u0085" in line:
        line = line.replace("\u0085", r"\u0085")
    return line.encode("utf-8", "backslashreplace").decode("utf-8") + "\n"


def to_jsonl(events: Iterable[Event]) -> str:
    return "".join(_escape_line(json.dumps(e.as_dict(), ensure_ascii=False)) for e in events)


def from_jsonl(text: str) -> list[Event]:
    """One event per LF-ended line. Only LF ends a record, so a log written before the writer escaped
    U+2028 and U+2029 still reads back whole."""

    return [Event(**json.loads(line)) for line in text.split("\n") if line]


def speech_lines(events: Iterable[Event]) -> list[str]:
    """The linear renderer: each event's speech, in log order, appended once and never redrawn."""

    out: list[str] = []
    for event in events:
        if event.speech:
            out.extend(event.speech.split("\n"))
    return out
