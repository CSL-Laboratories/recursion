"""The TUI as a control API client (CSL-799, candidate). See README.md.

``TuiApp`` holds view state only: the last answers it was given, which run is selected, a bounded
copy of engine output and one ordered event log (``events.EventLog``). It owns no session, run,
approval or plugin state. Opening reads ``run.list``; attaching reads ``run.status``; closing sends
nothing. Every request goes through the injected ``api.call(method, params)``, the same surface the
CLI uses; ``run.list`` follows ``next_after`` to the last page as the CLI does (``protocol.list_all_runs``).

Every request, answer, condition edge, engine output chunk, notice and error is appended to the log
before anything shows it. The full-screen frame, the inline painter and the linear (screen-reader)
renderer all read that log. A condition is logged only when it appears, changes or clears; the
``conditions`` command logs the current set on demand.

``Loop`` runs a ``TuiApp`` on its own thread for a real terminal: key presses are handled before
queued engine output, output draining is time-sliced, and ``run.stop`` has its own request lane, so a
Stop never waits behind an output flood or a slow read and never needs an input lease.
"""

from __future__ import annotations

import collections
import queue
import threading
import time
from collections.abc import Callable, Mapping
from functools import partial

from recursion_core import tui as _tui
from recursion_core.tui._app_control import _Control, _fmt
from recursion_core.tui._app_frame import (
    CONDITION_ROWS, HELP_ROWS, RUN_ROWS, SESSION_LIST, _CURSOR, _Frame, _clip_inline_row, _clip_row, _flow_rows, _row_end,
)
from recursion_core.tui._app_input import _Input
from recursion_core.tui import protocol as p
from recursion_core.tui import sessions as s
from recursion_core.tui.protocol import call_api
from recursion_core.tui.events import LOG_CAP, Event, EventLog
from recursion_core.tui.keymap import BY_ID, PLUGIN_PREFIX, Keymap, Pending, Unbound, show_sequence
from recursion_core.tui.keys import Key, Paste
from recursion_core.tui.sanitize import OutputSanitizer, cell_width, field, fit_indent, fit_row, printable_only, wrap
from recursion_core.tui.view import Row, clip_prompt_row, color_enabled

# Importing the app must leave only the package's lazy submodule exports on tui.
for _helper in ("_app_control", "_app_frame", "_app_input"):
    vars(_tui).pop(_helper, None)
del _helper, _tui

Dispatch = Callable[[str, dict, Callable[[str, dict, dict], None]], None]
OUTPUT_LINES = 2000  # per run; older engine lines leave the view (the run's own record is elsewhere)
DEFAULT_CLOSE_STOP_WAIT_MS = 2000  # matches settings.SETTINGS["tui.close_stop_wait_ms"] default
# W1.2: 0 keeps every frame and paint as before; 120 opts in to the 120 Hz frame budget (frame_budget.py), the
# output pane's row index (projection.py) and damage paints (damage.py). Those modules are imported only then.
FRAME_HZ_DEFAULT = 0
FRAME_HZ_ALLOWED = (0, 120)
PARTIAL_CAP = 8192  # unfinished line with no newline; older cells are marked, not stored
_TRUNCATED = "\u27e6truncated\u27e7"
_ERRORS_KEPT = 1000  # error lines a session keeps; older ones leave the list, the numbering goes on
_OUTPUTS_KEPT = 64   # runs whose output a session keeps; the oldest one not attached leaves first


def check_frame_hz(value: object) -> int:
    """``frame_hz`` as given, when it is one of ``FRAME_HZ_ALLOWED``; a ValueError otherwise."""

    if isinstance(value, bool) or not isinstance(value, int) or value not in FRAME_HZ_ALLOWED:
        raise ValueError(f"frame_hz must be one of {FRAME_HZ_ALLOWED}")
    return value


class _Output:
    # With frame_hz=120 the app gives an engine output a projection.RowIndex over its finished lines, changed
    # beside them under the app's lock; ``tail`` then reads the visible rows from it. None keeps it as before.
    index = None

    def __init__(self, cap: int, run_id: str) -> None:
        self.lines: collections.deque[str] = collections.deque(maxlen=cap)
        self.partial = ""
        self.partial_cut = False
        self.sanitizer = OutputSanitizer(keep_lines=True)
        self.events = 0
        self.dropped = 0
        self.left = 0  # finished lines the deque no longer keeps (a transcript pane says so; Devin's thread on #405)
        self.label = f"output run={field(run_id)}: "
        # The display rows of each retained line at one width, kept beside the lines, so a frame need not wrap
        # the whole history to count it or show its newest rows (review 2 of #404, Astra 3). They are counted
        # again when the width changes, and whenever they may be out of step with the lines: -1 means "not
        # counted", from the start, and from before a feed changes the lines until their counts are beside them
        # again, so a failure part way leaves them to be counted again, never wrong (review 3 of #404, DeepSeek
        # F1, F2; round 3, Astra's required 1). One _Output is used by one thread at
        # a time: the app calls it under its lock (review 4 of #404, DeepSeek's section 4).
        self._width = -1
        self._rows: collections.deque[int] = collections.deque(maxlen=cap)

    def feed(self, text: str | bytes) -> tuple[str, list[str]]:
        """Sanitize one chunk; return it and the lines it finished."""

        self.events += 1
        chunk = self.sanitizer.feed(text)
        # The truncation marker is display text, not part of the engine line, so a later chunk joins
        # the retained tail (bot review 4503920972).
        was_cut = self.partial_cut
        body = self.partial[len(_TRUNCATED):] if was_cut else self.partial
        done = (body + chunk).split("\n")
        partial = done.pop()
        if was_cut and done:
            done[0] = _TRUNCATED + done[0]
        keep = PARTIAL_CAP - len(_TRUNCATED)
        for index, line in enumerate(done):  # a finished line is held to the cap the unfinished one is
            text = line[len(_TRUNCATED):] if index == 0 and was_cut else line
            if len(text) > keep:
                self.dropped += len(text) - keep
                done[index] = _TRUNCATED + text[-keep:]
        if len(partial) > keep:
            self.dropped += len(partial) - keep
            partial = _TRUNCATED + partial[-keep:]
            self.partial_cut = True
        else:
            self.partial_cut = False
        self.partial = partial
        if not done and self.index is None:
            return chunk, done
        # "Not counted" BEFORE the retained lines change, and counted again only once the counts are beside them:
        # a failure or an interruption between the two leaves the counts to be counted again, never old counts
        # beside as many new lines (round 3 of #404, Astra's required 1).
        width, self._width = self._width, -1
        self.lines.extend(done)
        if self.index is not None:
            self._index_lines(done)
        if width >= 0:  # the counts stay beside the lines: the same maxlen drops the same oldest ones
            for line in done:
                self._rows.append(len(wrap(line, width)))
            self._width = width
        return chunk, done

    def _index_lines(self, done: list[str]) -> None:
        """The row index takes the lines just kept and drops the ones the deque dropped."""

        self.index.extend(done)
        self.index.keep_last(len(self.lines))

    def extend(self, rows: list[str]) -> None:
        """Rows that are display text already (a transcript's), kept as finished lines, counted as they are;
        ``left`` counts the stored text lines that leave the pane (lines as kept, not their wrapped display rows:
        Sol's round 5 of #405, 2)."""

        if self.lines.maxlen is not None:
            self.left += max(0, len(self.lines) + len(rows) - self.lines.maxlen)
        # As feed does: "not counted" BEFORE the lines change, and counted again only once the counts are beside
        # them (#404's round 3, Astra's required 1, for feed; the same order here).
        width, self._width = self._width, -1
        self.lines.extend(rows)
        if self.index is not None:
            self._index_lines(rows)
        if width >= 0:
            self._rows.extend(len(wrap(row, width)) for row in rows)
            self._width = width

    def source(self) -> list[str]:
        """Every line kept, the unfinished one last."""

        return [*self.lines, self.partial] if self.partial else list(self.lines)

    def tail(self, rows: int, width: int, offset: int = 0) -> list[str]:
        """``rows`` display rows ending ``offset`` display rows above the newest (the pager's view). The pager
        counts wrapped rows, not lines, so every row of a long line can be reached (review 1 of #404, R2).
        Only the lines that hold those rows are wrapped; the others are counted from ``counts`` (review 2 of
        #404, Astra 3)."""

        if not rows:
            return []
        if self.index is not None:
            return self._index_tail(rows, width, offset)
        self._ensure_counts(width)
        # Consume the offset from the newest end. Only the visible window needs storage.
        out: list[str] = []
        if self.partial:
            latest = wrap(self.partial, width)
            end = len(latest) - offset
            if end > 0:
                out = latest[max(0, end - rows):end]
                rows -= end
            offset = max(0, -end)
        for line, n in zip(reversed(self.lines), reversed(self._rows), strict=True):
            if rows <= 0:
                break
            if offset >= n:
                offset -= n
                continue
            end = n - offset
            out[:0] = wrap(line, width)[max(0, end - rows):end]
            rows -= end
            offset = 0
        return out

    def _index_tail(self, rows: int, width: int, offset: int) -> list[str]:
        """``tail`` read from the row index: the same rows, found by a tree descent (cold) or from the last
        window (warm), never by wrapping or counting the whole history."""

        self.index.set_width(width)  # nothing changes at the same width
        kept = self.index.total_rows()
        latest = wrap(self.partial, width) if self.partial else []
        end = max(0, kept + len(latest) - offset)
        start = max(0, end - rows)
        out: list[str] = []
        if start < kept:
            out = self.index.project(start, min(end, kept) - start, width)[1]
        out += latest[max(0, start - kept):max(0, end - kept)]
        return out

    def _ensure_counts(self, width: int) -> None:
        """Publish a new count only once it is whole, even if wrapping fails."""
        if width != self._width or len(self._rows) != len(self.lines):
            rows = (len(wrap(line, width)) for line in self.lines)
            self._rows, self._width = collections.deque(rows, maxlen=self.lines.maxlen), width

    def counts(self, width: int) -> list[int]:
        """A snapshot of the display row counts in source order."""
        self._ensure_counts(width)
        out = list(self._rows)
        if self.partial:  # at most PARTIAL_CAP characters, so it is counted each time
            out.append(len(wrap(self.partial, width)))
        return out

    def total_rows(self, width: int) -> int:
        self._ensure_counts(width)
        return sum(self._rows) + (len(wrap(self.partial, width)) if self.partial else 0)


class TuiApp(_Control, _Input, _Frame):
    def __init__(self, api, *, clock: Callable[[], float], environ: Mapping[str, str] | None = None,
                 width: int = 100, height: int = 30, stale_after_s: float = 10.0,
                 dispatch: Dispatch | None = None, output_lines: int = OUTPUT_LINES,
                 log_cap: int = LOG_CAP, keymap: Keymap | None = None,
                 close_stop_wait_ms: int = DEFAULT_CLOSE_STOP_WAIT_MS, frame_hz: int = FRAME_HZ_DEFAULT) -> None:
        if isinstance(close_stop_wait_ms, bool) or not isinstance(close_stop_wait_ms, int) or close_stop_wait_ms < 0:
            raise ValueError("close_stop_wait_ms must be a non-negative integer")
        self.frame_hz = check_frame_hz(frame_hz)
        self._api, self._clock = api, clock
        self.close_stop_wait_ms = close_stop_wait_ms
        self.keymap = (keymap or Keymap.default()).for_client()  # its own pending sequence (review 1 of #404)
        self.dispatch: Dispatch = dispatch or self._inline
        self.color = color_enabled(environ or {})
        self._lock = threading.RLock()  # serialize state changes, resize, frame and close
        self.width = self.height = 0
        self.resize(width, height)
        self.stale_after_s = stale_after_s
        self._output_lines = output_lines
        self.log = EventLog(log_cap)
        self._t0 = clock()
        self.runs: list[dict] = []
        self.selected: str | None = None
        self.attached: str | None = None
        self.snapshot_at: float | None = None
        self.refresh_failed: str | None = None  # last run.list read failed
        self.status_refresh_failed: str | None = None  # last run.status read failed
        self.list_stale = False  # last successful run.list was marked stale; only a fresh list clears it
        self.last: dict | None = None
        self.last_method: str | None = None
        self._answer_keyed: list[tuple[str, str, str]] = []
        self.answer_conditions: list[tuple[str, str]] = []
        self.shown: dict[tuple[str, str], tuple[str, str]] = {}  # conditions as last logged
        self._uncertain: dict[str, str] = {}  # per run, until the API lists that run with no unconfirmed Stop
        self.errors: list[str] = []
        self._errors_trimmed = 0
        self.last_error: Event | None = None  # kept here too, so a bounded log cannot drop it
        self.mode, self.line, self.stop_target = "keys", "", None
        self.cursor = 0  # the command line's insertion point, 0..len(line)
        self.line_kind = ":"  # what opened the line: ":" or "/" (a command) or "search" (the pager's search)
        self.focus = "runs"  # "runs" (the run list) or "output" (the output pager)
        self._focus_label = ("", None, "")
        self.scroll = 0  # the pager's view, in display rows above the newest; 0 follows new output
        self.search = ""  # the pager's last search
        self.help_lines: list[str] = []
        self.help_scroll = 0  # the first help row shown in full screen
        self._keys_row = True  # the last frame had a row for the open keys (review 3 of #404, DeepSeek F6)
        self._out_rows = 10  # rows the output pane had in the last frame (a half page is half of it)
        # Burst input seen since the line was opened, or on any key of the sequence that armed a Stop
        # (review of #372, R1): the next Enter or y does not act on it, however it arrives itself.
        self._line_burst = self._stop_burst = False
        self._seq_burst = False  # a key of the keymap's pending sequence came with burst input
        self._stop_keys: tuple[str, ...] = ("s",)  # the sequence that armed the Stop, for its notice
        self.notice = ""
        self.closed = False
        self.closing = False  # True while quit waits up to close_stop_wait_ms for in-flight Stop answers
        self._close_deadline: float | None = None
        self._in_flight_stops: list[object] = []  # run_ids of run.stop requests awaiting an answer
        self._list_seq = 0
        self._confirmed_stops: dict[str, tuple[int, object]] = {}  # last pre-confirmation list/status sequence, reason
        self.close_warning: str | None = None  # set by close() if any Stop was still unconfirmed
        self._state = "live"
        self.skipped_events = 0  # engine output events a Loop dropped from its presentation queue
        self.outputs: dict[str, _Output] = {}
        self.in_flight: dict[str, int] = collections.defaultdict(int)
        # Sessions (slice 2, part 2): the last session.list, and each opened transcript with its rows. The
        # output pane shows a transcript while ``pane`` names its session, else the attached run's output.
        self.sessions: list[dict] = []
        self.transcripts: dict[str, s.Transcript] = {}
        self.transcript_rows: dict[str, _Output] = {}
        self.session_view: _Output | None = None  # the last session list's rows, for the output pane
        self.pane: str | object | None = None  # a session id, SESSION_LIST, or None for the run's output

    # -- the event log --------------------------------------------------------------------------
    def _emit(self, event_type: str, source: str, text: str, speech: str | None = None,
              state: str | None = None) -> Event | None:
        ms = int(round((self._clock() - self._t0) * 1000))
        # The final event seals the log in the same step: any later append, even one a busy thread had
        # already begun, is refused by the log itself, so the final event stays last.
        append = self.log.append_last if event_type == "close" else self.log.append
        return append(ms, event_type, source, state or self._view_state(), text,
                      text if speech is None else speech, self._focus())

    @property
    def transcript(self) -> list[str]:
        """Every logged line except engine output, in order (append-only)."""

        return [e.text for e in self.log if e.event_type != "output"]

    def _view_state(self) -> str:
        self._state = "closed" if self.closed else "watch_only" if self.watch_only else "live"
        return self._state

    def _focus(self) -> str:
        if self.mode == "confirm_stop":
            return f"confirm_stop run={field(self.stop_target)}"
        if self.mode == "command":
            return "search_line" if self.line_kind == "search" else "command_line"
        if self.mode == "help":
            return "help"
        if self.focus == "output":
            pane, run_id = "output", self.attached
        elif self.selected:
            pane, run_id = "runs", self.selected
        else:
            return "runs"
        # Consecutive log entries can share the same sanitized label. Publish the
        # whole tuple together because output is logged outside the app lock.
        old_pane, old_id, label = self._focus_label
        if old_pane == pane and old_id is run_id:
            return label
        label = f"{pane} run={field(run_id)}"
        if type(run_id) is str:
            self._focus_label = (pane, run_id, label)
        return label

    def _inline(self, method: str, params: dict, done: Callable[[str, dict, dict], None]) -> None:
        done(method, params, call_api(self._api, method, params))

    def _session_list(self, answer: dict, code) -> None:
        """The session list, logged (so every renderer says it) and shown in the output pane in full screen:
        its rows, "no sessions listed", or what the daemon answered instead (review 1 of #405, Sol R1). Only
        an ``ok`` answer that holds a list is taken (DeepSeek L3, L5)."""

        if code == "ok" and isinstance(answer.get("sessions"), list):
            self.sessions = [x for x in answer["sessions"] if isinstance(x, dict)]
            rows = [s.session_row(x) for x in self.sessions] or ["no sessions listed"]
            self._emit("sessions", "recursion", "\n".join([f"sessions: {len(self.sessions)}", *rows]))
        elif code == "ok":
            self._error(f"session.list answered ok without a list (its sessions is a "
                        f"{type(answer.get('sessions')).__name__}); nothing listed")
            rows = ["nothing listed: the answer held no list of sessions (the error row says so)"]
        else:
            rows = [f"nothing listed: session.list answered {field(code)} (the error row says why)"]
        if self.pane is not SESSION_LIST:  # another pane: start at its newest rows with no search
            self.scroll, self.search = 0, ""
        self.session_view = _Output(self._output_lines, "sessions")
        self.session_view.extend(rows)
        self.pane = SESSION_LIST

    def _transcript_page(self, params: dict, answer: dict, code) -> None:
        """One answer to a transcript read. A page is checked first (``sessions.page_problem``): one that is not
        the answer to the read asked is said, changes nothing, rows or cursor, and is not asked for again
        (review 1 of #405, Sol R2; DeepSeek H1, L2). A right page: each new line logged once (so every
        renderer prints the same rows), its rows kept for the output pane, and the next page asked for while
        the answer says there is more. A page, or a ``cursor_ahead``, that shows the log no longer holds the
        last line shown as it was shown rebuilds the view (``_rebuild``)."""

        sid = (params.get("cursor") or {}).get("session_id")
        transcript = self.transcripts.get(sid)
        if transcript is None:  # not a transcript this TUI opened
            return
        if code == "request_invalid" and answer.get("detail") == "cursor_epoch_ahead":
            # The epoch held is ahead of the daemon's (an answer once named a later one). Rule (7) lets epoch 1
            # read on by its seq, so the next read starts there (DeepSeek L1).
            transcript.cursor = {**transcript.cursor, "epoch": 1}
            self._notice(f"transcript session={field(sid)}: the daemon's epoch is behind the one held; the next "
                         f"read goes on from seq {transcript.cursor['seq']} with epoch 1, and checks the last line "
                         f"shown first")
            return
        if code == "request_invalid" and answer.get("detail") == "cursor_ahead":
            # The daemon has no position where the read asked from. After a line was shown that position is the
            # one before it, so the log lost a position it had: a broken promise, and the view is rebuilt (the
            # Liaison's ruling on review 5 of #405). Before any line, only gap lines were shown (one may name a
            # position past the log): the next read goes back to the start, and a gap line shown is not shown
            # again (review 2, M1; review 3, F3). A refusal of the start itself is an error (review 4, R3).
            refused = params["cursor"]["seq"]
            if type(refused) is int and refused > transcript.furthest_ask():
                return  # a read sent before the view began again: the read from the start is on its way
            if transcript.last_line is not None:
                self._rebuild(sid, transcript, f"the daemon has no position seq {refused}, so it no longer holds "
                                               f"seq {transcript.last_seq}, the last line shown (epoch "
                                               f"{transcript.cursor['epoch']})")
            elif refused:
                transcript.cursor = {**transcript.cursor, "seq": 0}
                self._notice(f"transcript session={field(sid)}: the daemon has no position seq {refused}; no line "
                             f"has been shown, so the next read goes on from the start of its log")
            else:
                self._error(f"transcript session={field(sid)}: the daemon refuses even the start of its log (seq 0); "
                            f"nothing can be read from it until it serves that")
            return
        if code != "ok":
            return
        problem = s.page_problem(params, answer)
        if problem is not None:
            self._error(f"transcript session={field(sid)}: the answer was not taken ({problem}): nothing shown, "
                        f"the cursor stays at seq {transcript.cursor['seq']}; transcript {field(sid)} reads again")
            return
        asked = params["cursor"]["seq"]
        if type(asked) is int and asked > transcript.furthest_ask():
            return  # asked before the view began again: dropped whole, with its more and its epoch (Devin, #405)
        lines = transcript.apply(answer, asked)
        if lines is None:  # the log no longer holds the last line shown as it was shown
            self._rebuild(sid, transcript, transcript.broken)
            return
        out = self.transcript_rows.setdefault(sid, _Output(self._output_lines, sid))
        added = 0
        for line in lines:
            rows = s.rows(line)
            out.extend(rows)
            added += sum(len(wrap(row, self._pane_width())) for row in rows)
            source = "engine" if line.get("trust") == "untrusted" else "recursion"
            self._emit("transcript", source, "\n".join(rows),
                       speech="\n".join(f"transcript session={field(sid)}: {row}" for row in rows))
            if line.get("event_type") == "replay.gap":  # where its gap starts is not said: a marker row (F1)
                out.extend([s.GAP_MARK])
                added += len(wrap(s.GAP_MARK, self._pane_width()))
                self._emit("transcript", "recursion", s.GAP_MARK,
                           speech=f"transcript session={field(sid)}: {s.GAP_MARK}")
        if self.scroll and self.pane == sid:  # a scrolled pager stays on the rows it shows; the frame clamps it
            self.scroll += added
        if answer.get("epoch_advanced") is True:
            self._notice(f"transcript session={field(sid)}: the daemon restarted; read on from seq "
                         f"{transcript.cursor['seq']} (epoch {transcript.cursor['epoch']})")
        if answer.get("more") is True and transcript.pages < s.MAX_PAGES:
            transcript.pages += 1
            self.request(s.READ, transcript.read_params(continuing=True))  # the next page of this open (Sol 2)
        elif answer.get("more") is True:
            self._notice(f"transcript session={field(sid)}: more lines after seq {transcript.cursor['seq']}; "
                         f"the command transcript {field(sid)} reads on")

    def _rebuild(self, sid: str, transcript: s.Transcript, why: str) -> None:
        """The daemon's log no longer holds the last line shown as it was shown: a marker line says so, in the
        pane and in every renderer as a transcript row, and the log is read again from its start, shown below
        it. What was shown stays above the marker (the Liaison's ruling on review 5 of #405). When the open has
        no read left (``MAX_PAGES``), the marker says that the command reads the log again (review 6, F3); a
        read that cannot be sent is said as that, not as an answer not taken (review 6, F4)."""

        reading = transcript.pages < s.MAX_PAGES
        then = ("the log is read again from its start, below" if reading else
                f"reading the log again is pending: the command transcript {field(sid)} reads it from its start")
        # The TUI's own words, seqs and epochs, and the session id through field(): nothing of a line's text, so
        # it does not go through the sanitizer the daemon's lines do (review 6 of #405, F10).
        marker = f"-- view rebuilt: {why}; {then} --"
        out = self.transcript_rows.setdefault(sid, _Output(self._output_lines, sid))
        out.extend([marker])
        if self.scroll and self.pane == sid:
            self.scroll += len(wrap(marker, self._pane_width()))
        self._emit("transcript", "recursion", marker, speech=f"transcript session={field(sid)}: {marker}")
        transcript.restart()
        if not reading:
            transcript.owed = "pending"  # said in the marker (Sol's round 2 of #405, 4)
            return
        transcript.pages += 1
        try:
            self.request(s.READ, transcript.read_params())
        except BaseException as exc:  # noqa: BLE001 - the dispatch failed; the view was rebuilt all the same
            self.in_flight[s.READ] = max(0, self.in_flight[s.READ] - 1)
            transcript.owed = "read_failed"
            self._error(f"transcript session={field(sid)}: the view was rebuilt (the marker is shown and the rows "
                        f"before it kept), but the read of the log from its start could not be sent "
                        f"({type(exc).__name__}): pending; the command transcript {field(sid)} reads it")
            if not isinstance(exc, Exception):
                raise  # an interrupt goes on to the caller once the state is said (review 7 of #405, F9)

    def open_transcript(self, session_id: str) -> None:
        """Show a session's transcript in the output pane, reading it from the cursor (from the start the
        first time; on again from where the last read ended)."""

        transcript = self.transcripts.setdefault(session_id, s.Transcript(session_id))
        transcript.pages = 1  # this read is the first of at most MAX_PAGES (DeepSeek L5)
        if self.pane != session_id:  # another pane: start at its newest rows; reading on keeps the view
            self.pane, self.scroll = session_id, 0
        self.transcript_rows.setdefault(session_id, _Output(self._output_lines, session_id))
        self.request(s.READ, transcript.read_params())

    def _pane_output(self) -> _Output | None:
        """What the output pane and its pager show: the open transcript, else the attached run's output."""

        if self.pane is SESSION_LIST:
            return self.session_view
        if self.pane is not None:
            return self.transcript_rows.get(self.pane)
        return self.outputs.get(self.attached or "")

    # -- engine output (no control API stream exists yet; the caller feeds events here) ----------
    def on_event(self, event: Mapping) -> None:
        run_id, text = str(event.get("run_id")), event.get("text", "")  # the caller's object, read unlocked
        with self._lock:
            if self.closed:
                return
            if not isinstance(text, (str, bytes, bytearray)):  # said, not raised (review 2 of #404, DeepSeek L6)
                self._error(f"output for run={field(run_id)} skipped: its text is a {type(text).__name__}, not text")
                return
            out = self.outputs.get(run_id)
            if out is None:
                if len(self.outputs) >= _OUTPUTS_KEPT:
                    for old in self.outputs:
                        if old != self.attached:
                            del self.outputs[old]
                            break
                out = self.outputs[run_id] = _Output(self._output_lines, run_id)
                if self.frame_hz:  # the row index and SWAR sanitizer are made only here, under the lock
                    from recursion_core.tui.projection import RowIndex
                    from recursion_core.tui.swar import SwarSanitizer

                    out.index = RowIndex(self._pane_width())
                    out.sanitizer = SwarSanitizer(keep_lines=True)
            before = out.partial
            chunk, done = out.feed(text)
            if self.scroll and self.pane is None and run_id == self.attached:
                # A scrolled pager stays on the rows it shows: it moves up by the display rows this chunk
                # added at the end, a partial line begun, grown or finished included (review 1 of #404, R3).
                # The frame and the pager keep it within the rows retained.
                w = self._pane_width()
                rows = lambda text: len(wrap(text, w)) if text else 0  # noqa: E731
                added = sum(len(wrap(line, w)) for line in done) + rows(out.partial) - rows(before)
                self.scroll = max(0, self.scroll + added)
            state = self._state
            if len(done) <= 1:
                speech = out.label + done[0] if done else ""
            else:
                speech = "\n".join(out.label + line for line in done)
        # Logged already sanitized, outside the lock; the linear renderer says each finished line once,
        # marked as output. If the TUI ended meanwhile, the sealed log refuses it.
        self._emit("output", "engine", chunk, speech=speech, state=state)

    # -- notices and errors (logged; an error is never redrawn away) -----------------------------
    def _notice(self, text: str, speech: str | None = None) -> None:
        self.notice = text
        self._emit("notice", "recursion", text, speech=speech)

    def _error(self, line: str) -> None:
        self.errors.append(line)
        number = len(self.errors) + self._errors_trimmed  # the same number the unbounded list gave
        if len(self.errors) > _ERRORS_KEPT:
            gone = len(self.errors) - _ERRORS_KEPT
            del self.errors[:gone]
            self._errors_trimmed += gone
        self.last_error = self._emit("error", "recursion", f"error {number}: {line}")


class Loop:
    """Runs a TuiApp on one thread for a real terminal (or a load test).

    Keys and API answers are handled before engine output each tick; output draining stops after
    ``drain_budget_s`` so one tick stays short under any flood; ``run.stop`` has its own lane.
    ``size``, when given, is polled every tick, so a resized terminal gets a frame that fits it.
    """

    def __init__(self, app: TuiApp, api, *, sink: Callable[[list[Row]], None] | None = None,
                 tick_s: float = 1 / 60, drain_budget_s: float = 0.008, event_cap: int = 50_000,
                 render: Callable[[], list[Row]] | None = None,
                 size: Callable[[], tuple[int, int]] | None = None,
                 pace_slots: bool = False, clock: Callable[[], float] | None = None) -> None:
        self.app, self._api, self._sink, self._size = app, api, sink, size
        self._render = render or app.frame  # inline mode paints from the log and needs no frame
        self.tick_s, self.drain_budget_s, self.event_cap = tick_s, drain_budget_s, event_cap
        self._pace_slots, self._clock = pace_slots, clock
        self._keys: queue.SimpleQueue = queue.SimpleQueue()
        self._answers: queue.SimpleQueue = queue.SimpleQueue()
        self._events: collections.deque = collections.deque()
        self._events_lock = threading.Lock()
        self.dropped_events = 0
        self._wake = threading.Event()
        self._halt = threading.Event()
        self._paint_lock = threading.Lock()  # a paint and shutdown() never overlap; none starts after it
        self.join_timeout_s = 5.0
        self._lanes = {"stop": queue.SimpleQueue(), "other": queue.SimpleQueue()}
        self._lane_threads: dict[str, threading.Thread] = {}
        self._threads: list[threading.Thread] = []
        self.frame: list[Row] = []
        self.frames = 0
        app.dispatch = self._dispatch

    # thread-safe inputs
    def press(self, key: Key, *, burst: bool = False) -> None:
        self._keys.put((key, burst))
        self._wake.set()

    def post_event(self, event: Mapping) -> None:
        with self._events_lock:
            if len(self._events) >= self.event_cap:  # presentation copy only; dropping is counted and shown
                self._events.popleft()
                self.dropped_events += 1
            self._events.append(event)

    def _dispatch(self, method: str, params: dict, done) -> None:
        self._lanes["stop" if method == "run.stop" else "other"].put((method, params, done))

    def _lane(self, q: queue.SimpleQueue) -> None:
        while True:
            item = q.get()
            if item is None:
                return
            method, params, done = item
            if method != "run.stop" and (self._halt.is_set() or self.app.closed):
                continue
            try:
                answer = call_api(self._api, method, params)
            except BaseException as err:  # noqa: BLE001 - KeyboardInterrupt, SystemExit: an answer, so in_flight
                answer = {"code": p.UNAVAILABLE, "detail": type(err).__name__}  # stays true (#405 r2, DeepSeek L3)
            self._answers.put((done, method, params, answer))
            self._wake.set()

    def start(self) -> None:
        for name, lane in self._lanes.items():
            t = threading.Thread(target=self._lane, args=(lane,), daemon=True)
            t.start()
            self._lane_threads[name] = t
            self._threads.append(t)
        t = threading.Thread(target=self.run, daemon=True)
        t.start()
        self._threads.append(t)

    def shutdown(self) -> bool:
        """Stop painting at once, then stop the threads. When this returns no paint is under way and
        none will start, even if a thread is still inside a slow call; True when every thread ended."""

        with self._paint_lock:
            self._halt.set()
        self._wake.set()
        for lane in self._lanes.values():
            lane.put(None)
        stop_thread = self._lane_threads.get("stop")
        for t in self._threads:
            # If quit already ended with an unconfirmed Stop, do not block join_timeout_s on the stuck Stop lane.
            timeout = 0.0 if (t is stop_thread and self.app.pending_stops) else self.join_timeout_s
            t.join(timeout=timeout)
        return not any(t.is_alive() for t in self._threads)

    def _drain_answers(self) -> None:
        while True:
            try:
                done, method, params, answer = self._answers.get_nowait()
            except queue.Empty:
                break
            done(method, params, answer)

    def _now(self) -> float:
        return time.monotonic() if self._clock is None else self._clock()

    def _drain_inputs(self) -> None:
        app = self.app
        self._drain_answers()  # 1. ready answers first: a same-tick Stop answer lands before quit
        while True:  # 2. keys before output: Stop never waits behind output
            try:
                key, burst = self._keys.get_nowait()
            except queue.Empty:
                break
            self._drain_answers()
            app.press(key, burst=burst)
            if app.closed:
                break
        self._drain_answers()
        app.finish_close_if_due()

    def run(self) -> None:
        self.app.open()
        if not self._pace_slots:
            while not self._halt.is_set() and not self.app.closed:
                wait_s = self.tick_s
                remaining = self.app.close_wait_remaining()
                if remaining is not None:
                    wait_s = min(wait_s, remaining)
                self._wake.wait(wait_s)
                self._wake.clear()
                self.tick()
            return
        slot_s = self.tick_s
        next_slot = self._now()
        while not self._halt.is_set() and not self.app.closed:
            now = self._now()
            if now < next_slot:
                wait_s = next_slot - now
                remaining = self.app.close_wait_remaining()
                if remaining is not None:
                    wait_s = min(wait_s, remaining)
                if wait_s > 0:
                    self._wake.wait(wait_s)
                self._wake.clear()
                if self._halt.is_set() or self.app.closed:
                    break
                now = self._now()
                if now < next_slot:
                    self._drain_inputs()
                    continue
            missed = int((now - next_slot) // slot_s) + 1
            next_slot += missed * slot_s
            self.tick(slot_deadline=next_slot)

    def tick(self, *, slot_deadline: float | None = None) -> None:
        app = self.app
        self._drain_inputs()
        now = self._now()
        if slot_deadline is not None:
            reserve = min(self.tick_s * 0.25, 0.002)
            drain_s = min(self.drain_budget_s, max(0.0, slot_deadline - now - reserve))
            deadline = now + drain_s
        else:
            deadline = now + self.drain_budget_s  # 3. engine output, time-sliced
        while self._now() < deadline:
            with self._events_lock:
                event = self._events.popleft() if self._events else None
            if event is None:
                break
            app.on_event(event)
            if not self._keys.empty():
                break
        if self.dropped_events:
            app.skipped_events = self.dropped_events
        if self._size is not None:  # 4. one repaint, at the terminal's size now
            app.resize(*self._size())
        self.frame = self._render()
        self.frames += 1
        if self._sink is not None:
            with self._paint_lock:
                if not self._halt.is_set():  # after shutdown() nothing is painted over the restored terminal
                    self._sink(self.frame)
