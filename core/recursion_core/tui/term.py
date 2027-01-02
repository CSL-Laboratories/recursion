"""Terminal driver (CSL-799, candidate). The only TUI module that touches the real terminal.

``main`` takes an injected ``api_factory`` like the CLI's ``run``; the TUI owns no transport. Modes:

- default on a terminal: full-screen frames on the alternate screen.
- ``--no-alt-screen``: inline mode in the normal buffer, preserving terminal scrollback history.
  Finished output is appended once as plain lines, so it lands in scrollback and can be copied; only a
  small live region at the bottom (status, conditions, error, input) is redrawn. Keys work as usual.
- ``--plain`` (or ``--screen-reader``), ``TERM=dumb``, or stdin/stdout not a terminal: the linear
  renderer. It reads one CLI-grammar command per line and only appends text lines (no redraw, no cursor
  movement), so no error is redrawn away.

``--no-color`` turns colour off like ``NO_COLOR`` does. Usage errors and a missing API client go to
stderr; stdout carries only the screen or the line-mode transcript.

All three read the app's one event log. Ctrl-C or ``q`` closes the TUI; that sends nothing and stops
no run. So does the end of input (a terminal that hung up): the TUI closes and exits 0, never spins; the
EIO that a hung-up terminal gives on restoring its mode or on the last writes is the expected end, and
any other error is raised.

The terminal is put in raw input mode, with output processing left as it was: no echo, no line
editing, no input translation (CR, LF, parity, stripping, break), and no control character acts by
itself (no signal from Ctrl-C, Ctrl-Z or Ctrl-\\, no Ctrl-S flow control, no Ctrl-V literal), so every
byte of a paste reaches the decoder as sent. Ctrl-C arrives as the key ``ctrl+c``, which ends the TUI as
before. A hangup is the EIO a hung-up terminal gives, after the end of input was read or when the
terminal reports POLLHUP (a ``q`` already read, then the hangup).

Keys come from ``keys.KeyDecoder``: every character of a read, in order, CSI and SS3 keys by name, a
lone Esc after ``keys.ESC_WAIT_S``, and a bracketed paste (turned on while the TUI runs) as one
``keys.Paste``. A key is marked ``burst`` when it came in one read with other input, or with part of
another key (an unfinished UTF-8 character or sequence). That is a heuristic for an unbracketed paste:
input that arrives one key per read cannot be told from typing. The app does not let a burst key, nor a
Stop armed or a command line typed with one, confirm the Stop or send the line on the next key.
"""

from __future__ import annotations

import collections
import contextlib
import errno
import io
import os
import queue
import select
import shutil
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import TextIO

from recursion_core.tui.app import DEFAULT_CLOSE_STOP_WAIT_MS, FRAME_HZ_DEFAULT, Loop, TuiApp, check_frame_hz
from recursion_core.tui.events import speech_lines
from recursion_core.tui.keymap import Keymap, default_toml, load
from recursion_core.tui.keys import ESC_WAIT_S, Key, KeyDecoder
from recursion_core.tui.sanitize import cell_width, field
from recursion_core.tui.view import InlinePainter, to_ansi

PASTE_ON, PASTE_OFF = "\x1b[?2004h", "\x1b[?2004l"  # bracketed paste mode (xterm), off again on every exit
READ_BYTES = 4096
MAX_CONTINUATION_READS = 64
MAX_KEYMAP_BYTES = 1 << 20
MAX_TRIES, MAX_TRY_S = 1000, 1.0  # a closing step cut short this often, for this long, interrupts itself
CLOSE_LAYERS = 256  # nested tries at closing: one is lost to each interrupt that comes just as it begins
HANDOFF_S = 1.0  # the longest wait for one of the loop's own threads to begin closing: many of its ticks
MAX_COLUMNS, MAX_LINES = 4096, 4096  # a frame holds every cell, so a size past any real display is cut to this
FLAGS = {"--plain": "plain", "--screen-reader": "plain", "--no-alt-screen": "no_alt_screen", "--no-color": "no_color",
         "--print-keys": "print_keys"}
USAGE = ("usage: recursion-tui [--plain | --screen-reader] [--no-alt-screen] [--no-color] [--keys FILE] "
         "[--frame-hz 0|120] [--print-keys]")
KEYS_FILE = ("recursion", "tui-keys.toml")  # under $XDG_CONFIG_HOME, or ~/.config


def export_accessibility_registry(keymap: Keymap | None = None):
    """Expose terminal shortcuts to other surfaces without loading them at startup."""
    from recursion_core.tui.accessibility_input import ShortcutBindingRegistry

    return ShortcutBindingRegistry(keymap)


def keys_path(environ: Mapping[str, str]) -> str | None:
    """Where the user's binding file is looked for when ``--keys`` is not given (it may not exist). As for
    ``settings.toml``, a relative folder is ignored: it would take the bindings from whatever folder this runs in."""

    base = environ.get("XDG_CONFIG_HOME") or ""
    if not os.path.isabs(base):
        home = environ.get("HOME") or ""
        base = os.path.join(home, ".config") if os.path.isabs(home) else ""
    return os.path.join(base, *KEYS_FILE) if base else None


def load_keymap(path: str | None, *, explicit: bool) -> Keymap:
    """The defaults with the binding file at ``path`` applied. A missing default file is no file; a file
    named with ``--keys`` that cannot be read is said, and the defaults are used."""

    if path is None:
        return Keymap.default()

    def fallback(reason: str) -> Keymap:
        km = Keymap.default()
        km.notes.append(f"binding file not used: {path} {reason}")
        return km

    def opener(name, flags):
        # A FIFO could otherwise block on open, before we can check its type.
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    try:
        with open(path, "rb", opener=opener) as f:
            try:
                fd = f.fileno()
            except (AttributeError, io.UnsupportedOperation):  # in-memory streams
                pass
            else:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return fallback("is not a regular file")
            data = f.read(MAX_KEYMAP_BYTES + 1)
        if isinstance(data, str):
            data = data.encode("utf-8")
        if len(data) > MAX_KEYMAP_BYTES:
            return fallback(f"is too large (limit {MAX_KEYMAP_BYTES} bytes)")
        text = data.decode("utf-8")
    except FileNotFoundError:
        return fallback("does not exist") if explicit else Keymap.default()
    except (OSError, ValueError) as err:  # includes a NUL in the path and invalid UTF-8
        return fallback(f"could not be read ({type(err).__name__})")
    try:
        return load(text)
    except (RecursionError, ValueError) as err:
        return fallback(f"could not be parsed ({type(err).__name__})")


def _encodable(text: str, stream: TextIO, errors: str) -> str:
    """``text`` with what the encoding of ``stream`` lacks replaced as ``errors`` says: its write just refused it."""

    encoding = getattr(stream, "encoding", None) or "ascii"
    return text.encode(encoding, errors).decode(encoding)


def _screen_fallback(text: str, stream: TextIO) -> str:
    """Replace only unencodable characters, keeping the cells already allocated by layout."""

    encoding = getattr(stream, "encoding", None) or "ascii"
    replacements = {}
    for ch in set(text):  # check each distinct character once per paint
        if ch.isascii():
            continue
        try:
            ch.encode(encoding)
        except UnicodeEncodeError:
            replacements[ord(ch)] = "?" * cell_width(ch)
    return text.translate(replacements)


class LogReader:
    """Reads the app's event log from where it last stopped: the linear renderer's lines."""

    def __init__(self, app: TuiApp) -> None:
        self.app, self.seq = app, 0

    def new_lines(self) -> list[str]:
        events, skipped, self.seq = self.app.log.since_cursor(self.seq)
        head = [f"({skipped} events not shown: the log moved past them)"] if skipped else []
        return head + speech_lines(events)


def plain(api, stdin: Iterable[str], stdout: TextIO, environ: Mapping[str, str],
          clock: Callable[[], float] = time.monotonic, app: TuiApp | None = None,
          keymap: Keymap | None = None, close_stop_wait_ms: int = DEFAULT_CLOSE_STOP_WAIT_MS) -> int:
    """Linear renderer: each input line is a command; each logged event is said once, in order.

    A condition is said when it appears, changes or clears; ``conditions`` says the current set again."""

    app = app or TuiApp(api, clock=clock, environ=environ, keymap=keymap, close_stop_wait_ms=close_stop_wait_ms)
    reader = LogReader(app)

    def flush() -> None:
        for line in reader.new_lines():
            try:
                print(line, file=stdout, flush=True)
            except UnicodeEncodeError:  # nothing of it was written; an engine's text must not end the TUI
                print(_encodable(line, stdout, "backslashreplace"), file=stdout, flush=True)

    def commands() -> Iterable[str]:
        with contextlib.suppress(KeyboardInterrupt):
            for line in stdin:
                yield line

    try:
        app.open()
        flush()
        for raw in commands():
            line = raw.strip()
            if line.removeprefix("/") in ("q", "quit", "exit"):
                break
            if line:
                app.sync_conditions()  # a condition that appeared with time alone is said before the answer
                app.command(line)
                flush()
    except KeyboardInterrupt:
        pass  # Ctrl-C while a command runs closes, as it does while a line is read
    finally:  # input that is not text, or a failed command, still closes the app
        if not app.closed:
            app.close()
    flush()
    return 0


class TerminalUnsupported(RuntimeError):
    """The real terminal driver needs ``termios`` (POSIX); this platform has none (Windows)."""


class Tty:
    """The real terminal: cbreak mode, key reads and size. Tests pass a fake with the same methods.

    ``read_key`` returns one key per call from what has been read, reading more only when none is
    left. ``eof`` turns true when the terminal ends input (a read of nothing, or EIO after a hangup);
    ``burst`` says whether the key just returned came in one read with other input. The read state is
    created on first use, so a ``Tty`` made without ``__init__`` (as a test may) reads the same way."""

    eof = False
    burst = False
    esc_wait_s = ESC_WAIT_S
    _decoder: KeyDecoder | None = None
    _ready: collections.deque | None = None
    _saved: list | None = None  # the mode to put back; None once it is

    def __init__(self, stdin: TextIO) -> None:
        try:
            import termios  # noqa: F401  absent on Windows; refuse here, before any screen output
            import tty  # noqa: F401
        except ImportError as exc:
            raise TerminalUnsupported("platform_unsupported: the full-screen terminal needs termios") from exc
        self.fd = stdin.fileno()

    def size(self) -> os.terminal_size:
        # Exported dimensions can outlive a resize. Prefer the live display.
        try:
            size = os.get_terminal_size()
        except OSError:
            pass
        else:
            if size.columns > 0 and size.lines > 0:
                return self._bounded(size)
        return self._bounded(shutil.get_terminal_size())  # COLUMNS and LINES may hold any number

    @staticmethod
    def _bounded(size: os.terminal_size) -> os.terminal_size:
        return os.terminal_size((min(size.columns, MAX_COLUMNS), min(size.lines, MAX_LINES)))

    @contextlib.contextmanager
    def cbreak(self):
        """Raw input for the life of the block, then the saved mode back. (The name is kept for the
        callers and test fakes that use it.) Output processing is not touched: the painters' CR LF and
        colour still reach the screen as before."""

        import termios

        self._saved = termios.tcgetattr(self.fd)
        mode = list(self._saved)
        # iflag: every input translation off, as tty.cfmakeraw does: an inherited IGNCR or INLCR would drop
        # or rewrite a pasted CR or LF (review of a1f16a20, C2).
        mode[0] &= ~(termios.IGNBRK | termios.BRKINT | termios.IGNPAR | termios.PARMRK | termios.INPCK
                     | termios.ISTRIP | termios.INLCR | termios.IGNCR | termios.ICRNL | termios.IXON
                     | termios.IXANY | termios.IXOFF)
        mode[2] = (mode[2] & ~(termios.CSIZE | termios.PARENB)) | termios.CS8  # cflag
        mode[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN | termios.ISIG)  # lflag
        mode[6] = list(mode[6])
        mode[6][termios.VMIN], mode[6][termios.VTIME] = 1, 0
        try:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, mode)
            yield
        finally:
            self.restore_mode()

    def restore_mode(self) -> None:
        """Put the saved mode back, unless it is back: a call that was cut short can be made again."""

        while self._saved is not None:
            import termios

            try:
                termios.tcsetattr(self.fd, termios.TCSADRAIN, self._saved)
            except termios.error as err:  # a hung-up terminal has no mode to restore: that is its EIO
                code = err.args[0] if err.args else None
                if code == errno.EINTR:  # a signal while the output drained; Python retries only its own calls
                    continue
                # The hangup may come after the last read (q was already read): ask the terminal itself.
                if not (code == errno.EIO and (self.eof or self._hung_up())):
                    raise
            self._saved = None

    def _hung_up(self) -> bool:
        """The terminal reports a hangup now (POLLHUP), whether or not a read has seen it yet."""

        poll = getattr(select, "poll", None)
        if poll is None:
            return False
        poller = poll()
        poller.register(self.fd, select.POLLIN)
        return any(flags & select.POLLHUP for _, flags in poller.poll(0))

    def read_key(self, timeout: float) -> Key | None:
        """The next key, waiting up to ``timeout`` for input; None when there is none (or at the end)."""

        if self._decoder is None:
            self._decoder, self._ready = KeyDecoder(), collections.deque()
        if not self._ready and not self.eof:
            self._fill(timeout)
        if not self._ready:
            return None
        key, self.burst = self._ready.popleft()
        return key

    def _read(self, timeout: float) -> bytes | None:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return None
        try:
            return os.read(self.fd, READ_BYTES)
        except BlockingIOError:  # O_NONBLOCK, left on by another program, and the input gone since: none yet
            return None
        except OSError as err:
            if err.errno != errno.EIO:  # only a hangup is the end of input; any other failure is raised
                raise
            return b""

    def _fill(self, timeout: float) -> None:
        """One read, plus the short waits that tell a lone Esc from the start of a sequence."""

        decoder, keys = self._decoder, []
        held_before = decoder.holding  # part of a key held from an earlier read
        discarded_before = decoder.discarded
        # Leave any unfinished ESC with the decoder when this batch reaches its limit.
        for _ in range(1 + MAX_CONTINUATION_READS):
            data = self._read(self.esc_wait_s if decoder.waiting else timeout)
            if data is None:
                if decoder.waiting:
                    keys += decoder.timeout()
                break
            if not data:
                self.eof = True
                keys += decoder.end()
                break
            keys += decoder.feed(data)
            if not decoder.waiting:
                break
        # Other input in the same read: another key; part of one held before or after it; a sequence that
        # ended without a key however it ended (dropped by the wait or the end of input, completed as an
        # unknown sequence, broken by another character); or a paste begun beside it, an unfinished
        # sequence that became a paste opener included (reviews of a1f16a20, 46b8d7d8 and d69d18aa, C3).
        # Every sequence held beside a key ends as a key, as one of those sequences or as a paste, and the
        # wait's loop stops at a paste opener, so a paste begun beside a key is still open here.
        # A lone Esc, one key split over the wait, and one paste however split, are each one event.
        units = len(keys) + decoder.discarded - discarded_before
        burst = units > 1 or bool(keys) and (held_before or decoder.holding or decoder.in_paste)
        self._ready.extend((key, burst) for key in keys)


def _run_all(steps: list[Callable[[], object]], raised: list[Exception]) -> None:
    """Run every step in order, whatever the ones before it raised (``raised`` gets that). A step leaves ``steps``
    only when it has ended: after an interrupt, which ends this call instead, another call goes on from the step
    that was cut short. So every step must allow being made again."""

    try:
        steps[0]()
    except Exception as exc:  # noqa: BLE001 - raised again after the last step
        raised.append(exc)
    del steps[0]
    if steps:
        _run_all(steps, raised)


class _Due(Exception):
    """Ends the loop on its own thread, which then closes the TUI."""


class _uninterrupted:  # noqa: N801 - used like a function
    """A call that runs every step in order, to its end, however often SIGINT comes, and then raises the first
    failure (``raised``, to which the caller may add its own), or else an interrupt that came meanwhile.

    Python runs signal handlers on the main thread only, so the steps get a thread of their own, which no Ctrl-C
    can cut short, and the caller waits for it, again after each interrupt. ``reserve`` starts that thread ahead of
    time; it is asked for once, and is only a help. When the host gives none, for whatever reason, other threads
    may ``stand_in`` for it: any that call ``serve`` when ``due`` says so, and the first to come runs the steps. They
    may all be held up, even by what only the steps let go of, so they have ``patience`` seconds to come. After
    that, or with no such thread, the steps run in the caller's, and one that an interrupt cuts short there is made
    again, until each has ended.

    The caller hands over and waits with single calls in C. ``Event.set`` and ``Event.wait`` are Python code: an
    interrupt inside them can leave their lock held or let go twice, and the other thread stuck on it."""

    def __init__(self, *steps: Callable[[], object]) -> None:
        self._steps, self.raised, self._cut = list(steps), [], None
        self._go, self._gate = queue.SimpleQueue(), threading.Lock()
        self._gate.acquire()  # let go when the thread has run the steps
        self._asked, self._worker = False, None
        self._runner: dict[str, int] = {}  # the one thread that runs the steps
        self._patience, self._wake = 0.0, None  # of the threads that stand in, when there are any

    def reserve(self) -> bool:
        """Ask the host for the thread, the first time; whether there is one."""

        if not self._asked:
            self._asked = True
            worker = threading.Thread(target=self.serve, name="recursion-tui-teardown", daemon=True)
            try:
                worker.start()
            except Exception:  # noqa: BLE001 - RuntimeError: none left; PermissionError, say: an audit hook's refusal
                return False
            self._worker = worker  # not when start() was cut short: it may come late to the steps, or never
        return self._worker is not None

    def stand_in(self, patience: float, wake: Callable[[object], object]) -> None:
        """The threads that stand in have ``patience`` seconds to come; ``wake(None)``, a call in C, gets one going."""

        self._patience, self._wake = patience, wake

    def stands_in(self) -> bool:
        return self._wake is not None

    def due(self) -> bool:
        return self.stands_in() and not self._go.empty()

    def serve(self) -> None:
        """Wait until the steps are due, and run them, unless another thread does."""

        self._go.put(self._go.get())  # there for the next one too
        if self._runs_here():
            self._worker = threading.current_thread()
            try:
                self._run()
            finally:
                self._gate.release()

    def _runs_here(self) -> bool:
        me = threading.get_ident()
        return self._runner.setdefault("ident", me) == me  # one call in C, with the same answer when asked again

    def _left_to_caller(self) -> bool:
        if self._worker is not None:  # it is there for this alone, or has begun
            return False
        until = time.monotonic() + self._patience
        if self.stands_in():
            self._wake(None)
        while not self._runner and time.monotonic() < until:
            time.sleep(0.001)
        return self._runs_here()  # from here on it is too late for the others: they run no step

    def _run(self) -> None:
        step, tries, since = None, 0, 0.0
        while self._steps:
            try:
                _run_all(self._steps, self.raised)
            except BaseException as exc:  # noqa: BLE001 - raised again after the last step
                self._cut = self._cut or exc
                if step is not self._steps[0]:
                    step, tries, since = self._steps[0], 0, time.monotonic()
                tries += 1
                if tries >= MAX_TRIES and time.monotonic() - since >= MAX_TRY_S:
                    del self._steps[0]  # on to the ones after it, rather than round and round for ever

    def around(self, body: Callable[[], object], layers: int = CLOSE_LAYERS) -> None:
        """Run ``body``, then the steps. The tries at closing are laid down before ``body`` begins, one around the
        other, because an interrupt that comes just as a ``finally`` calls out skips that call. Each one begins with
        a call in C, which is made all the same: from there on the thread closes the TUI, whatever happens here."""

        try:
            if layers > 1:
                self.around(body, layers - 1)
            else:
                body()
        finally:
            self._go.put(True)  # one too many does no harm
            self()

    def __call__(self) -> None:
        try:
            while self._steps:
                try:
                    self.reserve()
                    self._go.put(True)
                    if self._left_to_caller():
                        self._run()
                    else:
                        self._gate.acquire()
                except BaseException as exc:  # noqa: BLE001 - an interrupt, or what the host's handler raises
                    self._cut = self._cut or exc
        finally:
            if self._steps:  # another one, while the last was being noted
                self()
        while self._worker is not None:
            try:
                self._worker.join()  # its work is done: this only waits for it to be gone
                self._worker = None
            except BaseException as exc:  # noqa: BLE001 - as above
                self._cut = self._cut or exc
        first = [*self.raised, self._cut][0]
        self.raised.clear()
        self._cut = None
        if first is not None:
            try:
                raise first
            finally:
                del first  # its traceback holds this frame


def interactive(api, stdout: TextIO, environ: Mapping[str, str], terminal, *, alt_screen: bool = True,
                on_app: Callable[[TuiApp], None] | None = None, stderr: TextIO | None = None,
                keymap: Keymap | None = None, close_stop_wait_ms: int = DEFAULT_CLOSE_STOP_WAIT_MS,
                frame_hz: int = FRAME_HZ_DEFAULT) -> int:
    """The full-screen (or ``--no-alt-screen`` inline) driver. ``frame_hz`` 0 (the default) paints as it always
    has: one ``view.to_ansi`` repaint per tick, keys polled every 0.1 s. 120 opts in to the 120 Hz frame budget:
    ticks of one 120 Hz slot, keys polled every quarter slot, the output pane read through its row index, and
    each frame painted as a ``damage`` plan (cursor-addressed rows) scheduled by a ``FrameScheduler``."""

    frame_hz = check_frame_hz(frame_hz)

    def size() -> tuple[int, int]:  # polled every tick: a resize gets a frame that fits (no signal handler)
        now = terminal.size()
        return now.columns, now.lines

    width, height = size()
    app = TuiApp(api, clock=time.monotonic, environ=environ, width=width, height=height,
                 keymap=keymap, close_stop_wait_ms=close_stop_wait_ms, frame_hz=frame_hz)
    if on_app is not None:
        on_app(app)

    gone = [False]  # the terminal's output answered EIO: it hung up, and nothing more is written to it

    def write(text: str) -> None:
        if not text or gone[0]:
            return
        try:
            try:
                stdout.write(text)
            except UnicodeEncodeError:
                stdout.write(_screen_fallback(text, stdout))
            stdout.flush()
        except OSError as err:  # on a terminal, EIO is the hangup itself; every other failure is raised
            if err.errno != errno.EIO:
                raise
            gone[0] = True

    idle_s, sched, tick = 0.1, None, {}
    if frame_hz:  # imported only when asked for: frame_hz=0 loads nothing new
        from recursion_core.tui import damage, frame_budget

        sched = frame_budget.FrameScheduler()
        slot_s = frame_budget.SLOT_NS_120HZ / 1e9
        idle_s = slot_s / 4
        tick = {"tick_s": slot_s, "drain_budget_s": slot_s / 2, "pace_slots": True}
    rendered_size = (app.width, app.height)

    def render():
        nonlocal rendered_size
        with app._lock:
            rendered_size = (app.width, app.height)
            return app.frame()

    if alt_screen and sched is not None:
        shown: list = [None, None]  # the rows painted last and the size they were painted at

        def present(frame, now) -> None:
            full = sched.take_full_repaint() or now != shown[1]  # first, resized, or after a stopped epoch
            plan = damage.plan(None if full else shown[0], frame, *now)
            shown[0], shown[1] = list(frame), now
            write(damage.apply_ansi(plan, app.color))

        def paint(frame) -> None:  # after sched.stop() the fence refuses every paint
            now = rendered_size  # a queued presentation can outlive the next render
            if sched.offer(frame_budget.VIEWPORT, "frame", 1, lambda _at, _ops: present(frame, now)):
                sched.run_frame()

        loop = Loop(app, api, sink=paint, render=render, size=size, **tick)
    elif alt_screen:
        painted = [rendered_size]

        def paint(frame) -> None:
            now = rendered_size
            clear = "\x1b[2J" if now != painted[0] else ""  # a new size: no row of the old layout stays
            painted[0] = now
            write(clear + to_ansi(frame, app.color, width=now[0], height=now[1]))

        loop = Loop(app, api, sink=paint, render=render, size=size)
    else:  # the full-screen painter homes the cursor and clears below; inline mode never uses it
        painter, reader = InlinePainter(app.color), LogReader(app)
        loop = Loop(app, api, sink=lambda frame: write(painter.paint(reader.new_lines(), app.live_rows())),
                    render=lambda: [], size=size, **tick)
    mode = contextlib.ExitStack()

    def mode_back() -> None:
        mode.close()
        getattr(terminal, "restore_mode", lambda: None)()  # does nothing unless the line above was cut short

    ending: list[str] = []

    def leave_inline() -> None:
        if not ending:  # the painter and the reader each give their last text once
            ending.append(painter.end(reader.new_lines()))
        write(ending[0])

    threads: list[threading.Thread] | None = getattr(loop, "_threads", None)  # None: a loop that keeps no list
    halted = threading.Event()
    halted.set()

    def lockless() -> bool:
        """The step runs on the main thread, where an interrupt could leave a lock held, for the next try to wait on."""

        return threads is not None and threading.current_thread() is threading.main_thread()

    def fence() -> None:
        if not lockless():  # else halt() does for both: every paint holds the loop's lock
            sched.stop()

    def halt() -> None:
        if lockless():  # what shutdown() does, but it takes no lock
            loop._halt = halted
            while loop._paint_lock.locked():  # a paint under way ends first; a later one finds the loop halted
                time.sleep(0.001)
            for lane in loop._lanes.values():  # also ends a worker whose start was cut short before it was listed
                lane.put(None)
            for t in threads:
                t.join(0 if t is loop._lane_threads.get("stop") and app.pending_stops else loop.join_timeout_s)
            return
        if threads:
            me = threading.current_thread()  # one of the loop's own, when it stands in: it ends after this
            threads[:] = [t for t in threads if t is not me]
        loop.shutdown()

    # The terminal gets its own mode back first, so a second Ctrl-C is a real SIGINT and can come in any of these
    # steps. It is raised after the last one: painting ends, then the workers, then the app closes and the screen
    # is put back. The loop paints nothing once shutdown() returns, even if its thread is still busy; the app
    # takes no event after close, so close is the last event whatever that thread does next.
    steps: list[Callable[[], object]] = [mode_back] if sched is None else [mode_back, fence]
    steps += [halt, lambda: app.closed or app.close(), lambda: write(PASTE_OFF)]
    if alt_screen:
        steps.append(lambda: write("\x1b[?25h\x1b[?1049l"))
    else:
        steps.append(leave_inline)
    closing = _uninterrupted(*steps)

    # The loop's own threads may have to close the TUI: its worker for requests, once woken, or the one that paints, at
    # its next tick; or either when it ends. Whether they have to is known only once they run, so all get the means. The
    # worker for Stops is not woken: a Stop asked for just now is still sent.
    def size_until_due() -> tuple[int, int]:
        if closing.due():
            raise _Due
        return size()

    def lent(work: Callable[..., None]) -> Callable[..., None]:
        def run_and_close(_loop: Loop, *args) -> None:
            try:
                with contextlib.suppress(_Due):
                    work(*args)
            finally:
                if closing.stands_in():
                    closing.serve()

        return run_and_close.__get__(loop)

    if threads is not None:
        loop.run, loop._lane, loop._size = lent(loop.run), lent(loop._lane), size_until_due

    def session() -> None:
        try:
            if alt_screen:
                write("\x1b[?1049h\x1b[?25l")
            mode.enter_context(terminal.cbreak())
            write(PASTE_ON)
            loop.start()
            # Only now: where the host gives three threads they are the loop's, and closing does without a fourth.
            if not closing.reserve() and threads:
                closing.stand_in(min(loop.join_timeout_s, HANDOFF_S), loop._lanes["other"].put)
            while not app.closed:
                key = terminal.read_key(min(0.01, idle_s) if app.closing else idle_s)
                if key:
                    loop.press(key, burst=bool(getattr(terminal, "burst", False)))
                elif getattr(terminal, "eof", False) or gone[0]:
                    break  # the terminal ended (R2 finding 10): close below; never read or paint it again
        except KeyboardInterrupt:
            pass  # a SIGINT from outside closes, below, like q: nothing is sent
        except BaseException as exc:  # noqa: BLE001 - raised again after the last step
            closing.raised.append(exc)

    closing.around(session)
    if alt_screen:  # also after the screen hung up: stderr may be another stream that still works (a log file)
        err = stderr or sys.stderr
        try:
            for line in app.errors:  # the error log survives leaving the alternate screen
                print(f"error: {line}", file=err)
            if app.close_warning:  # an unconfirmed-Stop close line survives leaving the alternate screen
                print(app.close_warning, file=err, flush=True)
        except OSError as exc:  # the same hung-up terminal; anything else is raised
            if exc.errno != errno.EIO:
                raise
    return 0


def main(argv: list[str], api_factory: Callable[[], object] | None, *, stdin: TextIO | None = None,
         stdout: TextIO | None = None, environ: Mapping[str, str] | None = None,
         clock: Callable[[], float] = time.monotonic, terminal=None, stderr: TextIO | None = None,
         close_stop_wait_ms: int = DEFAULT_CLOSE_STOP_WAIT_MS, frame_hz: int = FRAME_HZ_DEFAULT) -> int:
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    environ = os.environ if environ is None else environ
    args, keys_file, unknown, modes = list(argv), None, [], set()
    while args:
        arg = args.pop(0)
        if arg == "--keys" and args:
            keys_file = args.pop(0)
            if not keys_file:  # an empty path names no file
                unknown.append("--keys ''")
        elif arg.startswith("--keys="):
            keys_file = arg[len("--keys="):]
            if not keys_file:
                unknown.append(arg)
        elif arg == "--frame-hz" and args:
            raw_hz = args.pop(0)
            try:
                frame_hz = check_frame_hz(int(raw_hz))
            except ValueError:
                unknown.append(f"--frame-hz {raw_hz}")
        elif arg.startswith("--frame-hz="):
            raw_hz = arg[len("--frame-hz="):]
            try:
                frame_hz = check_frame_hz(int(raw_hz))
            except ValueError:
                unknown.append(arg)
        elif arg in FLAGS:  # a flag only where a flag stands: a --keys value is a path (review 1 of #404)
            modes.add(FLAGS[arg])
        else:
            unknown.append(arg)
    if unknown:  # diagnostics go to stderr, never into the transcript stream
        print(f"usage error: unrecognized arguments: {' '.join(map(field, unknown))}; {USAGE}", file=stderr)
        return 2
    if "print_keys" in modes:  # the default binding file, to copy and edit; reads nothing, sends nothing
        stdout.write(default_toml())
        return 0
    if "no_color" in modes:
        environ = {**environ, "NO_COLOR": "1"}
    keymap = load_keymap(keys_file or keys_path(environ), explicit=keys_file is not None)
    if api_factory is None:
        print("status=control_api_unavailable: no control API client was given; nothing sent", file=stderr)
        return 1
    try:
        api = api_factory()
    except Exception as err:  # noqa: BLE001 - a client that cannot be built is the API being unavailable
        # The CLI's answer for the same failure, as a diagnostic on stderr (R2 finding 10). Only the
        # exception's type is shown: its text may hold a path or a value.
        print(f"status=control_api_unavailable: the control API client could not be built "
              f"(factory:{type(err).__name__}); nothing sent", file=stderr)
        return 1

    def is_tty(stream) -> bool:
        return bool(getattr(stream, "isatty", lambda: False)())

    if "plain" in modes or environ.get("TERM") == "dumb" or not (is_tty(stdin) and is_tty(stdout)):
        return plain(api, stdin, stdout, environ, clock, keymap=keymap, close_stop_wait_ms=close_stop_wait_ms)
    try:
        terminal = terminal or Tty(stdin)
    except TerminalUnsupported as exc:
        print(f"status={exc}; nothing sent; --plain works without it", file=stderr)
        return 1
    return interactive(api, stdout, environ, terminal, alt_screen="no_alt_screen" not in modes,
                       stderr=stderr, keymap=keymap, close_stop_wait_ms=close_stop_wait_ms, frame_hz=frame_hz)
