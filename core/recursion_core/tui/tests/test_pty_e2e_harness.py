"""UI-TEST-1, the TUI leg: the real terminal driver in a child process on a real pseudo-terminal (U3.1 to U3.7).

Each case starts ``tui.term.main`` in a child Python on a private PTY, with the API a ``FakeDriver`` of this suite
(``tui/tests/fakes.py``: a real ``ControlAPI`` over an in-memory registry, so no daemon, no socket and no engine).
The parent reads every byte the child paints, as a terminal would, and judges them with ``VtObserver``: the
screen markers in order, the visible text with the legal CSI codes stripped, and the outbound sequences that must
never appear (OSC 52, OSC 8, a window title, DCS, APC, PM, SOS). The child writes the methods it called to a file
when it ends, so a Stop is counted where it was sent.

Only the standard library is used. No POSIX-only module is imported at module scope (this file loads on Windows
and under test_simulated_windows.py): the POSIX cases import ``fcntl``, ``pty``, ``termios`` and ``struct`` inside
their helpers and skip where ``POSIX_PTY`` is False. U3.6 runs everywhere and judges by the child's own platform.
U3.7 (ConPTY) writes no line here: ``tui/term.py`` refuses on win32 (it needs ``termios``), so a pipe or ``--plain``
run would drive no pseudoconsole and may not stand in for it. The harness holds that pair NOT_RUN ``pillar_absent``
until ``TUI_win32_conpty_driver`` (``evidence_ui_harness.UI_STAGE_CAPS``) is on master with a real ConPTY lane.

Timing (UI-2): every functional wait has a 5000 ms ceiling. The strict budgets (Stop prompt p95 100 ms under the
flood, repaint 500 ms after a resize) are asserted only with ``RECURSION_UI_PERF_BUDGET=1``. When
``RECURSION_UI_RESULTS`` names a file, each case appends one JSON line (check id, engine, verdict, ms, word) for
``daemon/evidence_ui_harness.py``, and U3.4 and U3.2 add their measured latency (``pty_stop_prompt_p95``,
``pty_resize_max``), which the harness holds to the same budgets under ``--gate ga``.
"""
from __future__ import annotations

import json
import os
import re
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock


def _posix_pty_available() -> bool:
    if sys.platform == "win32" or os.name == "nt":
        return False
    try:  # POSIX terminal modules: absent on Windows and hidden by test_simulated_windows.py
        import fcntl  # noqa: F401
        import pty  # noqa: F401
        import termios  # noqa: F401
        import tty  # noqa: F401
    except ImportError:
        return False
    return True


POSIX_PTY = _posix_pty_available()
CORE = Path(__file__).resolve().parents[3]
CEILING_S = 5.0  # the always-on ceiling of every functional wait (UI-2)
PERF = os.environ.get("RECURSION_UI_PERF_BUDGET") == "1"
PTY_STOP_PROMPT_P95_MS = 100
PTY_RESIZE_MS = 500
FLOOD_PER_S = 20_000
TRIALS = 5
STOP_PROMPT = "y sends run.stop"

ALT_ON, ALT_OFF, CUR_OFF, CUR_ON = "\x1b[?1049h", "\x1b[?1049l", "\x1b[?25l", "\x1b[?25h"
PASTE_ON, PASTE_OFF, CLEAR_ALL = "\x1b[?2004h", "\x1b[?2004l", "\x1b[2J"
MARKERS = (("ALT_ON", ALT_ON), ("ALT_OFF", ALT_OFF), ("CUR_OFF", CUR_OFF), ("CUR_ON", CUR_ON),
           ("PASTE_ON", PASTE_ON), ("PASTE_OFF", PASTE_OFF), ("CLEAR_ALL", CLEAR_ALL))
FORBIDDEN = (("osc52", "\x1b]52;"), ("osc8", "\x1b]8;"), ("title0", "\x1b]0;"), ("title2", "\x1b]2;"),
             ("dcs", "\x1bP"), ("apc", "\x1b_"), ("pm", "\x1b^"), ("sos", "\x1bX"), ("bel", "\x07"))
CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Engine output an attacker controls: a clipboard write, a colour, a carriage-return overwrite, a direction
# override and a stack of combining marks. None of it may reach the terminal raw.
HOSTILE = "tick \x1b]52;c;SGk=\x07 \x1b[31mred a\rFAKE \u202eevil " + "e" + "\u0301" * 10

CHILD = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
from recursion_core.tui import term
from recursion_core.tui.tests.fakes import FakeDriver, RecordingAPI
calls_file, flood, hostile = sys.argv[2], sys.argv[3] == "flood", sys.argv[4]
argv = sys.argv[5:]
driver = FakeDriver()
run_id = driver.start_run()
api = RecordingAPI(driver.api)
if flood:
    class FloodLoop(term.Loop):
        def start(self):
            super().start()
            driver.emit(self.post_event, run_id, %d, text=hostile)
    term.Loop = FloodLoop
try:
    code = term.main(argv, lambda: api)
finally:
    driver.halt()
    with open(calls_file, "w", encoding="utf-8") as out:
        json.dump([method for method, _ in api.calls], out)
sys.exit(code)
''' % FLOOD_PER_S


def record(check_id: str, engine: str, verdict: str, ms: int, word: str = "ok") -> None:
    """One result line for evidence_ui_harness.py, when it asked for them."""
    target = os.environ.get("RECURSION_UI_RESULTS")
    if not target:
        return
    line = {"id": check_id, "engine": engine, "verdict": verdict, "ms": max(0, int(ms)), "word": word}
    with open(target, "a", encoding="utf-8") as out:
        out.write(json.dumps(line, sort_keys=True) + "\n")


def record_latency(name: str, value_ms: int) -> None:
    target = os.environ.get("RECURSION_UI_RESULTS")
    if target:
        with open(target, "a", encoding="utf-8") as out:
            out.write(json.dumps({"latency": {name: max(0, int(value_ms))}}, sort_keys=True) + "\n")


class VtObserver:
    """Reads a terminal's output bytes as they come: the screen markers in order, the forbidden outbound
    sequences, and the visible text with the legal CSI codes stripped."""

    def __init__(self) -> None:
        self.raw = bytearray()

    def feed(self, data: bytes) -> None:
        self.raw += data

    @property
    def text(self) -> str:
        return bytes(self.raw).decode("utf-8", "replace")

    def markers(self, start: int = 0) -> list[str]:
        text = bytes(self.raw[start:]).decode("utf-8", "replace")
        found = []
        for name, seq in MARKERS:
            index = text.find(seq)
            while index != -1:
                found.append((index, name))
                index = text.find(seq, index + 1)
        return [name for _, name in sorted(found)]

    def forbidden(self) -> list[str]:
        text = self.text
        return [name for name, seq in FORBIDDEN if seq in text]

    def visible(self, start: int = 0) -> str:
        return CSI.sub("", bytes(self.raw[start:]).decode("utf-8", "replace"))

    @staticmethod
    def frames(text: str) -> list[list[str]]:
        """The full-screen frames in ``text``: each ``ESC[H`` ... ``ESC[J`` block, as its visible rows."""
        rows = []
        for block in re.findall(r"\x1b\[H(.*?)\x1b\[J", text, re.S):
            rows.append([CSI.sub("", row).rstrip("\r") for row in block.split("\n")])  # ONLCR: CR CR LF
        return rows


class PtyChild:
    """One TUI child on a private PTY. ``read_until`` waits for text, never longer than the ceiling."""

    def __init__(self, test: unittest.TestCase, args=(), *, flood: bool = False, size=(24, 80)) -> None:
        import pty
        import termios
        self.test = test
        self.folder = Path(tempfile.mkdtemp(prefix="rc-pty-e2e-"))
        test.addCleanup(shutil.rmtree, self.folder, True)
        self.calls_file = self.folder / "calls.json"
        self.stderr_path = self.folder / "stderr.txt"
        self.master, self.slave = pty.openpty()
        self.set_size(*size)
        self.before = termios.tcgetattr(self.slave)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm-256color", "NO_COLOR": "1",
               "HOME": str(self.folder), "XDG_CONFIG_HOME": str(self.folder / "config"), "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
        self.observer = VtObserver()
        self._lock = threading.Lock()
        with open(self.stderr_path, "wb") as err:
            self.proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", CHILD, str(CORE), str(self.calls_file),
                 "flood" if flood else "quiet", HOSTILE, *args],
                stdin=self.slave, stdout=self.slave, stderr=err, env=env, close_fds=True, start_new_session=True)
        test.addCleanup(self.end)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def set_size(self, rows: int, cols: int) -> None:
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _read(self) -> None:
        while True:
            try:
                ready, _, _ = select.select([self.master], [], [], 0.05)
                if not ready:
                    if self.proc.poll() is not None:
                        return
                    continue
                data = os.read(self.master, 65536)
            except OSError:
                return
            if not data:
                return
            with self._lock:
                self.observer.feed(data)

    def mark(self) -> int:
        with self._lock:
            return len(self.observer.raw)

    def send(self, data: bytes) -> None:
        os.write(self.master, data)

    def type(self, text: bytes, pause_s: float = 0.08) -> None:
        """One key per read, as a person types: never a burst (term.py marks a burst read)."""
        for value in text:
            os.write(self.master, bytes([value]))
            time.sleep(pause_s)

    def read_until(self, text: str, start: int = 0, ceiling_s: float = CEILING_S) -> float | None:
        """Seconds until ``text`` was visible in the output after ``start``, or None at the ceiling."""
        began = time.monotonic()
        while time.monotonic() - began < ceiling_s:
            with self._lock:
                seen = self.observer.visible(start)
            if text in seen:
                return time.monotonic() - began
            time.sleep(0.002)
        return None

    def wait_exit(self, ceiling_s: float = CEILING_S) -> int | None:
        try:
            return self.proc.wait(timeout=ceiling_s)
        except subprocess.TimeoutExpired:
            return None

    def termios_now(self) -> list:
        import termios
        return termios.tcgetattr(self.slave)

    def calls(self) -> list[str]:
        try:
            return json.loads(self.calls_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []

    def stderr(self) -> str:
        try:
            return self.stderr_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def end(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self._reader.join(timeout=5)
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass


def comparable(attrs: list) -> list:
    """termios attributes, with darwin's transient PENDIN bit cleared (as test_tty_driver.py does)."""
    import termios
    out = list(attrs)
    if sys.platform == "darwin":
        out[3] &= ~getattr(termios, "PENDIN", 0)
    return out


class _Leg(unittest.TestCase):
    """One check per class: its tests fold into one result line, written when the class ends. A skipped test
    writes nothing (the harness pins each NOT_APPLICABLE pair itself, UI_PLATFORM_CAPS)."""

    CHECK = ""
    ENGINE = "pty"
    FAIL_WORD = "ok"
    _ran = _failed = False
    _ms = 0.0

    def run(self, result=None):
        before = (len(result.failures), len(result.errors), len(result.skipped)) if result is not None else None
        began = time.monotonic()
        outcome = super().run(result)
        if result is not None and self.CHECK and len(result.skipped) == before[2]:
            cls = type(self)
            cls._ran = True
            cls._failed = cls._failed or (len(result.failures), len(result.errors)) != before[:2]
            cls._ms += (time.monotonic() - began) * 1000
        return outcome

    @classmethod
    def tearDownClass(cls):
        if cls.CHECK and cls._ran:
            record(cls.CHECK, cls.ENGINE, "FAIL" if cls._failed else "PASS", cls._ms,
                   cls.FAIL_WORD if cls._failed else "ok")
        super().tearDownClass()

    def open_tui(self, child: PtyChild) -> int:
        start = child.mark()
        self.assertIsNotNone(child.read_until("run-1", start), child.stderr() or child.observer.text[-2000:])
        return start


@unittest.skipUnless(POSIX_PTY, "a real pseudo-terminal needs POSIX pty and termios")
class U31AltScreenAndRestore(_Leg):
    CHECK, FAIL_WORD = "U3.1", "pty_alt_screen_restore_failed"

    def one_close(self, how: bytes | None) -> None:
        child = PtyChild(self)
        self.open_tui(child)
        self.assertEqual(child.observer.markers()[:3], ["ALT_ON", "CUR_OFF", "PASTE_ON"])
        if how is None:
            os.close(child.master)  # the terminal hangs up: the end of input
            child.master = os.open(os.devnull, os.O_RDONLY)
            # term.main returns 0; CPython's last flush of the hung-up stdout then fails (EIO) and the interpreter
            # exits 120 (finding F-U1, kept for a product follow-up). Either way it ends, and nothing raises.
            self.assertIn(child.wait_exit(), (0, 120), child.stderr())
            self.assertNotIn("Traceback", child.stderr())
        else:
            child.send(how)
            self.assertEqual(child.wait_exit(), 0, child.stderr())
        child._reader.join(timeout=CEILING_S)
        if how is not None:  # a hung-up terminal takes no more writes and has no mode left to read (EIO)
            self.assertEqual(child.observer.markers()[-3:], ["PASTE_OFF", "CUR_ON", "ALT_OFF"])
            self.assertEqual(comparable(child.termios_now()), comparable(child.before))
        self.assertNotIn("Traceback", child.stderr())
        self.assertEqual(child.observer.forbidden(), [])
        self.assertNotIn("run.stop", child.calls(), "closing sends nothing")

    def test_q_closes_and_gives_the_terminal_back(self) -> None:
        self.one_close(b"q")

    def test_ctrl_c_closes_and_gives_the_terminal_back(self) -> None:
        self.one_close(b"\x03")

    def test_the_end_of_input_closes(self) -> None:
        self.one_close(None)


@unittest.skipUnless(POSIX_PTY, "a real pseudo-terminal needs POSIX pty and termios")
class U32Resize(_Leg):
    CHECK, FAIL_WORD = "U3.2", "pty_resize_broken"

    def test_each_resize_clears_and_repaints_inside_the_new_size(self) -> None:
        import signal
        child = PtyChild(self)
        self.open_tui(child)
        took = []
        for rows, cols in ((40, 140), (16, 50), (24, 80)):
            start = child.mark()
            child.set_size(rows, cols)
            os.kill(child.proc.pid, signal.SIGWINCH)
            began = time.monotonic()
            frames = []
            while time.monotonic() - began < CEILING_S:
                tail = child.observer.text[len(bytes(child.observer.raw[:start]).decode("utf-8", "replace")):]
                if CLEAR_ALL in tail:
                    frames = VtObserver.frames(tail.split(CLEAR_ALL, 1)[1])
                    if frames:
                        break
                time.sleep(0.005)
            took.append((time.monotonic() - began) * 1000)
            self.assertTrue(frames, f"no repaint after the resize to {cols}x{rows}")
            frame = frames[0]
            self.assertLessEqual(len(frame), rows)
            self.assertTrue(all(len(row) <= cols for row in frame), [len(row) for row in frame])
            child.send(b"r")
        record_latency("pty_resize_max", int(max(took)))  # read back by the harness: held to PTY_RESIZE_MS at GA
        if PERF:
            self.assertLessEqual(max(took), PTY_RESIZE_MS, took)
        child.send(b"q")
        self.assertEqual(child.wait_exit(), 0, child.stderr())
        self.assertNotIn("Traceback", child.stderr())
        self.assertNotIn("ValueError", child.stderr())


@unittest.skipUnless(POSIX_PTY, "a real pseudo-terminal needs POSIX pty and termios")
class U33KeySafety(_Leg):
    CHECK, FAIL_WORD = "U3.3", "pty_key_safety_broken"

    def test_no_key_paste_or_burst_sends_a_stop_and_a_paced_s_then_y_sends_one(self) -> None:
        child = PtyChild(self)
        self.open_tui(child)
        for keys in (b"j", b"k", b"\x1b[B", b"\x1b[A"):
            child.send(keys)
            time.sleep(0.15)  # one key per read: typing, not a burst
        child.type(b":list\r")
        child.send(b"\x1b")
        time.sleep(0.15)
        child.send(b"\x1b[200~s\x03y\x1b[201~")  # a paste that holds s, Ctrl-C and y
        time.sleep(0.3)
        self.assertIsNone(child.proc.poll(), "a Ctrl-C inside a paste is text, never a close")
        child.send(b"sy")  # Stop and its confirmation in one read: a burst cannot confirm
        time.sleep(0.3)
        child.send(b"\x19")  # ctrl+y: no binding
        time.sleep(0.3)
        child.send(b"\x1b")
        time.sleep(0.3)
        start = child.mark()
        child.send(b"s")
        self.assertIsNotNone(child.read_until(STOP_PROMPT, start), child.observer.visible(start)[-1500:])
        time.sleep(0.15)
        child.send(b"y")
        self.assertIsNotNone(child.read_until("stopped", start))
        child.send(b"q")
        self.assertEqual(child.wait_exit(), 0, child.stderr())
        self.assertEqual(child.calls().count("run.stop"), 1, child.calls())
        self.assertEqual(child.observer.forbidden(), [])


@unittest.skipUnless(POSIX_PTY, "a real pseudo-terminal needs POSIX pty and termios")
class U34FloodStop(_Leg):
    CHECK, FAIL_WORD = "U3.4", "pty_flood_stop_frozen"

    def test_the_stop_prompt_shows_under_a_flood_and_y_sends_the_stop(self) -> None:
        child = PtyChild(self, flood=True, size=(30, 100))
        self.open_tui(child)
        start = child.mark()
        child.send(b"a")
        self.assertIsNotNone(child.read_until("output run=run-1", start))
        self.assertIsNotNone(child.read_until("tick", start), "the flood is on the screen")
        took = []
        for trial in range(TRIALS):
            start = child.mark()
            child.send(b"s")
            seconds = child.read_until(STOP_PROMPT, start)
            self.assertIsNotNone(seconds, f"trial {trial}: no Stop prompt within the ceiling")
            took.append(seconds * 1000)
            if trial < TRIALS - 1:
                time.sleep(0.15)
                child.send(b"n")  # any other key cancels
                time.sleep(0.15)
        p95 = sorted(took)[max(0, int(round(0.95 * len(took))) - 1)]
        record_latency("pty_stop_prompt_p95", int(p95))
        if PERF:
            self.assertLessEqual(p95, PTY_STOP_PROMPT_P95_MS, took)
        time.sleep(0.15)
        start = child.mark()
        child.send(b"y")
        self.assertIsNotNone(child.read_until("stopped", start), child.observer.visible(start)[-1500:])
        child.send(b"q")
        self.assertEqual(child.wait_exit(), 0, child.stderr())
        self.assertEqual(child.calls().count("run.stop"), 1, child.calls())
        self.assertEqual(child.observer.forbidden(), [], "engine output reached the terminal raw")
        self.assertNotIn("\x1b[31m", child.observer.text, "an engine colour reached the terminal")
        print(f"\npty flood stop prompt: median={statistics.median(took):.1f}ms p95={p95:.1f}ms "
              f"python={sys.version.split()[0]}", file=sys.stderr)


@unittest.skipUnless(POSIX_PTY, "a real pseudo-terminal needs POSIX pty and termios")
class U35ApprovalHonesty(_Leg):
    CHECK, FAIL_WORD = "U3.5", "pty_approval_safety_broken"

    def test_an_approval_command_is_refused_cleanly_and_nothing_approves(self) -> None:
        child = PtyChild(self)
        self.open_tui(child)
        start = child.mark()
        child.type(b":approval\r")
        time.sleep(0.5)
        self.assertIsNone(child.proc.poll(), "the TUI is still up")
        child.send(b"q")
        self.assertEqual(child.wait_exit(), 0, child.stderr())
        self.assertNotIn("Traceback", child.stderr())
        self.assertFalse([m for m in child.calls() if m.startswith("approval.")], child.calls())
        self.assertNotIn("run.stop", child.calls())
        self.assertGreater(len(child.observer.visible(start)), 0)


class U36PlainCrossOs(_Leg):
    CHECK, ENGINE, FAIL_WORD = "U3.6", "plain", "tui_plain_cross_os_failed"

    def child_platform(self) -> str:
        return subprocess.run([sys.executable, "-B", "-c", "import sys; print(sys.platform)"], capture_output=True,
                              text=True, check=True, timeout=30).stdout.strip()

    def test_plain_mode_says_unavailable_with_no_daemon_and_no_raw_escape(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="rc-plain-e2e-"))
        self.addCleanup(shutil.rmtree, folder, True)
        env = dict(os.environ, PYTHONPATH=str(CORE), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1",
                   XDG_RUNTIME_DIR=str(folder), XDG_CONFIG_HOME=str(folder / "config"), HOME=str(folder))
        env.pop("RECURSION_UI_RESULTS", None)
        done = subprocess.run([sys.executable, "-B", "-m", "recursion_core.control.tui", "--plain"],
                              input="list\nconditions\nq\n", capture_output=True, text=True, env=env, timeout=60,
                              encoding="utf-8", errors="replace")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("UNAVAILABLE", done.stdout)
        self.assertIn("control_api_unavailable", done.stdout)
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn("\x1b", done.stdout, "plain mode writes no escape")

    def recursiond(self, *argv: str, stdin: str = "") -> subprocess.CompletedProcess:
        """``recursiond <argv>`` in a child with no daemon to reach: its runtime and config folders are private."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = dict(os.environ, PYTHONPATH=str(CORE), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1",
                   XDG_RUNTIME_DIR=folder.name, XDG_CONFIG_HOME=str(Path(folder.name) / "config"), HOME=folder.name)
        env.pop("RECURSION_UI_RESULTS", None)
        code = "import sys; from recursion_core import _entrypoints; sys.exit(_entrypoints.main(sys.argv[1:]))"
        return subprocess.run([sys.executable, "-B", "-c", code, *argv], input=stdin, capture_output=True,
                              text=True, env=env, timeout=60, encoding="utf-8", errors="replace")

    def test_recursiond_tui_help_prints_on_every_system(self) -> None:
        # ``tui --help`` and ``-h`` are answered before the Linux check, as ``--version`` is: usage, exit 0.
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                done = self.recursiond("tui", flag)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertTrue(done.stdout.startswith("usage: recursion-tui"), done.stdout)
                self.assertNotIn("platform_unsupported", done.stdout + done.stderr)
                self.assertNotIn("Traceback", done.stderr)

    def test_recursiond_tui_refuses_off_linux_and_plain_works_on_linux(self) -> None:
        # The TUI itself, not its help: off Linux it is refused before it starts; on Linux it runs line by line.
        platform = self.child_platform()
        for argv in (("tui", "--plain"), ("tui",)):
            with self.subTest(argv=argv):
                done = self.recursiond(*argv, stdin="list\nconditions\nq\n")
                if platform == "linux":
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn("UNAVAILABLE", done.stdout)
                    self.assertIn("control_api_unavailable", done.stdout)
                    self.assertNotIn("platform_unsupported", done.stdout + done.stderr)
                    self.assertNotIn("\x1b", done.stdout, "plain mode writes no escape")
                else:
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn("platform_unsupported", done.stdout + done.stderr)
                    self.assertNotIn("UNAVAILABLE", done.stdout, "a refused TUI shows no screen")
                self.assertNotIn("Traceback", done.stderr)


@unittest.skipUnless(sys.platform == "win32", "the refusal of the interactive driver is a win32 fact")
class U37NoConPtyStandIn(unittest.TestCase):
    """Why this leg writes no U3.7 line (UH-3): the interactive driver refuses on win32 before any screen output,
    so a ConPTY PASS could only come from a pipe or ``--plain`` run, which drives no pseudoconsole. When this test
    starts to fail, the driver runs on win32: build the pseudoconsole lane (CreatePseudoConsole, input, ANSI
    output, ResizePseudoConsole, a clean end) and flip TUI_win32_conpty_driver in the same change."""

    def test_the_interactive_driver_refuses_on_win32(self) -> None:
        import io

        from recursion_core.tui import term
        with self.assertRaises(term.TerminalUnsupported) as caught:
            term.Tty(io.StringIO())
        self.assertIn("platform_unsupported", str(caught.exception))


class ResizeLatencyLine(unittest.TestCase):
    """The line U3.2 writes for its slowest repaint, in the form the harness reads back (no terminal needed)."""

    def test_the_slowest_repaint_is_one_latency_line_in_whole_ms(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "results.jsonl"
            with mock.patch.dict(os.environ, {"RECURSION_UI_RESULTS": str(target)}):
                record_latency("pty_resize_max", 600.7)
            lines = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual([json.loads(line) for line in lines], [{"latency": {"pty_resize_max": 600}}])
        self.assertEqual(PTY_RESIZE_MS, 500)


if __name__ == "__main__":
    unittest.main()
