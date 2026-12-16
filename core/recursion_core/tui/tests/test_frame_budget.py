"""W1.2 (CSL-238): the 120 Hz frame budget, its lanes, its epoch fence and the opt-in ``frame_hz`` wiring.

``frame_budget.FrameScheduler`` serves five fixed-priority FIFO lanes inside one 120 Hz slot, continues an
unfinished piece of work at its lane's head with its offset kept, coalesces token updates into one viewport
patch per frame, and never reopens a stopped epoch. ``frame_hz`` 0 (the default) leaves ``term.interactive``
painting and polling exactly as before; 120 opts in.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import sysconfig
import threading
import time
import unittest

from recursion_core.tui import app as app_module
from recursion_core.tui import frame_budget as fb
from recursion_core.tui import term
from recursion_core.tui.app import TuiApp
from recursion_core.tui.tests.fakes import Clock, FakeDriver

CORE = pathlib.Path(__file__).resolve().parents[3]
ORDER = ["input_echo", "stop_approve", "viewport", "prefetch", "housekeeping"]  # written out, not read from fb
ADDRESSED = re.compile(r"\x1b\[\d+;\d+H")
FIXED = {"\x1b[?1049h\x1b[?25l", term.PASTE_ON, term.PASTE_OFF, "\x1b[?25h\x1b[?1049l"}


def recorder(log: list, key: object):
    return lambda offset, count: log.append((key, offset, count))


class BudgetTests(unittest.TestCase):
    def test_budget_120hz_not_60hz(self) -> None:
        self.assertEqual(fb.SLOT_NS_120HZ, 8_333_333)
        self.assertNotEqual(fb.SLOT_NS_120HZ, 16_666_667)
        self.assertEqual(round(1e9 / fb.SLOT_NS_120HZ), 120)
        clock = fb.VirtualClock()
        s = fb.FrameScheduler(clock=clock, cost_ns_per_op=1000)
        self.assertEqual(s.period_ns, 8_333_333)
        self.assertEqual(s.budget_ops, 8333)  # the ops one 120 Hz slot holds at 1 us each
        for _ in range(120):  # one second of frames, one per slot
            s.run_frame()
            clock.advance(8_333_333)
        self.assertEqual((s.attempts, s.slots_elapsed, s.skipped, s.late), (120, 120, 0, 0))
        clock.advance(3 * 8_333_333)  # three slots pass with no frame: two are skipped, the third is run
        s.run_frame()
        self.assertEqual((s.slots_elapsed, s.skipped), (124, 3))

    def test_input_and_stop_served_first(self) -> None:
        s = fb.FrameScheduler(clock=fb.VirtualClock())
        served: list = []
        for lane in reversed(ORDER):  # offered lowest priority first
            self.assertTrue(s.offer(lane, lane, 2, recorder(served, lane)))
        s.run_frame()
        self.assertEqual([key for key, _, _ in served], ORDER)

        # An input echo offered while the viewport runs is served before the prefetch already waiting.
        served.clear()

        def viewport(offset: int, count: int) -> None:
            served.append(("viewport", offset, count))
            s.offer("input_echo", "echo", 1, recorder(served, "echo"))

        s.offer("prefetch", "prefetch", 1, recorder(served, "prefetch"))
        s.offer("viewport", "viewport", 1, viewport)
        s.offer("stop_approve", "stop", 1, recorder(served, "stop"))
        s.run_frame()
        self.assertEqual([key for key, _, _ in served], ["stop", "viewport", "echo", "prefetch"])

    def test_continuation_keeps_offset(self) -> None:
        log: list = []
        s = fb.FrameScheduler(clock=fb.VirtualClock(), quantum=4)
        s.offer("viewport", "A", 10, recorder(log, "A"))
        s.offer("viewport", "B", 3, recorder(log, "B"))
        s.run_frame()
        self.assertEqual(log, [("A", 0, 4), ("A", 4, 4), ("A", 8, 2), ("B", 0, 3)])

        # Bounded by the frame's ops: the rest of A waits at the lane's head and goes on at its offset.
        log.clear()
        clock = fb.VirtualClock()
        s = fb.FrameScheduler(clock=clock, quantum=4, budget_ops=6)
        s.offer("viewport", "A", 10, recorder(log, "A"))
        s.offer("viewport", "B", 3, recorder(log, "B"))
        for _ in range(3):
            s.run_frame()
            clock.advance(fb.SLOT_NS_120HZ)
        self.assertEqual(log, [("A", 0, 4), ("A", 4, 2), ("A", 6, 4), ("B", 0, 2), ("B", 2, 1)])
        self.assertEqual(list(s.frame_ops), [6, 6, 1])

        # Bounded by the time left in the slot (1 ms an op): 8 ops fit in 8.33 ms, the rest goes on next frame.
        log.clear()
        clock = fb.VirtualClock()
        s = fb.FrameScheduler(clock=clock, cost_ns_per_op=1_000_000, budget_ops=100, quantum=100)

        def costly(offset: int, count: int) -> None:
            log.append(("C", offset, count))
            clock.advance(count * 1_000_000)

        s.offer("prefetch", "C", 20, costly)
        s.offer("prefetch", "D", 1, recorder(log, "D"))
        s.run_frame()
        self.assertEqual(log, [("C", 0, 8)])
        clock.advance(fb.SLOT_NS_120HZ - 8_000_000 + 1)  # the start of the next slot
        s.run_frame()
        self.assertEqual(log, [("C", 0, 8), ("C", 8, 8)])
        self.assertEqual(s.late, 0)

    def test_burst_coalesces_to_one_patch(self) -> None:
        s = fb.FrameScheduler(clock=fb.VirtualClock())
        patches: list = []
        s.on_patch = lambda: patches.append(1)
        for _ in range(32):
            self.assertTrue(s.note_token())
        s.run_frame()
        self.assertEqual(len(patches), 1)
        self.assertEqual((s.tokens, s.coalesced, s.patches), (32, 31, 1))
        self.assertEqual((list(s.frame_patches), list(s.frame_ops)), ([1], [1]))
        for _ in range(5):
            s.note_token()
        s.run_frame()
        self.assertEqual((s.tokens, s.coalesced, s.patches, list(s.frame_patches)), (37, 35, 2, [1, 1]))
        s.run_frame()  # no token: no patch
        self.assertEqual(list(s.frame_patches), [1, 1, 0])

    def test_stopped_epoch_never_reopens(self) -> None:
        s = fb.FrameScheduler(clock=fb.VirtualClock())
        ran: list = []
        self.assertTrue(s.take_full_repaint())  # the first presentation
        self.assertFalse(s.take_full_repaint())
        e1 = s.active
        self.assertTrue(s.offer("viewport", "old", 1, recorder(ran, "old"), epoch=e1))
        self.assertEqual(s.stop(), e1)
        self.assertFalse(s.offer("viewport", "late", 1, recorder(ran, "late"), epoch=e1))
        self.assertFalse(s.offer("viewport", "none", 1, recorder(ran, "none")))  # no epoch is open
        self.assertFalse(s.note_token())
        s.run_frame()
        self.assertEqual(ran, [])  # the stopped epoch's queued work was dropped
        self.assertTrue(s.take_full_repaint())  # the next presentation repaints everything
        e2 = s.resume()
        self.assertNotEqual(e2, e1)
        self.assertGreater(e2, e1)
        self.assertTrue(s.retired(e1))
        self.assertFalse(s.offer("viewport", "stale", 1, recorder(ran, "stale"), epoch=e1))
        self.assertTrue(s.offer("viewport", "new", 1, recorder(ran, "new"), epoch=e2))
        s.run_frame()
        self.assertEqual([k for k, _, _ in ran], ["new"])
        self.assertEqual(s.resume(), e2)  # resuming an open epoch opens nothing
        s.stop()
        e3 = s.resume()
        self.assertNotIn(e3, (e1, e2))
        self.assertFalse(s.offer("viewport", "stale", 1, recorder(ran, "stale"), epoch=e2))
        self.assertEqual(s.refused, 5)

        # A stop during a slice: the unfinished work is not put back.
        s = fb.FrameScheduler(clock=fb.VirtualClock(), quantum=2)

        def stops(offset: int, count: int) -> None:
            ran.append(("stops", offset, count))
            if offset == 2:
                s.stop()

        s.offer("viewport", "stops", 10, stops)
        s.run_frame()
        self.assertEqual(ran[-2:], [("stops", 0, 2), ("stops", 2, 2)])
        self.assertEqual(s.pending(), 0)

    def test_same_slot_wakeup_retains_op_budget(self) -> None:
        log: list = []
        clock = fb.VirtualClock()
        s = fb.FrameScheduler(clock=clock, quantum=4, budget_ops=6)
        s.offer("viewport", "A", 10, recorder(log, "A"))
        self.assertEqual(s.run_frame(), 6)
        clock.advance(2_000_000)  # early wakeup in the same 8.33 ms slot
        self.assertEqual(s.run_frame(), 0)
        clock.advance(3_000_000)  # still the same slot
        self.assertEqual(s.run_frame(), 0)
        self.assertEqual(log, [("A", 0, 4), ("A", 4, 2)])
        clock.advance(fb.SLOT_NS_120HZ - 5_000_000)  # crosses into slot 1
        self.assertEqual(s.run_frame(), 4)
        self.assertEqual(log, [("A", 0, 4), ("A", 4, 2), ("A", 6, 4)])


class _Stdout(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.chunks: list[str] = []

    def write(self, text: str) -> int:
        self.chunks.append(text)
        return super().write(text)

    def paints(self) -> list[str]:
        return [c for c in self.chunks if c not in FIXED]


class _Terminal:
    """A terminal that reads no key and ends once a few frames were painted."""

    def __init__(self, out: _Stdout, frames: int = 4) -> None:
        self.out, self.frames, self.eof, self.burst = out, frames, False, False
        self.timeouts: list[float] = []
        self.started = time.monotonic()

    def size(self) -> os.terminal_size:
        return os.terminal_size((48, 14))

    @contextlib.contextmanager
    def cbreak(self):
        yield

    def read_key(self, timeout: float):
        self.timeouts.append(timeout)
        if len(self.out.paints()) >= self.frames or time.monotonic() - self.started > 10:
            self.eof = True
            return None
        time.sleep(0.002)
        return None


def _drive(frames: int = 4, **kwargs):
    out, apps = _Stdout(), []
    terminal = _Terminal(out, frames)
    code = term.interactive(FakeDriver().api, out, {"TERM": "xterm"}, terminal, on_app=apps.append,
                            stderr=io.StringIO(), close_stop_wait_ms=0, **kwargs)
    return code, out, terminal, apps[0]


class FrameHzWiringTests(unittest.TestCase):
    def test_frame_hz_zero_is_byte_identical(self) -> None:
        for kwargs in ({}, {"frame_hz": 0}):
            with self.subTest(kwargs=kwargs):
                code, out, terminal, app = _drive(**kwargs)
                self.assertEqual(code, 0)
                # The bytes first: every paint is one view.to_ansi repaint and keys are polled as before.
                self.assertEqual(out.chunks[:2], ["\x1b[?1049h\x1b[?25l", term.PASTE_ON])
                self.assertEqual(out.chunks[-2:], [term.PASTE_OFF, "\x1b[?25h\x1b[?1049l"])
                paints = out.paints()
                self.assertGreaterEqual(len(paints), 1)
                for chunk in paints:
                    self.assertIsNone(ADDRESSED.search(chunk), repr(chunk[:40]))
                    body = chunk.removeprefix("\x1b[2J")
                    self.assertTrue(body.startswith("\x1b[H") and body.endswith("\x1b[J"), repr(chunk[:40]))
                    self.assertEqual(len(body[3:-3].split("\r\n")), app.height)
                self.assertLessEqual(set(terminal.timeouts), {0.1, 0.01})
                self.assertEqual(app.frame_hz, 0)
        # A fresh interpreter: the default app, fed output, loads none of the 120 Hz modules.
        code = ("import json, sys\n"
                "from recursion_core.tui.app import TuiApp\n"
                "app = TuiApp(None, clock=lambda: 0.0)\n"
                "app.on_event({'run_id': 'r1', 'text': 'line\\n'})\n"
                "app.attached = 'r1'\n"
                "app.frame()\n"
                "print(json.dumps([app.frame_hz, app.outputs['r1'].index is None, sorted(m for m in sys.modules if m in "
                "('recursion_core.tui.frame_budget', 'recursion_core.tui.projection', 'recursion_core.tui.damage'))]))")
        done = subprocess.run([sys.executable, "-B", "-c", code], cwd=CORE, capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(CORE)}, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), [0, True, []])

        # 120 opts in: a quarter-slot poll and cursor-addressed damage paints.
        code, out, terminal, app = _drive(1, frame_hz=120)  # an unchanged frame paints nothing more
        self.assertEqual((code, app.frame_hz), (0, 120))
        self.assertIn(fb.SLOT_NS_120HZ / 4 / 1e9, terminal.timeouts)
        self.assertTrue(out.paints()[0].startswith("\x1b[2J\x1b["))  # a full plan first, then addressed rows
        self.assertTrue(all(ADDRESSED.search(chunk) for chunk in out.paints()))
        with self.assertRaises(ValueError):
            TuiApp(None, clock=lambda: 0.0, frame_hz=60)
        with self.assertRaises(ValueError):
            TuiApp(None, clock=lambda: 0.0, frame_hz=True)
        self.assertEqual(app_module.FRAME_HZ_DEFAULT, 0)

    def test_16_producer_ingestion_314t(self) -> None:
        free_threaded = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
        forced_off = free_threaded and (sys._xoptions.get("gil") == "0" or os.environ.get("PYTHON_GIL") == "0")
        if forced_off:
            self.assertIs(sys._is_gil_enabled(), False)
        producers, each = 16, 400
        app = TuiApp(FakeDriver().api, clock=Clock(), width=60, height=20, frame_hz=120,
                     output_lines=producers * each)
        app.attached = "r1"
        sched = fb.FrameScheduler(clock=fb.VirtualClock())
        start = threading.Barrier(producers + 1)
        done = threading.Event()
        bad_frames: list = []

        def produce(k: int) -> None:
            start.wait()
            for i in range(each):
                app.on_event({"run_id": "r1", "text": f"a{k:02d} {i:05d}\n"})
                sched.note_token()

        def read() -> None:  # frames made meanwhile keep the row contract
            start.wait()
            while not done.is_set():
                frame = app.frame()
                if len(frame) != app.height or any(len(text) > app.width for text, _ in frame):
                    bad_frames.append(frame)

        threads = [threading.Thread(target=produce, args=(k,)) for k in range(producers)]
        reader = threading.Thread(target=read)
        for t in [*threads, reader]:
            t.start()
        for t in threads:
            t.join(60)
        done.set()
        reader.join(60)
        self.assertFalse(any(t.is_alive() for t in [*threads, reader]))
        self.assertEqual(bad_frames, [])
        out = app.outputs["r1"]
        lines = list(out.lines)
        self.assertEqual(len(lines), producers * each)
        self.assertEqual(len(out.index), producers * each)
        for k in range(producers):
            mine = [int(line.split()[1]) for line in lines if line.startswith(f"a{k:02d} ")]
            self.assertEqual(mine, list(range(each)), f"producer {k}")
        width = app.width - 2
        self.assertEqual(out.index.total_rows(), producers * each)
        self.assertEqual(out.index.project(0, producers * each, width)[1], lines)
        self.assertEqual(out.tail(25, width), lines[-25:])
        self.assertEqual(sched.tokens, producers * each)
        sched.run_frame()
        self.assertEqual(sched.patches, 1)
        if forced_off:
            self.assertIs(sys._is_gil_enabled(), False)

    def test_120hz_loop_paces_absolute_slots_and_avoids_double_paint(self) -> None:
        slot_s = fb.SLOT_NS_120HZ / 1e9
        now = [0.0]
        paints: list[float] = []
        events_handled = 0
        keys_handled: list[str] = []

        class _ClockApp(TuiApp):
            def on_event(self, event) -> None:
                nonlocal events_handled
                events_handled += 1
                now[0] += 0.001  # 1 ms event callback under sustained backlog
                super().on_event(event)

            def press(self, key, *, burst: bool = False) -> None:
                keys_handled.append(str(key))
                super().press(key, burst=burst)

        app = _ClockApp(FakeDriver().api, clock=lambda: now[0], width=48, height=14, frame_hz=120)
        loop = app_module.Loop(app, FakeDriver().api, sink=lambda _f: paints.append(now[0]),
                               render=lambda: [], tick_s=slot_s, drain_budget_s=slot_s / 2,
                               pace_slots=True, clock=lambda: now[0])
        for i in range(80):
            loop.post_event({"run_id": "r1", "text": f"line {i}\n"})

        waits = [0]

        class _StepWake:
            def __init__(self) -> None:
                self._flag = False

            def set(self) -> None:
                self._flag = True

            def clear(self) -> None:
                self._flag = False

            def wait(self, timeout: float | None = None) -> bool:
                waits[0] += 1
                if len(paints) >= 6:
                    loop._halt.set()
                    return True
                if waits[0] == 2 and timeout and timeout > 0.001:
                    # Early key wakeup mid-slot: must handle the key without double-painting the slot.
                    now[0] += 0.001
                    loop.press("j")
                    return True
                if timeout and timeout > 0:
                    now[0] += timeout
                return False

        loop._wake = _StepWake()
        loop.run()
        self.assertEqual(len(paints), 6)
        self.assertGreaterEqual(events_handled, 24)
        self.assertIn("j", keys_handled)
        intervals = [b - a for a, b in zip(paints, paints[1:])]
        mean_interval = sum(intervals) / len(intervals)
        self.assertLessEqual(mean_interval, slot_s * 1.15)
        self.assertTrue(all(iv >= slot_s * 0.75 for iv in intervals), intervals)

    def test_frame_hz_120_wires_swar_sanitizer_and_cli_flag(self) -> None:
        from recursion_core.tui import sanitize, swar

        app0 = TuiApp(None, clock=Clock(), frame_hz=0)
        app120 = TuiApp(None, clock=Clock(), frame_hz=120)
        payload = b"hello \x1b[31mred\x1b[0m \xc2\x85 end\n"
        app0.on_event({"run_id": "r1", "text": payload})
        app120.on_event({"run_id": "r1", "text": payload})
        self.assertIsInstance(app0.outputs["r1"].sanitizer, sanitize.OutputSanitizer)
        self.assertIsInstance(app120.outputs["r1"].sanitizer, swar.SwarSanitizer)
        self.assertEqual(list(app120.outputs["r1"].lines), list(app0.outputs["r1"].lines))

        # CLI flag --frame-hz parses 0 and 120, passing through to interactive, and refuses invalid values.
        for argv, want in ((["--frame-hz", "120"], 120), (["--frame-hz=120"], 120), (["--frame-hz=0"], 0)):
            with self.subTest(argv=argv):
                out, apps = _Stdout(), []
                terminal = _Terminal(out, 1)
                fake_tty = io.StringIO("")
                fake_tty.isatty = lambda: True  # type: ignore[method-assign]
                out.isatty = lambda: True  # type: ignore[method-assign]
                code = term.main(argv, lambda: FakeDriver().api, stdin=fake_tty, stdout=out,
                                 environ={"TERM": "xterm"}, terminal=terminal, stderr=io.StringIO(),
                                 close_stop_wait_ms=0)
                self.assertEqual(code, 0)
                if want == 120:
                    self.assertIn(fb.SLOT_NS_120HZ / 4 / 1e9, terminal.timeouts)
                else:
                    self.assertLessEqual(set(terminal.timeouts), {0.1, 0.01})
        for bad in (["--frame-hz", "60"], ["--frame-hz=abc"], ["--frame-hz="], ["--frame-hz"]):
            with self.subTest(bad=bad):
                err = io.StringIO()
                code = term.main(bad, lambda: FakeDriver().api, stdin=io.StringIO(""), stdout=io.StringIO(),
                                 stderr=err, environ={})
                self.assertEqual(code, 2)
                self.assertIn("usage error", err.getvalue())


if __name__ == "__main__":
    unittest.main()
