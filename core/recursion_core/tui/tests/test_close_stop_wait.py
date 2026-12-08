"""Bounded Stop wait on TUI quit and honest unconfirmed-Stop close line (CSL-928).

Covers:
- same-tick ``run.stop`` answer + ``q`` applies the Stop answer before ``close``;
- in-flight Stop settling within ``tui.close_stop_wait_ms`` completes before ``close``;
- in-flight Stop exceeding ``tui.close_stop_wait_ms`` exits at the bound with an honest
  unconfirmed-Stop close line naming the pending ``run_id``(s) (never ``no request sent``);
- ``tui.close_stop_wait_ms = 0`` exits immediately with the honest unconfirmed-Stop line;
- second quit (``q`` / ``:quit``) or ``Ctrl+C`` during a bounded wait exits immediately
  without waiting the full timeout;
- ``tui.close_stop_wait_ms`` setting validation (default 2000, floor 0, rejects <0) and
  entry-point wiring from ``recursion_core.control.tui``.
"""

from __future__ import annotations

import contextlib
import errno
import io
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import settings
from recursion_core.control import tui as tui_entry
from recursion_core.tui import app as tui_app
from recursion_core.tui import term
from recursion_core.tui.app import Loop, TuiApp
from recursion_core.tui.events import speech_lines
from recursion_core.tui.tests.fakes import Clock, FakeDriver


def _wait_for(cond, timeout: float = 3.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return False


class _GatedStopAPI:
    """Wraps a FakeDriver API so ``run.stop`` blocks until ``release`` is set."""

    def __init__(self, inner, *, wait_cap: float = 10.0) -> None:
        self._inner = inner
        self._wait_cap = wait_cap
        self.stop_entered = threading.Event()
        self.release = threading.Event()
        self.stop_calls: list[dict] = []

    def call(self, method: str, params=None):
        if method == "run.stop":
            self.stop_calls.append(dict(params or {}))
            self.stop_entered.set()
            self.release.wait(self._wait_cap)
        return self._inner.call(method, params)


class _EventTerminal:
    """Fake terminal fed keys on demand from a thread-safe list/condition."""

    def __init__(self, columns: int = 100, lines: int = 30) -> None:
        self.columns, self.lines = columns, lines
        self.raw = False
        self.eof = False
        self.burst = False
        self._cond = threading.Condition()
        self._keys: list[str] = []

    def size(self) -> os.terminal_size:
        return os.terminal_size((self.columns, self.lines))

    @contextlib.contextmanager
    def cbreak(self):
        self.raw = True
        try:
            yield
        finally:
            self.raw = False

    def push(self, *keys: str) -> None:
        with self._cond:
            self._keys.extend(keys)
            self._cond.notify_all()

    def read_key(self, timeout: float) -> str | None:
        with self._cond:
            if not self._keys:
                self._cond.wait(timeout)
            if self._keys:
                return self._keys.pop(0)
            return None


class _TtyOut(io.StringIO):
    def isatty(self) -> bool:
        return True


class CloseStopWaitTests(unittest.TestCase):
    def test_same_tick_stop_answer_and_quit_applies_stop_before_close(self) -> None:
        driver = FakeDriver()
        run_id = driver.start_run()
        app = TuiApp(driver.api, clock=Clock(), environ={"NO_COLOR": "1"}, close_stop_wait_ms=0)
        loop = Loop(app, driver.api)  # hand-driven, no background threads
        app.open()
        # Apply initial run.list
        method, params, done = loop._lanes["other"].get_nowait()
        done(method, params, driver.api.call(method, params))

        # Request Stop (queued on stop lane, not yet answered)
        app.stop(run_id)
        self.assertEqual(app.pending_stops, (run_id,))
        stop_method, stop_params, stop_done = loop._lanes["stop"].get_nowait()
        stop_answer = driver.api.call(stop_method, stop_params)

        # Put the Stop answer AND the quit key before the same tick
        loop._answers.put((stop_done, stop_method, stop_params, stop_answer))
        loop.press("q")
        loop.tick()

        self.assertTrue(app.closed)
        self.assertEqual(app.pending_stops, ())
        events = list(app.log)
        self.assertEqual(events[-1].event_type, "close")
        self.assertEqual(events[-1].text, "closed: no request sent; runs keep going and can be reattached")
        answer_indices = [
            i for i, e in enumerate(events)
            if e.event_type == "answer" and f"answer run.stop status=stopped run_id={run_id}" in e.text
        ]
        self.assertEqual(len(answer_indices), 1)
        self.assertLess(answer_indices[0], len(events) - 1)

    def test_stop_settling_within_bound_completes_before_close(self) -> None:
        for quit_keys in (("q",), (":", *"quit", "enter")):
            with self.subTest(quit_keys=quit_keys):
                driver = FakeDriver()
                run_id = driver.start_run()
                api = _GatedStopAPI(driver.api)
                terminal = _EventTerminal()
                apps: list[TuiApp] = []
                out = _TtyOut()
                done_ev = threading.Event()
                codes: list[int] = []

                def run_tui() -> None:
                    try:
                        code = term.interactive(
                            api, out, {"NO_COLOR": "1"}, terminal, alt_screen=False,
                            on_app=apps.append, stderr=io.StringIO(), close_stop_wait_ms=2000,
                        )
                        codes.append(code)
                    finally:
                        done_ev.set()

                worker = threading.Thread(target=run_tui, daemon=True)
                worker.start()
                try:
                    self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
                    terminal.push("s", "y")
                    self.assertTrue(api.stop_entered.wait(2.0))
                    terminal.push(*quit_keys)
                    self.assertTrue(_wait_for(lambda: apps[0].closing))
                    self.assertFalse(apps[0].closed, "must wait within bound while Stop is in flight")

                    t_release = time.monotonic()
                    api.release.set()
                    self.assertTrue(done_ev.wait(2.0))
                    self.assertLess(time.monotonic() - t_release, 1.5)
                finally:
                    api.release.set()
                    worker.join(timeout=3.0)

                self.assertEqual(codes, [0])
                app = apps[0]
                self.assertTrue(app.closed)
                self.assertEqual(app.pending_stops, ())
                events = list(app.log)
                self.assertEqual(events[-1].event_type, "close")
                self.assertEqual(events[-1].text, "closed: no request sent; runs keep going and can be reattached")
                lines = speech_lines(app.log)
                self.assertTrue(any(f"answer run.stop status=stopped run_id={run_id}" in ln for ln in lines))

    def test_stop_exceeding_bound_closes_at_bound_with_honest_unconfirmed_line(self) -> None:
        driver = FakeDriver()
        run_id = driver.start_run()
        api = _GatedStopAPI(driver.api, wait_cap=5.0)
        terminal = _EventTerminal()
        apps: list[TuiApp] = []
        done_ev = threading.Event()
        codes: list[int] = []

        def run_tui() -> None:
            try:
                codes.append(term.interactive(
                    api, _TtyOut(), {"NO_COLOR": "1"}, terminal, alt_screen=False,
                    on_app=apps.append, stderr=io.StringIO(), close_stop_wait_ms=120,
                ))
            finally:
                done_ev.set()

        worker = threading.Thread(target=run_tui, daemon=True)
        worker.start()
        try:
            self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
            terminal.push("s", "y")
            self.assertTrue(api.stop_entered.wait(2.0))
            t0 = time.monotonic()
            terminal.push("q")
            self.assertTrue(done_ev.wait(2.0), "interactive must exit at the bound without hanging on shutdown")
            elapsed = time.monotonic() - t0
        finally:
            api.release.set()
            worker.join(timeout=3.0)

        self.assertEqual(codes, [0])
        self.assertGreaterEqual(elapsed, 0.08)
        self.assertLess(elapsed, 1.5)
        app = apps[0]
        self.assertTrue(app.closed)
        self.assertEqual(app.pending_stops, (run_id,))
        events = list(app.log)
        self.assertEqual(events[-1].event_type, "close")
        close_text = events[-1].text
        self.assertIn(run_id, close_text)
        self.assertIn("unconfirmed", close_text)
        self.assertNotIn("no request sent", close_text)

    def test_multiple_in_flight_stops_all_named_in_honest_close_line(self) -> None:
        driver = FakeDriver()
        run1 = driver.start_run()
        run2 = driver.start_run()
        app = TuiApp(driver.api, clock=Clock(), environ={"NO_COLOR": "1"},
                     dispatch=lambda m, p, d: None, close_stop_wait_ms=0)
        app.stop(run1)
        app.stop(run2)
        self.assertEqual(app.pending_stops, (run1, run2))
        app.press("q")
        self.assertTrue(app.closed)
        close_text = list(app.log)[-1].text
        self.assertIn(run1, close_text)
        self.assertIn(run2, close_text)
        self.assertIn("unconfirmed", close_text)
        self.assertNotIn("no request sent", close_text)

    def test_zero_wait_closes_immediately_with_honest_unconfirmed_line(self) -> None:
        driver = FakeDriver()
        run_id = driver.start_run()
        api = _GatedStopAPI(driver.api, wait_cap=5.0)
        terminal = _EventTerminal()
        apps: list[TuiApp] = []
        done_ev = threading.Event()
        codes: list[int] = []

        def run_tui() -> None:
            try:
                codes.append(term.interactive(
                    api, _TtyOut(), {"NO_COLOR": "1"}, terminal, alt_screen=False,
                    on_app=apps.append, stderr=io.StringIO(), close_stop_wait_ms=0,
                ))
            finally:
                done_ev.set()

        worker = threading.Thread(target=run_tui, daemon=True)
        worker.start()
        try:
            self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
            terminal.push("s", "y")
            self.assertTrue(api.stop_entered.wait(2.0))
            t0 = time.monotonic()
            terminal.push("q")
            self.assertTrue(done_ev.wait(1.5))
            elapsed = time.monotonic() - t0
        finally:
            api.release.set()
            worker.join(timeout=3.0)

        self.assertEqual(codes, [0])
        self.assertLess(elapsed, 0.8)
        app = apps[0]
        self.assertTrue(app.closed)
        self.assertFalse(app.closing)
        events = list(app.log)
        self.assertEqual(events[-1].event_type, "close")
        self.assertIn(run_id, events[-1].text)
        self.assertIn("unconfirmed", events[-1].text)
        self.assertNotIn("no request sent", events[-1].text)

    def test_second_quit_or_ctrl_c_during_bounded_wait_exits_immediately(self) -> None:
        cases = (
            ("second q", ("q",), ("q",)),
            ("ctrl+c during wait", ("q",), ("ctrl+c",)),
            ("second :quit during wait", ("q",), (":", *"quit", "enter")),
            ("second q from output focus", ("tab", ":", *"quit", "enter"), ("q",)),
            ("direct ctrl+c without wait", (), ("ctrl+c",)),
        )
        for label, first_keys, escape_keys in cases:
            with self.subTest(case=label):
                driver = FakeDriver()
                run_id = driver.start_run()
                api = _GatedStopAPI(driver.api, wait_cap=10.0)
                terminal = _EventTerminal()
                apps: list[TuiApp] = []
                done_ev = threading.Event()
                codes: list[int] = []

                def run_tui() -> None:
                    try:
                        codes.append(term.interactive(
                            api, _TtyOut(), {"NO_COLOR": "1"}, terminal, alt_screen=False,
                            on_app=apps.append, stderr=io.StringIO(), close_stop_wait_ms=5000,
                        ))
                    finally:
                        done_ev.set()

                worker = threading.Thread(target=run_tui, daemon=True)
                worker.start()
                try:
                    self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
                    terminal.push("s", "y")
                    self.assertTrue(api.stop_entered.wait(2.0))
                    if first_keys:
                        terminal.push(*first_keys)
                        self.assertTrue(_wait_for(lambda: apps[0].closing))
                        self.assertFalse(apps[0].closed)
                    t0 = time.monotonic()
                    terminal.push(*escape_keys)
                    self.assertTrue(done_ev.wait(1.5), f"{label} did not exit immediately")
                    elapsed = time.monotonic() - t0
                finally:
                    api.release.set()
                    worker.join(timeout=3.0)

                self.assertEqual(codes, [0])
                self.assertLess(elapsed, 1.0, f"{label} waited instead of exiting immediately")
                app = apps[0]
                self.assertTrue(app.closed)
                events = list(app.log)
                self.assertEqual(events[-1].event_type, "close")
                self.assertIn(run_id, events[-1].text)
                self.assertIn("unconfirmed", events[-1].text)
                self.assertNotIn("no request sent", events[-1].text)

    def test_close_without_in_flight_stop_preserves_existing_close_line(self) -> None:
        driver = FakeDriver()
        driver.start_run()
        default_ms = getattr(tui_app, "DEFAULT_CLOSE_STOP_WAIT_MS", None)
        self.assertEqual(default_ms, 2000)
        app = TuiApp(driver.api, clock=Clock(), environ={"NO_COLOR": "1"},
                     close_stop_wait_ms=default_ms)
        app.open()
        app.stop("run-1")  # inline dispatch finishes before stop() returns
        self.assertEqual(app.pending_stops, ())
        app.press("q")
        self.assertTrue(app.closed)
        events = list(app.log)
        self.assertEqual(events[-1].event_type, "close")
        self.assertEqual(events[-1].text, "closed: no request sent; runs keep going and can be reattached")

    def test_alt_screen_timed_out_stop_emits_warning_to_stderr_after_restore(self) -> None:
        driver = FakeDriver()
        run_id = driver.start_run()
        api = _GatedStopAPI(driver.api, wait_cap=5.0)
        terminal = _EventTerminal()
        out = _TtyOut()
        write_states: list[tuple[bool, bool]] = []

        class _RecordingErr(io.StringIO):
            def write(self, text: str) -> int:
                write_states.append((terminal.raw, "\x1b[?1049l" in out.getvalue()))
                return super().write(text)

        err = _RecordingErr()
        apps: list[TuiApp] = []
        done_ev = threading.Event()
        codes: list[int] = []

        def run_tui() -> None:
            try:
                codes.append(term.interactive(
                    api, out, {"NO_COLOR": "1"}, terminal,
                    on_app=apps.append, stderr=err, close_stop_wait_ms=120,
                ))
            finally:
                done_ev.set()

        worker = threading.Thread(target=run_tui, daemon=True)
        worker.start()
        try:
            self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
            terminal.push("s", "y")
            self.assertTrue(api.stop_entered.wait(2.0))
            terminal.push("q")
            self.assertTrue(done_ev.wait(2.0))
        finally:
            api.release.set()
            worker.join(timeout=3.0)

        self.assertEqual(codes, [0])
        app = apps[0]
        self.assertTrue(app.closed)
        self.assertEqual(app.pending_stops, (run_id,))
        self.assertIn("\x1b[?1049h", out.getvalue())
        self.assertIn("\x1b[?1049l", out.getvalue())
        err_text = err.getvalue()
        self.assertIn("closed: stop unconfirmed", err_text)
        self.assertIn(f"run={run_id}", err_text)
        self.assertIn("check status to verify", err_text)
        self.assertNotIn("no request sent", err_text)
        self.assertEqual(app.close_warning, list(app.log)[-1].text)
        self.assertIn(app.close_warning, err_text)
        self.assertTrue(write_states, "expected at least one write to stderr")
        for was_raw, left_alt_screen in write_states:
            self.assertFalse(was_raw, "stderr warning must be emitted after restoring terminal mode")
            self.assertTrue(left_alt_screen, "stderr warning must be emitted after leaving alternate screen")

    def test_alt_screen_unconfirmed_stop_sanitizes_hostile_run_id_on_stderr(self) -> None:
        hostile_id = "run-\x1b[31mRED\x1b[0m\nINJECT\rZ"
        driver = FakeDriver(new_run_id=lambda: hostile_id)
        driver.start_run()
        api = _GatedStopAPI(driver.api, wait_cap=5.0)
        terminal = _EventTerminal()
        out = _TtyOut()
        err = io.StringIO()
        apps: list[TuiApp] = []
        done_ev = threading.Event()
        codes: list[int] = []

        def run_tui() -> None:
            try:
                codes.append(term.interactive(
                    api, out, {"NO_COLOR": "1"}, terminal,
                    on_app=apps.append, stderr=err, close_stop_wait_ms=0,
                ))
            finally:
                done_ev.set()

        worker = threading.Thread(target=run_tui, daemon=True)
        worker.start()
        try:
            self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
            terminal.push("s", "y")
            self.assertTrue(api.stop_entered.wait(2.0))
            terminal.push("q")
            self.assertTrue(done_ev.wait(2.0))
        finally:
            api.release.set()
            worker.join(timeout=3.0)

        self.assertEqual(codes, [0])
        err_text = err.getvalue()
        self.assertIn("closed: stop unconfirmed", err_text)
        self.assertIn("check status to verify", err_text)
        self.assertIn("RED", err_text)
        self.assertIn("INJECT", err_text)
        self.assertNotIn("\x1b", err_text)
        self.assertNotIn("\r", err_text)
        self.assertEqual(len(err_text.splitlines()), 1)

    def test_alt_screen_clean_quit_and_settled_stop_emit_nothing_to_stderr(self) -> None:
        for with_settled_stop in (False, True):
            with self.subTest(with_settled_stop=with_settled_stop):
                driver = FakeDriver()
                driver.start_run()
                api = _GatedStopAPI(driver.api, wait_cap=5.0)
                terminal = _EventTerminal()
                out = _TtyOut()
                err = io.StringIO()
                apps: list[TuiApp] = []
                done_ev = threading.Event()
                codes: list[int] = []

                def run_tui() -> None:
                    try:
                        codes.append(term.interactive(
                            api, out, {"NO_COLOR": "1"}, terminal,
                            on_app=apps.append, stderr=err, close_stop_wait_ms=2000,
                        ))
                    finally:
                        done_ev.set()

                worker = threading.Thread(target=run_tui, daemon=True)
                worker.start()
                try:
                    self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
                    if with_settled_stop:
                        terminal.push("s", "y")
                        self.assertTrue(api.stop_entered.wait(2.0))
                        terminal.push("q")
                        self.assertTrue(_wait_for(lambda: apps[0].closing))
                        api.release.set()
                    else:
                        terminal.push("q")
                    self.assertTrue(done_ev.wait(2.0))
                finally:
                    api.release.set()
                    worker.join(timeout=3.0)

                self.assertEqual(codes, [0])
                self.assertIsNone(apps[0].close_warning)
                self.assertEqual(apps[0].pending_stops, ())
                self.assertEqual(err.getvalue(), "")

    def test_alt_screen_unconfirmed_stop_stderr_eio_quiet_and_other_error_raised(self) -> None:
        class _FailingErr(io.StringIO):
            def __init__(self, code: int) -> None:
                super().__init__()
                self.code = code

            def write(self, text: str) -> int:
                raise OSError(self.code, "stderr failure")

        for err_no, expect_raise in ((errno.EIO, False), (errno.EBADF, True)):
            with self.subTest(errno=err_no):
                driver = FakeDriver()
                driver.start_run()
                api = _GatedStopAPI(driver.api, wait_cap=5.0)
                terminal = _EventTerminal()
                apps: list[TuiApp] = []
                done_ev = threading.Event()
                outcome: list[object] = []

                def run_tui() -> None:
                    try:
                        outcome.append(term.interactive(
                            api, _TtyOut(), {"NO_COLOR": "1"}, terminal,
                            on_app=apps.append, stderr=_FailingErr(err_no), close_stop_wait_ms=0,
                        ))
                    except BaseException as exc:  # noqa: BLE001
                        outcome.append(exc)
                    finally:
                        done_ev.set()

                worker = threading.Thread(target=run_tui, daemon=True)
                worker.start()
                try:
                    self.assertTrue(_wait_for(lambda: apps and bool(apps[0].runs)))
                    terminal.push("s", "y")
                    self.assertTrue(api.stop_entered.wait(2.0))
                    terminal.push("q")
                    self.assertTrue(done_ev.wait(2.0))
                finally:
                    api.release.set()
                    worker.join(timeout=3.0)

                if expect_raise:
                    self.assertEqual(len(outcome), 1)
                    self.assertIsInstance(outcome[0], OSError)
                    self.assertEqual(outcome[0].errno, err_no)
                else:
                    self.assertEqual(outcome, [0])


class CloseStopWaitSettingTests(unittest.TestCase):
    def test_setting_declared_with_default_2000_and_floor_0(self) -> None:
        self.assertIn("tui.close_stop_wait_ms", settings.DECLARED)
        row = settings.DECLARED["tui.close_stop_wait_ms"]
        self.assertIs(row.type, int)
        self.assertEqual(row.default, 2000)
        self.assertEqual(row.floor, 0)
        self.assertIsNone(row.ceiling)
        self.assertEqual(getattr(tui_app, "DEFAULT_CLOSE_STOP_WAIT_MS", None), row.default)

    def test_tui_app_rejects_negative_or_bool_wait_ms(self) -> None:
        driver = FakeDriver()
        for bad in (-1, -100, True, False, 1.5, "2000"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    TuiApp(driver.api, clock=Clock(), close_stop_wait_ms=bad)  # type: ignore[arg-type]

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX owner-only settings file check")
    def test_setting_loads_valid_values_rejects_negative_and_wires_control_tui(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-tui-wait-") as tmp:
            cfg = Path(tmp) / "recursion" / "settings.toml"
            cfg.parent.mkdir(parents=True)
            env = {"XDG_CONFIG_HOME": tmp}

            # Missing file -> default 2000
            loaded = settings.load(env)
            self.assertEqual(loaded["tui.close_stop_wait_ms"], 2000)
            self.assertEqual(loaded.values["tui.close_stop_wait_ms"].source, settings.SOURCE_DEFAULT)

            # Valid values: 0 and 750
            for val in (0, 750):
                cfg.write_text(f"version = 1\n\n[tui]\nclose_stop_wait_ms = {val}\n", encoding="utf-8")
                os.chmod(cfg, 0o600)
                loaded = settings.load(env)
                self.assertEqual(loaded["tui.close_stop_wait_ms"], val)
                self.assertEqual(loaded.values["tui.close_stop_wait_ms"].source, settings.SOURCE_FILE)
                self.assertEqual(loaded.notes, ())

            # Negative rejected -> default 2000 stays in force
            cfg.write_text("version = 1\n\n[tui]\nclose_stop_wait_ms = -1\n", encoding="utf-8")
            os.chmod(cfg, 0o600)
            loaded = settings.load(env)
            self.assertEqual(loaded["tui.close_stop_wait_ms"], 2000)
            self.assertEqual(loaded.values["tui.close_stop_wait_ms"].source, settings.SOURCE_DEFAULT)
            self.assertEqual([n.code for n in loaded.notes], [settings.OUT_OF_RANGE])

            # control.tui.main forwards loaded tui.close_stop_wait_ms to term.main
            cfg.write_text("version = 1\n\n[tui]\nclose_stop_wait_ms = 350\n", encoding="utf-8")
            os.chmod(cfg, 0o600)
            with mock.patch.object(tui_entry.term, "main", return_value=0) as term_main:
                self.assertEqual(tui_entry.main(["--plain"], environ=env, stdout=io.StringIO()), 0)
            self.assertEqual(term_main.call_args.kwargs["close_stop_wait_ms"], 350)


if __name__ == "__main__":
    unittest.main()
