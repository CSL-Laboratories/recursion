"""Deterministic TUI regressions for input, presentation and request ordering."""

from __future__ import annotations

import contextlib
import io
import stat
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.tui import frame_budget, term
from recursion_core.tui.app import Loop, TuiApp
from recursion_core.tui.keymap import Keymap
from recursion_core.tui.sanitize import field


class TerminalInputTests(unittest.TestCase):
    def test_unknown_arguments_are_sanitized_individually(self):
        out, err = io.StringIO(), io.StringIO()
        args = ["--bad\x1b]0;title", "--next\u202e\nline", "--frame-hz", "\x1b[2J"]
        code = term.main(args, None, stdout=out, stderr=err, environ={})
        self.assertEqual((code, out.getvalue()), (2, ""))
        tokens = [args[0], args[1], "--frame-hz " + args[3]]
        self.assertEqual(err.getvalue(), f"usage error: unrecognized arguments: {' '.join(map(field, tokens))}; "
                                         f"{term.USAGE}\n")
        self.assertNotRegex(err.getvalue().rstrip("\n"), r"[\x00-\x1f\u202e]")

    def test_esc_flood_yields_and_preserves_the_last_escape(self):
        for tail, expected in ((b"[A", "up"), (None, "esc")):
            with self.subTest(tail=tail):
                tty = object.__new__(term.Tty)
                tty._read = mock.Mock(side_effect=[b"\x1b"] * 65 + [tail])
                self.assertEqual(tty.read_key(0), "esc")
                self.assertEqual(tty._read.call_count, 65)
                self.assertTrue(tty.burst)
                self.assertEqual([tty.read_key(0) for _ in range(63)], ["esc"] * 63)
                self.assertEqual(tty._read.call_count, 65)
                self.assertEqual(tty.read_key(0), expected)
                self.assertEqual(tty._read.call_count, 66)


class KeymapTests(unittest.TestCase):
    def load_stream(self, stream):
        with mock.patch("builtins.open", return_value=stream):
            return term.load_keymap("keys.toml", explicit=True)

    def assert_fallback(self, keymap, reason):
        self.assertEqual(keymap.bindings, Keymap.default().bindings)
        self.assertIn(reason, " ".join(keymap.notes))

    def test_text_stream_without_descriptor_loads_bindings(self):
        km = self.load_stream(io.StringIO('version = 1\n[bindings.runs]\n"x" = "runs.refresh"\n'))
        self.assertEqual(km.notes, [])
        self.assertEqual(km.bindings["runs"][("x",)], "runs.refresh")

    def test_non_regular_file_is_refused_before_reading(self):
        stream = io.BytesIO(b"version = 1")
        stream.fileno = lambda: 42
        stream.read = mock.Mock(side_effect=AssertionError("read from non-regular file"))
        with mock.patch.object(term.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)) as fstat:
            self.assert_fallback(self.load_stream(stream), "not a regular file")
        fstat.assert_called_once_with(42)
        stream.read.assert_not_called()

    def test_limit_is_in_bytes_and_read_is_bounded(self):
        limit = 1 << 20
        data = b"version = 1\n#\xc3\xa9".ljust(limit)
        self.assertEqual(self.load_stream(io.BytesIO(data)).notes, [])
        stream = io.BytesIO(data + b"x")
        stream.read = mock.Mock(wraps=stream.read)
        with mock.patch.object(term, "load") as parse:
            self.assert_fallback(self.load_stream(stream), "too large")
        stream.read.assert_called_once_with(limit + 1)
        parse.assert_not_called()

    def test_parser_errors_fall_back_to_defaults(self):
        for error in (RecursionError, ValueError):
            with self.subTest(error=error), mock.patch.object(term, "load", side_effect=error):
                self.assert_fallback(self.load_stream(io.StringIO("version = 1")), error.__name__)

    def test_deeply_nested_toml_is_refused(self):
        text = "version = 1\nleader = " + "[" * 2000 + "0" + "]" * 2000
        self.assert_fallback(self.load_stream(io.StringIO(text)), "binding file not used")


class PresentationTests(unittest.TestCase):
    def test_clear_is_paired_with_the_frame_rendered_at_the_new_size(self):
        for hz in (0, 120):
            for size in ((50, 20), (80, 14)):
                with self.subTest(hz=hz, size=size):
                    self.check_resize(hz, size)

    def check_resize(self, hz, size):
        out = io.StringIO()
        tty = mock.Mock()
        tty.size.return_value = SimpleNamespace(columns=80, lines=20)
        tty.cbreak.return_value = contextlib.nullcontext()
        clock = frame_budget.VirtualClock()
        sched = frame_budget.FrameScheduler(clock=clock, budget_ops=1)
        paints = []

        class ResizeLoop(Loop):
            def start(self):
                self._sink(self._render())  # establish the initial size and spend this slot
                start = out.tell()
                self.app.notice = "old layout"
                old = self._render()
                self.app.resize(*size)  # precisely between rendering and painting
                self._sink(old)
                self.app.notice = "new layout"
                new = self._render()
                clock.advance(sched.period_ns)
                self._sink(new)  # at 120 Hz only the queued old frame fits
                paints.append(out.getvalue()[start:])
                start = out.tell()
                if hz:
                    clock.advance(sched.period_ns)
                    sched.run_frame()
                    paints.append(out.getvalue()[start:])
                self.app.close()

        with mock.patch.object(term, "Loop", ResizeLoop), mock.patch.object(
                frame_budget, "FrameScheduler", return_value=sched):
            term.interactive(None, out, {"NO_COLOR": "1"}, tty, frame_hz=hz, stderr=io.StringIO())
        clear = "\x1b[2J"
        old, separator, new = "".join(paints).partition(clear)
        self.assertIn("old layout", old)
        self.assertEqual(separator, clear)
        self.assertIn("new layout", new)
        self.assertNotIn(clear, new)
        if hz:
            self.assertTrue(paints[1].startswith(clear))
        else:
            self.assertEqual(len(new.split("\r\n")), size[1])


class RequestOrderingTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.Mock()
        self.app = TuiApp(self.api, clock=lambda: 0)
        self.loop = Loop(self.app, self.api)

    def reply(self, method, answer):
        lane = "stop" if method == "run.stop" else "other"
        sent, params, done = self.loop._lanes[lane].get_nowait()
        self.assertEqual(sent, method)
        if method == "run.list":
            self.assertEqual(params, {})
        done(sent, params, answer)

    def test_shutdown_runs_queued_stop_and_skips_start(self):
        self.api.call.return_value = {"code": "stopped", "run_id": "a"}
        self.app.request("run.start", {})
        self.app.stop("a")
        self.loop.shutdown()
        for lane in ("other", "stop"):
            self.loop._lane(self.loop._lanes[lane])
        self.api.call.assert_called_once_with("run.stop", {"run_id": "a"})

    def test_stop_overtakes_status_until_both_reads_drain(self):
        self.app.refresh()
        self.reply("run.list", {"code": "ok", "runs": [{"run_id": "a", "state": "running"}]})
        self.app.request("run.status", {"run_id": "a"})
        self.app.stop("a")
        self.reply("run.stop", {"code": "stopped", "run_id": "a", "reason": "confirmed"})
        self.app.refresh()
        stale = {"run_id": "a", "state": "running", "stop": {"extra": 1}}
        answer = {"code": "ok", "run": stale}
        self.reply("run.status", answer)
        self.assertIs(answer["run"], stale)
        self.assertEqual(stale, {"run_id": "a", "state": "running", "stop": {"extra": 1}})
        self.assertEqual(self.app.runs[0]["state"], "stopped")
        self.assertEqual(self.app.last["run"]["stop"], {"extra": 1, "reason": "confirmed"})
        self.assertIn("a", self.app._confirmed_stops)
        self.app.request("run.status", {"run_id": "a"})
        self.reply("run.list", {"code": "ok", "runs": [{"run_id": "a", "state": "stopped"}]})
        self.assertIn("a", self.app._confirmed_stops)
        self.reply("run.status", {"code": "ok", "run": {"run_id": "a", "state": "running"}})
        self.assertEqual(self.app.runs[0]["state"], "running")
        self.assertFalse(self.app._confirmed_stops)

    def test_stop_overtakes_lists_dispatched_before_confirmation_only(self):
        self.app.open()
        self.reply("run.list", {"code": "ok", "runs": [{"run_id": "a", "state": "running"}]})
        self.app.refresh()
        self.app.stop("a")
        self.app.refresh()  # after the Stop request, still before its confirmation
        self.reply("run.stop", {"code": "stopped", "run_id": "a", "reason": "confirmed"})
        self.assertEqual(self.app.runs[0]["state"], "stopped")
        self.app.refresh()  # a genuinely newer snapshot, queued before the old answers arrive
        for other in ("running", "finished"):
            stale = {"run_id": "a", "state": "running"}
            self.reply("run.list", {"code": "ok", "runs": [stale, {"run_id": "b", "state": other}]})
            self.assertEqual(self.app.runs[0]["state"], "stopped")
            self.assertEqual(self.app.runs[0]["stop"]["reason"], "confirmed")
            self.assertEqual(self.app.runs[1]["state"], other)
            self.assertEqual(stale["state"], "running")
        self.reply("run.list", {"code": "ok", "runs": [{"run_id": "a", "state": "running"}]})
        self.assertEqual(self.app.runs[0]["state"], "running")
        self.assertEqual(self.app.in_flight["run.list"], 0)

    def test_mismatched_or_pending_stop_does_not_confirm_a_run(self):
        for code, rid in (("stopped", "b"), ("pending", "a")):
            with self.subTest(code=code):
                self.app.refresh()
                self.app.stop("a")
                self.reply("run.stop", {"code": code, "run_id": rid})
                rows = [{"run_id": r, "state": "running"} for r in ("a", "b")]
                self.reply("run.list", {"code": "ok", "runs": rows})
                self.assertEqual([r["state"] for r in self.app.runs], ["running", "running"])

    def test_queued_start_is_skipped_after_close(self):
        self.app.request("run.start", {})
        lane = self.loop._lanes["other"]
        self.assertFalse(lane.empty())
        self.app.close()
        lane.put(None)
        self.loop._lane(lane)
        self.api.call.assert_not_called()

    def test_queued_start_is_skipped_after_shutdown(self):
        self.app.request("run.start", {})
        self.loop.shutdown()  # the sentinel follows the queued request
        self.loop._lane(self.loop._lanes["other"])
        self.api.call.assert_not_called()

    def test_deferred_quit_still_allows_stop_to_settle(self):
        self.api.call.return_value = {"code": "stopped", "run_id": "a"}
        self.app.stop("a")
        self.app.request_close(now=0)
        self.assertTrue(self.app.closing)
        lane = self.loop._lanes["stop"]
        lane.put(None)
        self.loop._lane(lane)
        self.loop._drain_answers()
        self.api.call.assert_called_once_with("run.stop", {"run_id": "a"})
        self.assertTrue(self.app.closed)
        self.assertIsNone(self.app.close_warning)


if __name__ == "__main__":
    unittest.main()
