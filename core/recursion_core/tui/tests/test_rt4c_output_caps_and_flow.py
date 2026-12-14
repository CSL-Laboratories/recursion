"""RT4-C tests for TUI finished-line cap, tick drain budget, linear row cutting, bounded lists, and paste slicing."""

from __future__ import annotations

import random
import unittest
from unittest import mock

from recursion_core.tui import app as tui_app
from recursion_core.tui import sanitize as tui_sanitize
from recursion_core.tui.app import PARTIAL_CAP, Loop, TuiApp
from recursion_core.tui.keys import KeyDecoder
from recursion_core.tui.sanitize import cell_width, wrap
from recursion_core.tui.tests.test_event_log import new_app


def _old_clip(text: str, w: int) -> str:
    parts = wrap(text, w) if text else [""]
    if len(parts) == 1:
        return parts[0]
    return wrap(text, w - 1)[0] + "\u2026" if w > 1 else "\u2026"


def _old_inline_clip(text: str, w: int) -> str:
    if w <= 0:
        return ""
    parts = wrap(text, w) if text else [""]
    if len(parts) == 1:
        return parts[0]
    return (wrap(text, w - 1)[0] if w > 1 else "") + "\u2026"


def _old_flow(text: str, w: int, style: str | None) -> list[tuple[str, str | None]]:
    pad = "  " if w > 2 else ""
    out, rest = [], text
    while rest or not out:
        lead = pad if out else ""
        chunk = wrap(rest, w - len(lead))[0]
        cuts = [i for i, ch in enumerate(chunk) if ch == " " and chunk[:i].strip()]
        if len(chunk) < len(rest) and cuts and (out or chunk.startswith(" ") or " " in chunk[:cuts[-1]]):
            chunk = chunk[:cuts[-1] + 1]
        out.append(((lead + chunk).rstrip(" ") or lead + chunk, style))
        rest = rest[len(chunk):].lstrip(" ")
    return out


class _CountingStr(str):
    def __new__(cls, value: str, counter: list[int]):
        obj = super().__new__(cls, value)
        obj._counter = counter
        return obj

    def __getitem__(self, key):
        res = super().__getitem__(key)
        if isinstance(key, slice):
            self._counter[0] += len(res)
        return res


class TuiOutputCapsAndFlowTests(unittest.TestCase):
    def test_a_finished_line_is_held_to_partial_cap(self) -> None:
        app, _api, _clock = new_app()
        app.on_event({"run_id": "run-1", "text": "A" * 200000 + "\n"})
        out = app.outputs["run-1"]
        self.assertGreater(out.dropped, 0)
        for line in out.source():
            self.assertLessEqual(len(line), PARTIAL_CAP)

    def test_one_tick_keeps_its_drain_budget(self) -> None:
        app, api, _clock = new_app()
        loop = Loop(app, api)
        for i in range(300):
            loop.post_event({"run_id": "run-1", "text": f"line-{i}\n"})

        seen = 0
        real_on_event = app.on_event

        def counting_on_event(ev):
            nonlocal seen
            seen += 1
            return real_on_event(ev)

        now = [0.0]

        def advancing_monotonic() -> float:
            val = now[0]
            now[0] += 0.004
            return val

        with mock.patch.object(app, "on_event", side_effect=counting_on_event), \
                mock.patch.object(tui_app.time, "monotonic", side_effect=advancing_monotonic):
            loop.tick()
        self.assertGreater(seen, 0)
        self.assertLess(seen, 256)

    def test_row_end_matches_wrap(self) -> None:
        row_end = getattr(tui_app, "_row_end")
        rng = random.Random(42)
        alphabet = list("abcXYZ012   ---") + ["\u4e2d", "\u6587", "\u0301", "\u3042"]
        for _ in range(2000):
            n = rng.randint(1, 24)
            text = "".join(rng.choice(alphabet) for _ in range(n))
            s = rng.randint(0, n - 1)
            w = rng.randint(-1, 12)
            self.assertEqual(text[s:row_end(text, s, w)], wrap(text[s:], w)[0])

    def test_flow_and_clip_match_the_old_algorithm(self) -> None:
        clip_row = getattr(tui_app, "_clip_row")
        clip_inline = getattr(tui_app, "_clip_inline_row")
        flow_rows = getattr(tui_app, "_flow_rows")
        rng = random.Random(99)
        alphabet = list("abcd   :,-") + ["\u4e2d", "\u0301"]
        samples = ["", "a", "   ", "LABEL: alpha beta gamma", "  indented line with spaces", "\u4e2d\u6587 test"]
        for _ in range(150):
            samples.append("".join(rng.choice(alphabet) for _ in range(rng.randint(1, 35))))
        for text in samples:
            for w in (-1, 0, 1, 2, 3, 5, 10, 20):
                self.assertEqual(clip_row(text, w), _old_clip(text, w))
                self.assertEqual(clip_inline(text, w), _old_inline_clip(text, w))
                self.assertEqual(flow_rows(text, w, "cond"), _old_flow(text, w, "cond"))

    def test_flow_is_linear(self) -> None:
        flow_rows = getattr(tui_app, "_flow_rows")
        calls = 0

        def counting_width(ch: str) -> int:
            nonlocal calls
            calls += 1
            return cell_width(ch)

        text = ("\u4e2d\u6587word " * 2500)[:20000]
        with mock.patch.object(tui_app, "cell_width", side_effect=counting_width), \
                mock.patch.object(tui_sanitize, "cell_width", side_effect=counting_width):
            rows = flow_rows(text, 80, None)
        self.assertTrue(rows)
        self.assertLessEqual(calls, 3 * len(text))

    def test_search_reuses_the_kept_counts(self) -> None:
        app, _api, _clock = new_app()
        app.attached = "run-1"
        payload = "".join(f"row-{i} x\n" for i in range(2000))
        app.on_event({"run_id": "run-1", "text": payload})
        app._search("x", 0)

        calls = 0

        def counting_wrap(line: str, width: int):
            nonlocal calls
            calls += 1
            return wrap(line, width)

        with mock.patch.object(tui_app, "wrap", side_effect=counting_wrap):
            app._search("x", 1)
        self.assertLessEqual(calls, 1)

    def test_errors_are_bounded_and_numbered_on(self) -> None:
        app, _api, _clock = new_app()
        for i in range(1500):
            app._error(f"problem-{i}")
        self.assertEqual(len(app.errors), 1000)
        self.assertIsNotNone(app.last_error)
        self.assertTrue(app.last_error.text.startswith("error 1500:"), app.last_error.text)

    def test_outputs_are_bounded_and_keep_the_attached_run(self) -> None:
        app, _api, _clock = new_app()
        app.attached = "run-0"
        for i in range(100):
            app.on_event({"run_id": f"run-{i}", "text": "hello\n"})
        self.assertLessEqual(len(app.outputs), 64)
        self.assertIn("run-0", app.outputs)

    def test_consecutive_pastes_copy_linearly(self) -> None:
        plain = "\x1b[200~ab\x1b[201~" * 5000
        expected = KeyDecoder().feed(plain)
        counter = [0]
        tracked = _CountingStr(plain, counter)
        got = KeyDecoder().feed(tracked)
        self.assertEqual(got, expected)
        self.assertLessEqual(counter[0], 4 * len(plain))


if __name__ == "__main__":
    unittest.main()
