"""Contracts for the TUI's untrusted text and for rows on terminals a few columns wide.

* An OSC marker names its number only when that number is ASCII digits. ``str.isdigit`` also takes other scripts'
  digits, and which ones depends on the runtime's Unicode version (U+10D40 is a digit on 3.14 and not on 3.13).
* An ESC that cuts an ESC, ``ESC (`` or CSI short opens a new escape. A line feed there still ends its line in
  engine output and transcripts (``keep_lines``).
* Condition text is wrapped, never clipped, at every width that can hold its characters.
* No row of a full frame, and no inline live row, takes more cells than it may.

``_clip_row``, ``_clip_inline_row`` and ``_flow_rows`` alone are held to their first behaviour by
``test_rt4c_output_caps_and_flow``, overflow included, so the width contracts here are on what is drawn. The
default parser is held to a baseline that hides such a line feed by ``test_tui_g2_g3_and_stream_n2_n3_contracts``,
so the line contracts here are on the panes and the mode they use.
"""

from __future__ import annotations

import unittest

from recursion_core.tui import protocol as p
from recursion_core.tui import sanitize as s
from recursion_core.tui import sessions
from recursion_core.tui.swar import SwarSanitizer
from recursion_core.tui.tests.test_event_log import new_app

ESC, BEL = "\x1b", "\x07"
WIDE = "\u4e2d\u6587\u5b57"
ELLIPSIS = "\u2026"
# ARABIC-INDIC ONE, FULLWIDTH ONE, SUPERSCRIPT TWO, DEVANAGARI ONE: digits on every runtime. GARAY ZERO: from 3.14.
OTHER_DIGITS = ("\u0661", "\uff11", "\u00b2", "\u0967", "\U00010d40")


def mark(name: str) -> str:
    return "\u27e6" + name + "\u27e7"


def cells(text: str) -> int:
    return sum(s.cell_width(ch) for ch in text)


def every_reading(text: str, **mode) -> set[str]:
    """What each way of feeding ``text`` gives: whole, one character or byte at a time, cut in two, and SWAR."""

    found = set()
    for value in (text, text.encode("utf-8")):
        ways = [[value[i:i + 1] for i in range(len(value))]]
        ways += [[value[:cut], value[cut:]] for cut in range(len(value) + 1)]
        for chunks in ways:
            for made in (s.OutputSanitizer, SwarSanitizer):
                one = made(**mode)
                found.add("".join([one.feed(chunk) for chunk in chunks]) + one.flush())
    return found


def app_with_wide_run(width: int, height: int):
    app, _api, _clock = new_app()
    app.runs = [{"run_id": WIDE, "state": "stop_pending", "engine": WIDE, "tenant": WIDE}]
    app.selected = app.attached = WIDE
    app.resize(width, height)
    return app


class SanitizeCase(unittest.TestCase):
    def assert_reads(self, text: str, want: str) -> None:
        """In both modes, and from the one-shot call."""

        self.assertEqual(every_reading(text) | {s.sanitize(text)}, {want}, ascii(text))
        self.assert_keeps(text, want)

    def assert_keeps(self, text: str, want: str) -> None:
        self.assertEqual(every_reading(text, keep_lines=True), {want}, ascii(text))


class OscLabelTests(SanitizeCase):
    def test_a_digit_of_another_script_is_hidden(self) -> None:
        for digit in OTHER_DIGITS:
            for body in (digit, "5" + digit, digit + ";payload"):
                with self.subTest(body=ascii(body)):
                    self.assert_reads(f"a{ESC}]{body}{BEL}b", "a" + mark("OSC") + "b")

    def test_no_character_but_an_ascii_digit_is_a_label(self) -> None:
        leaked = [f"U+{cp:04X}" for cp in range(0x80, 0x110000)
                  if chr(cp).isdigit() and chr(cp) in s.sanitize(f"{ESC}]{chr(cp)}{BEL}")]
        self.assertEqual(leaked, [])

    def test_an_ascii_number_is_still_named(self) -> None:
        for number in ("0", "2", "8", "52"):
            with self.subTest(number=number):
                self.assert_reads(f"{ESC}]{number};secret{BEL}", mark(f"OSC {number}"))


class CutEscapeTests(SanitizeCase):
    def test_a_line_feed_that_cuts_an_escape_ends_the_line(self) -> None:
        for start, marker in ((ESC, "ESC"), (ESC + "(", "ESC"), (ESC + "[", "CSI aborted"),
                              (ESC + "[31;1", "CSI aborted"), ("\x9b31", "CSI aborted"),
                              (ESC + "[31\r", "CSI aborted"), (ESC + "(\r", "ESC")):
            with self.subTest(start=ascii(start)):
                self.assert_keeps(f"one{start}\ntwo", "one" + mark(marker) + "\ntwo")

    def test_an_escape_in_a_control_string_then_a_line_feed(self) -> None:
        self.assert_keeps(f"one{ESC}]0;t{ESC}\ntwo", "one" + mark("OSC 0 aborted") + mark("ESC") + "\ntwo")

    def test_an_escape_that_cuts_an_escape_is_read_as_one(self) -> None:
        for start, marker in ((ESC, "ESC"), (ESC + "(", "ESC"), (ESC + "( #", "ESC"), (ESC + "[1", "CSI aborted")):
            with self.subTest(start=ascii(start)):
                self.assert_reads(f"a{start}{ESC}[31mb", "a" + mark(marker) + mark("CSI") + "b")
                self.assert_reads(f"a{start}{ESC}]52;c;QQ=={BEL}b", "a" + mark(marker) + mark("OSC 52") + "b")
        self.assert_keeps(f"{ESC}({ESC}({ESC}\nb", mark("ESC") * 3 + "\nb")

    def test_whole_escapes_read_as_before(self) -> None:
        self.assert_reads(f"a{ESC}(Bb{ESC}7c{ESC}[31md", f"a{mark('ESC')}b{mark('ESC')}c{mark('CSI')}d")
        self.assert_reads(f"a{ESC}(\x18b{ESC}\x1ac{ESC}[1\x18d",
                          f"a{mark('ESC aborted')}b{mark('ESC aborted')}c{mark('CSI aborted')}d")

    def test_a_cut_escape_joins_no_lines_of_engine_output_or_a_transcript(self) -> None:
        for start in (ESC, ESC + "(", ESC + "[31"):
            for hz in (0, 120):
                with self.subTest(hz=hz, start=ascii(start)):
                    app, _api, _clock = new_app()
                    app.frame_hz = hz
                    app.attached = "run-1"
                    app.on_event({"run_id": "run-1", "text": f"one{start}\ntwo\n"})
                    lines = list(app.outputs["run-1"].source())
                    self.assertEqual((len(lines), lines[-1]), (2, "two"), lines)
            with self.subTest(transcript=ascii(start)):
                rows = sessions.rows({"text": f"one{start}\ntwo\n"})
                self.assertEqual((len(rows), rows[-1]), (2, "two"), rows)

    def test_the_default_mode_still_hides_the_line_feed(self) -> None:
        for start, marker in ((ESC, "ESC"), (ESC + "(", "ESC")):
            with self.subTest(start=ascii(start)):
                self.assertEqual(every_reading(f"a{start}\nb"), {"a" + mark(marker) + "b"})
        self.assertEqual(every_reading(f"a{ESC}[31\nmb"), {"a" + mark("CSI") + "b"})


class DrawnWidthTests(unittest.TestCase):
    def test_wide_condition_text_is_wrapped_and_never_cut(self) -> None:
        for width in (2, 3, 4, 5, 9, 40):
            with self.subTest(width=width):
                app = app_with_wide_run(width, 600)
                drawn = [text for text, style in app.frame() if style in p.LABELS]
                shown = [f"{label}: {text}" for label, text in app.shown.values()]
                self.assertTrue(any(WIDE in text for text in shown), shown)
                self.assertNotIn(ELLIPSIS, "".join(drawn))
                self.assertEqual("".join("".join(drawn).split()), "".join("".join(shown).split()))

    def test_no_frame_row_is_wider_than_the_terminal(self) -> None:
        for width in range(1, 13):
            for height in (1, 2, 3, 8, 24, 600):
                app = app_with_wide_run(width, height)
                app.on_event({"run_id": WIDE, "text": WIDE + "\n"})
                for notice in (WIDE, WIDE[0], WIDE[0] + "\u0301", "a" + WIDE):
                    app.notice = notice
                    with self.subTest(width=width, height=height, notice=ascii(notice)):
                        frame = app.frame()
                        self.assertEqual(len(frame), height)
                        self.assertEqual([ascii(text) for text, _ in frame if cells(text) > width], [])

    def test_no_live_row_reaches_the_last_column(self) -> None:
        for width in range(1, 13):
            app = app_with_wide_run(width, 24)
            for notice in (WIDE, WIDE[0], WIDE[0] + "\u0301", "a" + WIDE):
                app.notice = notice
                with self.subTest(width=width, notice=ascii(notice)):
                    self.assertEqual([ascii(text) for text, _ in app.live_rows() if cells(text) >= width], [])

    def test_a_wide_character_that_cannot_fit_is_an_ellipsis(self) -> None:
        for width, want in ((1, ELLIPSIS), (2, ELLIPSIS), (3, WIDE[0] + ELLIPSIS), (6, WIDE)):
            with self.subTest(width=width):
                app = app_with_wide_run(width, 600)
                app.notice = WIDE
                self.assertIn((want, None), app.frame())
                app.resize(width + 1, 600)  # a live row leaves the last column free
                self.assertIn((want, None), app.live_rows())

    def test_a_row_that_fits_is_unchanged(self) -> None:
        for row in ("", "abc", WIDE, "  " + WIDE, "e\u0301"):
            with self.subTest(row=ascii(row)):
                self.assertEqual(s.fit_row(row, max(1, cells(row))), row)
                self.assertEqual(s.fit_indent(row, max(1, cells(row))), row)
        self.assertEqual(s.fit_row("abc", 0), "")


if __name__ == "__main__":
    unittest.main()
