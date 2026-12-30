"""Contracts of the TUI's screen, input and control-text layers, checked against models written here.

Expected values are literals or come from a model in this file (``Screen``, ``cells``, ``rows_of``), never from the
code under test. Nothing here opens a terminal, a socket, a file or a process; every thread is joined.
"""

from __future__ import annotations

import random
import re
import socket
import sys
import sysconfig
import threading
import unittest
from unittest import mock

from recursion_core.tui import app as app_mod, damage, frame_budget, sanitize, swar, term, view
from recursion_core.tui.events import EventLog
from recursion_core.tui.keys import KeyDecoder, Paste

CUT, CURSOR = "\u2026", "\u258f"
HAN, SMILE, TONE, ACUTE = "\u4e00", "\U0001f600", "\U0001f3fb", "\u0301"
WAIT_S = 30.0  # only a broken build waits this long
SGR = {"header": "1", "REFUSED": "1;31", "UNAVAILABLE": "1;31", "UNCERTAIN": "1;33", "STALE": "1;35",
       "UNRECONCILED": "1;33", "error": "1;31", "selected": "7", "prompt": "1"}
BOTH = (sanitize.OutputSanitizer, swar.SwarSanitizer)
BLANK = (" ", "")


def marks(*names: str) -> str:
    return "".join(f"\u27e6{name}\u27e7" for name in names)


def cells(text: str) -> int:
    return sum(0 if ch == ACUTE else 2 if ch in (HAN, SMILE, TONE) else 1 for ch in text)


def rows_of(line: str, width: int) -> list[str]:
    """Greedy rows of at most ``width`` cells; a combining mark stays with its base."""
    rows = [""]
    for ch in line:
        if rows[-1] and cells(rows[-1] + ch) > width:
            rows.append("")
        rows[-1] += ch
    return rows


class Screen:
    """A terminal with delayed wrap that runs what the painters write and refuses anything else."""
    TOKEN = re.compile(r"\x1b\[([0-9;]*)([HJKAm])|([^\x00-\x1f\x7f-\x9f]|\r|\n)")

    def __init__(self, width: int, height: int, fill: str = " ", sgr: str = "") -> None:
        self.w, self.h, self.r, self.c, self.sgr = width, height, 0, 0, sgr
        self.grid = [[(fill, "")] * width for _ in range(height)]

    def write(self, data: str) -> Screen:
        pos = 0
        while pos < len(data):
            found = self.TOKEN.match(data, pos)
            assert found, f"not painter output: {data[pos:pos + 12]!r}"
            pos = found.end()
            params, final, ch = found.groups()
            if ch == "\r":
                self.c = 0
            elif ch == "\n":
                self.r += 1
            elif ch == ACUTE:
                at = self.c - 1 if self.grid[self.r][self.c - 1][0] else self.c - 2
                self.grid[self.r][at] = (self.grid[self.r][at][0] + ch, self.sgr)
            elif ch:
                size = cells(ch)
                self.grid[self.r][self.c:self.c + size] = [(ch, self.sgr), ("", self.sgr)][:size]
                self.c += size  # past the width means the row would have wrapped: refused below
            elif final == "H":
                self.r, self.c = [int(n or 1) - 1 for n in (params + ";").split(";")[:2]]
            elif final == "A":
                self.r -= int(params or 1)
            elif final == "m":
                self.sgr = "" if params == "0" else params
            else:
                col = 0 if params == "2" else min(self.c, self.w - 1)  # waiting to wrap is still the last column
                self.grid[self.r][col:] = [BLANK] * (self.w - col)
                if final == "J":
                    for row in range(0 if params == "2" else self.r + 1, self.h):
                        self.grid[row] = [BLANK] * self.w
            assert 0 <= self.r < self.h and 0 <= self.c <= self.w, f"the cursor left the screen: {self.r}, {self.c}"
        return self


def grid_of(frame, width: int, height: int, color: bool) -> list:
    """The cells a frame must leave: each row's text alone on a clean row of its own, and blank rows below."""
    rows = [Screen(width, 1, sgr=color and SGR.get(style, "") or "").write(text).grid[0] for text, style in frame]
    return rows + [[BLANK] * width for _ in range(height - len(frame))]


class ScriptedTty(term.Tty):
    """The real key reader over scripted reads; ``None`` is a wait that ended with no input."""
    def __init__(self, reads) -> None:
        self.reads, self.waits = list(reads), []

    def _read(self, timeout: float):
        self.waits.append(timeout)
        return self.reads.pop(0) if self.reads else None


class Contract(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(mock.patch.object(socket, "socket", side_effect=AssertionError("a contract opened a socket")))
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual(set(), set(threading.enumerate()) - before, "leaked threads"))

    def app(self, width: int = 22, height: int = 20, **kwargs) -> app_mod.TuiApp:
        api = mock.Mock(**{"call.side_effect": lambda method, params: {"code": "ok"}})
        made = app_mod.TuiApp(api, clock=lambda: 5.0, width=width, height=height, **kwargs)
        made.attach("r1")
        return made


class ControlTextAndKeyContracts(Contract):
    CORPUS = (
        ("a\x1b[31mred\x1b[0mb", "a" + marks("CSI") + "red" + marks("CSI") + "b"), ("\x1b]x;1\x07y", marks("OSC") + "y"),
        ("\x9b2Jx\x1bcx\x1b(Bx", marks("CSI") + "x" + marks("ESC") + "x" + marks("ESC") + "x"),
        ("\x1b]52;c;QQ==\x07x\x1b]0;t\x1b\\x\x9d8;;u\x9cx",
         marks("OSC 52") + "x" + marks("OSC 0") + "x" + marks("OSC 8") + "x"),
        ("\x1bPq\x07z\x1b\\x\x90q\x9cy", marks("DCS") + "x" + marks("DCS") + "y"),  # BEL ends an OSC only
        ("\x1bXs\x1b\\\x98s\x9c\x1b^p\x1b\\\x9ep\x9c\x1b_G\x1b\\\x9fG\x9c", marks("SOS", "SOS", "PM", "PM", "APC", "APC")),
        ("\x1b[1\x1b[2mx\x1b\x1b[mx", marks("CSI aborted", "CSI") + "x" + marks("ESC", "CSI") + "x"),
        ("\x1b[1\x18x\x1b[1\x1ay\x1b]0;\x1ax",
         marks("CSI aborted") + "x" + marks("CSI aborted") + "y" + marks("OSC 0 aborted") + "x"),
        ("\x1b]0;a\x1b[1mz", marks("OSC 0 aborted", "CSI") + "z"), ("a\r", "a" + marks("CR")),
        ("\x1b\x18x\x1b(\x1ax", marks("ESC aborted") + "x" + marks("ESC aborted") + "x"),
        ("a\r\nb\rc\r\r\nd\te\n", "a\nb" + marks("CR") + "c" + marks("CR") + "\nd    e\n"),
        ("\x07\x08\x7f\x0b\x0c\x18\x1a", marks("BEL", "BS", "DEL", "VT", "FF", "CAN", "SUB")),
        ("\x00\x01\x1f\x80\x85\x9c", marks("^@", "^A", "^_", "C1 80", "C1 85", "C1 9C")),
        ("\u202e\u200b\u2028\u2029\ufeff", marks("U+202E", "U+200B", "U+2028", "U+2029", "U+FEFF")),
        ("\ufe0f\U000e0041\ue000\u3164", marks("U+FE0F", "U+E0041", "U+E000", "U+3164")),
        (HAN + "e" + ACUTE + SMILE + "~ ", HAN + "e" + ACUTE + SMILE + "~ "),
        ("a\x1b", "a" + marks("ESC unterminated")), ("a\x1b[1;", "a" + marks("CSI unterminated")),
        ("a\x1b]0;t", "a" + marks("OSC 0 unterminated")), ("a\x1bPq\x1b", "a" + marks("DCS unterminated")),
    )

    def test_each_control_becomes_its_marker_however_the_stream_is_cut(self) -> None:
        for raw, want in self.CORPUS:
            data = raw.encode("utf-8")
            self.assertEqual((want, want), (sanitize.sanitize(raw), swar.swar_sanitize(raw)))
            for make in BOTH:
                one = make()  # reused: a flush leaves a clean parser
                got = "".join(one.feed(data[i:i + 1]) for i in range(len(data)))
                self.assertEqual((want, ""), (got + one.flush(), one.flush()), ascii(raw))
                for cut in range(len(data) + 1):
                    self.assertEqual(want, one.feed(data[:cut]) + one.feed(data[cut:]) + one.flush(), (ascii(raw), cut))

    def test_a_sequence_is_cut_one_character_past_the_limit_and_not_before(self) -> None:
        for make in BOTH:
            for opener, room, name, end, shown in (("\x1b]52;", 4093, "OSC 52", "\x07", marks("BEL")), ("\x1b[", 4096, "CSI", "m", "m"),
                                                   ("\x1bP", 4096, "DCS", "\x9c", marks("C1 9C"))):
                for zeros, want in ((room, marks(name) + "T"), (room + 1, marks(name + " overlong") + shown + "T")):
                    text = opener + "0" * zeros + end + "T"
                    for step in (5000, 7):  # whole, and cut so that no fast path sees all of it
                        one = make()
                        got = [one.feed(text[i:i + step].encode()) for i in range(0, len(text), step)]
                        self.assertEqual(want, "".join(got) + one.flush(), (make.__name__, name, step))

    def test_the_visible_set_has_exact_edges_and_pastes_and_fields_obey_it(self) -> None:
        shown = "\x20\x7e\xa0\xac\xae\u034e\u2027\u202f\u2ffb\ufdff\ufe10\U0001f600\U00020000\U0002ebe0"
        hidden = ("\x00\x1f\x7f\x80\x9f\xad\u034f\u115f\u1160\uffa0\u2028\u202a\u202e\u2066\u2069\ufe00\ufe0f\ufeff"
                  "\ud800\udfff\ue000\uffff\U000e0100\U000e01ef\U0010ffff"
                  "\u0897\u2ffc\u2fff\U0001fae9\U0002ebf0\U0002ee5d")  # these six: assigned after Unicode 15.0
        self.assertEqual([], [ascii(ch) for ch in shown if not sanitize.visible(ch)])
        self.assertEqual([], [ascii(ch) for ch in hidden if sanitize.visible(ch)])
        self.assertEqual("a b c d  e", sanitize.printable_only("a\r\nb\nc\td\r\re"))
        self.assertEqual("a [31mb " + HAN, sanitize.printable_only("a\r\n\x1b[31m" + hidden + "b\t" + HAN))
        self.assertEqual("a" + marks("LF") + "b" + marks("CSI", "CR", "ESC unterminated"), sanitize.field("a\nb\x1b[m\r\x1b"))

    def test_the_word_scan_finds_every_special_byte_at_every_alignment(self) -> None:
        for raw, kind in ((b"\x1b", "esc"), (b"\x7f", "del"), (b"\x00", "c0"), (b"\x1f", "c0"), (b"\xc2\x80", "c1"),
                          (b"\xc2\x9f", "c1"), (b"\xc2\xa0", "utf8"), (b"\xe4\xb8\x80", "utf8"),
                          (b"\xf0\x9f\x98\x80", "utf8"), (b"\xff", "invalid"), (b"\xc0", "invalid"), (b"\xed", "invalid")):
            for at in range(17):
                data = (b"~ " * 9)[:at] + raw + b" ~" * 5
                self.assertEqual([(at, at + len(raw), kind)], swar.find_controls(data), (raw, at))
        self.assertEqual([(9, 11, "partial")], swar.find_controls(b"123456789\xe4\xb8"))
        self.assertEqual((0x80 << 56 | 0x80, 0x80 << 8 | 0x80 << 24, 0x80 << 8, 0x80 << 16),
                         swar.word_masks(int.from_bytes(b"\x80\x1b\x7f\x00a~ \xff", "little")))
        for raw, want in ((b"\xc0\x80A\xe4\xb8(", "\ufffd\ufffdA\ufffd("), (b"ok\xe4\xb8", "ok\ufffd")):
            self.assertEqual((want, want), (swar.swar_sanitize(raw), sanitize.sanitize(raw)))

    KEYS = (
        ("aZ " + HAN, ["a", "Z", " ", HAN], 0), ("\r\n\t\x7f\x08", ["enter", "enter", "tab", "backspace", "backspace"], 0),
        ("\x00\x01\x1a\x1c\x1d\x1e\x1f", ["ctrl+space", "ctrl+a", "ctrl+z", "ctrl+\\", "ctrl+]", "ctrl+^", "ctrl+_"], 0),
        ("\x1b[A\x1b[B\x1b[C\x1b[D\x1b[H\x1b[F\x1b[Z", ["up", "down", "right", "left", "home", "end", "shift+tab"], 0),
        ("\x1bOA\x1bOP\x1bOQ\x1bOR\x1bOM", ["up", "f1", "f2", "f3", "enter"], 0), ("\x1b[1\x01\x1b[3" + HAN, ["ctrl+a", HAN], 2),
        ("\x1b[1~\x1b[2~\x1b[3~\x1b[4~\x1b[5~\x1b[6~", ["home", "insert", "delete", "end", "pageup", "pagedown"], 0),
        ("\x1b[15~\x1b[17~\x1b[21~\x1b[23~\x1b[24~", ["f5", "f6", "f10", "f11", "f12"], 0), ("\x1bOS", ["f4"], 0),
        ("\x1bx\x1b\x01\x1b\r\x1b\x7f\x1b\x1b[A", ["alt+x", "ctrl+alt+a", "alt+enter", "alt+backspace", "esc", "up"], 0),
        ("".join(f"\x1b[1;{n}D\x1b[;{n}S\x1b[3;{n}~" for n in range(1, 9)),
         [mod + key for mod in ("", "shift+", "alt+", "alt+shift+", "ctrl+", "ctrl+shift+", "ctrl+alt+", "ctrl+alt+shift+")
          for key in ("left", "f4", "delete")], 0),
        ("\x1b[Iq\x1b[0n\x1b[16~\x1b[5;9~\x1b[1;5;1~", ["q"], 5),
        ("\x1b[2;5A\x1b[1A\x1b[1;2Z\x1bO1P\x1bOZ\x1b[1;0D\x1b[1;9D\x1b[1;D", [], 8),
        ("\x1b\u202ex\u200b\x85\x1b[" + "1" * 70 + ";5~k", ["x", "k"], 2),  # an overlong one is dropped whole
    )

    def test_every_sequence_has_one_reading_however_it_is_cut(self) -> None:
        for raw, want, lost in self.KEYS:
            data = raw.encode("utf-8")
            for cut in range(len(data) + 1):
                one = KeyDecoder()
                got = one.feed(data[:cut]) + one.feed(data[cut:]) + one.end()
                self.assertEqual((want, lost), (got, one.discarded), (ascii(raw), cut))
                self.assertEqual((False, False, False), (one.waiting, one.holding, one.in_paste))

    def test_the_wait_turns_only_a_bare_start_into_a_key(self) -> None:
        for raw, want, lost in (("\x1b", ["esc"], 0), ("\x1b[", ["alt+["], 0), ("\x1bO", ["alt+O"], 0),
                                ("\x1b[1;", [], 1), ("\x1b[" + "1" * 65, [], 1)):
            one = KeyDecoder()
            self.assertEqual(([], True, True), (one.feed(raw), one.waiting, one.holding))
            self.assertEqual((want, lost, False, ["A"], []),
                             (one.timeout(), one.discarded, one.waiting, one.feed("A"), one.timeout()), raw[:6])

    def test_a_paste_is_one_inert_event_and_only_its_own_marker_ends_it(self) -> None:
        body = "q\r\x03\x1b[A\x1b[200~\x1b[201\x1b[20" + HAN
        data = ("x\x1b[200~" + body + "\x1b[201~y").encode("utf-8")
        for cut in range(len(data) + 1):
            for second in (cut, min(cut + 3, len(data))):
                one = KeyDecoder()
                got = one.feed(data[:cut]) + one.feed(data[cut:second])
                if one.in_paste:
                    self.assertEqual([], one.timeout())  # a paste is never timed out
                self.assertEqual(["x", Paste(body), "y"], got + one.feed(data[second:]), (cut, second))
        one = KeyDecoder()
        self.assertEqual(([], True, False, False), (one.feed("\x1b[200~ab\x1b[20"), one.in_paste, one.waiting, one.holding))
        self.assertEqual(([Paste("ab\x1b[20")], False, ["z"]), (one.end(), one.in_paste, one.feed("z")))

    def test_a_paste_keeps_exactly_the_cap_and_counts_the_rest(self) -> None:
        one = KeyDecoder()  # reused: each paste starts from zero
        for extra in (0, 1, 5000):
            text = "\x1b[200~" + "p" * 65_536 + "d" * extra + "\x1b[201~\x1b[200~s\x1b[201~"
            big, small = [key for i in range(0, len(text), 9973) for key in one.feed(text[i:i + 9973])]
            self.assertEqual((65_536, {"p"}, extra, Paste("s", 0)), (len(big.text), set(big.text), big.dropped, small))

    def test_a_read_marks_keys_that_shared_it_as_burst(self) -> None:
        for reads, want, end in (
            ([b"x", b"y"], [("x", False), ("y", False)], False), ([b"xy"], [("x", True), ("y", True)], False),
            ([b"\x1b", None], [("esc", False)], False), ([b"\x1b", b"[A"], [("up", False)], False),
            ([b"x\x1b", None], [("x", True), ("esc", True)], False), ([b"\xe4", b"\xb8\x80"], [(HAN, True)], False),
            ([b"x\xe4"], [("x", True)], False), ([b"\x1b[Iq"], [("q", True)], False),
            ([b"x\x1b[200~"], [("x", True)], False), ([b"\x1b[200~h", b"i\x1b[201~"], [(Paste("hi"), False)], False),
            ([b"q", b""], [("q", False)], True), ([b"\x1b", b""], [("esc", False)], True),
        ):
            tty, got = ScriptedTty(reads), []
            while tty.reads or tty._ready:
                key = tty.read_key(1.5)
                got += [(key, tty.burst)] if key is not None else []
            self.assertEqual((want, end), (got, tty.eof), reads)
        lone, endless = ScriptedTty([b"\x1b", None]), ScriptedTty([b"\x1b["] + [b"1"] * 500)
        self.assertEqual(("esc", [1.5, 0.05]), (lone.read_key(1.5), lone.waits))
        self.assertEqual((None, 65), (endless.read_key(1.5), len(endless.waits)))  # it cannot hold the caller


class ScreenContracts(Contract):
    def test_wrap_and_clip_cut_on_whole_cells_and_lose_nothing(self) -> None:
        for line in ("", "a", "ab cd  efg hi", HAN * 5, "a" + HAN + "b" + HAN + "c", "e" + ACUTE + "x" + ACUTE,
                     "abc" + HAN + ACUTE + "de" + SMILE, "0123456789" * 3):
            for width in range(1, 13):
                want = rows_of(line, width)
                self.assertEqual((want, want[0]), (sanitize.wrap(line, width), sanitize.clip(line, width)), (ascii(line), width))
        self.assertEqual([0, 0, 1, 2, 2], [sanitize.cell_width(ch) for ch in (ACUTE, "\u20dd", "a", HAN, "\uff21")])

    def test_a_cut_row_says_so_inside_its_width(self) -> None:
        for text, width, want in (("abcdef", 4, "abc" + CUT), ("abcd", 4, "abcd"), ("ab" + HAN * 2, 5, "ab" + HAN + CUT), ("", 1, ""),
                                  (HAN * 2, 4, HAN * 2), (HAN * 3, 4, HAN + CUT), ("ab", 1, CUT), ("ae\u0301xy", 3, "ae\u0301" + CUT)):
            self.assertEqual((want, want), (app_mod._clip_row(text, width), app_mod._clip_inline_row(text, width)))
        self.assertEqual("", app_mod._clip_inline_row("ab", 0))
        for text, width, want in (("a: bcd efgh", 8, ["a: bcd", "  efgh"]), ("a: b   cd", 5, ["a: b", "  cd"]), ("", 5, [""]),
                                  ("STALE: abcdefghijkl", 8, ["STALE: a", "  bcdefg", "  hijkl"]), ("abcd", 2, ["ab", "cd"])):
            self.assertEqual([(row, "S") for row in want], app_mod._flow_rows(text, width, "S"))

    def test_the_prompt_window_always_holds_the_cursor(self) -> None:
        def clip(text: str, width: int, command: bool = True, hints: bool = False) -> str:
            return view.clip_prompt_row(text, width, command=command, hints=hints, clip_fn=app_mod._clip_row)
        for text, want in (("abcdefghijklmnop", CUT + "jklmnop"), ("ab" + CURSOR + "cdefghijkl", "ab" + CURSOR + "cdef" + CUT),
                           ("abcdefghijklmn" + CURSOR + "op", CUT + "klmn" + CURSOR + "op")):
            self.assertEqual(want, clip(text, 8))
        rng = random.Random(238)
        for _ in range(1500):
            text = "".join(rng.choice("ab " + HAN + SMILE) for _ in range(rng.randrange(1, 24)))
            at, width = rng.randrange(len(text) + 1), rng.randrange(2, 16)
            got = clip(text[:at] + CURSOR + text[at:], width)
            self.assertEqual((True, True, cells(text) + 1 > width), (CURSOR in got, cells(got) <= width, CUT in got),
                             (ascii(text), at, width))
        hints = "recursion: j next  k prev  q close"
        for width, want in ((34, hints), (26, hints[:25]), (25, hints[:17]), (0, "")):
            self.assertEqual(want, clip(hints, width, False, True))
        self.assertEqual(hints[:24] + CUT, clip(hints, 25, False))

    def test_the_output_pane_shows_the_rows_a_full_wrap_would(self) -> None:
        rng = random.Random(785)
        for hz in (0, 120):
            app, kept = self.app(width=9, output_lines=6, frame_hz=hz), [""]
            for step in range(60):
                text = "".join(rng.choice(["ab ", HAN, "xyz", "e" + ACUTE, "\n", "\n"]) for _ in range(5))
                app.on_event({"run_id": "r1", "text": text})
                kept = [*kept[:-1], *(kept[-1] + text).split("\n")][-7:]  # six finished lines and the unfinished one
                out, width = app.outputs["r1"], rng.choice((3, 7, 7))
                want = [row for line in kept[:-1] for row in rows_of(line, width)] + (rows_of(kept[-1], width) if kept[-1] else [])
                for rows in (0, 1, 4, 99):  # before any count, then beside the kept counts
                    for offset in (0, 1, 5, len(want), 999):
                        end = max(0, len(want) - offset)
                        self.assertEqual(want[max(0, end - rows):end], out.tail(rows, width, offset), (hz, step, rows, offset))
                self.assertEqual(len(want), out.total_rows(width), (hz, step))

    def test_a_long_line_keeps_its_newest_characters_and_counts_the_rest(self) -> None:
        out, cut, room = app_mod._Output(4, "r1"), marks("truncated"), 8181  # 8192 less the marker
        for text, done, partial, dropped in (
            ("x" * room, [], "x" * room, 0), ("yz", [], cut + "x" * (room - 2) + "yz", 2),
            ("!\nnext", [cut + "x" * (room - 3) + "yz!"], "next", 3),
            ("\n" + "s" * 5 + "t" * room + "\n", ["next", cut + "t" * room], "", 8),
        ):
            self.assertEqual((text, done), out.feed(text))
            self.assertEqual((partial, dropped), (out.partial, out.dropped))

    def test_the_pager_stops_at_both_ends_and_stays_on_its_rows(self) -> None:
        for hz in (0, 120):
            app = self.app(frame_hz=hz)
            def pane(app=app) -> tuple:
                return app.scroll, [text[2:] for text, _ in app.frame() if text.startswith("\u2502 ")]
            app.on_event({"run_id": "r1", "text": "".join(f"line {n}\n" for n in range(30))})
            for keys, want in ((["tab"], (0, ["line 26", "line 27", "line 28", "line 29"])),
                               (["k", "j", "j", "k"], (1, ["line 25", "line 26", "line 27", "line 28"])),
                               (["pageup"], (3, ["line 23", "line 24", "line 25", "line 26"])),
                               (None, (6, ["line 23", "line 24", "line 25", "line 26"])),  # new output: the same rows
                               (["home"], (32, ["line 0"])), (["k"], (32, ["line 0"])),
                               (["pagedown"], (30, ["line 0", "line 1", "line 2"])),
                               (["G"], (0, ["line 29", "0123456789" * 2, "0123456789", "part"]))):
                if keys is None:
                    app.on_event({"run_id": "r1", "text": "0123456789" * 3 + "\npart"})  # two rows and one more
                for key in keys or ():
                    app.press(key)
                self.assertEqual(want, pane(), keys)

    def test_search_walks_older_wraps_and_folds_case_only_for_lower_case(self) -> None:
        app = self.app()
        app.on_event({"run_id": "r1", "text": "Err one\nplain\nerr two\nplain\n"})
        for pattern, step, want in (("err", 0, (1, "line 3 of 4")), ("err", 1, (3, "line 1 of 4")), ("err", 1, (1, "line 3 of 4")),
                                    ("err", -1, (3, "line 1 of 4")), ("Err", 1, (3, "line 1 of 4")),
                                    ("ERR", 0, (3, "not found in the 4 lines kept"))):
            app._search(pattern, step)
            self.assertEqual(want, (app.scroll, app.notice.removeprefix(f"search {pattern}: ")))

    def test_every_frame_is_exactly_the_terminal_and_holds_no_control(self) -> None:
        hostile = "\x1b[2J\x1b]52;c;QQ==\x07" + HAN * 9 + "\u202e\x9b1mz\r\nq"
        app = self.app()
        app.runs = [{"run_id": f"r{n}" + hostile, "state": hostile, "engine": SMILE} for n in range(3)]
        app.on_event({"run_id": "r1", "text": hostile * 20})
        app.command("bogus " + hostile)
        for width, height in ((4, 1), (5, 2), (6, 7), (11, 9), (24, 12), (80, 24), (131, 40)):
            self.assertEqual((True, False), (app.resize(width, height), app.resize(width, height)))
            frame, live = app.frame(), app.live_rows()
            self.assertEqual((height, True, True), (len(frame), max(cells(text) for text, _ in frame) <= width,
                                                    max(cells(text) for text, _ in live) < width), (width, height))
            self.assertEqual([], re.findall("[\x00-\x1f\x7f-\x9f\u202e]", "".join(text for text, _ in frame + live)))

    def test_full_and_damage_paints_leave_exactly_the_frame(self) -> None:
        texts = ("", "a", "status=ok", "status=no", "x" * 12, "y" * 11 + "z", HAN * 6, HAN * 5, "ab" + HAN + "c", "ab" + HAN + "d",
                 "e" + ACUTE + "f", "ef", "e" + ACUTE + "g", SMILE + TONE + "q", HAN * 5 + "ab", " lead", "tail  ")
        rng = random.Random(120)
        for color in (True, False):
            shown, full = Screen(12, 14, "#"), Screen(12, 14, "#")
            before, frame = None, [("", None)] * 14
            for step in range(250):
                frame = list(frame)
                for _ in range(rng.choice((0, 1, 1, 3, 14))):
                    frame[rng.randrange(14)] = (rng.choice(texts), rng.choice((None, None, *SGR)))
                plan = damage.plan(before, frame, 12, 14)
                want = grid_of(frame, 12, 14, color)
                self.assertEqual((want, before is None), (shown.write(damage.apply_ansi(plan, color)).grid, plan.full), step)
                self.assertEqual(want, full.write(view.to_ansi(frame, color, width=12, height=14)).grid, step)
                before = frame
        for frame in ([], [("ab", None)], [("x" * 6, "error")], [(HAN * 3, None), (HAN * 3, "header")]):
            got = Screen(6, 4, "#").write(view.to_ansi(frame, True, width=6, height=4))
            self.assertEqual(grid_of(frame, 6, 4, True), got.grid)  # nothing old is left below a short frame

    def test_a_plan_writes_only_what_changed_in_painter_order(self) -> None:
        old = [("> ab", "prompt"), ("ab" + HAN + "cd", None), ("same", None), ("gone", None), ("e" + ACUTE, None),
               ("sel", None), ("late", "STALE"), ("head", "header")]
        new = [("> abc", "prompt"), ("ab" + HAN + "cX", None), ("same", None), ("", None), ("e", None),
               ("sel", "selected"), ("lame", "STALE"), ("heat", "header")]
        plan = damage.plan(old, new, 20, 8)
        self.assertEqual(((0, 2), (3, 8)), plan.damage)
        self.assertEqual([("text", 7, 3, "t", "chrome"), ("text", 1, 5, "X", "transcript"), ("clear", 3, 0, "", "transcript"),
                          ("text", 4, 0, "e", "transcript"), ("text", 5, 0, "sel", "transcript"), ("text", 6, 2, "me", "pins"),
                          ("text", 0, 4, "c", "overlays")], [(c.op, c.row, c.col, c.text, c.layer) for c in plan.commands])
        self.assertEqual(((), ()), damage.plan(new, new, 20, 8)[2:])
        for again in (damage.plan(new, new, 20, 8, full=True), damage.plan([*new, new[0]], new, 20, 8), damage.plan(None, new, 20, 8)):
            self.assertEqual((True, ((0, 8),), 9), (again.full, again.damage, len(again.commands)))
        for changed, limit, want in (([3, 1, 2, 2], 8, [(1, 4)]), ([0, 2, 9, 11, 30], 3, [(0, 3), (9, 12), (30, 31)]),
                                     ([0, 2, 4], 2, [(0, 3), (4, 5)]), ([1, 9], 0, [(1, 10)])):
            self.assertEqual(want, damage.merge_regions(changed, limit))
        self.assertEqual(8, len(damage.merge_regions(list(range(0, 60, 2)))))

    def test_inline_mode_keeps_finished_lines_and_redraws_only_its_live_rows(self) -> None:
        live, done = [("status", "header"), ("notice", None), ("> ab", "prompt")], [("one", None), ("two", None)]
        painter, screen = view.InlinePainter(True), Screen(12, 12)
        for finished, rows, want in ((["one"], live, [*done[:1], *live]), (["two"], live[:1], [*done, live[0]]),
                                     ([], live, [*done, *live]), ([], live[2:], [*done, live[2]])):
            self.assertEqual(grid_of(want, 12, 12, True), screen.write(painter.paint(finished, rows)).grid)
        self.assertEqual(grid_of([*done, ("bye", None)], 12, 12, True), screen.write(painter.end(["bye"])).grid)
        self.assertEqual((3, 0, ""), (screen.r, screen.c, painter.end([])))

    def test_colour_is_optional_and_never_the_only_signal(self) -> None:
        for environ, want in (({}, True), ({"NO_COLOR": ""}, True), ({"NO_COLOR": "0"}, False), ({"TERM": "dumb"}, False)):
            self.assertEqual(want, view.color_enabled(environ))
        self.assertEqual("a\n\n  b", view.to_text([("a  ", "error"), ("  ", None), ("  b", None)]))

    def test_status_error_and_prompt_rows_say_the_state_in_words(self) -> None:
        app = self.app(width=60)
        app.last, app.last_method = {"code": "re\x1b[mfused", "run_id": "r\n1", "state": "done", "other": 1}, "run.stop"
        self.assertEqual(f"status=re{marks('CSI')}fused method=run.stop run_id=r{marks('LF')}1 state=done", app.status_row())
        app.command("sessions now")
        app.command("transcript")
        self.assertEqual([("error 2: usage error: transcript SESSION; nothing sent", "error")],
                         [row for row in app.frame() if row[1] == "error"])
        for key in (":", "a", "b", "left", Paste("X\nY"), "home", "delete", "end", "backspace", "left", "left", "right"):
            app.press(key)
        self.assertEqual(("X Y", 2, ("recursion: X " + CURSOR + "Y", "prompt")), (app.line, app.cursor, app.frame()[-1]))
        app.press("esc")
        app.press("s")
        self.assertEqual("recursion: stop run r1? y sends run.stop, any other key cancels", app.prompt())
        app.press("n")
        self.assertEqual(("stop of r1 cancelled; nothing sent", False),
                         (app.notice, "run.stop" in [call.args[0] for call in app._api.call.call_args_list]))


class ConcurrencyContracts(Contract):
    """Each contention is forced, not hoped for: the first thread is held inside the critical section until the
    second has met the lock, or has shown that nothing stopped it."""

    def run_threads(self, *jobs) -> None:
        failed, threads = [], [threading.Thread(target=job, daemon=True) for job in jobs]
        with mock.patch.object(threading, "excepthook", lambda args: failed.append(repr(args.exc_value))):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(WAIT_S * 2)
        self.assertEqual(([], []), ([thread for thread in threads if thread.is_alive()], failed))

    def assert_second_waits(self, host, name: str, first, second, owner, waiter=None) -> None:
        """``host.name`` runs inside the critical section of ``first``; ``second`` must block until it is left."""
        seen, entered, ready, real, lock = [], threading.Event(), threading.Event(), getattr(host, name), owner._lock
        def note(what: str) -> None:  # the first meeting decides: once let go, ``first`` may miss the lock itself
            if what == "finished" or not ready.is_set():
                seen.append(what)
            ready.set()
        def held(*args):
            if entered.is_set():
                note("overlapped")
            entered.set()
            ready.wait(WAIT_S)
            return real(*args)
        def enter(_self) -> None:
            if not lock.acquire(blocking=False):
                note("blocked")
                lock.acquire()
        def later() -> None:
            entered.wait(WAIT_S)
            second()
            note("finished")
        setattr(host, name, held)
        owner._lock = type("Spy", (), {"__enter__": enter, "__exit__": lambda *_: lock.release()})()
        if waiter is not None:
            wait, waiter.wait = waiter.wait, lambda *args: (note("blocked"), wait(*args))[1]
        self.run_threads(first, later)
        self.assertEqual(["blocked", "finished"], seen, name)

    def test_a_shared_sanitizer_takes_one_chunk_at_a_time(self) -> None:
        for make in BOTH:
            for finish, want in (("feed", marks("OSC 0") + "ok"), ("flush", marks("OSC 0 unterminated"))):
                one, got = make(), {}
                host, name = (one._inner, "feed") if make is swar.SwarSanitizer else (one, "_step")
                self.assert_second_waits(host, name, lambda: got.update(a=one.feed(b"\x1b]0;ab")), lambda: got.update(
                    b=one.feed(b"\x07ok") if finish == "feed" else one.flush()), one)
                self.assertEqual({"a": "", "b": want}, got, (make.__name__, finish))

    def test_the_event_log_numbers_and_reads_under_one_lock(self) -> None:
        note = (0, "notice", "recursion", "live", "t", "t", "runs")
        for second, want in ((lambda log: log.append(*note).seq, 2), (lambda log: log.append_last(*note).seq, 2),
                             (lambda log: log.since_cursor(0)[1:], (0, 1)), (len, 1), (lambda log: len(list(log)), 1),
                             (lambda log: log.latest("notice").seq, 1)):
            log, got = EventLog(9), []
            log._events = type("Kept", (type(log._events),), {})(maxlen=9)
            self.assert_second_waits(log._events, "append", lambda: log.append(*note), lambda: got.append(second(log)), log)
            self.assertEqual([want], got)
        self.assertEqual((2, None, 2), (log.append_last(*note).seq, log.append(*note), log.last_seq))  # sealed

    def test_the_app_never_paints_resizes_or_presses_in_the_middle_of_a_feed(self) -> None:
        more, size = ("on_event", {"run_id": "r1", "text": "y\n"}), ("resize", 30, 9)
        for inside, first, second in (("feed", more, ("frame",)), ("feed", more, size), ("feed", more, ("press", "tab")),
                                      ("feed", more, ("close",)), ("tail", ("frame",), size), ("tail", ("frame",), more)):
            app = self.app()
            app.on_event({"run_id": "r1", "text": "x\n"})
            self.assert_second_waits(app.outputs["r1"], inside, lambda: getattr(app, first[0])(*first[1:]),
                                     lambda: getattr(app, second[0])(*second[1:]), app)

    def test_stop_returns_only_after_the_running_paint_and_fences_the_next(self) -> None:
        sched, painted, seen = frame_budget.FrameScheduler(clock=lambda: 0), mock.Mock(), []
        sched.offer("viewport", "frame", 1, lambda *_: painted.one())
        real = painted.one
        self.assert_second_waits(painted, "one", sched.run_frame, lambda: (sched.stop(), seen.append(real.call_count)),
                                 sched, waiter=sched._idle)
        self.assertEqual([1], seen)
        self.assertFalse(sched.offer("viewport", "late", 1, painted.late))
        self.assertEqual((0, 0, 1), (sched.run_frame(), painted.late.call_count, sched.refused))
        self.assertEqual((2, True, False), (sched.resume(), sched.take_full_repaint(), sched.take_full_repaint()))

    def test_eight_threads_lose_no_token_event_or_character(self) -> None:
        start = threading.Barrier(8)
        sched, log, shared = frame_budget.FrameScheduler(clock=lambda: 0), EventLog(5000), [make() for make in BOTH]
        clean = "a" + marks("CSI", "U+202E") + HAN
        def work(me: int) -> None:
            start.wait(WAIT_S)
            for n in range(200):
                sched.note_token()
                log.append(n, "notice", "recursion", "live", str(me), "", "runs")
                got = [one.feed(("a\x1b[31m\u202e" + HAN).encode()) for one in shared]
                got += [KeyDecoder().feed("\x1b[1;5C" + HAN), sanitize.wrap(HAN * 4, 5)]
                self.assertEqual([clean, clean, ["ctrl+right", HAN], [HAN * 2, HAN * 2]], got)
        self.run_threads(*(lambda me=me: work(me) for me in range(8)))
        self.assertEqual((1600, 1599, 1, 1, 1, 0), (sched.tokens, sched.coalesced, sched.pending(), sched.run_frame(),
                                                    sched.patches, sched.pending()))
        self.assertEqual(list(range(1, 1601)), [event.seq for event in log])
        for me in range(8):
            self.assertEqual(list(range(200)), [event.time_rel_ms for event in log if event.text == str(me)])
        if sysconfig.get_config_var("Py_GIL_DISABLED") and sys.flags.gil != 1:
            self.assertFalse(sys._is_gil_enabled(), "importing the TUI turned the GIL back on")


if __name__ == "__main__":
    unittest.main()
