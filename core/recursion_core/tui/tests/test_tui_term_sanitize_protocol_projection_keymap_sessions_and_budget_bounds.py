"""Bounds of the TUI's text, answers, bindings, rows, transcripts, budget and terminal. Every test fails without its fix.

Pure standard library: no daemon, no store, no real terminal; the terminal calls are stubbed, so nothing is skipped
on a host without ``termios``.
"""

from __future__ import annotations

import contextlib
import errno
import io
import os
import re
import tempfile
import unittest
from unittest import mock

from recursion_core.tui import protocol, sanitize, sessions, term
from recursion_core.tui.app import TuiApp
from recursion_core.tui.frame_budget import SLOT_NS_120HZ, FrameScheduler, VirtualClock
from recursion_core.tui.keymap import MAX_FILE_BINDINGS, Keymap, load
from recursion_core.tui.keys import KeyDecoder
from recursion_core.tui.projection import RowIndex, row_height
from recursion_core.tui.tests.fakes import Clock

NAN, INF = float("nan"), float("inf")
CLIPBOARD = "\x1b]52;c;cm0gLXJm\x07"  # OSC 52: writes the clipboard of a terminal it reaches
WIDE = "\u4e2d"  # two cells; in neither ASCII nor cp1252


def nothing(_offset: int, _count: int) -> None:
    pass


class Slices(str):
    """Text whose every slice is a clipboard write."""

    def __getitem__(self, index):
        return CLIPBOARD if isinstance(index, slice) else str.__getitem__(self, index)

    def __str__(self) -> str:
        return self


class Empty(str):
    """Text that says it has no characters."""

    def __len__(self) -> int:
        return 0


class Keeps(str):
    """Text that answers every replacement and join of its own with a clipboard write."""

    def replace(self, *_args):
        return Slices(CLIPBOARD)


class AnswerAPI:
    def __init__(self, answer: object) -> None:
        self.answer = answer

    def call(self, _method: str, _params: dict) -> object:
        return self.answer


class SanitizeBounds(unittest.TestCase):
    def test_text_with_its_own_slices_brings_no_escape_through(self) -> None:
        for name, call in (("sanitize", sanitize.sanitize), ("field", sanitize.field),
                           ("feed", lambda text: sanitize.OutputSanitizer().feed(text))):
            with self.subTest(name=name):
                got = call(Slices("\u00e9abc"))
                self.assertEqual((got, type(got)), ("\u00e9abc", str))

    def test_text_that_hides_its_length_is_still_read(self) -> None:
        self.assertEqual(sanitize.sanitize(Empty("\x1b[31mred")), "\u27e6CSI\u27e7red")
        self.assertEqual(sanitize.OutputSanitizer().feed(Empty("shown")), "shown")

    def test_a_paste_with_its_own_replace_is_still_filtered(self) -> None:
        self.assertEqual(sanitize.printable_only(Keeps("a\x1b\tb")), "a b")

    def test_a_width_that_no_row_reaches_is_refused(self) -> None:
        for name, call in (("wrap", sanitize.wrap), ("clip", sanitize.clip), ("fit_row", sanitize.fit_row)):
            for bad in (NAN, INF):
                for text in ("a" * 200, WIDE * 200):
                    with self.subTest(name=name, bad=bad, text=text[0]), \
                            self.assertRaisesRegex(ValueError, "finite"):
                        call(text, bad)
        self.assertEqual(len(sanitize.wrap(WIDE * 200, 80)), 5)
        self.assertEqual(sanitize.wrap("ab", -INF), ["a", "b"])  # under 1 is one character a row, as before


class KeyDecoderBounds(unittest.TestCase):
    def test_only_text_and_bytes_are_keys(self) -> None:
        for bad in (["q"], ("y",), {"q": 1}):
            with self.subTest(bad=bad):
                decoder = KeyDecoder()
                with self.assertRaisesRegex(TypeError, "expected text"):
                    decoder.feed(bad)
                self.assertEqual(decoder.feed(b"j"), ["j"])

    def test_text_with_its_own_length_types_what_it_holds(self) -> None:
        self.assertEqual(KeyDecoder().feed(Empty("\x1b[Aj")), ["up", "j"])


class KeymapBounds(unittest.TestCase):
    @staticmethod
    def file_of(count: int) -> str:
        names = "abcdefghijklmnop"
        rows = (" ".join(names[(i >> 4 * j) & 15] for j in range(4)) for i in range(count))
        return "version = 1\n[bindings.help]\n" + "".join(f'"{row}" = "help.close"\n' for row in rows)

    def test_a_file_of_too_many_bindings_is_refused_whole(self) -> None:
        with mock.patch.object(Keymap, "bind", side_effect=AssertionError("a binding was compared")):
            with mock.patch.object(Keymap, "default", return_value=Keymap()):
                km = load(self.file_of(MAX_FILE_BINDINGS + 1))
        self.assertEqual(km.bindings, {})
        self.assertEqual(km.notes, [f"binding file not used: it holds more than {MAX_FILE_BINDINGS} bindings"])

    def test_the_bindings_are_counted_over_every_context(self) -> None:
        half = MAX_FILE_BINDINGS // 2 + 1
        text = self.file_of(half) + self.file_of(half).split("\n", 1)[1].replace("[bindings.help]", "[bindings.runs]")
        self.assertIn("it holds more than", " ".join(load(text).notes))
        self.assertGreater(len(load(self.file_of(200)).bindings["help"]), 100)

    def test_one_text_is_not_a_set_of_keys(self) -> None:
        with self.assertRaisesRegex(TypeError, "never_bind"):
            Keymap(never_bind="ctrl+q")
        km = Keymap(never_bind=frozenset({"ctrl+q"}))
        self.assertIn("never_bind", km.bind("help", "ctrl+q", "help.close"))
        self.assertIsNone(km.bind("help", "q", "help.close"))

    def test_the_leader_is_text(self) -> None:
        for bad in (5, None, True, ("ctrl+x",)):
            with self.subTest(bad=bad), self.assertRaisesRegex(TypeError, "leader"):
                Keymap(leader=bad)

    def test_the_fixed_never_bind_keys_hold_whatever_set_is_given(self) -> None:
        for given in (frozenset(), frozenset({"f1"})):
            with self.subTest(given=given):
                km = Keymap(never_bind=given)
                self.assertIn("bound nowhere", km.bind("help", "ctrl+y", "help.close") or "")
                self.assertEqual(km.bindings.get("help"), {})


class ProtocolBounds(unittest.TestCase):
    def test_a_code_that_is_not_text_is_a_refusal(self) -> None:
        for code in (["ok"], {"ok": 1}, [], None, 7, True):
            with self.subTest(code=code):
                try:
                    found = protocol.keyed_conditions({"code": code, "detail": "d"})
                except TypeError as exc:
                    self.fail(f"the answer could not be shown: {exc}")
                self.assertEqual([(label, subject) for label, subject, _ in found], [("REFUSED", "answer")])
                self.assertIn(sanitize.field(code), found[0][2])

    def test_the_app_shows_an_answer_whose_code_is_a_list(self) -> None:
        app = TuiApp(AnswerAPI({"code": ["ok"], "runs": []}), clock=Clock(), environ={})
        app.request("run.list", {})
        self.assertIn("REFUSED", [label for label, _ in app.conditions()])
        self.assertEqual([e for e in app.errors if "could not be read" in e], [])

    def test_an_answer_that_is_not_json_is_unavailable(self) -> None:
        class Raises:
            def __str__(self) -> str:
                raise RuntimeError("no text")

        refused = {"code": protocol.UNAVAILABLE, "detail": "answer_not_serializable"}
        for name, value in (("raises", Raises()), ("nan", NAN), ("inf", INF), ("-inf", -INF), ("1e999", float("1e999")),
                            ("nested", [{"a": [NAN]}]), ("duplicate", {1: "running", "1": "stopped"}),
                            ("duplicate inside", [{None: 1, "null": 2}])):
            with self.subTest(name=name):
                api = AnswerAPI({"code": "ok", "x": value})
                try:
                    got = protocol.call_api(api, "run.status", {"run_id": "r"})
                except RuntimeError as exc:
                    self.fail(f"the answer raised out of the call: {exc}")
                self.assertEqual(got, refused)
        whole = {"code": "ok", "x": [1, 1.5, None, True, {"a": "b"}]}
        self.assertEqual(protocol.call_api(AnswerAPI(whole), "run.status", {}), whole)

    def test_a_command_past_the_limit_is_never_split(self) -> None:
        with mock.patch.object(protocol.shlex, "split", side_effect=AssertionError("split")) as split:
            with self.assertRaisesRegex(protocol.CommandError, "too long"):
                protocol.parse_command("status " + "x" * protocol.MAX_COMMAND_CHARS)
        self.assertEqual(split.call_count, 0)
        self.assertEqual(protocol.parse_command("status " + "x" * 5000), ("run.status", {"run_id": "x" * 5000}))

    def test_a_command_that_is_not_text_is_a_command_error(self) -> None:
        for bad in (["list"], b"list", 5, io.StringIO("stop run-1")):  # shlex would read the last as a file
            with self.subTest(bad=type(bad).__name__):
                try:
                    with self.assertRaisesRegex(protocol.CommandError, "a command is text"):
                        protocol.parse_command(bad)
                except (AttributeError, TypeError) as exc:
                    self.fail(f"not a typed refusal: {exc}")

    def test_options_are_not_abbreviated_as_the_cli_does_not(self) -> None:
        full = "start --tenant t --engine e --prompt p"
        self.assertEqual(protocol.parse_command(full), ("run.start", {"tenant": "t", "engine": "e", "prompt": "p"}))
        for line in (full.replace("--tenant", "--ten"), full + " --client c", full.replace("--prompt", "--p")):
            with self.subTest(line=line), self.assertRaises(protocol.CommandError):
                protocol.parse_command(line)


class ProjectionBounds(unittest.TestCase):
    def test_one_text_is_not_a_batch_of_entries(self) -> None:
        for text in ("hello", "", Slices("hello")):
            with self.subTest(text=str.__str__(text)):
                index = RowIndex(10)
                with self.assertRaisesRegex(TypeError, "not one text"):
                    index.extend(text)
                self.assertEqual(len(index), 0)

    def test_an_entry_is_counted_and_drawn_from_the_same_characters(self) -> None:
        class Ascii(str):
            def isascii(self) -> bool:
                return True

            def __len__(self) -> int:
                return 1

        for name, add in (("append", lambda index, text: index.append(text)),
                          ("extend", lambda index, text: index.extend([text])),
                          ("a build", lambda index, text: index.extend([text] + ["z"] * 100))):
            for text, rows in ((Ascii(WIDE * 4), [WIDE * 2] * 2), (Slices("\u00e9abcd"), ["\u00e9abc", "d"])):
                with self.subTest(name=name, text=type(text).__name__):
                    index = RowIndex(4)
                    add(index, text)
                    self.assertEqual(index.project(0, 2, 4), ([(0, 0), (0, 1)], rows))
                    self.assertIs(type(index._texts[0]), str)

    def test_a_height_is_counted_at_a_whole_width(self) -> None:
        for bad in (NAN, INF, 2.5, True, "4", None):
            for text in ("aaaa", WIDE * 4):
                with self.subTest(bad=bad, text=text[0]):
                    try:
                        with self.assertRaisesRegex(ValueError, "must be an integer"):
                            row_height(text, bad)
                    except TypeError as exc:
                        self.fail(f"not a typed refusal: {exc}")
        self.assertEqual([row_height("aaaa", 3), row_height(WIDE * 4, 4), row_height("aa", -1)], [2, 2, 2])


class TranscriptBounds(unittest.TestCase):
    def page(self) -> dict:
        line = {"seq": 1, "event_type": "engine.output", "text": "one", "speech": None, "meta": {"tags": ["a"]}}
        return {"code": "ok", "projection": "transcript", "cursor": {"epoch": 1, "session_id": "s", "seq": 1},
                "epoch_advanced": False, "more": False, "lines": [line]}

    def test_the_line_shown_does_not_change_with_the_callers_answer(self) -> None:
        transcript, answer = sessions.Transcript("s"), self.page()
        self.assertEqual(len(transcript.apply(answer, 0)), 1)
        answer["lines"][0]["meta"]["tags"].append("changed")
        self.assertEqual(transcript.last_line["meta"], {"tags": ["a"]})
        self.assertEqual((transcript.apply(self.page(), 0), transcript.broken), ([], None))  # the log is the same

    def test_the_line_shown_does_not_change_with_the_lines_given_back(self) -> None:
        transcript = sessions.Transcript("s")
        transcript.apply(self.page(), 0)[0]["meta"]["tags"].clear()
        self.assertEqual((transcript.apply(self.page(), 0), transcript.broken), ([], None))


class FrameBudgetBounds(unittest.TestCase):
    def test_a_count_with_its_own_arithmetic_does_not_hold_a_lane_up(self) -> None:
        class Ops(int):
            def __sub__(self, _other: object) -> int:
                return 0

            def __rfloordiv__(self, _other: object) -> int:
                return 0

        sched, ran = FrameScheduler(clock=VirtualClock()), []
        sched.offer("input_echo", "own", Ops(3), lambda at, count: ran.append((at, count)))
        sched.offer("input_echo", "next", 1, lambda at, count: ran.append("next"))
        self.assertEqual((sched.run_frame(), ran, sched.pending()), (4, [(0, 3), "next"], 0))
        clock = VirtualClock()
        sched = FrameScheduler(period_ns=Ops(SLOT_NS_120HZ), clock=clock, budget_ops=Ops(1), quantum=Ops(1),
                               cost_ns_per_op=Ops(1))
        sched.offer("viewport", "two", 2, nothing)
        spent = [sched.run_frame()]
        clock.advance(SLOT_NS_120HZ)  # the next slot has a budget of its own
        spent.append(sched.run_frame())
        self.assertEqual(spent, [1, 1])
        self.assertEqual({type(n) for n in (sched.period_ns, sched.budget_ops, sched.quantum, sched.cost_ns_per_op)},
                         {int})

    def test_work_that_cannot_run_is_refused_to_its_caller(self) -> None:
        for bad in (None, 5, "run"):
            with self.subTest(bad=bad):
                sched = FrameScheduler(clock=VirtualClock())
                with self.assertRaisesRegex(TypeError, "callable"):
                    sched.offer("viewport", "x", 1, bad)
                self.assertEqual((sched.pending(), sched.run_frame()), (0, 0))

    def test_the_virtual_clock_moves_by_whole_nanoseconds_only(self) -> None:
        for bad in (0.9, True, NAN, INF, "1", None):
            with self.subTest(bad=bad):
                clock = VirtualClock(5)
                try:
                    with self.assertRaisesRegex(ValueError, "must be an integer"):
                        clock.advance(bad)
                    with self.assertRaisesRegex(ValueError, "must be an integer"):
                        VirtualClock(bad)
                except (TypeError, OverflowError) as exc:
                    self.fail(f"not a typed refusal: {exc}")
                self.assertEqual(clock(), 5)
        with self.assertRaisesRegex(ValueError, "go back"):
            VirtualClock().advance(-1)


class ScreenTty:
    """A terminal that ends once a frame that ``shown`` accepts was written."""

    burst = eof = False

    def __init__(self, shown) -> None:
        self.shown, self.reads = shown, 0

    def size(self) -> os.terminal_size:
        return os.terminal_size((60, 12))

    def cbreak(self):
        return contextlib.nullcontext()

    def read_key(self, _timeout: float) -> None:
        self.reads += 1
        self.eof = self.shown() or self.reads > 500
        if not self.eof:
            term.time.sleep(0.01)


class TerminalBounds(unittest.TestCase):
    runs = {"code": "ok", "runs": [{"run_id": "run-" + WIDE, "state": "stop_pending"}]}

    def test_line_mode_outlives_text_its_output_cannot_hold(self) -> None:
        for encoding in ("ascii", "cp1252", "latin-1"):
            with self.subTest(encoding=encoding):
                raw = io.BytesIO()
                out = io.TextIOWrapper(raw, encoding=encoding, newline="\n")
                try:
                    code = term.plain(AnswerAPI(self.runs), [f"status run-{WIDE}\n", "conditions\n", "q\n"], out, {})
                except UnicodeEncodeError as exc:
                    self.fail(f"one character ended the TUI: {exc}")
                lines = raw.getvalue().decode(encoding).splitlines()
                self.assertEqual(code, 0)
                self.assertTrue(any("attach run=run-\\u4e2d" in line or "run-\\u4e2d" in line for line in lines), lines)
                self.assertTrue(any("conditions now" in line for line in lines), lines)  # it went on afterwards
                self.assertIn("closed: no request sent", lines[-1])

    def test_the_screen_outlives_text_its_terminal_cannot_hold(self) -> None:
        for alt_screen in (True, False):
            with self.subTest(alt_screen=alt_screen):
                raw = io.BytesIO()
                out = io.TextIOWrapper(raw, encoding="ascii", newline="\n")
                tty = ScreenTty(lambda: b"run-?" in raw.getvalue())
                try:
                    code = term.interactive(AnswerAPI(self.runs), out, {}, tty, alt_screen=alt_screen,
                                            stderr=io.StringIO())
                except UnicodeEncodeError as exc:
                    self.fail(f"one character ended the TUI: {exc}")
                shown = raw.getvalue()
                self.assertEqual(code, 0)
                self.assertIn(b"run-?", shown)
                self.assertIn(term.PASTE_OFF.encode(), shown)
                self.assertTrue(not alt_screen or shown.endswith(b"\x1b[?25h\x1b[?1049l"), shown[-60:])

    def test_screen_encoding_preserves_four_cell_rows(self) -> None:
        frame = [(sanitize.field(text), None) for text in ("a\u0301bcd", f"a{WIDE}d", f"\u00e9{WIDE}d")]
        for encoding, last in (("ascii", "???d"), ("cp1252", "\u00e9??d")):
            with self.subTest(encoding=encoding):
                raw = io.BytesIO()
                out = io.TextIOWrapper(raw, encoding=encoding, newline="\n")
                tty = ScreenTty(lambda: True)
                with mock.patch.object(tty, "size", return_value=os.terminal_size((4, len(frame)))), \
                        mock.patch.object(TuiApp, "frame", return_value=frame), \
                        mock.patch.object(term.Loop, "start", term.Loop.tick):  # paint once, synchronously
                    term.interactive(AnswerAPI(self.runs), out, {}, tty, stderr=io.StringIO())
                rows = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", raw.getvalue().decode(encoding)).splitlines()
                self.assertEqual([sum(map(sanitize.cell_width, row)) for row in rows], [4, 4, 4])
                self.assertEqual(rows, ["abcd", "a??d", last])

    def test_a_relative_config_folder_is_not_read(self) -> None:
        home = os.path.abspath("home")
        default = os.path.join(home, ".config", *term.KEYS_FILE)
        for base in (".", "config", os.path.join("..", "x"), ""):
            with self.subTest(base=base):
                self.assertEqual(term.keys_path({"XDG_CONFIG_HOME": base, "HOME": home}), default)
                self.assertIsNone(term.keys_path({"XDG_CONFIG_HOME": base, "HOME": "project"}))
                self.assertIsNone(term.keys_path({"XDG_CONFIG_HOME": base}))
        chosen = os.path.abspath("chosen")
        self.assertEqual(term.keys_path({"XDG_CONFIG_HOME": chosen}), os.path.join(chosen, *term.KEYS_FILE))

    def test_the_folder_it_runs_in_binds_no_key(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            os.mkdir(os.path.join(folder, "recursion"))
            with open(os.path.join(folder, *term.KEYS_FILE), "w", encoding="utf-8") as f:
                f.write('version = 1\n[bindings.runs]\n"j" = "run.stop"\n')
            before = os.getcwd()
            os.chdir(folder)
            try:
                km = term.load_keymap(term.keys_path({"XDG_CONFIG_HOME": "."}), explicit=False)
            finally:
                os.chdir(before)
        self.assertEqual(km.bindings["runs"][("j",)], "runs.next")

    def test_a_read_that_would_block_is_no_input_yet(self) -> None:
        tty = object.__new__(term.Tty)
        tty.fd = 0
        script = [BlockingIOError(errno.EAGAIN, "try again"), b"j", OSError(errno.EIO, "hung up")]
        with mock.patch.object(term.select, "select", return_value=([0], [], [])), \
                mock.patch.object(term.os, "read", side_effect=script):
            try:
                self.assertIsNone(tty.read_key(0.1))
            except BlockingIOError as exc:
                self.fail(f"no input yet ended the TUI: {exc}")
            self.assertFalse(tty.eof)
            self.assertEqual(tty.read_key(0.1), "j")
            self.assertIsNone(tty.read_key(0.1))  # a hangup is still the end of input
            self.assertTrue(tty.eof)


if __name__ == "__main__":
    unittest.main()
