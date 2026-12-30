"""doctor: no text a check carries can add an output line or reach the terminal as a control sequence.

Two defects, each red on the code before the repair:

* ``_invoke`` copied exception text as it was, so ``RuntimeError("x\\nplatform.linux: ok  forged")`` printed a
  second line that reads as a passing check;
* ``_one_line`` folded whitespace only, so an engine's ``--version`` output (or an exception) could carry CSI,
  OSC and other ESC sequences, or bare C0/C1 controls, to the operator's terminal.

What is cleaned is only that: printable spaces stay, so two paths that differ in their spaces print differently.

Every value is fake: no engine, service manager or network is used.
"""

from __future__ import annotations

import json
import re
import subprocess
import unittest
from unittest import mock

import recursion_core.setup.doctor as doctor

FORGED = "platform.linux: ok  forged"
# Every separator ``str.splitlines`` honours, and CRLF.
BREAKS = ("\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# (raw, what is left of it)
SEQUENCES = (
    ("\x1b[31mred\x1b[0m", "red"),
    ("\x1b[2J\x1b[H1.0", "1.0"),
    ("\x1b[?1049h1.0", "1.0"),
    ("\x1b[1;2 q1.0", "1.0"),
    ("\x9b31mred\x9b0m", "red"),
    ("\x1b]0;title\x071.0", "1.0"),
    ("\x1b]52;c;ZmFrZQ==\x1b\\1.0", "1.0"),
    ("\x9d0;title\x9c1.0", "1.0"),
    ("\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\", "link"),
    ("\x1bPq#0\x1b\\1.0", "1.0"),
    ("\x1b_app\x1b\\1.0", "1.0"),
    ("\x1b^pm\x1b\\1.0", "1.0"),
    ("\x1bXsos\x1b\\1.0", "1.0"),
    # ECMA-48 8.3.89 allows 0x08-0x0d in a control string.
    ("\x1b]0;build\tinfo\x1b\\1.2.3", "1.2.3"),
    ("\x1b]0;build\rinfo\x071.2.3", "1.2.3"),
    ("\x9d0;build\r\ninfo\x9c1.2.3", "1.2.3"),
    ("\x1bPa\x08b\tc\nd\x0be\x0cf\rg\x1b\\1.2.3", "1.2.3"),
    ("a\x1b_x\ty\x1b\\b\x1b^x\ny\x1b\\c\x1bXx\ry\x1b\\d", "abcd"),
    ("\x1bc1.0", "1.0"),
    ("\x1b7\x1b81.0", "1.0"),
    ("\x1b(B1.0", "1.0"),
)


def _raiser(exc):
    def probe():
        raise exc
    return probe


def _probes(**changed):
    probes = {check_id: (lambda: doctor._body("ok", "fine")) for check_id in doctor._IDS}
    probes.update(changed)
    return probes


def _lines(probes):
    """The lines a terminal or ``splitlines`` reader sees for a report of ``probes``."""
    return doctor.text(doctor.run(probes)).splitlines()


class ForgedLineTests(unittest.TestCase):
    def test_exception_text_cannot_add_a_line(self):
        for brk in BREAKS:
            with self.subTest(brk=ascii(brk)):
                lines = _lines(_probes(**{"daemon.unit": _raiser(RuntimeError(f"boom{brk}{FORGED}"))}))
                self.assertEqual(len(lines), len(doctor._IDS))
                self.assertNotIn(FORGED, lines)
                self.assertIn("daemon.unit: unknown  RuntimeError: boom platform.linux: ok  forged", lines)

    def test_exception_text_carries_no_control_character(self):
        every = "".join(chr(code) for code in (*range(0x20), *range(0x7F, 0xA0)))
        for hostile in (every, "\x1b[2J\x1b]0;t\x07"):
            with self.subTest(hostile=ascii(hostile)):
                row = doctor._invoke("daemon.unit", {"daemon.unit": _raiser(ValueError(f"a{hostile}b"))})[0]
                self.assertEqual(row["state"], "unknown")
                self.assertTrue(row["detail"].startswith("ValueError: a"), ascii(row["detail"]))
                self.assertTrue(row["detail"].endswith("b"), ascii(row["detail"]))
                self.assertIsNone(CONTROLS.search(row["detail"]), ascii(row["detail"]))

    def test_a_long_exception_is_kept_whole(self):
        row = doctor._invoke("daemon.unit", {"daemon.unit": _raiser(OSError("p" * 900))})[0]
        self.assertEqual(row["detail"], "OSError: " + "p" * 900)

    def test_a_returned_body_cannot_add_a_line(self):
        # Many probes catch their own exception and return its text, and a subject can be a plugin's file name.
        for brk in BREAKS:
            with self.subTest(brk=ascii(brk)):
                text = f"\x1b[1mx{brk}{FORGED}"
                body = doctor._body("fail", text, text, text)
                lines = _lines(_probes(**{"daemon.unit": lambda body=body: [body, body]}))
                self.assertEqual(len(lines), len(doctor._IDS) - 1 + 4)  # two rows, each with its next: line
                self.assertNotIn(FORGED, lines)
                self.assertEqual([line for line in lines if CONTROLS.search(line)], [])

    def test_the_json_report_is_clean_too(self):
        report = doctor.run(_probes(**{"daemon.unit": _raiser(RuntimeError("a\x1b[31m\nb"))}))
        shown = {row["id"]: row for row in json.loads(json.dumps(report))["checks"]}
        self.assertEqual(shown["daemon.unit"]["detail"], "RuntimeError: a b")
        self.assertIsNone(shown["daemon.unit"]["subject"])
        self.assertIsNone(shown["daemon.unit"]["fix"])

    def test_the_report_keeps_a_returned_body_as_it_is(self):
        # The report is data: a path is not altered, and the --json renderers escape it. Only ``text`` cleans it.
        body = doctor._body("ok", "/srv/a  b\n", "see\t/srv/a  b", "\x1b[31mcodex")
        row = doctor._invoke("daemon.unit", {"daemon.unit": lambda: body})[0]
        self.assertEqual(row, {"id": "daemon.unit", **body})
        self.assertEqual(doctor.text({"checks": [row]}), "daemon.unit (codex): ok  /srv/a  b\n  next: see /srv/a  b\n")

    def test_paths_that_differ_only_in_spaces_print_differently(self):
        shown = set()
        paths = ("/srv/a b", "/srv/a  b", "/srv/a\u3000b", "/srv/a\u00a0b", "/srv/a\u2003b", "/srv/a b ", " /srv/a b")
        for path in paths:
            with self.subTest(path=ascii(path)):
                row = doctor._row("store.ledger", "ok", path, path, path)
                printed = doctor.text({"checks": [row]})
                self.assertEqual(printed, f"store.ledger ({path}): ok  {path}\n  next: {path}\n")
                self.assertEqual(len(printed.splitlines()), 2)
                shown.add(printed)
        self.assertEqual(len(shown), len(paths))

    def test_a_subject_or_step_with_nothing_to_show_prints_no_decoration(self):
        for empty in ("", "\x1b[0m", "\x1b]0;a\tb\x07", "\x00", "\r\n\t", " ", " \x1b[0m\n "):
            with self.subTest(empty=ascii(empty)):
                row = doctor._row("daemon.unit", "ok", "fine", empty, empty)
                self.assertEqual(doctor.text({"checks": [row]}), "daemon.unit: ok  fine\n")

    def test_a_report_with_no_rows_prints_nothing(self):
        for report in ({"checks": []}, {}, None):
            with self.subTest(report=report):
                self.assertEqual(doctor.text(report), "")

    def test_an_unknown_state_is_still_unknown(self):
        for state in ("passed", "ok\n" + FORGED, None):
            with self.subTest(state=state):
                self.assertEqual(doctor._coerce("daemon.unit", {"state": state, "detail": "d"})["state"], "unknown")


class TerminalSequenceTests(unittest.TestCase):
    def test_each_sequence_is_removed_whole(self):
        for raw, left in SEQUENCES:
            with self.subTest(raw=ascii(raw)):
                self.assertEqual(doctor._one_line(raw), left)

    def test_every_c0_and_c1_control_is_removed_or_a_space(self):
        for code in (*range(0x20), *range(0x7F, 0xA0)):
            with self.subTest(code=hex(code)):
                shown = doctor._one_line(f"a{chr(code)} b")
                self.assertIsNone(CONTROLS.search(shown), ascii(shown))
                self.assertTrue(shown.startswith("a"), ascii(shown))

    def test_a_removal_does_not_build_a_new_sequence(self):
        for raw in ("\x1b\x1b[0m[31mx", "\x1b\x00[31mx", "\x1b\n[31mx", "\x9b\x9b0m31mx", "\x1b[\x1b[0m31mx"):
            with self.subTest(raw=ascii(raw)):
                shown = doctor._one_line(raw)
                self.assertIsNone(CONTROLS.search(shown), ascii(shown))
                self.assertEqual(doctor._one_line(shown), shown)

    def test_an_unterminated_string_does_not_hide_the_text_after_it(self):
        for raw in ("\x1b]0;disk is full", "\x9d0;disk is full", "\x1bPdisk is full",
                    "\x1b]0;t\ndisk is full\n\x1b]0;u\x07", "\x1b]0;t\tdisk is full\x1b[0m"):
            with self.subTest(raw=ascii(raw)):
                shown = doctor._one_line(raw)
                self.assertIn("disk is full", shown)
                self.assertIsNone(CONTROLS.search(shown), ascii(shown))

    def test_the_limit_counts_what_is_shown(self):
        self.assertEqual(doctor._one_line("\x1b[31m" * 100 + "x" * 300), "x" * 200)
        self.assertEqual(doctor._one_line("\x1b[31mabcdef", 3), "abc")

    def test_plain_text_is_unchanged(self):
        for plain in ("codex-cli 0.41.0", "2.1.306 (Claude Code)", "a [31m b", "caf\u00e9 \u4e2d\u6587 ~!@[]\\^_"):
            with self.subTest(plain=ascii(plain)):
                self.assertEqual(doctor._one_line(plain), plain)

    def test_only_line_breaks_and_tabs_become_a_space(self):
        for brk in (*BREAKS, "\t", "\x1f", "\n\n\t"):
            with self.subTest(brk=ascii(brk)):
                self.assertEqual(doctor._one_line(f"{brk}a{brk}b{brk}"), "a b")
        for plain in ("/srv/a  b", "/srv/a\u3000b", " a "):
            with self.subTest(plain=ascii(plain)):
                self.assertEqual(doctor._one_line(plain), plain)
        self.assertEqual(doctor._one_line("  a \t b\n c "), "  a   b  c ")


class EngineVersionTests(unittest.TestCase):
    def _detail(self, stdout="", stderr=""):
        done = subprocess.CompletedProcess(["fake"], 0, stdout, stderr)
        with mock.patch.object(doctor.subprocess, "run", return_value=done):
            row = doctor._version("codex", "/fake/bin/codex")
        self.assertEqual((row["state"], row["subject"]), ("ok", "codex"))
        return row["detail"]

    def test_version_output_reaches_no_terminal_sequence(self):
        hostile = "\x1b]0;owned\x07\x1b[32mcodex\x1b[0m 1.2.3\x08\x9b2J\n"
        self.assertEqual(self._detail(stdout=hostile), "codex 1.2.3")
        self.assertEqual(self._detail(stderr=hostile), "codex 1.2.3")

    def test_a_version_of_only_sequences_is_no_version_text(self):
        self.assertEqual(self._detail(stdout="\x1b[2J\x1b[H\x00\n"), "no version text")

    def test_a_break_inside_a_control_string_does_not_split_it(self):
        # The first line is chosen after the sequences go, or half of a title would be shown as the version.
        for brk in ("\t", *BREAKS[:5]):
            with self.subTest(brk=ascii(brk)):
                hostile = f"\x1b]0;build{brk}info\x1b\\codex 1.2.3 \nmore\n"
                self.assertEqual(self._detail(stdout=hostile), "codex 1.2.3")

    def test_manager_error_output_is_cleaned_before_its_first_line_is_chosen(self):
        done = subprocess.CompletedProcess(["fake"], 1, "", "\x1b]0;a\nb\x07\x1b[31mno bus\x1b[0m\nmore\n")
        with (mock.patch.object(doctor, "_injected_home", return_value=(False, None)),
              mock.patch.object(doctor.subprocess, "run", return_value=done)):
            row = doctor._probe_user_manager()
        self.assertEqual((row["state"], row["detail"]), ("unknown", "systemd user manager: no bus"))

    def test_a_break_inside_a_control_string_does_not_hide_the_manager_state(self):
        expected = (("running", "ok"), ("degraded", "warn"), ("maintenance", "fail"), ("starting", "unknown"))
        for brk in ("\r", "\n", "\r\n"):
            for word, state in expected:
                with self.subTest(brk=ascii(brk), word=word):
                    done = subprocess.CompletedProcess(["fake"], 1, f"\x1b]0;build{brk}info\x1b\\{word}\n", "")
                    with (mock.patch.object(doctor, "_injected_home", return_value=(False, None)),
                          mock.patch.object(doctor.subprocess, "run", return_value=done)):
                        row = doctor._probe_user_manager()
                        report = doctor.run(_probes(**{"systemd.user_manager": doctor._probe_user_manager}))
                    self.assertEqual((row["state"], row["detail"]), (state, f"systemd user manager is {word}"))
                    self.assertEqual(doctor.exit_code(report), int(state == "fail"))


if __name__ == "__main__":
    unittest.main()
