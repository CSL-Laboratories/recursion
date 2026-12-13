"""recursiond --human and recursiond explain: additive only; without --human every byte is as before."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core import _entrypoints as entry

CORE = os.path.dirname(os.path.dirname(os.path.abspath(entry.__file__)))
PAYLOAD = json.dumps({"code": "unconfirmed", "detail": "the control socket did not answer within 5 seconds",
                      "socket": "/run/user/1000/recursion/control.sock"}, sort_keys=True) + "\n"


def _main(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch.object(sys, "stdin", io.StringIO(stdin)):
        code = entry.main(argv)
    return code, out.getvalue(), err.getvalue()


def _prints(payload, status):
    return lambda *a, **k: (sys.stdout.write(payload), status)[1]


class ByteIdentityTests(unittest.TestCase):
    CASES = ((["up"], "recursion_core.setup.up.command"),
             (["provision"], "recursion_core.control.commands.setup.provision_command"),
             (["observe"], "recursion_core.setup.observe.command"),
             (["import", "--from", "codex", "--dry-run"], "recursion_core.setup.import_.command"))

    def test_without_human_the_output_is_the_handlers_bytes(self):
        for argv, target in self.CASES:
            with self.subTest(argv=argv), mock.patch.object(entry, "_linux", return_value=True), \
                    mock.patch(target, side_effect=_prints(PAYLOAD, 1)):
                self.assertEqual(_main(argv), (1, PAYLOAD, ""))

    def test_without_human_install_is_dispatch_verbatim(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.control.commands.setup.dispatch",
                           side_effect=lambda args, client: (args.out.write(PAYLOAD), 1)[1]):
            self.assertEqual(_main(["install"]), (1, PAYLOAD, ""))

    def test_without_human_the_platform_refusal_is_json(self):
        with mock.patch.object(entry, "_linux", return_value=False):
            code, out, _ = _main(["up"])
        self.assertEqual((code, json.loads(out)["code"]), (1, "platform_unsupported"))


class HumanTests(unittest.TestCase):
    def test_human_renders_the_same_answer_with_the_same_status(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.up.command", side_effect=_prints(PAYLOAD, 1)):
            code, out, _ = _main(["--human", "up"])
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("Refused: unconfirmed\n"), out)
        self.assertIn("systemctl --user status recursion-daemon.service", out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)

    def test_human_renders_dispatch_output_too(self):
        refusal = json.dumps({"action": "install", "code": "config_home_elsewhere", "detail": "d"}) + "\n"
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.control.commands.setup.dispatch",
                           side_effect=lambda args, client: (args.out.write(refusal), 1)[1]):
            code, out, _ = _main(["--human", "install"])
        self.assertEqual(code, 1)
        self.assertIn("env -u XDG_CONFIG_HOME recursiond install", out)

    def test_human_keeps_a_text_line_as_it_was(self):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.doctor.run", return_value={"checks": []}), \
                mock.patch("recursion_core.setup.doctor.text", return_value="platform.linux: ok  linux\n"), \
                mock.patch("recursion_core.setup.doctor.exit_code", return_value=0):
            self.assertEqual(_main(["--human", "doctor"])[:2], (0, "platform.linux: ok  linux\n"))

    def test_human_off_linux_is_a_human_platform_refusal(self):
        with mock.patch.object(entry, "_linux", return_value=False):
            code, out, _ = _main(["--human", "up"])
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("Refused: platform_unsupported"))
        with self.assertRaises(json.JSONDecodeError):
            json.loads(out)

    def test_human_does_not_apply_to_serve_or_tui(self):
        for word in ("serve", "tui"):
            with self.subTest(word=word), mock.patch("os.execv") as execv, \
                    mock.patch("recursion_core.control.tui.main", side_effect=AssertionError("tui ran")):
                code, out, err = _main(["--human", word])
            self.assertEqual((code, out), (2, ""))
            self.assertIn("--human does not apply to " + word, err)
            execv.assert_not_called()

    def test_human_alone_is_still_a_usage_error(self):
        with mock.patch.object(entry, "_linux", return_value=True):
            self.assertEqual(_main(["--human"])[0], 2)

    def test_human_import_and_observe_preserve_complete_structured_payloads(self):
        folders = [{"path": f"/home/operator/workspace/project-folder-{index:02d}", "kind": "project"}
                   for index in range(10)]
        proposal = json.dumps({"code": "ok", "proposal": {"source": "codex", "folders": folders}},
                              sort_keys=True) + "\n"
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.import_.command", side_effect=_prints(proposal, 0)):
            code, out, _ = _main(["--human", "import", "--from", "codex", "--dry-run"])
        self.assertEqual(code, 0)
        for folder in folders:
            self.assertIn(folder["path"], out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)
        root = "/home/operator/workspace/project-folder-00"
        note = "read only; no content is copied and nothing is written back to this source"
        sources = [{"id": name, "files": [{"path": f"{root}/.{name}/file-{row}.json", "state": "present",
                                           "note": note} for row in range(2)],
                    "summary": f"{name} settings were found in this folder"}
                   for name in ("claude", "codex", "cursor", "git", "instructions")]
        report = json.dumps({"code": "ok", "sources": sources}, sort_keys=True) + "\n"
        self.assertGreater(len(report), 2000)
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.observe.command", side_effect=_prints(report, 0)):
            code, out, _ = _main(["--human", "observe"])
        self.assertEqual(code, 0)
        for source in sources:
            self.assertIn(source["id"], out)
            for row in source["files"]:
                self.assertIn(row["path"], out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)


class ExplainTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(entry, "_linux", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_explain_a_code_is_one_json_object(self):
        code, out, _ = _main(["explain", "control_api_unavailable"])
        answer = json.loads(out)
        self.assertEqual((code, answer["code"], answer["explained"]), (0, "ok", "control_api_unavailable"))
        self.assertIn("recursiond up", answer["next_steps"])

    def test_explain_an_unknown_code_is_code_unknown(self):
        code, out, _ = _main(["explain", "no_such_code"])
        self.assertEqual((code, json.loads(out)["code"]), (1, "code_unknown"))

    def test_explain_stdin_reads_the_start_error(self):
        piped = json.dumps({"code": "start_failed", "run_id": "run-1",
                            "start_error": {"code": "route_not_configured", "detail": "codex"}})
        self.assertEqual(json.loads(_main(["explain", "-"], piped)[1])["explained"], "route_not_configured")

    def test_human_explain_stdin_is_text_naming_the_next_command(self):
        code, out, _ = _main(["--human", "explain", "-"], '{"code": "control_api_unavailable"}\n')
        self.assertEqual(code, 0)
        self.assertIn("recursiond up", out)
        self.assertFalse(any(line.startswith("{") for line in out.splitlines()))

    def test_explain_stdin_is_bounded(self):
        code, out, _ = _main(["explain", "-"], "{" + " " * 70000)
        self.assertEqual((code, json.loads(out)["code"]), (1, "request_invalid"))

    def test_help_lists_explain_once_and_keeps_every_other_row(self):
        names = [row[0] for row in entry.SUBCOMMANDS]
        self.assertEqual(names.count("explain"), 1)
        self.assertEqual(len(names), len(set(names)))
        self.assertLessEqual({"doctor", "observe", "import", "provision", "up"}, set(names))
        help_text = _main(["--help"])[1]
        self.assertEqual([help_text.count(f"\n    {n} ") for n in ("observe", "doctor", "explain")], [1, 1, 1])


class ModuleSetTests(unittest.TestCase):
    def _loaded(self, argv):
        code = ("import json, sys; from unittest import mock; import recursion_core._entrypoints as e; "
                f"mock.patch.object(e, '_linux', return_value=True).start(); e.main({argv!r}); "
                "print(json.dumps('recursion_core.control.recovery' in sys.modules), file=sys.stderr)")
        with tempfile.TemporaryDirectory() as cwd:
            done = subprocess.run([sys.executable, "-B", "-c", code], cwd=cwd, capture_output=True, text=True,
                                  env={**{k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
                                       "PYTHONPATH": CORE})
        return json.loads(done.stderr.strip().splitlines()[-1])

    def test_recovery_is_loaded_only_when_asked_for(self):
        self.assertFalse(self._loaded(["--help"]))
        self.assertTrue(self._loaded(["explain", "run_unknown"]))


class HumanDoctorJsonTests(unittest.TestCase):
    """recursiond --human doctor --json [--show-remediation]: each check keeps its subject, and the remediation
    the flag asked for is printed whole and escaped."""

    ADAPTERS = (("codex", "default_enabled"), ("claude", "partial"), ("gemini", "hardened"),
                ("opencode", "default_enabled"))

    def _report(self, *extra):
        from recursion_core.setup import adapter_posture as posture
        from recursion_core.setup import doctor
        postures = [{"adapter": name, "status": status, "signals": ["analytics on"], "note": ""}
                    for name, status in self.ADAPTERS]
        checks = [doctor._coerce(posture.CHECK_ID, body) for body in posture.rows(postures)]
        checks.append(doctor._coerce("platform.linux", {"state": "ok", "detail": "linux"}))
        checks.extend(doctor._coerce(posture.CHECK_ID, body) for body in extra)
        return {"checks": checks}

    def _run(self, argv, report):
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch("recursion_core.setup.doctor.run", return_value=report):
            return _main(argv)

    def test_each_adapter_check_keeps_its_subject(self):
        from recursion_core.setup import doctor
        report = self._report()
        code, out, err = self._run(["--human", "doctor", "--json"], report)
        self.assertEqual((code, err), (doctor.exit_code(report), ""))
        lines = out.splitlines()
        for name, status in self.ADAPTERS:
            with self.subTest(adapter=name):
                found = [line for line in lines if line.startswith("adapter.telemetry (%s): " % name)]
                self.assertEqual(len(found), 1, out)
                self.assertIn("  posture " + status, found[0])
        self.assertIn("platform.linux: ok  linux", lines)
        self.assertEqual(out, doctor.text(report))
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)

    def test_a_hostile_subject_is_escaped(self):
        hostile = {"state": "warn", "detail": "posture partial", "subject": "\x1b[31mcodex" + chr(0x202E) + "\n"}
        code, out, _ = self._run(["--human", "doctor", "--json"], self._report(hostile))
        self.assertIn("adapter.telemetry (\\u001b[31mcodex\\u202e\\n): warn  posture partial\n", out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)

    def test_show_remediation_prints_every_entry_the_flag_asked_for(self):
        from recursion_core.control import recovery
        from recursion_core.setup import adapter_posture as posture
        from recursion_core.setup import doctor
        report = self._report()
        found = posture.remediation(report)
        self.assertEqual([item["adapter"] for item in found["adapters"]], ["codex", "claude", "opencode"])
        code, out, err = self._run(["--human", "doctor", "--json", "--show-remediation"], report)
        self.assertEqual((code, err), (doctor.exit_code(report), ""))
        self.assertTrue(out.startswith(doctor.text(report) + "remediation:\n"), out)
        self.assertIn("  note: " + recovery.safe(found["note"], None) + "\n", out)
        for item in found["adapters"]:
            with self.subTest(adapter=item["adapter"]):
                self.assertIn("    - adapter: %s\n" % item["adapter"], out)
                self.assertIn("      snippet: " + recovery.safe(item["snippet"], None) + "\n", out)
                self.assertIn("      note: " + recovery.safe(item["note"], None) + "\n", out)
                self.assertIn("      status: " + item["status"] + "\n", out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)
        _, plain, _ = self._run(["--human", "doctor", "--json"], report)
        self.assertEqual(plain, doctor.text(report))
        self.assertNotIn("remediation:\n", plain)
        self.assertNotIn("snippet:", plain)

    def test_a_long_multi_line_snippet_is_printed_whole_and_escaped(self):
        snippet = "".join("export ADAPTER_SWITCH_%02d=0\n" % n for n in range(40)) + "\x1b[2J" + chr(0x202E) + "\n"
        payload = {"note": "copy what you want", "adapters": [{"adapter": "codex", "status": "partial",
                                                               "snippet": snippet, "note": "n\x07"}]}
        self.assertGreater(len(snippet), 400)
        with mock.patch("recursion_core.setup.adapter_posture.remediation", return_value=payload):
            _, out, _ = self._run(["--human", "doctor", "--json", "--show-remediation"], self._report())
        line = next(line for line in out.splitlines() if line.startswith("      snippet: "))
        self.assertGreater(len(line), 400)
        self.assertTrue(line.endswith("export ADAPTER_SWITCH_39=0\\n\\u001b[2J\\u202e\\n"), line[-80:])
        self.assertEqual(line.count("\\n"), snippet.count("\n"))
        self.assertIn("      note: n\\u0007\n", out)
        self.assertTrue(out.isascii())
        for raw in ("\x1b", "\x07"):
            self.assertNotIn(raw, out)


def _hostile_answers():
    """(answer, exit status, explained code or refusal code): each field shape the explain reader must answer."""
    shapes = ([], {}, 123, True, None)
    rows = []
    for shape in shapes:
        rows.append(({"code": "start_failed", "start_error": {"code": shape}}, 0, "start_failed"))
        rows.append(({"code": "start_failed", "start_error": shape}, 0, "start_failed"))
        rows.append(({"code": "start_failed", "start_error": {"code": "route_not_configured", "detail": shape}}, 0,
                     "route_not_configured"))
        rows += [({"code": "route_not_configured", key: shape}, 0, "route_not_configured")
                 for key in ("engine", "detail", "action")]
        rows.append(({"code": shape}, 1, "request_invalid"))
    return rows


class ExplainStdinValueShapeTests(unittest.TestCase):
    """recursiond explain - and recursiond --human explain - answer an answer whose fields hold any JSON value
    with one JSON object or text and an exit status, never a traceback."""

    def setUp(self):
        patcher = mock.patch.object(entry, "_linux", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_explain_stdin_answers_every_field_shape_with_one_json_object(self):
        for answer, status, code in _hostile_answers():
            with self.subTest(answer=answer):
                got, out, err = _main(["explain", "-"], json.dumps(answer) + "\n")
                shown = json.loads(out)
                self.assertEqual((got, err), (status, ""))
                self.assertEqual(out, json.dumps(shown, sort_keys=True) + "\n")
                self.assertEqual(shown.get("explained", shown["code"]), code)

    def test_human_explain_stdin_answers_every_field_shape_with_text(self):
        for answer, status, code in _hostile_answers():
            with self.subTest(answer=answer):
                got, out, err = _main(["--human", "explain", "-"], json.dumps(answer) + "\n")
                self.assertEqual((got, err), (status, ""))
                self.assertTrue(out.startswith("Refused: "), out)
                self.assertIn(code, out.splitlines()[0])
                self.assertFalse(any(line.startswith("{") for line in out.splitlines()))
                self.assertNotIn("Traceback", out)
                self.assertTrue(out.isascii())


class ExplainStdinProcessTests(unittest.TestCase):
    """The answers from the review, piped into a real recursiond explain - process."""

    ANSWERS = ({"code": "start_failed", "start_error": {"code": []}},
               {"code": "start_failed", "start_error": {"code": {}}},
               {"code": "start_failed", "start_error": []},
               {"code": "route_not_configured", "engine": {}},
               {"code": "route_not_configured", "detail": [], "action": {}})

    def _run(self, argv, stdin):
        code = ("import sys; from unittest import mock; import recursion_core._entrypoints as e; "
                f"mock.patch.object(e, '_linux', return_value=True).start(); sys.exit(e.main({argv!r}))")
        with tempfile.TemporaryDirectory() as cwd:
            return subprocess.run([sys.executable, "-B", "-c", code], cwd=cwd, input=stdin, capture_output=True,
                                  text=True, timeout=120,
                                  env={**{k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
                                       "PYTHONPATH": CORE})

    def test_each_answer_is_json_or_text_and_never_a_traceback(self):
        for answer in self.ANSWERS:
            expected = answer["code"]
            line = json.dumps(answer) + "\n"
            with self.subTest(answer=answer, human=False):
                done = self._run(["explain", "-"], line)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                shown = json.loads(done.stdout)
                self.assertEqual((shown["code"], shown["explained"]), ("ok", expected))
            with self.subTest(answer=answer, human=True):
                done = self._run(["--human", "explain", "-"], line)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertTrue(done.stdout.startswith("Refused: %s\n" % expected), done.stdout)
                self.assertNotIn("Traceback", done.stdout)
