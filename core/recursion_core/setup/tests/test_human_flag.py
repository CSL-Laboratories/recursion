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
