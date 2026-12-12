"""The packaged ``recursion-control`` carries the ``approval`` family (seam S2) and leaves the five as they were.

``cli.shipped_commands()`` is the frozen table the packaged command passes; ``cli.main`` with no table parses the
five exactly as before. The family module is imported when a command runs, never when the CLI module is.
"""

from __future__ import annotations

import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.approvals import hooks as approvals_hooks
from recursion_core.control import cli
from recursion_core.control import __main__ as control_entry
from recursion_core.control.hooks import Hooks
from recursion_core.control.tests.test_adv2_tui import POSIX, POSIX_ONLY, Daemon

CORE = pathlib.Path(__file__).resolve().parents[3]


class FakeAPI:
    def __init__(self, answer: dict) -> None:
        self.answer, self.calls = answer, []

    def call(self, method: str, params: dict) -> dict:
        self.calls.append((method, params))
        return self.answer


def run(argv, api, commands=None):
    out, err = io.StringIO(), io.StringIO()
    if commands is None:
        code = cli.main(argv, api, out, err)
    else:
        code = cli.main(argv, api, out, err, commands=commands)
    return code, out.getvalue(), err.getvalue()


def entry(argv, runtime):
    """The packaged entry (``python -m recursion_core.control``) against the socket under ``runtime``."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}), \
            mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
        code = control_entry.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class ApprovalFamilyTests(unittest.TestCase):
    def test_list_sends_approval_list_and_prints_the_answer(self):  # T-W1-1
        answer = {"code": "ok", "approvals": []}
        api = FakeAPI(answer)
        code, out, err = run(["approval", "list", "--state", "pending"], api, cli.shipped_commands())
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(api.calls, [("approval.list", {"state": "pending"})])
        self.assertEqual(out, json.dumps(answer, sort_keys=True) + "\n")

    def test_open_prints_the_lines_then_revision_digest_and_state(self):  # T-W1-2
        api = FakeAPI({"code": "ok", "approval": {
            "rendered": [{"trust": "trusted", "text": "Run the tool?"}, {"trust": "untrusted", "text": "rm -rf x"}],
            "revision": 3, "digest": "d", "state": "pending"}})
        code, out, err = run(["approval", "open", "a1"], api, cli.shipped_commands())
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines(), ["Run the tool?", "  | rm -rf x", "revision: 3", "digest: d",
                                            "state: pending"])
        (method, params), = api.calls
        self.assertEqual(method, "approval.open")
        self.assertEqual((params["surface"], params["approval_id"]), ("cli", "a1"))
        self.assertRegex(params["command_id"], r"^cli-[0-9a-f]{32}$")

    def test_answer_sends_revision_digest_and_answer(self):  # T-W1-3
        api = FakeAPI({"code": "ok", "approval": {"state": "denied"}})
        code, out, err = run(["approval", "answer", "a1", "deny", "--revision", "3", "--digest", "d"], api,
                             cli.shipped_commands())
        self.assertEqual((code, err), (0, ""))
        (method, params), = api.calls
        self.assertEqual(method, "approval.answer")
        self.assertEqual((params["expected_revision"], params["digest"], params["answer"]), (3, "d", "deny"))
        shown = json.loads(out)
        self.assertEqual(shown["state"], "denied")
        self.assertNotIn("approval", shown)

    def test_a_refused_answer_goes_to_stderr_with_exit_one(self):  # T-W1-3
        refusal = {"code": "conflict", "detail": "digest_mismatch"}
        code, out, err = run(["approval", "answer", "a1", "approve", "--revision", "3", "--digest", "x"],
                             FakeAPI(refusal), cli.shipped_commands())
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err), refusal)

    def test_the_table_is_what_the_approvals_registrant_registers(self):  # T-W1-6
        hooks = Hooks()
        approvals_hooks.register(hooks)
        hooks.freeze()
        self.assertEqual(hooks.commands.names(), cli.shipped_commands().names())

    def test_the_five_answer_the_same_with_the_table(self):  # T-W1-7
        argvs = (["list"], ["status", "run-1"], ["stop", "run-9"],
                 ["start", "--tenant", "t", "--engine", "codex", "--prompt", "hi", "--client-key", "k"],
                 ["conditions"])
        for argv in argvs:
            with self.subTest(argv=argv):
                bare, table = FakeAPI({"code": "ok", "runs": []}), FakeAPI({"code": "ok", "runs": []})
                self.assertEqual(run(argv, bare), run(argv, table, cli.shipped_commands()))
                self.assertEqual(bare.calls, table.calls)

    def test_without_a_table_approval_is_a_usage_error(self):  # T-W1-8
        api = FakeAPI({"code": "ok"})
        code, out, err = run(["approval", "list"], api)
        self.assertEqual((code, out, api.calls), (cli.EXIT_USAGE, "", []))
        self.assertIn("invalid choice", err)

    def test_there_is_no_show_or_allow_verb(self):  # T-W1-10
        for argv in (["approval", "show", "a1"], ["approval", "allow", "a1"], ["approval"]):
            with self.subTest(argv=argv):
                api = FakeAPI({"code": "ok"})
                code, out, err = run(argv, api, cli.shipped_commands())
                self.assertEqual((code, out, api.calls), (cli.EXIT_USAGE, "", []))
                self.assertTrue(err.startswith("usage error: "), err)


@unittest.skipUnless(POSIX, POSIX_ONLY)
class PackagedEntryTests(unittest.TestCase):
    def setUp(self):
        self.runtime = pathlib.Path(tempfile.mkdtemp(prefix="rc-cli-cmd-"))
        os.chmod(self.runtime, 0o700)
        self.addCleanup(shutil.rmtree, self.runtime, True)

    def test_the_packaged_entry_sends_approval_list_to_the_daemon(self):  # T-W1-4
        daemon = Daemon(self.runtime, reply=lambda message: {"code": "ok", "approvals": []})
        self.addCleanup(daemon.close)
        code, out, err = entry(["approval", "list"], self.runtime)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["code"], "ok")
        self.assertEqual(daemon.seen, ["approval.list"])

    def test_with_no_daemon_the_entry_answers_unavailable_without_a_traceback(self):  # T-W1-5
        code, out, err = entry(["approval", "list"], self.runtime)
        self.assertEqual((code, err), (1, ""))
        answer = json.loads(out)
        self.assertEqual(answer["code"], "control_api_unavailable")
        self.assertIs(answer["delivered"], False)
        self.assertNotIn("Traceback", out + err)


class LazyFamilyImportTests(unittest.TestCase):
    def test_importing_the_entry_imports_no_family_module(self):  # T-W1-9
        script = ("import json, sys\nsys.path.insert(0, %r)\nimport recursion_core.control.__main__\n"
                  "print(json.dumps({name: name in sys.modules for name in "
                  "('recursion_core.control.commands.approval', 'secrets')}))" % str(CORE))
        done = subprocess.run([sys.executable, "-S", "-B", "-c", script], capture_output=True, text=True,
                              cwd=str(CORE), timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]),
                         {"recursion_core.control.commands.approval": False, "secrets": False})

    def test_the_family_import_is_inside_shipped_commands(self):  # T-W1-9, the source form
        source = pathlib.Path(cli.__file__).read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"^from recursion_core\.control\.commands", source, re.M))
        self.assertIsNone(re.search(r"^import recursion_core\.control\.commands", source, re.M))


if __name__ == "__main__":
    unittest.main()
