"""Exercise both console scripts through their shared main() and real process exits.

Each invocation owns its argv, streams, audit hook and home. In particular,
--human can swap stdout without racing a second launcher or the test runner.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).absolute().parents[1]
NAMES = ("recursion", "recursiond")
VERSION = "7.8.9+local.42"

# Use the standard console-script calling convention. Carry argv as ASCII JSON
# so even an interpreter with an ASCII filesystem codec sees the intended text.
# Stop on attempts, including ones that a handler might otherwise catch.
LAUNCH = r"""
import os
import sys

writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
changes = {
    "os.mkdir", "os.rmdir", "os.remove", "os.rename", "os.link", "os.symlink",
    "os.truncate", "os.chmod", "os.chown", "os.utime", "os.setxattr", "os.removexattr",
    "os.exec", "os.spawn", "os.posix_spawn", "os.system", "os.fork", "subprocess.Popen",
}

def guard(event, args):
    if (event in changes or event.startswith("socket.") or
            (event == "open" and args[2] & writes)):
        os.write(2, ("unexpected operation: " + event + "\n").encode("ascii"))
        os._exit(86)

sys.addaudithook(guard)
import json
from recursion_core import _entrypoints as entry

argv, platform, narrow, check_state = json.loads(sys.argv[1])
sys.argv = argv
if narrow:
    if (sys.flags.utf8_mode, sys.stdout.encoding, sys.stdout.errors, sys.stderr.encoding) != (
        0, "ascii", "strict", "ascii"
    ):
        raise RuntimeError("expected narrow pipes")
if platform and platform != sys.platform:
    # Bind argparse's terminal helpers to the native OS before selecting
    # another platform for dispatch (including the simulate() runner).
    import shutil
    sys.platform = platform
if check_state:
    # Do not query desktop permissions or display devices on the host.
    from recursion_core.daemon import crossos_runtime
    crossos_runtime._doctor_desktop = lambda: {
        "id": "host.desktop", "state": "warn", "detail": "headless", "data": {}
    }

try:
    status = entry.main()
except SystemExit as exc:
    raise AssertionError("main must return the exit status") from exc
if type(status) is not int or status not in (0, 1, 2):
    raise AssertionError(status)
raise SystemExit(status)
"""


def invoke(name, args, *, stdin="", platform=None, narrow=False, bad_state=False,
           check_state=False, metadata=False):
    with tempfile.TemporaryDirectory() as home:
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        env.update(
            HOME=home, USERPROFILE=home, APPDATA=home, LOCALAPPDATA=home,
            TMP=home, TEMP=home, TMPDIR=home, LC_ALL="C", NO_COLOR="1",
            COLUMNS="100", PYTHONPATH=str(ROOT / "core"), PYTHONCOERCECLOCALE="0",
        )
        for key in ("CONFIG_HOME", "DATA_HOME", "STATE_HOME", "CACHE_HOME", "RUNTIME_DIR"):
            env["XDG_" + key] = os.path.join(home, key)
        if bad_state:
            env["XDG_STATE_HOME"] = os.path.join(home, ".", "state")
        if metadata:
            info = Path(home, f"csl_recursion-{VERSION}.dist-info")
            info.mkdir()
            (info / "METADATA").write_bytes(f"Name: csl-recursion\nVersion: {VERSION}\n".encode("ascii"))
            env["PYTHONPATH"] = home + os.pathsep + env["PYTHONPATH"]
        if check_state:
            Path(home, "Recursion").write_bytes(b"file in place of a directory")
        mode = 0 if narrow else sys.flags.utf8_mode
        if narrow:
            env["PYTHONIOENCODING"] = "ascii:strict"
        request = json.dumps(([name, *args], platform, narrow, check_state))
        return subprocess.run(
            [sys.executable, "-B", "-P", "-S", "-X", f"utf8={mode}", "-c", LAUNCH, request],
            cwd=home, env=env, input=stdin.encode("ascii"), capture_output=True, timeout=6,
        )


class EntryContracts(unittest.TestCase):
    def both(self, args, status, **options):
        """Check the actual exit, stream routing and line endings for each name."""
        with ThreadPoolExecutor(max_workers=2) as workers:
            jobs = {name: workers.submit(invoke, name, args, **options) for name in NAMES}
        outputs = {}
        for name, job in jobs.items():
            result = job.result()
            out, err = result.stdout, result.stderr
            context = (name, args, out, err)
            self.assertEqual(result.returncode, status, context)
            self.assertEqual(out if status == 2 else err, b"", context)
            data = err if status == 2 else out
            self.assertTrue(data.endswith(b"\n"), context)
            self.assertTrue(data.isascii(), context)
            self.assertNotIn(b"Traceback", data)
            self.assertNotIn(b"\x1b", data)
            outputs[name] = data.decode("ascii").replace("\r\n", "\n")
        return outputs

    def usage(self, args, *tokens, **options):
        for error in self.both(args, 2, **options).values():
            self.assertTrue(error.startswith("usage error: "), error)
            self.assertEqual(len(error.splitlines()), 1, error)
            for token in tokens:
                self.assertIn(token, error)

    def objects(self, args, status=1, **options):
        answers = {}
        for name, output in self.both(args, status, **options).items():
            self.assertEqual(len(output.splitlines()), 1, output)
            answer = json.loads(output)
            self.assertIsInstance(answer, dict)
            answers[name] = answer
        return answers

    def test_console_scripts_share_the_tested_callable(self):
        with (ROOT / "pyproject.toml").open("rb") as stream:
            scripts = tomllib.load(stream)["project"]["scripts"]
        for name in NAMES:
            self.assertEqual(scripts[name], "recursion_core._entrypoints:main")

    def test_no_command_usage_names_the_launcher(self):
        for name, error in self.both(["--human"], 2, narrow=True).items():
            usage, reason = error.splitlines()
            self.assertTrue(usage.startswith(f"usage: {name} "), usage)
            self.assertIn("command", usage)
            self.assertEqual(reason, "usage error: a command is required")

    def test_unknown_command_wins_over_trailing_help(self):
        self.usage(["--human", "doc\u2603\x1b[0m\nnext", "--help"], "command", "invalid choice",
                   r"doc\u2603\x1b[0m\nnext", narrow=True)

    def test_unknown_leading_option_is_printable_on_ascii_stderr(self):
        self.usage(["--human", "--mode=\u03bb", "local-doctor", "-h"],
                   r"unrecognized option --mode=\u03bb", narrow=True)

    def test_version_reads_dist_metadata_even_through_human_and_tui(self):
        for args in (["--version"], ["--human", "--version"], ["tui", "--version"]):
            with self.subTest(args=args):
                outputs = self.both(args, 0, metadata=True, narrow=True)
                for text in outputs.values():
                    self.assertEqual(text, VERSION + "\n")

    def test_human_version_rejects_help_and_json(self):
        for flag in ("--help", "--json"):
            with self.subTest(flag=flag):
                self.usage(["--human", "--version", flag], "--version takes no other arguments")

    def test_short_and_long_help_agree_after_human(self):
        short = self.both(["--human", "-h"], 0, narrow=True)
        self.assertEqual(short, self.both(["--human", "--help"], 0, narrow=True))
        for name, text in short.items():
            self.assertTrue(text.startswith(f"usage: {name} "), text)
            for command in ("local-doctor", "local-serve", "explain"):
                self.assertRegex(text, rf"(?m)^\s+{command}\s+")

    def test_local_serve_help_uses_the_runtime_parser(self):
        short = self.both(["local-serve", "-h"], 0, narrow=True)
        self.assertEqual(short, self.both(["local-serve", "--help"], 0))
        for name, text in short.items():
            self.assertTrue(text.startswith(f"usage: {name} local-serve "), text)
            for flag in ("--routes", "--config-dir", "--gui-port", "--once"):
                self.assertIn(flag, text)

    def test_human_conflicts_before_forwarding_help_or_options(self):
        for command in ("serve", "local-serve", "tui"):
            with self.subTest(command=command):
                self.usage(["--human", command, "-h"], f"--human does not apply to {command}")
        self.usage(["--human", "--human", "local-doctor", "-h"], "unrecognized option --human")

    def test_required_linux_arguments(self):
        for args, field in ((["import", "--dry-run"], "--from"), (["--human", "explain"], "code")):
            with self.subTest(args=args):
                self.usage(args, "required", field, platform="linux")
        self.usage(["import", "--from", "--dry-run"], "--from", "expected one argument", platform="linux")

    def test_import_choice_and_missing_dry_run_are_different_errors(self):
        self.usage(["import", "--from=editor", "--dry-run"], "--from", "invalid choice",
                   "editor", "codex", "claude", "cursor", platform="linux")
        for answer in self.objects(["import", "--from=cursor"], platform="linux").values():
            self.assertEqual(answer, {
                "code": "dry_run_required", "detail": "this command prints a proposal and writes nothing",
            })

    def test_local_serve_option_errors_before_startup(self):
        cases = (
            (["--gui-port=-1"], "--gui-port", "between 0 and 65535"),
            (["--with-gui", "--gui-port", "65536"], "--gui-port", "between 0 and 65535"),
            (["--gui-port=auto"], "--gui-port", "invalid int value"),
            (["--transport", "tcp"], "--transport", "invalid choice"),
            (["--routes", "--once"], "--routes", "expected one argument"),
        )
        for tail, flag, reason in cases:
            with self.subTest(tail=tail):
                self.usage(["local-serve", *tail], flag, reason)

    def test_json_does_not_turn_parse_errors_into_reports(self):
        self.usage(["--human", "local-doctor", "--json", "--runtime-dir"],
                   "--runtime-dir", "expected one argument", narrow=True)
        self.usage(["local-doctor", "--json=false"], "--json", "false")
        self.usage(["observe", "--json", "--human"], "unrecognized arguments", "--human", platform="linux")

    def test_doctor_state_dir_is_only_an_option_off_linux(self):
        # Pass the runner platform through even when the new interpreter
        # would otherwise see the POSIX host under simulated Windows.
        reason = "unrecognized arguments" if sys.platform.startswith("linux") else "expected one argument"
        self.usage(["doctor", "--json", "--state-dir"], "--state-dir", reason, platform=sys.platform)

    def test_local_doctor_json_rejects_a_file_as_state_directory(self):
        answers = self.objects(["local-doctor", "--json", "--state-dir", "Recursion"],
                               check_state=True, narrow=True)
        for report in answers.values():
            self.assertEqual(report["schema"], "recursion.crossos_doctor.v1")
            self.assertIs(report["ok"], False)
            rows = [row for row in report["checks"] if row["id"] == "host.persistence"]
            self.assertEqual(len(rows), 1)
            row, = rows
            self.assertEqual(row["state"], "fail")
            self.assertIs(row["data"]["ready"], False)
            self.assertIs(row["data"]["state_root_verified"], False)
            self.assertEqual(os.path.basename(row["data"]["checked_path"]), "Recursion")
            reason = row["data"]["reason"]
            self.assertTrue(reason)
            self.assertIn(reason, row["detail"])
            if os.path.sep == "/":
                self.assertEqual(reason, "not_a_directory")

    def test_observe_json_refuses_malformed_state_home_before_probes(self):
        answers = self.objects(["observe", "--json"], platform="linux", bad_state=True, narrow=True)
        for answer in answers.values():
            self.assertEqual(answer, {
                "code": "state_home_unknown",
                "detail": "XDG_STATE_HOME holds a '.' or '..' part, so no record was written",
            })

    def test_human_observe_renders_json_and_keeps_the_refusal_status(self):
        outputs = self.both(["--human", "observe", "--json"], 1, platform="linux",
                            bad_state=True, narrow=True)
        for text in outputs.values():
            self.assertEqual(text.splitlines()[0], "Refused: state_home_unknown")
            self.assertIn("Detail: XDG_STATE_HOME holds a '.' or '..' part", text)

    def test_platform_refusal_precedes_observe_validation(self):
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                answers = self.objects(["observe", "--json"], platform=platform, bad_state=True)
                for name, answer in answers.items():
                    self.assertEqual(set(answer), {"code", "detail"})
                    self.assertEqual(answer["code"], "platform_unsupported")
                    self.assertIn(f"this system is {platform}.", answer["detail"])
                    self.assertIn(f"run {name} local-doctor or {name} local-serve", answer["detail"])

    def test_explain_stdin_distinguishes_bad_json_from_bad_code(self):
        cases = (
            ('[1,2]\n{"code":\n', "stdin holds no JSON object line"),
            ('{"code":"ok"}\n{"code":[]}\n', "code"),
        )
        for stdin, detail in cases:
            with self.subTest(stdin=stdin):
                answers = self.objects(["explain", "-"], platform="linux", stdin=stdin, narrow=True)
                for answer in answers.values():
                    self.assertEqual(answer, {"code": "request_invalid", "detail": detail})

    def test_explain_uses_last_object_despite_truncated_trailer(self):
        stdin = '{"code":[]}\n{"code":"ok"}\n{"code":'
        for answer in self.objects(["explain", "-"], 0, platform="linux", stdin=stdin).values():
            self.assertEqual(answer["code"], "ok")
            self.assertEqual(answer["explained"], "ok")
            self.assertEqual(answer["next_steps"], [])

    def test_human_explain_escapes_decoded_unicode_and_controls_on_ascii_stdout(self):
        stdin = json.dumps({"code": "ok", "detail": "\u2603\x1b[0m\nnext"}) + "\n"
        outputs = self.both(["--human", "explain", "-"], 0, platform="linux", stdin=stdin, narrow=True)
        for text in outputs.values():
            self.assertEqual(text.splitlines(), ["OK: ok", r"  detail: \u2603\u001b[0m\nnext"])


if __name__ == "__main__":
    unittest.main()
