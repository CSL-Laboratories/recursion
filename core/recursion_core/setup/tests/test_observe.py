"""Observe local tool setup without copying secret values.

Red on the doctor-core base: ``recursion_core.setup.observe`` is not there, so each test
errors on import. Once the module exists, a run is red when a canary planted in a sign-in
store, a settings ``env`` value, or an MCP ``env`` / ``headers`` value reaches stdout or
the record, when the audit hook sees a sign-in store opened, or when a mode-000
``config.toml`` is reported absent.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import ntpath
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from unittest import skipUnless

from recursion_core import _entrypoints as entry

_CANARY_AUTH = "CANARY-AUTH-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CRED = "CANARY-CRED-7c1e9a4b-DO-NOT-LEAK"
_CANARY_ENV = "CANARY-ENV-7c1e9a4b-DO-NOT-LEAK"
_CANARY_MCP_ENV = "CANARY-MCPENV-7c1e9a4b-DO-NOT-LEAK"
_CANARY_MCP_HDR = "CANARY-MCPHDR-7c1e9a4b-DO-NOT-LEAK"
_CANARY_ARGS = "CANARY-ARGS-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CODEX = "CANARY-CODEX-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CURSOR_ENV = "CANARY-CURSENV-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CURSOR_HDR = "CANARY-CURSHDR-7c1e9a4b-DO-NOT-LEAK"
_CANARY_GIT_NAME = "CANARY-GITNAME-7c1e9a4b-DO-NOT-LEAK"
_CANARY_GIT_MAIL = "CANARY-GITEMAIL-7c1e9a4b-DO-NOT-LEAK"
_CANARY_GIT_URL = "CANARY-GITURL-7c1e9a4b-DO-NOT-LEAK"
_CANARY_AGENTS = "CANARY-AGENTS-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CLAUDE_MD = "CANARY-CLAUDEMD-7c1e9a4b-DO-NOT-LEAK"
_CANARY_SEALED = "CANARY-SEALED-7c1e9a4b-DO-NOT-LEAK"
_CANARY_RUNNER = "CANARY-RUNNER-7c1e9a4b-DO-NOT-LEAK"
_CANARY_CMD = "CANARY-CMD-7c1e9a4b-DO-NOT-LEAK"
_CANARY_LINK = "CANARY-LINK-7c1e9a4b-DO-NOT-LEAK"
_CANARIES = (
    _CANARY_AUTH, _CANARY_CRED, _CANARY_ENV, _CANARY_MCP_ENV, _CANARY_MCP_HDR, _CANARY_ARGS,
    _CANARY_CODEX, _CANARY_CURSOR_ENV, _CANARY_CURSOR_HDR, _CANARY_GIT_NAME, _CANARY_GIT_MAIL,
    _CANARY_GIT_URL, _CANARY_AGENTS, _CANARY_CLAUDE_MD, _CANARY_SEALED, _CANARY_RUNNER,
    _CANARY_CMD, _CANARY_LINK,
)
_OPENED: list = []
_HOOKED = False
_STAMP = (
    r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}Z$"
)


def _remember_open(event, args):
    if event == "open" and args:
        try:
            _OPENED.append(args[0])
        except Exception:
            return


def _watch_opens():
    global _HOOKED
    if not _HOOKED:
        sys.addaudithook(_remember_open)
        _HOOKED = True


def _observe():
    import recursion_core.setup.observe as observe
    return observe


def _write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, mode)


def _plant_denied(home):
    import recursion_core.setup.deny as deny

    for path in deny.denied_paths(home):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        leaf = os.path.basename(path)
        if leaf.startswith(".") or path.endswith(".json"):
            _write(path, _CANARY_AUTH + "\n" + _CANARY_CRED + "\n", 0o600)
        else:
            os.makedirs(path, exist_ok=True)
            _write(os.path.join(path, "secret.txt"), _CANARY_AUTH, 0o600)


def _login_ok(argv):
    if list(argv) == ["claude", "auth", "status"]:
        return 0
    if list(argv) == ["codex", "login", "status"]:
        return 1
    raise AssertionError(argv)


def _source(report, source_id):
    found = [row for row in report["sources"] if row["id"] == source_id]
    if len(found) != 1:
        raise AssertionError(f"{source_id}: {found!r}")
    return found[0]


def _by_path(report, path):
    found = [row for source in report["sources"] for row in source["files"] if row["path"] == path]
    if len(found) != 1:
        raise AssertionError(f"{path}: {found!r}")
    return found[0]


def _clean(blob):
    # The failure text stays plain: it must not repeat a planted marker.
    for canary in _CANARIES:
        if canary in blob:
            raise AssertionError("canary reached the output")


def _opened_names(opened):
    return [os.fsdecode(raw) if isinstance(raw, bytes) else str(raw) for raw in opened]


def _ends(opened, suffix):
    return any(name.endswith(suffix) for name in _opened_names(opened))


@contextlib.contextmanager
def _umask_open():
    previous = os.umask(0)
    try:
        yield
    finally:
        os.umask(previous)


class ObserveTests(unittest.TestCase):
    def _layout(self):
        root = tempfile.TemporaryDirectory(prefix="observe-")
        self.addCleanup(root.cleanup)
        home = os.path.join(root.name, "home")
        project = os.path.join(root.name, "project")
        state = os.path.join(root.name, "state")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)
        os.mkdir(state, 0o700)
        return home, project, state

    def _run(self, home, project, state, runner=_login_ok):
        observe = _observe()
        _watch_opens()
        before = len(_OPENED)
        out = io.StringIO()
        with _umask_open():
            code = observe.command(out, home=home, project=project, state_home=state, runner=runner)
        text = out.getvalue()
        record = os.path.join(state, "recursion", "observe", "record.json")
        disk = b""
        if os.path.isfile(record):
            with open(record, "rb") as handle:
                disk = handle.read()
        return code, text, record, disk, _OPENED[before:]

    def _assert_private(self, home, opened, text, disk):
        import recursion_core.setup.deny as deny

        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        for raw in opened:
            self.assertFalse(deny.is_denied(raw, home), raw)
            shown = os.fsdecode(raw) if isinstance(raw, bytes) else str(raw)
            self.assertFalse(shown.endswith("auth.json"), shown)
            self.assertFalse(shown.endswith(".credentials.json"), shown)

    def _assert_typed_refusal(self, home, project, state, path):
        # Where O_NOFOLLOW is missing (the simulated-Windows step) the gate refuses, typed,
        # before any open, and the row carries no hash and no field.
        from recursion_core.setup import open_guard

        root = project if path.startswith(project + os.sep) else home
        with self.assertRaises(open_guard.GateRefused) as caught:
            open_guard.read_regular_file(path, root=root, home=home, max_bytes=1024 * 1024)
        self.assertEqual(caught.exception.reason, "platform_unsupported")
        code, text, _record, disk, _opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), path)
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(row["detail"], "not_opened")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)

    def test_canaries_stay_out_and_a_mode_000_config_is_unknown(self):
        observe = _observe()
        home, project, state = self._layout()
        _plant_denied(home)
        settings = {
            "model": "haiku-observe",
            "env": {"ANTHROPIC_API_KEY": _CANARY_ENV},
            "mcpServers": {
                "maps": {
                    "command": "map-tool",
                    "args": ["--flag", _CANARY_ARGS],
                    "env": {"TOKEN": _CANARY_MCP_ENV},
                    "headers": {"Authorization": _CANARY_MCP_HDR},
                }
            },
        }
        settings_path = os.path.join(home, ".claude", "settings.json")
        _write(settings_path, json.dumps(settings), 0o600)
        _write(os.path.join(home, ".claude.json"), json.dumps({"oauth": _CANARY_SEALED}), 0o600)
        toml = (
            f'model = "gpt-observe"\napproval_policy = "on-request"\n'
            f'sandbox_mode = "workspace-write"\nnote = "{_CANARY_CODEX}"\n'
        )
        config_path = os.path.join(home, ".codex", "config.toml")
        _write(config_path, toml, 0o600)
        os.chmod(config_path, 0o000)
        self.addCleanup(os.chmod, config_path, 0o600)
        cursor = {
            "mcpServers": {
                "draw": {
                    "command": "draw-tool",
                    "env": {"TOKEN": _CANARY_CURSOR_ENV},
                    "headers": {"Authorization": _CANARY_CURSOR_HDR},
                }
            }
        }
        _write(os.path.join(home, ".cursor", "mcp.json"), json.dumps(cursor), 0o600)
        gitconfig = (
            "[user]\n"
            f"    name = {_CANARY_GIT_NAME}\n"
            f"    email = {_CANARY_GIT_MAIL}\n"
            '[remote "origin"]\n'
            f"    url = https://{_CANARY_GIT_URL}@example.invalid/repo\n"
        )
        _write(os.path.join(home, ".gitconfig"), gitconfig, 0o644)
        agents = f"# instructions\n{_CANARY_AGENTS}\n"
        claude_md = f"# project\n{_CANARY_CLAUDE_MD}\n"
        _write(os.path.join(project, "AGENTS.md"), agents, 0o644)
        _write(os.path.join(project, "CLAUDE.md"), claude_md, 0o644)

        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, settings_path)
            return
        code, text, record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        report = json.loads(text)
        self.assertEqual(disk.decode("ascii"), text)
        self.assertEqual(report["code"], "ok")
        self.assertRegex(report["generated_at"], _STAMP)
        self.assertEqual(report["record"], record)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(record).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(record)).st_mode), 0o700)
        self.assertEqual(
            [row["id"] for row in report["sources"]],
            ["claude", "codex", "cursor", "git", "project"],
        )
        self.assertEqual(_source(report, "claude")["login_exit_code"], 0)
        self.assertEqual(_source(report, "codex")["login_exit_code"], 1)
        self.assertNotIn("login_exit_code", _source(report, "cursor"))
        self.assertNotIn("login_exit_code", _source(report, "git"))
        self.assertNotIn("login_exit_code", _source(report, "project"))

        seen = _by_path(report, settings_path)
        self.assertEqual(seen["state"], "ok")
        self.assertTrue(seen["exists"])
        self.assertEqual(seen["size"], os.path.getsize(settings_path))
        self.assertEqual(seen["sha256"], hashlib.sha256(json.dumps(settings).encode()).hexdigest())
        self.assertIs(seen["owner_only"], True)
        self.assertEqual(seen["allow"]["model"], "haiku-observe")
        self.assertEqual(seen["allow"]["mcp_servers"], [{"command": "map-tool", "name": "maps"}])
        self.assertNotIn("env", seen["allow"])
        self.assertNotIn("headers", json.dumps(seen["allow"]))

        sealed = _by_path(report, os.path.join(home, ".claude.json"))
        self.assertTrue(sealed["exists"])
        self.assertEqual(sealed["state"], "unknown")
        self.assertIsNone(sealed["sha256"])
        self.assertNotIn("allow", sealed)

        config = _by_path(report, config_path)
        self.assertTrue(config["exists"])
        self.assertEqual(config["state"], "unknown")
        self.assertNotEqual(config["state"], "absent")
        self.assertIsNone(config["sha256"])
        self.assertEqual(config["size"], len(toml.encode()))
        self.assertNotIn("allow", config)

        draw = _by_path(report, os.path.join(home, ".cursor", "mcp.json"))
        self.assertEqual(draw["state"], "ok")
        self.assertEqual(draw["allow"]["mcp_servers"], [{"command": "draw-tool", "name": "draw"}])

        git_row = _by_path(report, os.path.join(home, ".gitconfig"))
        self.assertEqual(git_row["state"], "ok")
        self.assertIs(git_row["owner_only"], False)
        self.assertEqual(git_row["allow"], {"user_email_present": True, "user_name_present": True})

        agents_row = _by_path(report, os.path.join(project, "AGENTS.md"))
        self.assertEqual(agents_row["state"], "ok")
        self.assertEqual(agents_row["sha256"], hashlib.sha256(agents.encode()).hexdigest())
        self.assertNotIn("allow", agents_row)
        claude_row = _by_path(report, os.path.join(project, "CLAUDE.md"))
        self.assertEqual(claude_row["sha256"], hashlib.sha256(claude_md.encode()).hexdigest())
        self.assertNotIn(_CANARY_AGENTS, text)
        self.assertNotIn(_CANARY_CLAUDE_MD, text)

        missing = _by_path(report, os.path.join(project, ".claude", "settings.json"))
        self.assertFalse(missing["exists"])
        self.assertEqual(missing["state"], "absent")
        self.assertIsNone(missing["size"])
        self.assertIsNone(missing["sha256"])
        self.assertIsNone(missing["owner_only"])

        paths = [row["path"] for source in report["sources"] for row in source["files"]]
        self.assertEqual(paths, [
            os.path.join(home, ".claude", "settings.json"),
            os.path.join(home, ".claude.json"),
            os.path.join(project, ".claude", "settings.json"),
            os.path.join(home, ".codex", "config.toml"),
            os.path.join(home, ".cursor", "mcp.json"),
            os.path.join(project, ".cursor", "mcp.json"),
            os.path.join(home, ".gitconfig"),
            os.path.join(home, ".config", "git", "config"),
            os.path.join(project, ".git", "config"),
            os.path.join(project, "AGENTS.md"),
            os.path.join(project, "CLAUDE.md"),
        ])
        self.assertIs(observe.run is not None, True)

    def test_a_readable_codex_config_keeps_model_approval_and_sandbox_only(self):
        home, project, state = self._layout()
        _plant_denied(home)
        toml = (
            'model = "gpt-observe"\n'
            'approval_policy = "on-request"\n'
            'sandbox_mode = "workspace-write"\n'
            "\n"
            "[mcp_servers.docs]\n"
            'command = "docs-tool"\n'
            f'env = {{ TOKEN = "{_CANARY_CODEX}" }}\n'
            f'http_headers = {{ Authorization = "{_CANARY_MCP_HDR}" }}\n'
        )
        config_path = os.path.join(home, ".codex", "config.toml")
        _write(config_path, toml, 0o600)
        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, config_path)
            return
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        config = _by_path(json.loads(text), config_path)
        self.assertEqual(config["state"], "ok")
        self.assertEqual(config["allow"]["model"], "gpt-observe")
        self.assertEqual(config["allow"]["approval"], "on-request")
        self.assertEqual(config["allow"]["sandbox"], "workspace-write")
        self.assertEqual(config["allow"]["mcp_servers"], [{"command": "docs-tool", "name": "docs"}])
        self.assertIs(config["owner_only"], True)

    def test_a_symlink_or_hardlink_to_a_sign_in_store_is_not_opened(self):
        home, project, state = self._layout()
        _plant_denied(home)
        auth = os.path.join(home, ".codex", "auth.json")
        config = os.path.join(home, ".codex", "config.toml")
        os.symlink(auth, config)
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        row = _by_path(json.loads(text), config)
        self.assertTrue(row["exists"])
        self.assertEqual(row["state"], "unknown")
        self.assertIsNone(row["sha256"])
        shown = [os.fsdecode(raw) if isinstance(raw, bytes) else str(raw) for raw in opened]
        self.assertFalse(any(path.endswith("config.toml") for path in shown), shown)

        os.unlink(config)
        os.link(auth, config)
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        row = _by_path(json.loads(text), config)
        # A second name is an alias: one plain state, no hash and no field.
        self.assertEqual(row["state"], "aliased")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        shown = [os.fsdecode(raw) if isinstance(raw, bytes) else str(raw) for raw in opened]
        self.assertFalse(any(path.endswith("config.toml") or path.endswith("auth.json") for path in shown), shown)

    def test_login_keeps_an_exit_code_only_and_a_bad_runner_stays_unknown(self):
        home, project, state = self._layout()

        def leaks(argv):
            return (0, _CANARY_RUNNER)

        code, text, _record, disk, opened = self._run(home, project, state, runner=leaks)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        report = json.loads(text)
        self.assertIsNone(_source(report, "claude")["login_exit_code"])
        self.assertIsNone(_source(report, "codex")["login_exit_code"])

        def blows(argv):
            raise RuntimeError(_CANARY_RUNNER)

        code, text, _record, disk, opened = self._run(home, project, state, runner=blows)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        self.assertIsNone(_source(json.loads(text), "claude")["login_exit_code"])

    def test_interruption_propagates_and_a_second_caller_is_separate(self):
        observe = _observe()
        home, project, state = self._layout()
        _write(os.path.join(home, ".claude", "settings.json"), json.dumps({"model": "haiku-observe"}), 0o600)

        def stop(argv):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            observe.command(io.StringIO(), home=home, project=project, state_home=state, runner=stop)
        record = os.path.join(state, "recursion", "observe", "record.json")
        self.assertFalse(os.path.exists(record))

        def leave(argv):
            raise SystemExit(3)

        with self.assertRaises(SystemExit):
            observe.command(io.StringIO(), home=home, project=project, state_home=state, runner=leave)
        self.assertFalse(os.path.exists(record))

        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, os.path.join(home, ".claude", "settings.json"))
            return
        first_out = io.StringIO()
        second_out = io.StringIO()
        self.assertEqual(observe.command(first_out, home=home, project=project, state_home=state, runner=_login_ok), 0)
        self.assertEqual(observe.command(second_out, home=home, project=project, state_home=state, runner=_login_ok), 0)
        first = json.loads(first_out.getvalue())
        second = json.loads(second_out.getvalue())
        first["sources"][0]["files"][0]["state"] = "changed-by-first"
        self.assertNotEqual(second["sources"][0]["files"][0]["state"], "changed-by-first")
        self.assertEqual(second["sources"][0]["files"][0]["allow"]["model"], "haiku-observe")

    def test_a_relative_state_home_and_an_unwritable_one_write_no_record(self):
        home, project, state = self._layout()
        _plant_denied(home)
        _watch_opens()
        before = len(_OPENED)
        out = io.StringIO()
        code = _observe().command(out, home=home, project=project, state_home="relative-state", runner=_login_ok)
        self.assertEqual(code, 1)
        answer = json.loads(out.getvalue())
        self.assertEqual(answer["code"], "state_home_unknown")
        _clean(out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(project, "relative-state")))
        for raw in _OPENED[before:]:
            self.assertFalse(str(raw).endswith("auth.json"), raw)

        blocked = os.path.join(state, "not-a-directory")
        _write(blocked, "x", 0o600)
        out = io.StringIO()
        code = _observe().command(out, home=home, project=project, state_home=blocked, runner=_login_ok)
        self.assertEqual(code, 1)
        answer = json.loads(out.getvalue())
        self.assertEqual(answer["code"], "filesystem_error")
        _clean(out.getvalue())
        self.assertNotIn(_CANARY_AUTH, answer["detail"])

    def test_an_oversize_file_is_unknown_and_unread(self):
        home, project, state = self._layout()
        path = os.path.join(home, ".claude", "settings.json")
        _write(path, json.dumps({"model": "haiku-observe", "env": {"K": _CANARY_ENV}}), 0o600)
        observe = _observe()
        with mock.patch.object(observe, "_MAX_BYTES", 4):
            code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        self._assert_private(home, opened, text, disk)
        row = _by_path(json.loads(text), path)
        self.assertEqual(row["state"], "unknown")
        self.assertIsNone(row["sha256"])
        shown = [os.fsdecode(raw) if isinstance(raw, bytes) else str(raw) for raw in opened]
        self.assertFalse(any(item.endswith("settings.json") for item in shown), shown)

    def test_observe_is_the_subcommand_row_and_refuses_off_linux(self):
        _observe()
        names = [row[0] for row in entry.SUBCOMMANDS]
        self.assertEqual(names.count("observe"), 1)
        self.assertEqual(names.count("doctor"), 1)
        self.assertEqual(len(names), len(set(names)))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = entry.main(["--help"])
        self.assertEqual(code, 0)
        help_text = out.getvalue()
        self.assertEqual(help_text.count("\n    observe "), 1)
        self.assertEqual(help_text.count("\n    doctor "), 1)

        with mock.patch.object(entry, "_linux", return_value=True):
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()):
                code = entry.main(["observe", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--json", out.getvalue())

        home, project, state = self._layout()
        _plant_denied(home)
        with mock.patch.object(entry, "_linux", return_value=False), \
                mock.patch.dict(os.environ, {"HOME": home, "XDG_STATE_HOME": state, "PATH": ""}, clear=False):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = entry.main(["observe"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["code"], "platform_unsupported")
        self.assertFalse(os.path.exists(os.path.join(state, "recursion", "observe", "record.json")))

        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch.dict(os.environ, {"HOME": home, "XDG_STATE_HOME": state, "PATH": ""}, clear=False), \
                contextlib.chdir(project):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                code = entry.main(["observe"])
        self.assertEqual(code, 0, out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["code"], "ok")
        record = os.path.join(state, "recursion", "observe", "record.json")
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(record).st_mode), 0o600)
        _clean(out.getvalue())
        with open(record, encoding="ascii") as handle:
            _clean(handle.read())

        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch.dict(os.environ, {"HOME": home, "XDG_STATE_HOME": state, "PATH": ""}, clear=False), \
                contextlib.chdir(project):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                code = entry.main(["observe", "--json"])
        self.assertEqual(code, 0, out.getvalue())
        again = json.loads(out.getvalue())
        self.assertEqual(again["code"], "ok")
        _clean(out.getvalue())
        with open(record, encoding="ascii") as handle:
            _clean(handle.read())

    def _linked_payload(self, model):
        return json.dumps({
            "model": model,
            "env": {"TOKEN": _CANARY_LINK},
            "mcpServers": {
                "maps": {"command": f"/usr/lib/map-tool --token {_CANARY_CMD}"},
            },
        })

    def _assert_aliased_unread(self, home, project, state, path):
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        self.assertFalse(_ends(opened, "settings.json"), "settings file was opened")
        self.assertFalse(_ends(opened, "cred.json"), "denied file was opened")
        row = _by_path(json.loads(text), path)
        self.assertEqual(row["state"], "aliased")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        self.assertIs("model-from-link" in text, False, "a model was copied from an alias")

    def test_a_hard_link_into_a_denied_directory_is_not_opened(self):
        # Witness observe-hardlink-denied-dir: OPENED.
        home, project, state = self._layout()
        cred = os.path.join(home, ".hermes", "cred.json")
        _write(cred, self._linked_payload("model-from-link"), 0o600)
        settings = os.path.join(home, ".claude", "settings.json")
        os.makedirs(os.path.dirname(settings), mode=0o700, exist_ok=True)
        os.link(cred, settings)
        self._assert_aliased_unread(home, project, state, settings)

    def test_a_hard_link_into_a_denied_directory_behind_a_symlink_is_not_opened(self):
        # Witness observe-hardlink-symlink-store: OPENED. The denied directory is a symlink.
        root = tempfile.TemporaryDirectory(prefix="observe-")
        self.addCleanup(root.cleanup)
        home = os.path.join(root.name, "home")
        project = os.path.join(root.name, "project")
        state = os.path.join(root.name, "state")
        store = os.path.join(root.name, "store")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)
        os.mkdir(state, 0o700)
        os.mkdir(store, 0o700)
        cred = os.path.join(store, "cred.json")
        _write(cred, self._linked_payload("model-from-link"), 0o600)
        os.symlink(store, os.path.join(home, ".hermes"))
        settings = os.path.join(home, ".claude", "settings.json")
        os.makedirs(os.path.dirname(settings), mode=0o700, exist_ok=True)
        os.link(cred, settings)
        self._assert_aliased_unread(home, project, state, settings)

    def test_any_other_hard_link_is_not_opened(self):
        home, project, state = self._layout()
        settings = os.path.join(home, ".claude", "settings.json")
        _write(settings, self._linked_payload("model-from-link"), 0o600)
        other = os.path.join(home, "notes", "copy.json")
        os.makedirs(os.path.dirname(other), mode=0o700, exist_ok=True)
        os.link(settings, other)
        self._assert_aliased_unread(home, project, state, settings)

    def test_a_descriptor_whose_inode_changes_is_not_hashed(self):
        # lstat said one link; fstat on the same descriptor must say the same inode.
        home, project, state = self._layout()
        settings = os.path.join(home, ".claude", "settings.json")
        _write(settings, json.dumps({"model": _CANARY_LINK}), 0o600)
        observe = _observe()
        real_fstat = os.fstat

        class _Shifted:
            def __init__(self, info):
                self._info = info

            def __getattr__(self, name):
                if name == "st_ino":
                    return self._info.st_ino + 1
                return getattr(self._info, name)

        def fstat(fd):
            info = real_fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_size < 100000:
                return _Shifted(info)
            return info

        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, settings)
            return
        out = io.StringIO()
        with mock.patch("os.fstat", fstat):
            code = observe.command(out, home=home, project=project, state_home=state, runner=_login_ok)
        text = out.getvalue()
        self.assertEqual(code, 0)
        _clean(text)
        row = _by_path(json.loads(text), settings)
        self.assertEqual(row["state"], "aliased")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)

    def test_an_ancestor_symlink_outside_the_home_is_not_read(self):
        # Witness observe-parent-symlink: READ.
        root = tempfile.TemporaryDirectory(prefix="observe-")
        self.addCleanup(root.cleanup)
        home = os.path.join(root.name, "home")
        project = os.path.join(root.name, "project")
        state = os.path.join(root.name, "state")
        outside = os.path.join(root.name, "outside")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)
        os.mkdir(state, 0o700)
        os.mkdir(outside, 0o700)
        _write(
            os.path.join(outside, "settings.json"),
            self._linked_payload("model-from-outside"),
            0o600,
        )
        os.symlink(outside, os.path.join(home, ".claude"))
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), os.path.join(home, ".claude", "settings.json"))
        self.assertNotEqual(row["state"], "ok")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        self.assertIs("model-from-outside" in text, False, "a model from outside the home was copied")
        self.assertFalse(_ends(opened, "settings.json"), "settings file was opened")

    def test_an_ancestor_symlink_outside_the_project_is_not_read(self):
        root = tempfile.TemporaryDirectory(prefix="observe-")
        self.addCleanup(root.cleanup)
        home = os.path.join(root.name, "home")
        project = os.path.join(root.name, "project")
        state = os.path.join(root.name, "state")
        outside = os.path.join(root.name, "outside")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)
        os.mkdir(state, 0o700)
        os.mkdir(outside, 0o700)
        _write(
            os.path.join(outside, "settings.json"),
            self._linked_payload("model-from-outside"),
            0o600,
        )
        os.symlink(outside, os.path.join(project, ".claude"))
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), os.path.join(project, ".claude", "settings.json"))
        self.assertNotEqual(row["state"], "ok")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        self.assertIs("model-from-outside" in text, False, "a model from outside the project was copied")
        self.assertFalse(_ends(opened, "settings.json"), "settings file was opened")

    def test_an_ancestor_symlink_into_a_denied_directory_is_not_read(self):
        # The real path stays inside the home and lands under a denied directory.
        home, project, state = self._layout()
        store = os.path.join(home, "secretstore")
        os.mkdir(store, 0o700)
        _write(os.path.join(store, "settings.json"), self._linked_payload("model-from-denied"), 0o600)
        os.symlink(store, os.path.join(home, ".hermes"))
        os.symlink(store, os.path.join(home, ".claude"))
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), os.path.join(home, ".claude", "settings.json"))
        self.assertNotEqual(row["state"], "ok")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        self.assertIs("model-from-denied" in text, False, "a model from a denied directory was copied")
        self.assertFalse(_ends(opened, "settings.json"), "settings file was opened")

    def test_an_ancestor_symlink_that_stays_inside_the_home_is_read(self):
        # Assumption: a real path that stays in the root and is not denied is read.
        home, project, state = self._layout()
        alt = os.path.join(home, "alt-claude")
        os.mkdir(alt, 0o700)
        settings_real = os.path.join(alt, "settings.json")
        body = json.dumps({"model": "haiku-inside"})
        _write(settings_real, body, 0o600)
        os.symlink(alt, os.path.join(home, ".claude"))
        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, os.path.join(home, ".claude", "settings.json"))
            return
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), os.path.join(home, ".claude", "settings.json"))
        self.assertEqual(row["state"], "ok")
        self.assertEqual(row["allow"]["model"], "haiku-inside")
        self.assertEqual(row["sha256"], hashlib.sha256(body.encode()).hexdigest())

    def test_a_home_without_local_or_xdg_state_home_gets_a_record(self):
        # Witness observe-fresh-home: NO-RECORD.
        home, project, _state = self._layout()
        self.assertFalse(os.path.exists(os.path.join(home, ".local")))
        out = io.StringIO()
        with _umask_open():
            code = _observe().command(
                out, home=home, project=project, state_home=None, runner=_login_ok, environ={},
            )
        text = out.getvalue()
        self.assertEqual(code, 0, text)
        record = os.path.join(home, ".local", "state", "recursion", "observe", "record.json")
        self.assertTrue(os.path.isfile(record))
        self.assertFalse(os.path.islink(os.path.join(home, ".local")))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(home, ".local")).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(home, ".local", "state")).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.dirname(record)).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(record).st_mode), 0o600)
        report = json.loads(text)
        self.assertEqual(report["code"], "ok")
        self.assertEqual(report["record"], record)
        with open(record, encoding="ascii") as handle:
            self.assertEqual(handle.read(), text)

    def test_a_symlink_at_local_refuses_and_writes_nothing(self):
        root = tempfile.TemporaryDirectory(prefix="observe-")
        self.addCleanup(root.cleanup)
        home = os.path.join(root.name, "home")
        project = os.path.join(root.name, "project")
        outside = os.path.join(root.name, "outside")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)
        os.mkdir(outside, 0o700)
        os.symlink(outside, os.path.join(home, ".local"))
        out = io.StringIO()
        code = _observe().command(
            out, home=home, project=project, state_home=None, runner=_login_ok, environ={},
        )
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["code"], "filesystem_error")
        self.assertFalse(os.path.exists(os.path.join(outside, "state")))
        for _dirpath, _dirs, files in os.walk(outside):
            self.assertNotIn("record.json", files)

    def test_mkdir_tolerates_the_other_caller(self):
        # Witness observe-concurrent-mkdir: FAIL (FileExistsError beside ok).
        home, project, state = self._layout()
        observe_dir = os.path.join(state, "recursion", "observe")
        real_mkdir = os.mkdir

        def mkdir(path, mode=0o777, *, dir_fd=None):
            if dir_fd is None:
                real_mkdir(path, mode)
            else:
                real_mkdir(path, mode, dir_fd=dir_fd)
            if os.path.abspath(path) == observe_dir:
                raise FileExistsError(errno.EEXIST, "File exists", path)

        out = io.StringIO()
        with mock.patch("os.mkdir", mkdir):
            code = _observe().command(
                out, home=home, project=project, state_home=state, runner=_login_ok,
            )
        self.assertEqual(code, 0, "mkdir from the other caller was not tolerated")
        record = os.path.join(observe_dir, "record.json")
        self.assertTrue(os.path.isfile(record))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(record).st_mode), 0o600)
        self.assertEqual(json.loads(out.getvalue())["code"], "ok")

    def test_a_writer_does_not_share_one_temp_name(self):
        # Witness observe-shared-tmp-race: MISMATCH. The shared name is record.json.tmp.
        home, project, state = self._layout()
        opened = []
        real_open = os.open

        def open_hook(path, flags, mode=0o777, *, dir_fd=None):
            if isinstance(path, str) and "record.json" in os.path.basename(path):
                opened.append(os.path.basename(path))
            if dir_fd is None:
                return real_open(path, flags, mode)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        with mock.patch("os.open", open_hook):
            code, text, record, disk, _opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        temps = [name for name in opened if name != "record.json"]
        self.assertTrue(temps, "a record temp name was not opened")
        self.assertFalse(any(name == "record.json.tmp" for name in temps), "writers share one temp name")
        self.assertEqual(disk.decode("ascii"), text)

    def test_two_callers_at_once_each_print_a_whole_record(self):
        home, project, state = self._layout()
        _write(
            os.path.join(home, ".claude", "settings.json"),
            json.dumps({"model": "haiku-observe"}),
            0o600,
        )
        observe = _observe()
        results = []
        barrier = threading.Barrier(2)

        def call():
            out = io.StringIO()
            barrier.wait(timeout=5)
            code = observe.command(out, home=home, project=project, state_home=state, runner=_login_ok)
            results.append((code, out.getvalue()))

        threads = [threading.Thread(target=call), threading.Thread(target=call)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(results), 2)
        texts = []
        for code, text in results:
            self.assertEqual(code, 0, text)
            report = json.loads(text)
            self.assertEqual(report["code"], "ok")
            self.assertIn("\n", text)
            texts.append(text)
        record = os.path.join(state, "recursion", "observe", "record.json")
        with open(record, encoding="ascii") as handle:
            final = handle.read()
        self.assertIn(final, texts)
        json.loads(final)

    def test_an_mcp_command_keeps_the_program_name_only(self):
        home, project, state = self._layout()
        settings = {
            "model": "haiku-observe",
            "mcpServers": {
                "maps": {"command": f"/usr/lib/map-tool --token {_CANARY_CMD} extra"},
            },
        }
        path = os.path.join(home, ".claude", "settings.json")
        _write(path, json.dumps(settings), 0o600)
        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, path)
            return
        code, text, _record, disk, _opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        row = _by_path(json.loads(text), path)
        servers = row["allow"]["mcp_servers"]
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0]["name"], "maps")
        self.assertIs(servers[0]["command"] == "map-tool", True, "mcp command is not the program name")

    def test_a_git_section_header_may_end_with_a_comment(self):
        # Witness observe-git-parser: DIFF. A trailing comment still names the section.
        home, project, state = self._layout()
        include = os.path.join(home, "included-git-config")
        _write(include, f"[user]\n    name = {_CANARY_GIT_URL}\n", 0o644)
        gitconfig = (
            "[user] # trailing comment\n"
            f"    name = {_CANARY_GIT_NAME}\n"
            f"    email = {_CANARY_GIT_MAIL}\n"
            "[include]\n"
            f"    path = {include}\n"
        )
        git_path = os.path.join(home, ".gitconfig")
        _write(git_path, gitconfig, 0o644)
        xdg = (
            "[user] ; semicolon comment\n"
            f"    name = {_CANARY_GIT_NAME}\n"
            f"    email = {_CANARY_GIT_MAIL}\n"
        )
        xdg_path = os.path.join(home, ".config", "git", "config")
        _write(xdg_path, xdg, 0o644)
        if not hasattr(os, "O_NOFOLLOW"):
            self._assert_typed_refusal(home, project, state, git_path)
            return
        code, text, _record, disk, opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        _clean(text)
        _clean(disk.decode("utf-8", "replace"))
        self.assertFalse(any(include == name or name.endswith("included-git-config") for name in _opened_names(opened)))
        git_row = _by_path(json.loads(text), git_path)
        self.assertEqual(git_row["state"], "ok")
        self.assertIs(git_row["allow"]["user_name_present"], True)
        self.assertIs(git_row["allow"]["user_email_present"], True)
        xdg_row = _by_path(json.loads(text), xdg_path)
        self.assertIs(xdg_row["allow"]["user_name_present"], True)
        self.assertIs(xdg_row["allow"]["user_email_present"], True)

    def test_a_symlinked_ancestor_above_home_writes_record_while_symlinks_below_refuse(self):
        root = tempfile.TemporaryDirectory(prefix="observe-ancestor-")
        self.addCleanup(root.cleanup)
        real_parent = os.path.join(root.name, "var", "home")
        os.makedirs(real_parent, mode=0o700)
        link_parent = os.path.join(root.name, "home")
        try:
            os.symlink(real_parent, link_parent)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest("creating a symlink requires privilege on Windows (WinError 1314)")
        home = os.path.join(link_parent, "alice")
        project = os.path.join(link_parent, "project")
        os.mkdir(home, 0o700)
        os.mkdir(project, 0o700)

        # (1) Default state_home under home succeeds even when an ancestor above home is a symlink.
        out = io.StringIO()
        code = _observe().command(
            out, home=home, project=project, state_home=None, runner=_login_ok, environ={},
        )
        self.assertEqual(code, 0, out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["code"], "ok")
        record = os.path.join(home, ".local", "state", "recursion", "observe", "record.json")
        self.assertEqual(report["record"], record)
        self.assertTrue(os.path.isfile(record))

        # (2) Explicit state_home beneath the symlinked ancestor also succeeds.
        explicit_state = os.path.join(link_parent, "explicit-state")
        os.mkdir(explicit_state, 0o700)
        out2 = io.StringIO()
        code2 = _observe().command(
            out2, home=home, project=project, state_home=explicit_state, runner=_login_ok, environ={},
        )
        self.assertEqual(code2, 0, out2.getvalue())
        self.assertEqual(json.loads(out2.getvalue())["code"], "ok")

        # (3) A symlink placed below home (.local) still refuses and writes nothing.
        home2 = os.path.join(link_parent, "bob")
        outside = os.path.join(root.name, "outside")
        os.mkdir(home2, 0o700)
        os.mkdir(outside, 0o700)
        os.symlink(outside, os.path.join(home2, ".local"))
        out3 = io.StringIO()
        code3 = _observe().command(
            out3, home=home2, project=project, state_home=None, runner=_login_ok, environ={},
        )
        self.assertEqual(code3, 1)
        self.assertEqual(json.loads(out3.getvalue())["code"], "filesystem_error")
        self.assertFalse(os.path.exists(os.path.join(outside, "state")))

        # (4) A symlink directly at explicit state_home still refuses and writes nothing.
        linked_state = os.path.join(link_parent, "linked-state")
        os.symlink(outside, linked_state)
        out4 = io.StringIO()
        code4 = _observe().command(
            out4, home=home, project=project, state_home=linked_state, runner=_login_ok, environ={},
        )
        self.assertEqual(code4, 1)
        self.assertEqual(json.loads(out4.getvalue())["code"], "filesystem_error")
        self.assertFalse(os.path.exists(os.path.join(outside, "recursion")))

    def test_git_section_handles_escaped_quotes_and_backslashes_in_subsections(self):
        observe = _observe()
        self.assertEqual(observe._git_section('[remote "a\\"b"]'), "remote")
        self.assertEqual(observe._git_section('[remote "a\\\\"]'), "remote")
        self.assertEqual(observe._git_section('[remote "a\\\\]b"]'), "remote")
        self.assertEqual(observe._git_section('[remote "a\\"b"] # trailing ]'), "remote")
        self.assertIsNone(observe._git_section('[remote "unterminated\\"]'))

        for header in ('[remote "a\\"b"]', '[remote "a\\\\"]'):
            with self.subTest(header=header):
                raw = (
                    "[user]\n"
                    "\temail = a@example.org\n"
                    f"{header}\n"
                    "\tname = remote-only\n"
                ).encode("utf-8")
                self.assertEqual(
                    observe._allow_git(raw),
                    {"user_email_present": True, "user_name_present": False},
                )


def _fake_key(prefix):
    # Built at run time from a credential prefix and the word FAKE: never a real key.
    return prefix + "FAKE-7c1e9a4b-DO-NOT-LEAK"


_FAKE_PART = "FAKE-7c1e9a4b"


class ValueRuleTests(unittest.TestCase):
    """Strings copied from a settings file pass one value rule (read a4a, item 1)."""

    _layout = ObserveTests._layout
    _run = ObserveTests._run

    def _allow(self, parsed):
        return _observe()._allow_json(json.dumps(parsed).encode("utf-8"))

    def test_a_model_starting_with_a_credential_prefix_is_withheld(self):
        for prefix in ("sk-", "ghp_", "AIza"):
            key = _fake_key(prefix)
            with self.subTest(prefix=prefix):
                allow = self._allow({"model": key})
                shown = json.dumps(allow)
                self.assertFalse(_FAKE_PART in shown, "a key-shaped model was copied")
                self.assertTrue(allow.get("model") == "withheld", "a key-shaped model is not withheld")

    def test_a_model_out_of_shape_or_holding_another_value_is_withheld(self):
        shared = "FAKEtok-7c1e9a4b"
        cases = {
            "contains": {"model": "haiku-" + shared, "env": {"TOKEN": shared}},
            "equals": {"model": shared, "mcpServers": {"maps": {"args": [shared]}}},
            "shape": {"model": "haiku observe " + _FAKE_PART},
            "long": {"model": "m" * 65},
        }
        for name, parsed in cases.items():
            with self.subTest(case=name):
                allow = self._allow(parsed)
                shown = json.dumps(allow)
                self.assertFalse(shared in shown or _FAKE_PART in shown, "a model value was copied")
                self.assertTrue(allow.get("model") == "withheld", "the model is not withheld")
        self.assertEqual(self._allow({"model": "haiku-observe", "note": "abc"})["model"], "haiku-observe")

    def test_an_approval_or_sandbox_outside_the_product_list_is_unknown(self):
        parsed = {"approval_policy": "FAKE-approval-7c1e9a4b", "sandbox_mode": _fake_key("sk-")}
        allow = self._allow(parsed)
        shown = json.dumps(allow)
        self.assertFalse(_FAKE_PART in shown, "an approval or sandbox value was copied")
        self.assertTrue(allow.get("approval") == "unknown", "approval is not unknown")
        self.assertTrue(allow.get("sandbox") == "unknown", "sandbox is not unknown")
        kept = self._allow({"approval_policy": "never", "sandbox_mode": "read-only"})
        self.assertEqual((kept["approval"], kept["sandbox"]), ("never", "read-only"))

    def test_a_server_name_or_program_name_out_of_shape_or_key_shaped_is_withheld(self):
        parsed = {
            "mcpServers": {
                _fake_key("ghp_"): {"command": "ok-tool"},
                "name with " + _FAKE_PART: {"command": "ok-tool"},
                "docs": {"command": _fake_key("sk-") + " --flag"},
                "draw": {"command": "/opt/" + "x" * 65},
            }
        }
        allow = self._allow(parsed)
        shown = json.dumps(allow)
        self.assertFalse(_FAKE_PART in shown, "a server or program name was copied")
        rows = sorted((row["name"], row["command"]) for row in allow["mcp_servers"])
        self.assertEqual(rows, [
            ("docs", "withheld"), ("draw", "withheld"), ("withheld", "ok-tool"), ("withheld", "ok-tool"),
        ])

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "the settings-file gate refuses here before the open")
    def test_the_record_and_the_output_carry_no_key_shaped_value(self):
        home, project, state = self._layout()
        settings = {
            "model": _fake_key("sk-"),
            "approval_mode": _fake_key("sk_"),
            "mcpServers": {_fake_key("ghp_"): {"command": _fake_key("xoxb-")}},
        }
        path = os.path.join(home, ".claude", "settings.json")
        _write(path, json.dumps(settings), 0o600)
        code, text, _record, disk, _opened = self._run(home, project, state)
        self.assertEqual(code, 0)
        self.assertFalse(_FAKE_PART in text, "a key-shaped value reached the output")
        self.assertFalse(_FAKE_PART in disk.decode("utf-8", "replace"), "a key-shaped value reached the record")
        row = _by_path(json.loads(text), path)
        self.assertEqual(row["state"], "ok")
        self.assertEqual(row["allow"], {
            "approval": "unknown",
            "mcp_servers": [{"command": "withheld", "name": "withheld"}],
            "model": "withheld",
        })


class StateHomeTests(unittest.TestCase):
    """A state folder with a '.' or '..' part is refused before any directory is made (read a4a, item 3)."""

    _layout = ObserveTests._layout

    def test_a_state_home_with_a_dot_or_dot_dot_part_is_refused_before_any_mkdir(self):
        home, project, _state = self._layout()
        top = os.path.dirname(home)
        made = []
        real_mkdir = os.mkdir

        def mkdir(path, mode=0o777, *, dir_fd=None):
            made.append(path)
            if dir_fd is None:
                return real_mkdir(path, mode)
            return real_mkdir(path, mode, dir_fd=dir_fd)

        for parts in ((home, "..", "escape", "state"), (home, ".", "state-dot")):
            chosen = os.path.join(*parts)
            with self.subTest(state_home=parts[1:]):
                out = io.StringIO()
                with mock.patch("os.mkdir", mkdir):
                    code = _observe().command(
                        out, home=home, project=project, state_home=chosen, runner=_login_ok,
                    )
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(out.getvalue())["code"], "state_home_unknown")
                self.assertEqual(made, [])
        self.assertFalse(os.path.exists(os.path.join(top, "escape")))
        self.assertFalse(os.path.exists(os.path.join(home, "state-dot")))

    def test_the_under_the_home_test_compares_normalised_paths(self):
        home, _project, _state = self._layout()
        observe = _observe()
        self.assertFalse(observe._text_under(os.path.join(home, "..", "outside"), home))
        self.assertFalse(observe._text_under(os.path.join(home, "sub", "..", "..", "outside"), home))
        self.assertTrue(observe._text_under(os.path.join(home, ".", "inside"), home))
        self.assertTrue(observe._text_under(os.path.join(home, "inside"), home + os.sep))


_MIXED = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_HEX = "0123456789abcdef"


def _filler(alphabet, length, seed):
    # Made-up filler built at run time from a set seed: letters and digits in no word order.
    # It is never a real key, and no test file holds a whole key-shaped string.
    out = []
    state = seed
    for _ in range(length):
        state = (state * 1103515245 + 12345) % 2147483648
        out.append(alphabet[(state >> 16) % len(alphabet)])
    return "".join(out)


_PLAIN_FILLER = "fake" + "filler" + "donotleak" + "marker"  # one letter class: only a leading mark withholds it
_NEW_MARKS = (
    "xai-", "gsk_", "r8_", "pplx-", "nvapi-", "SG.", "ya29.", "glsa_", "dop_v1_", "shpat_", "whsec_",
    "xapp-", "xoxe",
)


class KeyShapeTests(unittest.TestCase):
    """A key-shaped value is withheld by its shape, not only by a list (read 533-c2e98377, P1 and P2)."""

    def _allow(self, parsed):
        return _observe()._allow_json(json.dumps(parsed).encode("utf-8"))

    def _model_withheld(self, value, secret):
        allow = self._allow({"model": value})
        self.assertFalse(secret in json.dumps(allow), "a key-shaped model was copied")
        self.assertTrue(allow.get("model") == "withheld", "a key-shaped model is not withheld")

    def _names_withheld(self, name, program, secret):
        allow = self._allow({"mcpServers": {name: {"command": "/usr/bin/" + program + " --flag"}}})
        self.assertFalse(secret in json.dumps(allow), "a key-shaped name was copied")
        self.assertEqual(allow["mcp_servers"], [{"command": "withheld", "name": "withheld"}])

    def test_a_bare_hex_or_base64url_run_as_a_model_is_withheld(self):
        cases = {
            "hex-40": _filler(_HEX, 40, 11),
            "hex-32": _filler(_HEX, 32, 12),
            "base64url-43": _filler(_MIXED, 20, 13) + "-" + _filler(_MIXED, 22, 14),
            "mixed-24": _filler(_MIXED, 24, 15),
        }
        for name, value in cases.items():
            with self.subTest(case=name):
                self._model_withheld(value, value)

    def test_a_three_part_dotted_token_as_a_model_is_withheld(self):
        parts = (_filler(_MIXED, 18, 21), _filler(_MIXED, 24, 22), _filler(_MIXED, 18, 23))
        self._model_withheld(".".join(parts), parts[1])

    def test_a_random_run_in_a_url_path_of_a_model_is_withheld(self):
        secret = _filler(_MIXED, 32, 31)
        self._model_withheld("https://api.example.test/v1/" + secret, secret)

    def test_a_listed_mark_at_the_start_of_a_url_part_is_withheld(self):
        secret = "sk-" + _PLAIN_FILLER
        self._model_withheld("https://api.example.test/v1/" + secret, _PLAIN_FILLER)

    def test_a_leading_mark_missing_from_the_old_list_is_withheld(self):
        for mark in _NEW_MARKS:
            with self.subTest(mark=mark):
                self._model_withheld(mark + _PLAIN_FILLER, _PLAIN_FILLER)
                self._names_withheld(mark + _PLAIN_FILLER, mark + _PLAIN_FILLER, _PLAIN_FILLER)

    def test_a_bare_key_run_as_a_server_or_program_name_is_withheld(self):
        name = _filler(_HEX, 40, 41)
        program = _filler(_MIXED, 32, 42)
        allow = self._allow({"mcpServers": {name: {"command": "/usr/bin/" + program}}})
        shown = json.dumps(allow)
        self.assertFalse(name in shown or program in shown, "a key-shaped name was copied")
        self.assertEqual(allow["mcp_servers"], [{"command": "withheld", "name": "withheld"}])

    def test_a_pem_block_a_url_with_user_and_password_and_a_padded_base64_value_stay_withheld(self):
        body = _filler(_MIXED, 40, 51)
        cases = {
            "pem": "-----BEGIN " + "FAKE KEY-----\n" + body + "\n-----END " + "FAKE KEY-----",
            "user-password-url": "https://fakeuser:" + body + "@host.example.test/v1",
            "padded-base64": body[:20] + "+" + body[20:] + "/=",
        }
        for name, value in cases.items():
            with self.subTest(case=name):
                self._model_withheld(value, body[:20])

    def test_harmless_models_versions_paths_urls_and_short_words_still_show(self):
        models = (
            "gpt-5.1-codex-max", "claude-opus-4-5-20251101", "us.anthropic.claude-3-7-sonnet-20250219-v1:0",
            "meta-llama/Llama-3.3-70B-Instruct", "accounts/fireworks/models/llama-v3p1-405b-instruct",
            "DeepSeek-R1-Distill-Llama-70B", "gemini-2.5-flash-preview-04-17", "Qwen/Qwen2.5-Coder-32B-Instruct",
            "2026.11.17", "1.2.3", "/opt/models/llama-3.1-8b-instruct-q4_k_m.gguf",
            "https://api.example.test/v1/models", "o3", "sonnet",
        )
        for model in models:
            with self.subTest(model=model):
                self.assertEqual(self._allow({"model": model})["model"], model)
        servers = {
            "filesystem": "/usr/local/bin/mcp-server-filesystem",
            "sequential-thinking": "npx",
            "GitHubCopilotServer": "python3.12",
            "mcp-server-filesystem-tools": "uvx",
        }
        rows = self._allow({"mcpServers": {name: {"command": cmd} for name, cmd in servers.items()}})["mcp_servers"]
        self.assertEqual(sorted((row["name"], row["command"]) for row in rows), sorted([
            ("filesystem", "mcp-server-filesystem"), ("sequential-thinking", "npx"),
            ("GitHubCopilotServer", "python3.12"), ("mcp-server-filesystem-tools", "uvx"),
        ]))

    def test_a_codex_profile_repeating_the_model_shows_the_model(self):
        toml = (
            'model = "gpt-5-codex"\n'
            'approval_policy = "on-request"\n'
            "\n"
            "[profiles.deep]\n"
            'model = "gpt-5-codex"\n'
            'model_reasoning_effort = "high"\n'
        )
        allow = _observe()._allow_toml(toml.encode("utf-8"))
        self.assertEqual(allow["model"], "gpt-5-codex")
        shared = "FAKEtok-7c1e9a4b"
        held = _observe()._allow_toml(
            ('model = "haiku-' + shared + '"\n[profiles.deep]\nnote = "' + shared + '"\n').encode("utf-8")
        )
        self.assertTrue(held["model"] == "withheld", "a model holding another value is not withheld")


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "geteuid"), "the settings-file gate refuses here before the open")
class RefusalWordTests(unittest.TestCase):
    """A file refused for its owner or its write bits says which rule refused (read 533-c2e98377, P3)."""

    _layout = ObserveTests._layout
    _run = ObserveTests._run

    def _detail(self, mode, euid=None):
        home, project, state = self._layout()
        path = os.path.join(home, ".claude", "settings.json")
        _write(path, json.dumps({"model": "haiku-observe"}), mode)
        if euid is None:
            code, text, _record, _disk, _opened = self._run(home, project, state)
        else:
            from recursion_core.setup import open_guard

            with mock.patch.object(open_guard.os, "geteuid", return_value=euid):
                code, text, _record, _disk, _opened = self._run(home, project, state)
        self.assertEqual(code, 0, text)
        row = _by_path(json.loads(text), path)
        self.assertEqual(row["state"], "unknown")
        self.assertIsNone(row["sha256"])
        self.assertNotIn("allow", row)
        return row["detail"]

    def test_a_group_or_world_writable_or_foreign_file_names_its_rule(self):
        for mode, word in ((0o620, "group_writable"), (0o660, "group_writable"),
                           (0o602, "world_writable"), (0o666, "world_writable")):
            with self.subTest(mode=oct(mode)):
                self.assertEqual(self._detail(mode), word)
        self.assertEqual(self._detail(0o600, euid=os.geteuid() + 1), "not_owner")


class ObserveWriteSafetyTests(unittest.TestCase):
    """Pin observe record writes to the opened dir_fd and guard O_CLOEXEC on Windows."""

    _layout = ObserveTests._layout

    def test_observe_write_is_pinned_to_opened_dir_fd_against_symlink_swap(self):
        if (
            os.name != "posix"
            or not hasattr(os, "O_DIRECTORY")
            or not hasattr(os, "O_NOFOLLOW")
            or os.open not in getattr(os, "supports_dir_fd", set())
        ):
            self.skipTest("dir_fd pinning requires POSIX O_DIRECTORY/O_NOFOLLOW and supports_dir_fd")
        observe = _observe()
        home, project, state = self._layout()
        observe_dir = os.path.join(state, "recursion", "observe")
        os.makedirs(observe_dir, mode=0o700, exist_ok=True)
        os.chmod(observe_dir, 0o700)
        decoy = os.path.join(os.path.dirname(state), "decoy")
        os.mkdir(decoy, 0o700)
        moved = os.path.join(state, "recursion", "observe.moved")

        real_write_bytes = observe._write_bytes
        swapped = []

        def swap_before_write(*args, **kwargs):
            if not swapped:
                os.rename(observe_dir, moved)
                os.symlink(decoy, observe_dir)
                swapped.append(True)
            return real_write_bytes(*args, **kwargs)

        out = io.StringIO()
        with mock.patch.object(observe, "_write_bytes", side_effect=swap_before_write):
            code = observe.command(
                out, home=home, project=project, state_home=state, runner=_login_ok,
            )

        self.assertTrue(swapped, "swap hook did not run")
        self.assertFalse(
            os.path.exists(os.path.join(decoy, "record.json")),
            "record.json was written into the symlinked decoy directory",
        )
        self.assertEqual(os.listdir(decoy), [], "decoy directory received temporary or record files")
        self.assertEqual(code, 0, out.getvalue())
        self.assertTrue(os.path.islink(observe_dir))
        pinned_record = os.path.join(moved, "record.json")
        self.assertTrue(os.path.isfile(pinned_record))
        self.assertEqual(stat.S_IMODE(os.lstat(pinned_record).st_mode), 0o600)
        with open(pinned_record, encoding="ascii") as handle:
            self.assertEqual(handle.read(), out.getvalue())

    def test_write_and_read_flags_succeed_when_o_cloexec_is_absent_like_windows(self):
        import types

        observe = _observe()
        win_os = types.SimpleNamespace(
            O_WRONLY=os.O_WRONLY,
            O_CREAT=os.O_CREAT,
            O_EXCL=os.O_EXCL,
            O_RDONLY=os.O_RDONLY,
            O_NOINHERIT=0x80,
            O_BINARY=0x8000,
        )
        with mock.patch.object(observe, "os", win_os):
            self.assertEqual(
                observe._write_flags(),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | 0x80 | 0x8000,
            )
            self.assertEqual(
                observe._read_flags(),
                os.O_RDONLY | 0x80 | 0x8000,
            )

        bare_os = types.SimpleNamespace(
            O_WRONLY=os.O_WRONLY,
            O_CREAT=os.O_CREAT,
            O_EXCL=os.O_EXCL,
            O_RDONLY=os.O_RDONLY,
        )
        with mock.patch.object(observe, "os", bare_os):
            self.assertEqual(observe._write_flags(), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            self.assertEqual(observe._read_flags(), os.O_RDONLY)


    def test_observe_write_dir_fd_pinning_works_when_lstat_not_in_supports_dir_fd(self):
        if (
            os.name != "posix"
            or not hasattr(os, "O_DIRECTORY")
            or not hasattr(os, "O_NOFOLLOW")
            or os.open not in getattr(os, "supports_dir_fd", set())
            or os.stat not in getattr(os, "supports_dir_fd", set())
            or os.stat not in getattr(os, "supports_follow_symlinks", set())
        ):
            self.skipTest("dir_fd pinning requires POSIX O_DIRECTORY/O_NOFOLLOW and os.stat dir_fd support")
        observe = _observe()
        home, project, state = self._layout()
        observe_dir = os.path.join(state, "recursion", "observe")
        os.makedirs(observe_dir, mode=0o700, exist_ok=True)
        os.chmod(observe_dir, 0o700)
        decoy = os.path.join(os.path.dirname(state), "decoy")
        os.mkdir(decoy, 0o700)
        moved = os.path.join(state, "recursion", "observe.moved")

        real_write_bytes = observe._write_bytes
        real_lstat = os.lstat
        swapped = []

        def swap_before_write(*args, **kwargs):
            if not swapped:
                os.rename(observe_dir, moved)
                os.symlink(decoy, observe_dir)
                swapped.append(True)
            return real_write_bytes(*args, **kwargs)

        def forbid_lstat_dir_fd(path, *, dir_fd=None):
            if dir_fd is not None:
                raise NotImplementedError("os.lstat does not support dir_fd on CPython 3.12.10 macOS")
            return real_lstat(path)

        without_lstat = set(os.supports_dir_fd) - {os.lstat}
        out = io.StringIO()
        with (
            mock.patch.object(os, "supports_dir_fd", without_lstat),
            mock.patch.object(os, "lstat", side_effect=forbid_lstat_dir_fd),
            mock.patch.object(observe, "_write_bytes", side_effect=swap_before_write),
        ):
            self.assertTrue(observe._supports_dir_fd())
            code = observe.command(
                out, home=home, project=project, state_home=state, runner=_login_ok,
            )
            moved_fd = os.open(moved, os.O_RDONLY | os.O_DIRECTORY)
            try:
                scratch = os.path.join(moved, "tmp-unlink-check")
                with open(scratch, "wb") as handle:
                    handle.write(b"ok")
                observe._unlink_regular("tmp-unlink-check", dir_fd=moved_fd)
                self.assertFalse(os.path.lexists(scratch))
            finally:
                os.close(moved_fd)

        self.assertTrue(swapped, "swap hook did not run")
        self.assertFalse(
            os.path.exists(os.path.join(decoy, "record.json")),
            "record.json was written into the symlinked decoy directory",
        )
        self.assertEqual(os.listdir(decoy), [], "decoy directory received temporary or record files")
        self.assertEqual(code, 0, out.getvalue())
        self.assertTrue(os.path.islink(observe_dir))
        pinned_record = os.path.join(moved, "record.json")
        self.assertTrue(os.path.isfile(pinned_record))
        self.assertEqual(stat.S_IMODE(real_lstat(pinned_record).st_mode), 0o600)
        with open(pinned_record, encoding="ascii") as handle:
            self.assertEqual(handle.read(), out.getvalue())

    def test_record_mode_checks_succeed_on_simulated_windows_ntfs_modes(self):
        real_stat = os.stat
        real_lstat = os.lstat

        class _NtfsStat:
            def __init__(self, inner):
                self._inner = inner
                perm = 0o777 if stat.S_ISDIR(inner.st_mode) else 0o666
                self.st_mode = stat.S_IFMT(inner.st_mode) | perm

            def __getattr__(self, name):
                return getattr(self._inner, name)

        def ntfs_stat(path, *args, **kwargs):
            return _NtfsStat(real_stat(path, *args, **kwargs))

        def ntfs_lstat(path, *args, **kwargs):
            return _NtfsStat(real_lstat(path, *args, **kwargs))

        for method_name in (
            "test_observe_is_the_subcommand_row_and_refuses_off_linux",
            "test_a_home_without_local_or_xdg_state_home_gets_a_record",
            "test_mkdir_tolerates_the_other_caller",
        ):
            with self.subTest(method=method_name):
                case = ObserveTests(method_name)
                with (
                    mock.patch.object(os, "name", "nt"),
                    mock.patch.object(os, "stat", side_effect=ntfs_stat),
                    mock.patch.object(os, "lstat", side_effect=ntfs_lstat),
                ):
                    try:
                        getattr(case, method_name)()
                    finally:
                        case.doCleanups()


def _sharing_error(message, path, winerror):
    """A PermissionError as Windows raises it; ``winerror`` is set by hand off Windows."""

    exc = PermissionError(errno.EACCES, message, path)
    if winerror is not None:
        exc.winerror = winerror
    return exc


class NtSharingRetryTests(unittest.TestCase):
    """Replace, chmod and read of the record retry only a Windows sharing refusal."""

    def _folder(self):
        holder = tempfile.TemporaryDirectory(prefix="observe-nt-share-")
        self.addCleanup(holder.cleanup)
        return holder.name

    def test_write_and_read_retry_transient_windows_sharing_errors(self):
        observe = _observe()
        folder = self._folder()
        path = os.path.join(folder, "record.json")
        blob = b'{"code": "ok"}\n'
        real_replace, real_open, real_chmod = os.replace, os.open, os.chmod
        refusals = {
            "replace": [
                _sharing_error("sharing", path, 32),
                _sharing_error("sharing", path, 32),
                _sharing_error("denied", path, 5),
            ],
            "open": [_sharing_error("sharing", path, 32), _sharing_error("sharing", path, 32)],
            "chmod": [_sharing_error("sharing", path, 32)],
        }
        calls = {"replace": 0, "open": 0, "chmod": 0}

        def flaky_replace(src, dst, *args, **kwargs):
            if dst == path:
                calls["replace"] += 1
                if refusals["replace"]:
                    raise refusals["replace"].pop(0)
            return real_replace(src, dst, *args, **kwargs)

        def flaky_open(target, flags, *args, **kwargs):
            if target == path:
                calls["open"] += 1
                if refusals["open"]:
                    raise refusals["open"].pop(0)
            return real_open(target, flags, *args, **kwargs)

        def flaky_chmod(target, mode, *args, **kwargs):
            if target == path:
                calls["chmod"] += 1
                if refusals["chmod"]:
                    raise refusals["chmod"].pop(0)
            return real_chmod(target, mode, *args, **kwargs)

        with (
            mock.patch.object(os, "name", "nt"),
            mock.patch.object(os, "replace", side_effect=flaky_replace),
            mock.patch.object(os, "open", side_effect=flaky_open),
            mock.patch.object(os, "chmod", side_effect=flaky_chmod),
            mock.patch.object(time, "sleep") as slept,
        ):
            observe._write_bytes(path, blob, dir_fd=None)
            text = observe._read_record(path, dir_fd=None)
        self.assertEqual(calls, {"replace": 4, "open": 3, "chmod": 2})
        self.assertEqual(slept.call_count, 6)
        self.assertEqual(text, blob.decode("ascii"))
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), blob)
        self.assertEqual(sorted(os.listdir(folder)), ["record.json"])

        if not hasattr(os, "symlink"):
            return
        with self.subTest("a link put in place during the retry is refused, not followed"):
            decoy = os.path.join(folder, "decoy.json")
            with open(decoy, "wb") as handle:
                handle.write(b"decoy\n")
            os.unlink(path)
            swapped = []

            def swap_then_refuse(src, dst, *args, **kwargs):
                if dst == path and not swapped:
                    swapped.append(dst)
                    os.symlink(decoy, path)
                    raise _sharing_error("sharing", path, 32)
                return real_replace(src, dst, *args, **kwargs)

            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(os, "replace", side_effect=swap_then_refuse),
                mock.patch.object(time, "sleep"),
            ):
                with self.assertRaises(OSError) as caught:
                    observe._write_bytes(path, blob, dir_fd=None)
            self.assertEqual(caught.exception.errno, errno.ELOOP)
            self.assertTrue(os.path.islink(path))
            with open(decoy, "rb") as handle:
                self.assertEqual(handle.read(), b"decoy\n")
            self.assertEqual(sorted(os.listdir(folder)), ["decoy.json", "record.json"])

    def test_non_sharing_permission_error_is_not_retried(self):
        observe = _observe()
        real_replace, real_open = os.replace, os.open
        for name, winerror in (("posix", None), ("nt", None), ("nt", 19)):
            with self.subTest(os_name=name, winerror=winerror):
                folder = self._folder()
                path = os.path.join(folder, "record.json")
                calls = {"replace": 0, "open": 0}

                def refuse_replace(src, dst, *args, **kwargs):
                    if dst == path:
                        calls["replace"] += 1
                        raise _sharing_error("denied", path, winerror)
                    return real_replace(src, dst, *args, **kwargs)

                with (
                    mock.patch.object(os, "name", name),
                    mock.patch.object(os, "replace", side_effect=refuse_replace),
                    mock.patch.object(time, "sleep") as slept,
                ):
                    with self.assertRaises(PermissionError):
                        observe._write_bytes(path, b"x\n", dir_fd=None)
                self.assertEqual(calls["replace"], 1)
                self.assertEqual(slept.call_count, 0)
                self.assertEqual(os.listdir(folder), [])

                with open(path, "wb") as handle:
                    handle.write(b"x\n")

                def refuse_open(target, flags, *args, **kwargs):
                    if target == path:
                        calls["open"] += 1
                        raise _sharing_error("denied", path, winerror)
                    return real_open(target, flags, *args, **kwargs)

                with (
                    mock.patch.object(os, "name", name),
                    mock.patch.object(os, "open", side_effect=refuse_open),
                    mock.patch.object(time, "sleep") as slept,
                ):
                    with self.assertRaises(PermissionError):
                        observe._read_record(path, dir_fd=None)
                self.assertEqual(calls["open"], 1)
                self.assertEqual(slept.call_count, 0)


class EnsureDirRaceTests(unittest.TestCase):
    """_ensure_dir makes the record folders where no descriptor pinning is offered (Windows).

    Another caller may make the same folder at any moment. The tests place that other caller at
    the exact moments a look at the path can go stale, so the race is met every run."""

    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="observe-ensure-")
        self.addCleanup(root.cleanup)
        self.root = root.name
        self.target = os.path.join(self.root, "observe")
        self.outside = os.path.join(self.root, "outside")
        os.mkdir(self.outside, 0o700)
        os.chmod(self.outside, 0o755)

    def _ensure(self):
        _observe()._ensure_dir(self.target, home=self.root, tighten=True, base=self.root)

    def _symlink_or_skip(self, source, name):
        try:
            os.symlink(source, name, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"no symlink on this system ({type(exc).__name__})")

    def _assert_tight_dir(self):
        self.assertTrue(os.path.isdir(self.target))
        self.assertFalse(os.path.islink(self.target))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(self.target).st_mode), 0o700)

    def _outside_untouched(self):
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(self.outside).st_mode), 0o755)

    def test_a_folder_made_by_the_other_caller_right_before_the_non_folder_check_is_used(self):
        """The other caller makes the folder in the window after _ensure_dir's own look finds
        nothing and before it judges what is there. Both looks _ensure_dir may take of the path
        (os.path.isdir, os.lstat) open that window once; a look made by a helper of os.path does
        not count."""
        observe = _observe()
        target = self.target
        real_isdir = os.path.isdir
        real_lstat = os.lstat
        made = []

        def other_caller():
            if not made:
                made.append(True)
                os.mkdir(target, 0o755)

        def from_ensure_dir():
            return sys._getframe(2).f_globals.get("__name__") == observe.__name__

        def isdir(path):
            answer = real_isdir(path)
            if not answer and path == target and from_ensure_dir():
                other_caller()
            return answer

        def lstat(path, *args, **kwargs):
            try:
                return real_lstat(path, *args, **kwargs)
            except FileNotFoundError:
                if path == target and not args and not kwargs and from_ensure_dir():
                    other_caller()
                raise

        with mock.patch.object(os.path, "isdir", isdir), mock.patch.object(os, "lstat", lstat):
            self._ensure()
        self.assertEqual(made, [True], "the other caller never ran")
        self._assert_tight_dir()

    def _mkdir_lost_to(self, place):
        target = self.target
        real_mkdir = os.mkdir

        def mkdir(path, mode=0o777, *args, **kwargs):
            if path == target:
                place()
                raise FileExistsError(errno.EEXIST, "File exists", path)
            return real_mkdir(path, mode, *args, **kwargs)

        return mock.patch.object(os, "mkdir", mkdir)

    def test_a_folder_made_by_the_other_caller_inside_mkdir_is_used_and_tightened(self):
        real_mkdir = os.mkdir
        with self._mkdir_lost_to(lambda: real_mkdir(self.target, 0o755)):
            self._ensure()
        self._assert_tight_dir()

    def test_a_symlink_put_in_place_inside_mkdir_is_refused_as_a_link(self):
        self._symlink_or_skip(self.outside, os.path.join(self.root, "probe-link"))
        with self._mkdir_lost_to(lambda: os.symlink(self.outside, self.target, target_is_directory=True)):
            with self.assertRaises(OSError) as caught:
                self._ensure()
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        self.assertTrue(os.path.islink(self.target))
        self._outside_untouched()

    def test_a_file_put_in_place_inside_mkdir_is_refused_as_not_a_folder(self):
        def place_file():
            with open(self.target, "wb") as handle:
                handle.write(b"x")

        with self._mkdir_lost_to(place_file):
            with self.assertRaises(NotADirectoryError) as caught:
                self._ensure()
        self.assertEqual(caught.exception.errno, errno.ENOTDIR)
        self.assertTrue(os.path.isfile(self.target))

    def test_what_is_already_at_the_path_is_judged_by_one_look(self):
        os.mkdir(self.target, 0o755)
        self._ensure()
        self._assert_tight_dir()
        os.rmdir(self.target)
        with open(self.target, "wb") as handle:
            handle.write(b"x")
        with self.assertRaises(NotADirectoryError) as caught:
            self._ensure()
        self.assertEqual(caught.exception.errno, errno.ENOTDIR)
        os.remove(self.target)
        self._symlink_or_skip(self.outside, self.target)
        with self.assertRaises(OSError) as caught:
            self._ensure()
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        self._outside_untouched()

    def test_two_callers_at_once_without_descriptor_pinning_each_print_a_whole_record(self):
        """The command on the folder path Windows takes: twenty rounds of two callers at once."""
        observe = _observe()
        with mock.patch.object(observe, "_supports_dir_fd", return_value=False):
            for round_number in range(20):
                base = os.path.join(self.root, f"round-{round_number}")
                home, project, state = (os.path.join(base, name) for name in ("home", "project", "state"))
                for folder in (base, home, project, state):
                    os.mkdir(folder, 0o700)
                results = []
                barrier = threading.Barrier(2)

                def call():
                    out = io.StringIO()
                    barrier.wait(timeout=5)
                    code = observe.command(out, home=home, project=project, state_home=state, runner=_login_ok)
                    results.append((code, out.getvalue()))

                threads = [threading.Thread(target=call) for _ in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertEqual(len(results), 2)
                for code, text in results:
                    self.assertEqual((code, json.loads(text)["code"]), (0, "ok"), (round_number, text))


@skipUnless(sys.platform == "win32" and os.name == "nt" and os.path is ntpath, "Windows native path semantics only")
class WindowsStatePathTests(unittest.TestCase):
    def test_missing_state_parents_under_a_differently_cased_home_are_created(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HOME", ".local", "state")
            out = io.StringIO()
            code = _observe().command(out, home=home, project=home, state_home=state, runner=_login_ok)
            self.assertEqual(code, 0, out.getvalue())
            record = os.path.join(home, ".local", "state", "recursion", "observe", "record.json")
            with open(record, encoding="ascii") as handle:
                self.assertEqual(json.load(handle)["code"], "ok")

    def test_forward_slash_dot_components_are_refused_before_any_work(self):
        for part in (".", "new/.."):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as home:
                state = home.replace("\\", "/") + "/" + part + "/state"
                out = io.StringIO()
                runner = mock.Mock(return_value=0)
                code = _observe().command(out, home=home, project=home, state_home=state, runner=runner)
                self.assertEqual(code, 1, out.getvalue())
                self.assertEqual(json.loads(out.getvalue())["code"], "state_home_unknown")
                runner.assert_not_called()
                self.assertEqual(os.listdir(home), [])

    def test_a_similarly_named_sibling_does_not_allow_missing_parents(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HomeElsewhere", ".local", "state")
            out = io.StringIO()
            code = _observe().command(out, home=home, project=home, state_home=state, runner=_login_ok)
            self.assertEqual(code, 1, out.getvalue())
            self.assertEqual(json.loads(out.getvalue())["code"], "filesystem_error")
            self.assertEqual(os.listdir(root), ["Home"])

    def test_a_linked_home_spelled_in_another_case_is_taken_as_the_base(self):
        observe = _observe()
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HOME", ".local", "state")
            folded = os.path.normcase(home)
            real_lstat = os.lstat
            real_islink = os.path.islink

            def is_home(path):
                return os.path.normcase(os.path.normpath(path)) == folded

            def lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if not is_home(path):
                    return info
                # The home reads as the link a linked home is; making a real link needs privilege here.
                return os.stat_result((stat.S_IFLNK | 0o777,) + tuple(info)[1:])

            with mock.patch.object(os, "lstat", lstat), mock.patch.object(
                os.path, "islink", lambda path: is_home(path) or real_islink(path)
            ):
                observe._ensure_dir(state, home=home, tighten=False, base=home)
            self.assertTrue(os.path.isdir(os.path.join(home, ".local", "state")))


if __name__ == "__main__":
    unittest.main()
