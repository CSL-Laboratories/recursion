"""Regression tests for cross-OS CLI dispatch, doctor readiness, and signal teardown."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).absolute().parents[1]
CORE_ROOT = REPO_ROOT / "core"


class BetaCleanroomCliPolishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup(setattr, sys, "path", sys.path)
        roots = [str(CORE_ROOT), str(REPO_ROOT)]
        sys.path = roots + [path for path in sys.path if path not in roots]

    def test_version_fast_path_rejects_trailing_arguments(self) -> None:
        from recursion_core import _entrypoints as entry

        cases = (
            ["--version", "--bad-flag"],
            ["--version", "extra"],
            ["--version", "install"],
            ["--version", "doctor"],
            ["--vers", "install"],
            ["--vers", "doctor"],
            ["--human", "--version", "install"],
            ["--version", "-h"],
        )
        for linux in (False, True):
            for argv in cases:
                with self.subTest(linux=linux, argv=argv):
                    out, err = io.StringIO(), io.StringIO()
                    with (
                        mock.patch.object(entry, "_linux", return_value=linux),
                        mock.patch("recursion_core.control.commands.setup.dispatch") as dispatch,
                        mock.patch.object(entry, "_local_doctor_default") as local_doctor,
                        mock.patch("recursion_core.setup.doctor.run") as doctor_run,
                        contextlib.redirect_stdout(out),
                        contextlib.redirect_stderr(err),
                    ):
                        rc = entry.main(argv)
                    self.assertEqual((rc, out.getvalue()), (2, ""))
                    self.assertIn("usage error", err.getvalue())
                    dispatch.assert_not_called()
                    local_doctor.assert_not_called()
                    doctor_run.assert_not_called()

    def test_unknown_leading_options_fail_before_help_or_version(self) -> None:
        from recursion_core import _entrypoints as entry
        from recursion_core.control.commands import setup

        cases = (
            ["--vers", "install", "--help"],
            ["--vers", "provision", "-h"],
            ["--human", "--vers", "install", "--help"],
            ["--vers", "--vers"],
            ["--vers", "--version"],
            ["--vers"],
            ["--bad-flag", "install", "--help"],
        )
        handler = mock.Mock()
        commands = tuple((name, help_text, configure, handler)
                         for name, help_text, configure, _ in entry.SUBCOMMANDS)
        with (
            mock.patch.object(entry, "SUBCOMMANDS", commands),
            mock.patch.object(setup, "dispatch") as dispatch,
            mock.patch.object(entry, "_print_version", wraps=entry._print_version) as version,
        ):
            for linux in (False, True):
                for argv in cases:
                    with self.subTest(linux=linux, argv=argv):
                        out, err = io.StringIO(), io.StringIO()
                        with (
                            mock.patch.object(entry, "_linux", return_value=linux),
                            contextlib.redirect_stdout(out),
                            contextlib.redirect_stderr(err),
                        ):
                            rc = entry.main(argv)
                        self.assertEqual((rc, out.getvalue()), (2, ""))
                        self.assertIn("usage error", err.getvalue())
        dispatch.assert_not_called()
        handler.assert_not_called()
        version.assert_not_called()

    def test_off_linux_unknown_flags_and_commands_return_usage_error(self) -> None:
        from recursion_core import _entrypoints as entry

        for argv in (["--bad-flag"], ["unknown-subcommand"], ["--", "unknown-subcommand"],
                     ["--"], [], ["--version=1"]):
            with self.subTest(argv=argv):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(entry, "_linux", return_value=False), \
                     contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = entry.main(argv)
                self.assertEqual((rc, out.getvalue()), (2, ""))
                self.assertIn("usage error", err.getvalue())

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(entry, "_linux", return_value=False), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = entry.main(["install"])
        self.assertEqual((rc, err.getvalue()), (1, ""))
        answer = json.loads(out.getvalue())
        self.assertEqual(answer["code"], "platform_unsupported")
        self.assertIn(f"{entry._prog()} local-doctor", answer["detail"])
        self.assertIn(f"{entry._prog()} local-serve --with-gui (add --once for a smoke check)", answer["detail"])

    def test_static_setup_commands_match_registered_commands(self) -> None:
        from recursion_core import _entrypoints as entry
        from recursion_core.control.commands import setup

        self.assertEqual(entry._SETUP_COMMANDS, frozenset(setup.NAMES))
        commands = argparse.ArgumentParser().add_subparsers(dest="command")
        setup.parser(commands)
        self.assertEqual(entry._SETUP_COMMANDS, frozenset(commands.choices))

    def test_off_linux_refusal_imports_only_entrypoints(self) -> None:
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("PYTHON")}
        env["PYTHONPATH"] = str(CORE_ROOT)
        script = """
import sys
sys.platform = "win32"
from recursion_core import _entrypoints as entry

rc = entry.main(sys.argv[1:])
loaded = sorted(name for name in sys.modules if name.startswith("recursion_core"))
if loaded != ["recursion_core", "recursion_core._entrypoints"]:
    raise AssertionError(loaded)
sys.exit(rc)
"""
        for argv in (["install"], ["--", "observe"], ["tui"]):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script, *argv],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)["code"], "platform_unsupported")

    def test_off_linux_refuses_known_commands_before_dispatch(self) -> None:
        from recursion_core import _entrypoints as entry
        from recursion_core.control.commands import setup
        from recursion_core.setup import doctor, observe

        future = mock.Mock(name="future")
        self.assertNotIn("future", entry._CROSSOS_COMMANDS)
        commands = entry.SUBCOMMANDS + (("future", "test command", entry._configure_plain, future),)
        cases = (
            ["--", "observe"], ["--", "doctor"], ["--", "provision"],
            ["--human", "--", "provision"], ["--", "install"], ["--", "serve"],
            ["--", "tui"], ["--", "local-doctor"], ["--", "local-serve"],
            ["install", "--help"], ["install", "--version"], ["tui"],
            ["future"], ["future", "--help"], ["--", "future"],
        )
        with (
            mock.patch.object(entry, "_linux", return_value=False),
            mock.patch.object(entry, "SUBCOMMANDS", commands),
            mock.patch.object(setup, "dispatch") as dispatch,
            mock.patch.object(setup, "provision_command") as provision,
            mock.patch.object(observe, "command") as observe_command,
            mock.patch.object(doctor, "run") as doctor_run,
            mock.patch.object(entry, "_local_doctor_default") as default_doctor,
            mock.patch.object(entry, "_local_doctor") as local_doctor,
            mock.patch.object(entry, "_local_serve") as local_serve,
            mock.patch.object(entry, "serve") as serve,
            mock.patch.object(entry, "_tui") as tui,
        ):
            for argv in cases:
                with self.subTest(argv=argv):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = entry.main(argv)
                    self.assertEqual((rc, err.getvalue()), (1, ""))
                    if argv[0] == "--human":
                        self.assertTrue(out.getvalue().startswith("Refused: platform_unsupported"))
                    else:
                        self.assertEqual(json.loads(out.getvalue())["code"], "platform_unsupported")
        for handler in (dispatch, provision, observe_command, doctor_run, default_doctor,
                        local_doctor, local_serve, serve, tui, future):
            handler.assert_not_called()

    def test_doctor_persistence_marks_ready_false_on_hard_refusal(self) -> None:
        from recursion_core.daemon import _crossos_cli as cli_mod
        from recursion_core.hostos.persistence import PersistenceRefused

        fake_backend = mock.Mock()
        fake_backend.describe_host.return_value = {
            "platform": "linux",
            "supervisor": "systemd_user",
            "lock_backend": "posix_flock",
        }
        fake_backend.verify_state_root.side_effect = PersistenceRefused(
            "access denied", reason="state_dir_unavailable",
        )
        with mock.patch("recursion_core.hostos.persistence.persistence_for", return_value=fake_backend), \
             mock.patch.object(cli_mod.os, "geteuid", return_value=1000, create=True), \
             mock.patch.object(cli_mod.events_db, "fcntl", object()):
            row = cli_mod.doctor_persistence("/tmp/state-test", native_win32=False)
        self.assertEqual(row["state"], "fail")
        self.assertIs(row["data"]["ready"], False)
        self.assertIs(row["data"]["state_root_verified"], False)
        self.assertEqual(row["data"]["reason"], "state_dir_unavailable")

    def test_doctor_event_store_marks_ready_false_on_path_failure(self) -> None:
        from recursion_core.daemon import _crossos_cli as cli_mod
        from recursion_core.events import hooks

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(cli_mod.events_db, "sqlite_wal_affected", return_value=False),
            mock.patch.object(cli_mod.events_db, "fcntl", object()),
        ):
            (Path(tmp) / hooks.STORE_FILE).mkdir()
            with self.subTest(path="directory"):
                row = cli_mod.doctor_event_store(tmp, native_win32=False)
                self.assertEqual(row["state"], "fail")
                self.assertIs(row["data"]["ready"], False)
            with self.subTest(path="unreadable"), mock.patch.object(cli_mod.os, "lstat", side_effect=OSError):
                row = cli_mod.doctor_event_store(tmp, native_win32=False)
                self.assertEqual(row["state"], "fail")
                self.assertIs(row["data"]["ready"], False)

    def test_signal_handlers_remain_installed_during_runtime_teardown(self) -> None:
        from recursion_core.daemon import _crossos_cli as cli_mod
        from recursion_core.daemon import crossos_runtime

        seen_in_exit = []
        sigint_in_exit = []
        installed = []
        original = {signal.SIGINT: mock.sentinel.sigint, signal.SIGTERM: mock.sentinel.sigterm}
        active = original.copy()

        def fake_signal(sig, handler):
            previous = active[sig]
            installed.append((sig, handler))
            active[sig] = handler
            return previous

        class _FakeRuntime:
            def __init__(self, state_dir: str, runtime_dir: str) -> None:
                self.server = SimpleNamespace(path=str(Path(runtime_dir) / "control.sock"))
                self.transport_kind = "loopback_auth"
                self.state_dir = state_dir
                self.runtime_dir = runtime_dir
                self.gui = None
                self.gui_token_path = None

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                seen_in_exit.append(len(installed))
                sigint_in_exit.append(active[signal.SIGINT])
                return False

        def fake_compose(state_dir, runtime_dir, **_kw):
            return _FakeRuntime(state_dir, runtime_dir)

        with tempfile.TemporaryDirectory() as tmp:
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(crossos_runtime, "compose_local_runtime", side_effect=fake_compose), \
                 mock.patch.object(cli_mod, "_stdin_is_pipe", return_value=False), \
                 mock.patch.object(cli_mod.signal, "signal", side_effect=fake_signal), \
                 mock.patch.object(cli_mod.threading.Event, "wait", return_value=True):
                rc = cli_mod.run_local_serve_cli(
                    ["--state-dir", str(Path(tmp) / "s"), "--runtime-dir", str(Path(tmp) / "r")],
                    stdout=out, stderr=err, stdin=io.StringIO(""),
                )
        self.assertEqual((rc, err.getvalue()), (0, ""))
        self.assertTrue(seen_in_exit)
        self.assertGreaterEqual(seen_in_exit[0], 1)
        self.assertIsNot(sigint_in_exit[0], original[signal.SIGINT])
        self.assertGreater(len(installed), seen_in_exit[0])
        for sig in active:
            self.assertIs(active[sig], original[sig])


if __name__ == "__main__":
    unittest.main()
