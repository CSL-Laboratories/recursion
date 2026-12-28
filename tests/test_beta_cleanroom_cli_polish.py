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
import threading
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
        handlers_in_exit = []
        installed = []
        original = {signal.SIGINT: mock.sentinel.sigint, signal.SIGTERM: mock.sentinel.sigterm}
        sigbreak = getattr(signal, "SIGBREAK", None)
        if sigbreak is not None:
            original[sigbreak] = mock.sentinel.sigbreak
        active = original.copy()

        def fake_signal(sig, handler):
            previous = active.get(sig, mock.sentinel.other)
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
                handlers_in_exit.append(active.copy())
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
        self.assertGreaterEqual(seen_in_exit[0], len(original))
        for sig, prev in original.items():
            self.assertIsNot(handlers_in_exit[0][sig], prev)
        self.assertEqual(len(installed), 2 * len(original))
        self.assertGreater(len(installed), seen_in_exit[0])
        for sig, prev in original.items():
            self.assertIs(active[sig], prev)

    def test_sigbreak_handler_triggers_clean_shutdown_and_restores_handler(self) -> None:
        from recursion_core.daemon import _crossos_cli as cli_mod
        from recursion_core.daemon import crossos_runtime

        sigbreak = getattr(signal, "SIGBREAK", 21)
        original = {
            signal.SIGINT: mock.sentinel.sigint,
            signal.SIGTERM: mock.sentinel.sigterm,
            sigbreak: mock.sentinel.sigbreak,
        }
        active = original.copy()
        exited = []
        sigbreak_in_exit = []

        def fake_signal(sig, handler):
            previous = active.get(sig, mock.sentinel.other)
            active[sig] = handler
            return previous

        class _SignalOnFlush(io.StringIO):
            def flush(self) -> None:
                super().flush()
                handler = active[sigbreak]
                if not callable(handler):
                    raise AssertionError("SIGBREAK handler was not registered before serving")
                handler(sigbreak, None)

        class _FakeRuntime:
            def __init__(self, state_dir: str, runtime_dir: str) -> None:
                self.server = SimpleNamespace(path=str(Path(runtime_dir) / "control.endpoint.json"))
                self.transport_kind = "loopback_auth"
                self.state_dir = state_dir
                self.runtime_dir = runtime_dir
                self.gui = None
                self.gui_token_path = str(Path(runtime_dir) / "gui-device-token")

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                sigbreak_in_exit.append(active[sigbreak])
                if callable(active[sigbreak]):
                    active[sigbreak](sigbreak, None)
                exited.append(True)
                return False

        def fake_compose(state_dir, runtime_dir, **_kw):
            return _FakeRuntime(state_dir, runtime_dir)

        with tempfile.TemporaryDirectory() as tmp:
            out, err = _SignalOnFlush(), io.StringIO()
            with mock.patch.object(cli_mod.signal, "SIGBREAK", sigbreak, create=True), \
                 mock.patch.object(crossos_runtime, "compose_local_runtime", side_effect=fake_compose), \
                 mock.patch.object(cli_mod, "_stdin_is_pipe", return_value=False), \
                 mock.patch.object(cli_mod.signal, "signal", side_effect=fake_signal):
                rc = cli_mod.run_local_serve_cli(
                    ["--state-dir", str(Path(tmp) / "s"), "--runtime-dir", str(Path(tmp) / "r")],
                    stdout=out, stderr=err, stdin=io.StringIO(""),
                )
        self.assertEqual((rc, err.getvalue()), (0, ""))
        self.assertEqual(json.loads(out.getvalue())["code"], "ok")
        self.assertEqual(exited, [True])
        self.assertEqual(len(sigbreak_in_exit), 1)
        self.assertTrue(callable(sigbreak_in_exit[0]))
        self.assertIsNot(sigbreak_in_exit[0], original[sigbreak])
        for sig, prev in original.items():
            self.assertIs(active[sig], prev)

    @unittest.skipUnless(sys.platform == "win32" and hasattr(signal, "CTRL_BREAK_EVENT"), "Windows CTRL_BREAK_EVENT teardown")
    def test_win32_ctrl_break_event_removes_gui_token_and_endpoint(self) -> None:
        from recursion_core.events import db as events_db

        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("PYTHON")}
        with tempfile.TemporaryDirectory() as tmp:
            py_paths = [str(CORE_ROOT)]
            if events_db.sqlite_wal_affected(events_db.sqlite3.sqlite_version):
                stub = Path(tmp) / "sqlite_stub"
                stub.mkdir()
                (stub / "sitecustomize.py").write_text(
                    'import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii",
                )
                py_paths.insert(0, str(stub))
            env["PYTHONPATH"] = os.pathsep.join(py_paths)
            state_dir = Path(tmp) / "state"
            runtime_dir = Path(tmp) / "runtime"
            proc = subprocess.Popen(
                [
                    sys.executable, "-X", "utf8", "-B", "-m",
                    "recursion_core.daemon.crossos_runtime", "local-serve",
                    "--state-dir", str(state_dir),
                    "--runtime-dir", str(runtime_dir),
                    "--with-gui",
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
            reader = None
            try:
                assert proc.stdout is not None
                first_line: list[str] = []
                reader = threading.Thread(
                    target=lambda: first_line.append(proc.stdout.readline()),
                    daemon=True,
                )
                reader.start()
                reader.join(timeout=15.0)
                self.assertFalse(reader.is_alive(), "local-serve did not emit status line within 15s")
                self.assertTrue(first_line and first_line[0].strip(), "empty status line from local-serve")
                status = json.loads(first_line[0])
                self.assertEqual(status["code"], "ok")
                endpoint = Path(status["endpoint_path"])
                token = Path(status["gui_token_path"])
                self.assertTrue(endpoint.is_file(), f"missing endpoint before SIGBREAK: {endpoint}")
                self.assertTrue(token.is_file(), f"missing gui token before SIGBREAK: {token}")

                proc.send_signal(signal.CTRL_BREAK_EVENT)
                _rest, err_text = proc.communicate(timeout=15.0)
                self.assertEqual((proc.returncode, err_text), (0, ""))
                self.assertFalse(endpoint.exists(), f"orphaned endpoint after SIGBREAK: {endpoint}")
                self.assertFalse(token.exists(), f"orphaned gui token after SIGBREAK: {token}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if reader is not None:
                    reader.join(timeout=2.0)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()


if __name__ == "__main__":
    unittest.main()
