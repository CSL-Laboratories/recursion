"""Console contracts for both launcher names, including failures at the terminal boundary."""

import argparse
import contextlib
import errno
import io
import os
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import recursion_core
from recursion_core import _entrypoints as entry


def invoke(args, out=None):
    out = io.StringIO() if out is None else out
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = entry.main(args)
    return status, out.getvalue() if not out.closed else "", err.getvalue()


def child(code, *args):
    flags = ["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(entry.__file__)),
               PYTHONIOENCODING="ascii:strict", LC_ALL="C", PYTHONCOERCECLOCALE="0")
    return subprocess.run(
        [sys.executable, *flags, "-X", f"utf8={sys.flags.utf8_mode}", "-S", "-B", "-P", "-c", code, *args],
        env=env, capture_output=True, timeout=30,
    )


class TerminalTests(unittest.TestCase):
    def test_real_closed_pipe_including_interpreter_shutdown(self):
        code = """
import os, sys
from recursion_core import _entrypoints
reader, writer = os.pipe()
os.close(reader)
os.dup2(writer, sys.stdout.fileno())
os.close(writer)
sys.exit(_entrypoints.main())
"""
        for args in (["--human", "--version"], ["--human", "explain", "run_unknown"], ["--help"]):
            with self.subTest(args=args):
                run = child(code, *args)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (1, b"", b""))

    def test_immediate_pipe_failure_including_argparse_help(self):
        class NoReader(io.StringIO):
            def write(self, text):
                raise BrokenPipeError

        for args in (["--human", "--help"], ["--human", "--version"], ["--human", "explain", "run_unknown"]):
            with self.subTest(args=args):
                self.assertEqual(invoke(args, NoReader()), (1, "", ""))

    def test_windows_invalid_argument_on_pipe_flush(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, writer)
        os.close(reader)

        class WindowsPipe(io.StringIO):
            def fileno(self):
                return writer

            def flush(self):
                raise OSError(errno.EINVAL, "invalid argument")

        with mock.patch.object(sys, "platform", "win32"):
            status, _, err = invoke(["--human", "--version"], WindowsPipe())
        self.assertEqual((status, err), (1, ""))

    def test_failed_output_flush_has_its_own_diagnostic(self):
        class Full(io.StringIO):
            def flush(self):
                raise OSError(errno.ENOSPC, "private")

        status, _, err = invoke(["--human", "--version"], Full())
        self.assertEqual(status, 1)
        self.assertIn("output destination", err)
        self.assertNotIn("private", err)

    def test_closed_stdout(self):
        out = io.StringIO()
        out.close()
        self.assertEqual(invoke(["--human", "--version"], out), (1, "", ""))

    def test_closed_descriptor_with_open_text_wrapper(self):
        run = child("""
import os, sys
from recursion_core import _entrypoints
os.close(sys.stdout.fileno())
sys.exit(_entrypoints.main(["--human", "--version"]))
""")
        self.assertEqual((run.returncode, run.stdout, run.stderr), (1, b"", b""))

    def test_interrupt_discards_capture_and_releases_stdout(self):
        def interrupted(argv):
            print("incomplete")
            raise KeyboardInterrupt

        with mock.patch.object(entry, "_local_doctor", interrupted):
            self.assertEqual(invoke(["--human", "local-doctor"]), (130, "", ""))
        self.assertEqual(invoke(["--version"]), (0, recursion_core.__version__ + "\n", ""))

    def test_interrupt_during_direct_output(self):
        class Interrupted(io.StringIO):
            def write(self, text):
                raise KeyboardInterrupt

        self.assertEqual(invoke(["--human", "explain", "run_unknown"], Interrupted()), (130, "", ""))

    def test_concurrent_version_cannot_be_lost_in_an_interrupted_capture(self):
        started = threading.Event()
        finished = threading.Event()

        def version():
            started.set()
            try:
                return entry.main(["--version"])
            finally:
                finished.set()

        def interrupted(argv):
            nonlocal worker
            worker = pool.submit(version)
            self.assertTrue(started.wait(5))
            finished.wait(0.2)
            raise KeyboardInterrupt

        worker = None
        out = io.StringIO()
        with contextlib.redirect_stdout(out), ThreadPoolExecutor(1) as pool:
            with self.assertRaises(KeyboardInterrupt):
                entry._as_human(interrupted, [])
            self.assertEqual(worker.result(timeout=5), 0)
        self.assertEqual(out.getvalue(), recursion_core.__version__ + "\n")


class InputTests(unittest.TestCase):
    def test_surrogates_rejected_before_dispatch_on_all_platforms(self):
        for word in ("private\udcff", "\ud800private"):
            for command in ("local-doctor", "serve"):
                with self.subTest(word=word, command=command), \
                        mock.patch.object(entry, "_linux", return_value=False), \
                        mock.patch.object(entry, "_local_doctor", side_effect=AssertionError("dispatched")), \
                        mock.patch.object(entry, "_local_serve", side_effect=AssertionError("dispatched")):
                    status, out, err = invoke([command, "--state-dir", word])
                    self.assertEqual((status, out), (2, ""))
                    self.assertEqual(len(err.splitlines()), 1)
                    self.assertIn("UTF-8", err)
                    self.assertNotIn("private", err)

    def test_argv_decode_error_does_not_echo_input(self):
        def words():
            yield "--human"
            raise UnicodeError("private\nvalue")

        status, out, err = invoke(words())
        self.assertEqual((status, out), (2, ""))
        self.assertIn("UTF-8", err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn("private", err)

    def test_usage_errors_are_one_printable_ascii_line(self):
        for args in ([], ["--bad\n\x1b[31m\u202e"], ["config-view", "--bad\r\n\xe9"]):
            with self.subTest(args=args), mock.patch.object(entry, "_linux", return_value=True):
                status, out, err = invoke(args)
                self.assertEqual((status, out), (2, ""))
                self.assertRegex(err, r"\Ausage error: [ -~]+\n\Z")

    def test_unicode_path_is_valid(self):
        path = "folder-\xe9"
        with mock.patch.object(entry, "_local_doctor", return_value=0) as doctor:
            self.assertEqual(invoke(["local-doctor", "--state-dir", path]), (0, "", ""))
        doctor.assert_called_once_with(["--state-dir", path])

    def test_unreadable_configuration_never_echoes_exception_text(self):
        for fault in (UnicodeError, ValueError, PermissionError, OSError):
            for prefix in ([], ["--human"]):
                with self.subTest(fault=fault, prefix=prefix), \
                        mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor",
                                   side_effect=fault("private\nvalue")):
                    status, out, err = invoke([*prefix, "local-doctor", "--json"])
                    self.assertEqual((status, out), (1, ""))
                    self.assertRegex(err, r"\A[ -~]*check [ -~]*config[ -~]*\n\Z")
                    self.assertNotIn("private", err)

    def test_windows_invalid_config_is_not_a_broken_pipe(self):
        with mock.patch.object(sys, "platform", "win32"), \
                mock.patch.object(entry, "_local_doctor", side_effect=OSError(errno.EINVAL, "private")):
            status, out, err = invoke(["--human", "local-doctor"])
        self.assertEqual((status, out), (1, ""))
        self.assertIn("config", err)
        self.assertNotIn("private", err)

    def test_invalid_runtime_directory_in_environment_fails_before_startup(self):
        for name in ("RECURSION_STATE_DIR", "RECURSION_RUNTIME_DIR"):
            with self.subTest(name=name), mock.patch.object(os, "environ", dict(os.environ, **{name: "private\udcff"})), \
                    mock.patch("recursion_core.daemon.crossos_runtime.run_local_serve_cli",
                               side_effect=AssertionError("started")):
                status, out, err = invoke(["local-serve", "--once"])
                self.assertEqual((status, out), (1, ""))
                self.assertEqual(len(err.splitlines()), 1)
                self.assertIn(name, err)
                self.assertNotIn("private", err)


class LauncherTests(unittest.TestCase):
    def test_cold_ascii_launchers(self):
        code = """
import sys
sys.argv = sys.argv[1:]
from recursion_core import _entrypoints
status = _entrypoints.main()
heavy = {'socket', 'sqlite3', 'ctypes', 'cryptography', 'importlib.metadata'}
assert not heavy.intersection(sys.modules), heavy.intersection(sys.modules)
assert {m for m in sys.modules if m.startswith('recursion_core.')} == {'recursion_core._entrypoints'}
sys.exit(status)
"""
        for name in ("recursion", "recursiond"):
            for flag in ("--version", "--help"):
                with self.subTest(name=name, flag=flag):
                    run = child(code, name, flag)
                    self.assertEqual((run.returncode, run.stderr), (0, b""))
                    text = run.stdout.decode("ascii")
                    if flag == "--help":
                        self.assertTrue(text.startswith(f"usage: {name} "))
                    else:
                        self.assertRegex(text, r"\A[0-9][0-9A-Za-z.+!-]*\r?\n\Z")

    def test_invalid_version_metadata_uses_package_fallback(self):
        with mock.patch.object(recursion_core, "__version__", "1.0\xe9\nsecond"):
            self.assertEqual(invoke(["--version"]), (0, recursion_core.UNKNOWN_VERSION + "\n", ""))

    def test_localized_help_is_ascii_safe(self):
        translate = argparse._
        with mock.patch.object(argparse, "_", lambda s: "opci\xf3nes" if s == "options" else translate(s)):
            status, out, err = invoke(["--help"])
        self.assertEqual((status, err), (0, ""))
        self.assertTrue(out.isascii())
        self.assertIn("--version", out)


if __name__ == "__main__":
    unittest.main()
