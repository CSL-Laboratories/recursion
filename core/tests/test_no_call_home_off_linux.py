"""The run-time proof's file (core/tests/test_no_call_home_runtime.py) run as a script, as the hosted gate runs
it, on a platform where the daemon cannot run: simulated on Linux by reading sys.platform as darwin and making /proc
unreadable to the run's own process. The run must exit with the status of the tests that ran (0 here), print no
PROVEN line, and say that this platform runs neither scenario, with the platform's name; the tests of the
whole-suite audit, which tells a process by /proc, are skipped with words. A second run stands in for Windows: the
proof's file is run narrowed to JudgeTests with sys.platform read as win32, and each Python child it starts with -I
loads ctypes and starts programs as CPython 3.12 does on Windows (ctypes.CDLL(None) is a TypeError there, and a
program that starts with #!/bin/sh cannot start); the test of the routes past the hook must be skipped with its
reason and named as not proven on this platform. On macOS and Windows the gate runs the proof's file itself, so
these simulations run only on Linux.

Nothing leaves this machine: the file run is the proof's own, whose addresses are loopback addresses and paths in
temporary folders; this test writes only its simulations, into a temporary folder it made. The time a run may take
is a setting: RECURSION_PROOF_OFF_LINUX_SECONDS (shipped first value below).
Run by itself: python3 core/tests/test_no_call_home_off_linux.py
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROOF = ROOT / "core" / "tests" / "test_no_call_home_runtime.py"

# A figure of this test, a setting read from the environment with its shipped first value here.
RUN_SECONDS = float(os.environ.get("RECURSION_PROOF_OFF_LINUX_SECONDS", "600"))

# The simulation, written into the test's temporary folder and run with the proof's file as its one argument.
SIMULATION = r'''
import os, runpy, sys, sysconfig
sysconfig.get_config_vars()  # read before the platform is changed: 3.14t finds its variables by the platform's name
sys.platform = "darwin"
_readlink = os.readlink
def _no_proc(path, *args, **kwargs):
    if str(path).startswith("/proc"):
        raise OSError("no /proc on this platform (simulated)")
    return _readlink(path, *args, **kwargs)
os.readlink = _no_proc
sys.argv = [sys.argv[1], "-v"]
runpy.run_path(sys.argv[0], run_name="__main__")
'''

# The stand-in for Windows, run with the proof's file and AS_ON_WINDOWS as its two arguments: sys.platform is read as
# win32, and each Python child started with -I -B (the routes past the hook) is started through AS_ON_WINDOWS.
SIMULATION_WINDOWS = r'''
import os, runpy, subprocess, sys, sysconfig
sysconfig.get_config_vars()  # read before the platform is changed: 3.14t finds its variables by the platform's name
# The modules that choose their code by the platform's name when they are imported are imported first, so that this
# run keeps the code of the machine it runs on and only what reads sys.platform later reads win32.
import asyncio, hashlib, importlib.util, ipaddress, json, pathlib, selectors, shutil, signal, socket, tempfile  # noqa
import threading, tomllib, types, unittest  # noqa
sys.platform = "win32"
_as_on_windows = sys.argv[2]
_start = subprocess.Popen.__init__
def _child_as_on_windows(self, args, *rest, **kwargs):
    if isinstance(args, list) and args[:3] == [sys.executable, "-I", "-B"]:
        args = args[:3] + [_as_on_windows] + args[3:]
    _start(self, args, *rest, **kwargs)
subprocess.Popen.__init__ = _child_as_on_windows
sys.argv = [sys.argv[1], "-v", "JudgeTests"]
runpy.run_path(sys.argv[0], run_name="__main__")
'''

# A Python child as on Windows: ctypes reads the name of a library as CPython 3.12 does on Windows before it loads
# anything ("if '/' in name", a TypeError for None), and a program that starts with #! cannot start (an OSError with
# Windows' number 193); then the child's own file runs with its own arguments.
AS_ON_WINDOWS = r'''
import os, runpy, shutil, subprocess, sys
import ctypes
_load = ctypes.CDLL.__init__
def _load_as_on_windows(self, name, *args, **kwargs):
    if "/" in name or "\\" in name:
        pass
    _load(self, name, *args, **kwargs)
ctypes.CDLL.__init__ = _load_as_on_windows
_start = subprocess.Popen.__init__
def _start_as_on_windows(self, args, *rest, **kwargs):
    program = str(args[0] if isinstance(args, (list, tuple)) else args)
    env = kwargs.get("env") or os.environ
    found = program if os.sep in program else shutil.which(program, path=env.get("PATH"))
    if found and os.path.isfile(found):
        with open(found, "rb") as fh:
            if fh.read(2) == b"#!":
                raise OSError(193, "%1 is not a valid Win32 application (Windows, simulated): " + program)
    _start(self, args, *rest, **kwargs)
subprocess.Popen.__init__ = _start_as_on_windows
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
'''

ROUTES = "JudgeTests.test_the_routes_past_the_hook_are_seen_or_refused"


@unittest.skipUnless(sys.platform.startswith("linux"), "the simulation of another platform stands on Linux; on macOS "
                     "and Windows the hosted gate runs the proof's file itself")
class WhereTheDaemonCannotRunTests(unittest.TestCase):

    def test_the_proof_says_nothing_was_proven_and_exits_with_the_status_of_the_tests_that_ran(self):
        with tempfile.TemporaryDirectory(prefix="rc-proof-off-linux-") as name:
            simulation = Path(name) / "simulate_darwin.py"
            simulation.write_text(SIMULATION, encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(simulation), str(PROOF)], cwd=str(ROOT),
                                 capture_output=True, text=True, timeout=RUN_SECONDS)
        words = " ".join(run.stdout.split())
        self.assertEqual(run.returncode, 0, run.stdout[-4000:] + run.stderr[-4000:])
        self.assertEqual([line for line in run.stdout.splitlines() if line.startswith("PROVEN")], [], run.stdout)
        self.assertIn("NOT PROVEN (run-time): this platform runs neither scenario", words)
        self.assertIn("darwin", words)
        self.assertIn("nothing is proven on this platform", words)
        # The tests that need /proc, and both scenarios, are skipped with words a person reads (-v prints them).
        self.assertIn("tells a process by /proc", run.stderr)
        self.assertIn("the proof's two scenarios run only where the daemon runs", run.stderr)

    def test_on_windows_the_routes_test_is_skipped_with_its_reason_and_named_as_not_proven(self):
        with tempfile.TemporaryDirectory(prefix="rc-proof-windows-") as name:
            simulation = Path(name) / "simulate_windows.py"
            as_on_windows = Path(name) / "as_on_windows.py"
            simulation.write_text(SIMULATION_WINDOWS, encoding="utf-8")
            as_on_windows.write_text(AS_ON_WINDOWS, encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(simulation), str(PROOF), str(as_on_windows)],
                                 cwd=str(ROOT), capture_output=True, text=True, timeout=RUN_SECONDS)
        words = " ".join(run.stdout.split())
        # The routes test does not run here, so no child meets the TypeError of ctypes.CDLL(None) on Windows.
        self.assertEqual(run.returncode, 0, run.stdout[-4000:] + run.stderr[-4000:])
        self.assertNotIn("TypeError", run.stderr)
        self.assertEqual([line for line in run.stdout.splitlines() if line.startswith("PROVEN")], [], run.stdout)
        self.assertIn("NOT PROVEN (run-time): this platform runs neither scenario (Windows, win32", words)
        # Skipped with its reason (-v prints it), and named in the words as not proven on this platform.
        self.assertIn("skipped 'not proven on this platform: this platform (win32", run.stderr)
        self.assertIn("ctypes.CDLL(None)", run.stderr)
        self.assertIn("Not proven on this platform: " + ROUTES + " (this platform (win32", words)
        # The judge's own test needs nothing of the platform and still runs.
        self.assertTrue(any("test_the_judge_refuses_each_kind_of_reach" in line and line.rstrip().endswith("ok")
                            for line in run.stderr.splitlines()), run.stderr[-4000:])


if __name__ == "__main__":
    unittest.main()
