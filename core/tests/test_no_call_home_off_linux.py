"""The run-time proof's file (core/tests/test_no_call_home_runtime.py) run as a script, as the hosted gate runs
it, on a platform where the daemon cannot run: simulated on Linux by reading sys.platform as darwin and making /proc
unreadable to the run's own process. The run must exit with the status of the tests that ran (0 here), print no
PROVEN line, and say that this platform runs neither scenario, with the platform's name; the tests of the
whole-suite audit, which tells a process by /proc, are skipped with words. On macOS and Windows the gate runs the
proof's file itself, so this simulation runs only on Linux.

Nothing leaves this machine: the file run is the proof's own, whose addresses are loopback addresses and paths in
temporary folders; this test writes only its simulation, into a temporary folder it made. The time the run may take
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


if __name__ == "__main__":
    unittest.main()
