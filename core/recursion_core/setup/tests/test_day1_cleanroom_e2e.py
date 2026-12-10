"""Clean-room Day-1 acceptance through the runner (daemon/evidence_cleanroom_day1.py). Skips unless
RECURSION_CLEANROOM_WHEEL names a built wheel; the dedicated run, not the gate, is where it counts."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
RUNNER = REPO / "core" / "recursion_core" / "daemon" / "evidence_cleanroom_day1.py"
WHEEL = os.environ.get("RECURSION_CLEANROOM_WHEEL", "")
PYTHON = os.environ.get("RECURSION_CLEANROOM_PYTHON", sys.executable)
GATE = os.environ.get("RECURSION_CLEANROOM_GATE", "progress")
LANE = os.environ.get("RECURSION_CLEANROOM_LANE", "sandbox")


@unittest.skipUnless(WHEEL and os.path.isabs(WHEEL) and os.path.isfile(WHEEL),
                     "set RECURSION_CLEANROOM_WHEEL to the absolute path of a built csl_recursion wheel")
class CleanroomDay1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="cleanroom-")
        out = os.path.join(cls._tmp.name, "out")
        argv = [sys.executable, "-B", "-I", str(RUNNER), "--out", out, "--wheel", WHEEL, "--python", PYTHON,
                "--lane", LANE, "--gate", GATE]
        if LANE == "disposable_host":
            argv.append("--disposable-host")
        done = subprocess.run(argv, capture_output=True, text=True, timeout=1200)
        cls.rc = done.returncode
        cls.receipt = json.loads(Path(out, "receipt.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_no_check_failed(self):
        for check in self.receipt["checks"]:
            with self.subTest(check=check["id"]):
                self.assertNotEqual(check["verdict"], "FAIL", check["code"])

    def test_nothing_unrun_at_the_ga_gate(self):
        if GATE == "ga":
            self.assertEqual([c["id"] for c in self.receipt["checks"] if c["verdict"] == "NOT_RUN"], [])

    def test_exit_code_is_the_verdict(self):
        self.assertEqual(self.rc, {"green": 0, "red": 1, "incomplete": 3}[self.receipt["verdict"]])
