"""The lean CLI verbs start inside ``IMPORT-BUDGET.json`` and open no network face (CSL-238, PR-W1.3; G2, G3).

Each check is a fresh interpreter (``-S -B``, the core on ``PYTHONPATH``, ``-X gil=0`` on a free-threaded build)
whose runtime folder does not exist, so every command answers ``control_api_unavailable`` and exits 1:

* ``python -X importtime -m recursion_core.control status RUN`` and ``... ping``: the ``import time:`` lines
  on stderr name every module imported. None may be under a forbidden root, and their count may not pass the
  ceiling the budget sets for this interpreter.
* An audit hook (``sys.addaudithook``) records every ``socket.*`` event while the lean verbs and ``ResidentAPI``
  run: no bind (so no listener of any family), no name lookup, and no socket that is not AF_UNIX.
* ``import recursion_core.tui`` alone loads no ``json``: the package reads its names on first use.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import sysconfig
import tempfile
import unittest

CORE = pathlib.Path(__file__).resolve().parents[3]
BUDGET_FILE = CORE / "recursion_core" / "control" / "IMPORT-BUDGET.json"
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))


def budget() -> dict:
    return json.loads(BUDGET_FILE.read_text(encoding="utf-8"))


def interpreter_key() -> str:
    return f"cp{sys.version_info[0]}{sys.version_info[1]}{'t' if FREE_THREADED else ''}"


def child_env(runtime: str) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update({"PYTHONPATH": str(CORE), "XDG_RUNTIME_DIR": runtime, "PYTHONIOENCODING": "utf-8"})
    return env


def child(args: list[str], runtime: str, cwd: str) -> subprocess.CompletedProcess:
    flags = ["-S", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    return subprocess.run([sys.executable, *flags, *args], capture_output=True, text=True, timeout=120,
                          env=child_env(runtime), cwd=cwd, check=False)


def imported_modules(stderr: str) -> list[str]:
    """The module named on each ``import time:`` line, the header line left out."""
    names = []
    for line in stderr.splitlines():
        if not line.startswith("import time:") or "|" not in line:
            continue
        name = line.rsplit("|", 1)[1].strip()
        if name and name != "imported package":
            names.append(name)
    return names


class ImportBudgetTests(unittest.TestCase):
    maxDiff = None

    def test_cli_import_budget(self) -> None:
        table = budget()
        forbidden = set(table["forbidden_roots"])
        self.assertLessEqual({"asyncio", "ssl", "sqlite3", "http", "email", "urllib", "argparse"}, forbidden)
        ceilings = table["module_count_ceiling"]
        self.assertLessEqual({"cp312", "cp314t", "default"}, set(ceilings))
        ceiling = ceilings.get(interpreter_key(), ceilings["default"])
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "no-runtime")
            for verb in table["measured_argv"]:
                with self.subTest(argv=verb):
                    done = child(["-X", "importtime", "-m", "recursion_core.control", *verb], missing, td)
                    answer = json.loads(done.stdout)
                    self.assertEqual((done.returncode, answer["code"], answer["delivered"]),
                                     (1, "control_api_unavailable", False))
                    self.assertNotIn("Traceback", done.stderr)
                    modules = imported_modules(done.stderr)
                    self.assertGreater(len(modules), 0, "no import time lines: the measure did not run")
                    roots = {name.split(".")[0] for name in modules}
                    self.assertEqual(sorted(roots & forbidden), [])
                    self.assertNotIn("recursion_core.control.cli", modules)
                    self.assertNotIn("recursion_core.tui", modules)
                    self.assertLessEqual(len(modules), ceiling, f"{interpreter_key()}: {len(modules)} modules")

    def test_no_network_calls_or_listeners(self) -> None:
        script = (
            "import sys\n"
            "events = []\n"
            "def hook(event, args):\n"
            "    if event.startswith('socket.'):\n"
            "        if event == 'socket.__new__':\n"
            "            detail = args[1]\n"
            "        else:\n"
            "            detail = type(args[1]).__name__ if len(args) > 1 else ''\n"
            "        events.append([event, detail])\n"
            "sys.addaudithook(hook)\n"
            "import contextlib, io, json\n"
            "from recursion_core.control import __main__ as entry\n"
            "from recursion_core.control.resident import ResidentAPI\n"
            "codes = []\n"
            "for argv in (['status', 'r1'], ['stop', 'r1'], ['ping']):\n"
            "    out = io.StringIO()\n"
            "    with contextlib.redirect_stdout(out):\n"
            "        codes.append([entry.main(argv), json.loads(out.getvalue())['code']])\n"
            "with ResidentAPI() as api:\n"
            "    codes.append([None, api.call('run.status', {'run_id': 'r1'})['code']])\n"
            "import socket\n"
            "unix = getattr(socket, 'AF_UNIX', None)\n"
            "print(json.dumps({'codes': codes, 'events': events, 'unix': unix}))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            done = child(["-c", script], os.path.join(td, "no-runtime"), td)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(got["codes"], [[1, "control_api_unavailable"]] * 3 + [[None, "control_api_unavailable"]])
        names = [event for event, _ in got["events"]]
        for refused in ("socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
                        "socket.gethostbyname_ex", "socket.sendto", "socket.sendmsg"):
            self.assertNotIn(refused, names)
        for event, detail in got["events"]:
            if event == "socket.__new__":
                self.assertEqual(detail, got["unix"])  # only AF_UNIX sockets; none at all where it is missing
            elif event == "socket.connect":
                self.assertEqual(detail, "str")  # a filesystem path, never a (host, port) pair

    def test_tui_package_import_is_json_free(self) -> None:
        script = ("import sys\nimport recursion_core.tui\n"
                  "print('json' in sys.modules, 'recursion_core.tui.app' in sys.modules)")
        with tempfile.TemporaryDirectory() as td:
            done = child(["-c", script], os.path.join(td, "no-runtime"), td)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split(), ["False", "False"])


class ClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import runpy

        cls.classify = staticmethod(runpy.run_path(str(CORE.parent / "tools" / "check_c_w1_3_rex_cli.py"))["classify"])
        cls.ident = "example.Check.test_case"
        cls.passed = (f"test_case ({cls.ident}) ... ok\n\n" + "-" * 70
                      + "\nRan 1 test in 0.001s\n\nOK\n")
        cls.failed = (f"test_case ({cls.ident}) ... FAIL\n\n" + "=" * 70
                      + f"\nFAIL: test_case ({cls.ident})\n" + "-" * 70
                      + '\nTraceback (most recent call last):\n  File "test.py", line 1, in test_case\n'
                      + '    self.assertEqual(1, 2)\nAssertionError: 1 != 2\n\n' + "-" * 70
                      + "\nRan 1 test in 0.001s\n\nFAILED (failures=1)\n")

    def test_complete_reports(self):
        self.assertEqual(self.classify(0, self.passed, (self.ident,)), ("SURVIVED", "OK"))
        self.assertEqual(self.classify(1, self.failed, (self.ident,))[0], "KILLED")
        multiline = self.failed.replace(
            "    self.assertEqual(1, 2)\n",
            "    self.assertEqual(1,\n    ~~~~~~~~~~~~~~~~^^\n                     2)\n                     ^^\n")
        self.assertEqual(self.classify(1, multiline, (self.ident,))[0], "KILLED")

    def test_reject_unconsumed_output_at_every_boundary(self):
        junk = (
            "garbage", "  garbage", "Traceback (most recent call last):",
            "  Traceback (most recent call last):", "    Traceback (most recent call last):",
            "RuntimeError: background worker failed", "  RuntimeError: background worker failed",
            "During handling of the above exception, another exception occurred:",
            "The above exception was the direct cause of the following exception:",
            "ExceptionGroup: workers (1 sub-exception)",
            "  + Exception Group Traceback (most recent call last):",
        )
        for code, report in ((0, self.passed), (1, self.failed)):
            lines = report.splitlines(keepends=True)
            for diagnostic in junk:
                for index in range(len(lines) + 1):
                    corrupted = "".join(lines[:index]) + diagnostic + "\n" + "".join(lines[index:])
                    with self.subTest(code=code, diagnostic=diagnostic, index=index):
                        self.assertEqual(self.classify(code, corrupted, (self.ident,))[0], "INVALID")

    def test_reject_wrong_exception_and_inconsistent_summary(self):
        for report in (
            self.failed.replace("AssertionError:", "RuntimeError:"),
            self.failed.replace("AssertionError:", "CustomFailure:"),
            self.failed.replace("FAIL:", "ERROR:"),
            self.failed.replace("failures=1", "failures=2"),
            self.failed.replace("Ran 1 test", "Ran 2 tests"),
            self.failed.replace("Traceback (most recent call last):", ""),
            self.failed.replace("FAILED (failures=1)\n", ""),
            self.failed + self.passed,
        ):
            with self.subTest(report=report):
                self.assertEqual(self.classify(1, report, (self.ident,))[0], "INVALID")
        self.assertEqual(self.classify(0, self.failed, (self.ident,))[0], "INVALID")
        self.assertEqual(self.classify(1, self.passed, (self.ident,))[0], "INVALID")
        self.assertEqual(self.classify(0, self.passed, ("other.test",))[0], "INVALID")


if __name__ == "__main__":
    unittest.main()
