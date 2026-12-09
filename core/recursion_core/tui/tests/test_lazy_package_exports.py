"""The TUI package reads its names on first use, so its protocol comes without the full screen app (CSL-238).

``recursion_core.tui`` (``__init__.py``) used to import the app (and with it ``dataclasses``, ``inspect`` and
``tomllib``) before ``recursion_core.tui.protocol`` could run, and the control CLI imports that protocol. Each name
is now imported from its module the first time it is read (PEP 562). These tests hold that every name and module
attribute the package gave before is the same object, that other names are still an AttributeError that imports
nothing, and, in a fresh interpreter, what importing the protocol leaves out.
"""
from __future__ import annotations

import importlib
import json
import pathlib
import subprocess
import sys
import types
import unittest

CORE = pathlib.Path(__file__).resolve().parents[3]
BEFORE = {
    "Loop": "app", "TuiApp": "app", "call_api": "app",
    "COMMANDS": "protocol", "METHODS": "protocol", "SURFACE": "protocol", "CommandError": "protocol",
    "parse_command": "protocol",
    "OutputSanitizer": "sanitize",
}
BEFORE_ALL = ["COMMANDS", "METHODS", "SURFACE", "CommandError", "Loop", "OutputSanitizer", "TuiApp", "call_api",
              "parse_command"]
# The modules an import of the package used to leave as its attributes: its three and those the app imports.
BEFORE_MODULES = ["app", "events", "keymap", "keys", "protocol", "sanitize", "sessions", "view"]


def fresh(code: str) -> dict:
    script = "import json, sys\nsys.path.insert(0, %r)\n%s\n" % (str(CORE), code)
    done = subprocess.run([sys.executable, "-S", "-B", "-c", script], capture_output=True, text=True, cwd=str(CORE),
                          timeout=120)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


class TuiPackageNamesTests(unittest.TestCase):
    def test_every_name_is_the_same_object_its_module_holds(self):
        tui = importlib.import_module("recursion_core.tui")
        self.assertEqual(tui.__all__, BEFORE_ALL)
        for name, module in BEFORE.items():
            with self.subTest(name=name):
                source = importlib.import_module(f"recursion_core.tui.{module}")
                self.assertIs(getattr(tui, name), getattr(source, name))

    def test_from_import_and_star_import_give_the_same_objects(self):
        from recursion_core.tui import COMMANDS, OutputSanitizer, TuiApp, parse_command
        from recursion_core.tui import app, protocol, sanitize

        self.assertIs(COMMANDS, protocol.COMMANDS)
        self.assertIs(parse_command, protocol.parse_command)
        self.assertIs(OutputSanitizer, sanitize.OutputSanitizer)
        self.assertIs(TuiApp, app.TuiApp)
        space: dict = {}
        exec("from recursion_core.tui import *", space)
        self.assertEqual(sorted(name for name in space if name != "__builtins__"), sorted(BEFORE_ALL))

    def test_the_modules_it_used_to_leave_as_attributes_are_still_attributes(self):
        tui = importlib.import_module("recursion_core.tui")
        for module in BEFORE_MODULES:
            with self.subTest(module=module):
                self.assertIs(getattr(tui, module), importlib.import_module(f"recursion_core.tui.{module}"))
                self.assertIsInstance(getattr(tui, module), types.ModuleType)

    def test_dir_lists_every_name_before_any_is_read(self):
        got = fresh("import recursion_core.tui as t\nprint(json.dumps(dir(t)))")
        self.assertLessEqual(set(BEFORE_ALL) | set(BEFORE_MODULES), set(got))

    def test_a_name_it_never_had_is_an_attribute_error_that_imports_nothing(self):
        got = fresh(
            "import recursion_core.tui as t\n"
            "before = set(sys.modules)\n"
            "missing = []\n"
            "for name in ('no_such_name', 'plain', 'main'):\n"
            "    try:\n"
            "        getattr(t, name)\n"
            "    except AttributeError:\n"
            "        missing.append(name)\n"
            "print(json.dumps({'missing': missing, 'new': sorted(set(sys.modules) - before)}))")
        self.assertEqual(got, {"missing": ["no_such_name", "plain", "main"], "new": []})

    def test_importing_the_protocol_leaves_out_the_app_and_what_it_imports(self):
        heavy = ("recursion_core.tui.app", "dataclasses", "inspect", "tomllib")
        got = fresh("import recursion_core.tui.protocol\n"
                    "print(json.dumps({name: name in sys.modules for name in %r}))" % (heavy,))
        self.assertEqual(got, {name: False for name in heavy})

    def test_the_attribute_table_is_whole_once_every_name_is_read(self):
        got = fresh(
            "import types\nimport recursion_core.tui as t\n"
            "[getattr(t, name) for name in t.__all__]\n"
            "subs = sorted(k for k, v in vars(t).items() if isinstance(v, types.ModuleType)\n"
            "              and v.__name__.startswith('recursion_core.tui.'))\n"
            "print(json.dumps({'subs': subs, 'table': sorted(t._SUBMODULES)}))")
        self.assertEqual(got["subs"], got["table"])
        self.assertEqual(got["table"], BEFORE_MODULES)


if __name__ == "__main__":
    unittest.main()
