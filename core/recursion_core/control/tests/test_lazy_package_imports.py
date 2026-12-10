"""The control package reads its names on first use, and the control CLI starts without the control API (CSL-238).

``recursion_core.control`` (``__init__.py``) used to import the control API, the operator snippet, the MCP tool
table and the run registry before any of its modules ran, so ``python -m recursion_core.control`` paid for all of them
(and for ``pathlib``, ``tomllib`` and the full screen TUI behind them) to make one socket call. Each name is now
imported from its module the first time it is read (PEP 562). These tests hold that every name and every module
attribute the package gave before is still there and is the same object, that names it never had are still an
AttributeError that imports nothing, and, in a fresh interpreter, what the CLI's import leaves out.

``control/client.py`` joins the socket's folder and name with ``_joined`` in place of ``pathlib``; a test holds it to
``str(pathlib.Path(base) / name)`` over set and generated folder spellings, and another, with ``ntpath`` in place of
``os.path``, to the Windows join.
"""
from __future__ import annotations

import importlib
import json
import ntpath
import os
import pathlib
import posixpath
import random
import subprocess
import sys
import types
import unittest
from unittest import mock

CORE = pathlib.Path(__file__).resolve().parents[3]
# The names and the module each came from, as the package's import statements gave them before.
BEFORE = {
    "CODES": "api", "PENDING": "api", "RUN_UNKNOWN": "api", "STOPPED": "api", "ControlAPI": "api",
    "codex_operator_snippet": "codex_config",
    "TOOLS": "mcp_tools", "call_tool": "mcp_tools", "descriptors": "mcp_tools",
    "InMemoryRunRegistry": "registry", "KillTree": "registry", "RunRegistry": "registry",
}
BEFORE_ALL = ["CODES", "PENDING", "RUN_UNKNOWN", "STOPPED", "TOOLS", "ControlAPI", "InMemoryRunRegistry", "KillTree",
              "RunRegistry", "call_tool", "codex_operator_snippet", "descriptors"]


def fresh(code: str) -> dict:
    """Run ``code`` in a new interpreter with no site packages and the core on its path; return its JSON line."""
    script = "import json, sys\nsys.path.insert(0, %r)\n%s\n" % (str(CORE), code)
    done = subprocess.run([sys.executable, "-S", "-B", "-c", script], capture_output=True, text=True, cwd=str(CORE),
                          timeout=120)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


class ControlPackageNamesTests(unittest.TestCase):
    def test_every_name_is_the_same_object_its_module_holds(self):
        control = importlib.import_module("recursion_core.control")
        self.assertEqual(control.__all__, BEFORE_ALL)
        for name, module in BEFORE.items():
            with self.subTest(name=name):
                source = importlib.import_module(f"recursion_core.control.{module}")
                self.assertIs(getattr(control, name), getattr(source, name))

    def test_from_import_and_star_import_give_the_same_objects(self):
        from recursion_core.control import CODES, ControlAPI, RunRegistry, codex_operator_snippet, descriptors
        from recursion_core.control import api, codex_config, mcp_tools, registry

        self.assertEqual((CODES, ControlAPI), (api.CODES, api.ControlAPI))
        self.assertIs(RunRegistry, registry.RunRegistry)
        self.assertIs(codex_operator_snippet, codex_config.codex_operator_snippet)
        self.assertIs(descriptors, mcp_tools.descriptors)
        space: dict = {}
        exec("from recursion_core.control import *", space)
        self.assertEqual(sorted(name for name in space if name != "__builtins__"), sorted(BEFORE_ALL))

    def test_the_modules_it_used_to_leave_as_attributes_are_still_attributes(self):
        control = importlib.import_module("recursion_core.control")
        for module in sorted(set(BEFORE.values())):
            with self.subTest(module=module):
                self.assertIs(getattr(control, module), importlib.import_module(f"recursion_core.control.{module}"))
                self.assertIsInstance(getattr(control, module), types.ModuleType)

    def test_a_module_attribute_taken_away_is_found_again_without_asking_the_package_twice(self):
        """The seam tests take a module of this package off it and put it back; a read in between finds the
        imported module in ``sys.modules`` and does not ask the package's ``__getattr__`` again (no recursion)."""
        got = fresh("import recursion_core.control as c\n"
                    "first = c.api\n"
                    "del c.api\n"
                    "again = c.api\n"
                    "print(json.dumps({'same': first is again is sys.modules['recursion_core.control.api'],\n"
                    "                  'bound': 'api' in vars(c)}))")
        self.assertEqual(got, {"same": True, "bound": False})

    def test_dir_lists_every_name_before_any_is_read(self):
        got = fresh("import recursion_core.control as c\nprint(json.dumps(dir(c)))")
        self.assertLessEqual(set(BEFORE_ALL) | set(BEFORE.values()), set(got))
        self.assertEqual(got, sorted(got))

    def test_a_name_it_never_had_is_an_attribute_error_that_imports_nothing(self):
        got = fresh(
            "import recursion_core.control as c\n"
            "before = set(sys.modules)\n"
            "missing = []\n"
            "for name in ('cli', 'client', 'scopes', 'methods', 'no_such_name', '__path_hook__'):\n"
            "    try:\n"
            "        getattr(c, name)\n"
            "    except AttributeError as exc:\n"
            "        missing.append([name, str(exc)])\n"
            "print(json.dumps({'missing': missing, 'hasattr': hasattr(c, 'scopes'),\n"
            "                  'new': sorted(set(sys.modules) - before)}))")
        self.assertEqual([name for name, _ in got["missing"]],
                         ["cli", "client", "scopes", "methods", "no_such_name", "__path_hook__"])
        self.assertIn("module 'recursion_core.control' has no attribute 'no_such_name'",
                      dict(got["missing"])["no_such_name"])
        self.assertEqual((got["hasattr"], got["new"]), (False, []))

    def test_importing_the_package_imports_none_of_the_modules_of_its_names(self):
        got = fresh("import recursion_core.control\n"
                    "print(json.dumps(sorted(m for m in sys.modules if m.startswith('recursion_core'))))")
        self.assertEqual(got, ["recursion_core", "recursion_core.control"])

    def test_reading_one_name_imports_only_its_module(self):
        got = fresh("from recursion_core.control import KillTree\n"
                    "print(json.dumps(sorted(m for m in sys.modules if m.startswith('recursion_core.control'))))")
        self.assertIn("recursion_core.control.registry", got)
        self.assertNotIn("recursion_core.control.api", got)
        self.assertNotIn("recursion_core.control.mcp_tools", got)

    def test_the_attribute_table_is_whole_once_every_name_is_read(self):
        """Every module the four imports leave on the package is in ``_SUBMODULES``: an import added to one of them
        that binds another module of the package shows here, so the table is kept with it."""
        got = fresh(
            "import types\nimport recursion_core.control as c\n"
            "[getattr(c, name) for name in c.__all__]\n"
            "subs = sorted(k for k, v in vars(c).items() if isinstance(v, types.ModuleType)\n"
            "              and v.__name__.startswith('recursion_core.control.'))\n"
            "print(json.dumps({'subs': subs, 'table': sorted(c._SUBMODULES)}))")
        self.assertEqual(got["subs"], got["table"])
        self.assertEqual(got["table"], sorted(set(BEFORE.values())))


class ControlCliImportTests(unittest.TestCase):
    HEAVY = ("pathlib", "tomllib", "recursion_core.tui.app", "recursion_core.control.api",
             "recursion_core.control.mcp_tools", "recursion_core.control.codex_config",
             "recursion_core.control.registry")

    def test_the_cli_module_imports_no_heavy_module(self):
        got = fresh("import recursion_core.control.__main__\n"
                    "print(json.dumps({name: name in sys.modules for name in %r}))" % (self.HEAVY,))
        self.assertEqual(got, {name: False for name in self.HEAVY})

    def test_the_cli_still_runs_and_answers_unavailable_with_no_daemon(self):
        got = fresh(
            "import io, os, tempfile\n"
            "import recursion_core.control.__main__\n"
            "from recursion_core.control import cli, client\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    os.environ['XDG_RUNTIME_DIR'] = td\n"
            "    out, err = io.StringIO(), io.StringIO()\n"
            "    code = cli.main(['list'], client.SocketAPI(), out=out, err=err)\n"
            "print(json.dumps({'code': code, 'out': json.loads(out.getvalue() or 'null'),\n"
            "                  'pathlib': 'pathlib' in sys.modules}))")
        if os.name == "nt" or not hasattr(os, "getuid"):
            self.skipTest("the socket client answers platform_unsupported here")
        self.assertEqual(got["code"], 1)
        self.assertEqual(got["out"]["code"], "control_api_unavailable")
        self.assertIs(got["out"]["delivered"], False)
        self.assertFalse(got["pathlib"])


def _platform(name: str, path) -> types.SimpleNamespace:
    """A stand in for the client's ``os``: the named platform's ``os.name`` and ``os.path``, the host's ``fspath``."""
    return types.SimpleNamespace(name=name, path=path, fspath=os.fspath)


class ClientJoinTests(unittest.TestCase):
    def test_joined_is_what_pathlib_gives_for_every_spelling(self):
        from recursion_core.control import client

        self.enterContext(mock.patch.object(client, "os", _platform("posix", posixpath)))
        cases = ["/run/user/1000", "/run/user/1000/", "/run//user///1000//", "//run/user", "///run/user", "////x",
                 "/", "//", "///", ".", "./", "./a", "a/./b", "a/../b", "/a/./../b/.", "relative", "relative/",
                 "a//b", " /a ", "/a/ /b", "..", "/..", "x/.", "./.", "/./", "//./x", "~/r"]
        rng = random.Random(238)
        for _ in range(3000):
            cases.append("".join(rng.choice(("/", ".", "..", "a", "b", " ", "~")) for _ in range(rng.randrange(1, 10))))
        for base in cases:
            for name in ("recursion", "control.sock"):
                with self.subTest(base=base, name=name):
                    self.assertEqual(client._joined(base, name), str(pathlib.PurePosixPath(base) / name))
        self.assertEqual(client._joined(pathlib.PurePosixPath("/run/user/7"), "recursion"), "/run/user/7/recursion")
        with self.assertRaises(TypeError):
            client._joined(7, "recursion")

    def test_joined_on_windows_is_the_windows_join(self):
        from recursion_core.control import client

        self.enterContext(mock.patch.object(client, "os", _platform("nt", ntpath)))
        for base, name, want in (
                ("C:\\Users\\alice\\AppData\\Local", "recursion", "C:\\Users\\alice\\AppData\\Local\\recursion"),
                ("C:\\Users\\alice\\AppData\\Local\\", "recursion", "C:\\Users\\alice\\AppData\\Local\\recursion"),
                ("C:/Users//alice/./Local/", "control.sock", "C:\\Users\\alice\\Local\\control.sock"),
                ("C:", "recursion", "C:recursion"),
                ("C:\\", "recursion", "C:\\recursion"),
                ("\\\\server\\share\\dir", "control.sock", "\\\\server\\share\\dir\\control.sock"),
                ("//server/share/", "recursion", "\\\\server\\share\\recursion"),
                ("relative\\dir", "recursion", "relative\\dir\\recursion")):
            with self.subTest(base=base, name=name):
                self.assertEqual(client._joined(base, name), want)
                self.assertEqual(client._joined(base, name), str(pathlib.PureWindowsPath(base) / name))
        self.assertEqual(client._joined(pathlib.PureWindowsPath("C:/run/7"), "recursion"), "C:\\run\\7\\recursion")
        with self.assertRaises(TypeError):
            client._joined(7, "recursion")

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "getuid"), "the socket folder is POSIX only")
    def test_socket_directory_and_path_are_strings_as_before(self):
        from recursion_core.control import client
        from recursion_core.hostos import RuntimeDirRefused

        runtimes = ("/run/user/1000", "/run/user/1000/") if sys.platform == "darwin" else (
            "/run/user/1000", "/run/user/1000/", "//tmp//x/./", "relative/dir")
        for runtime in runtimes:
            with self.subTest(runtime=runtime):
                environ = {"XDG_RUNTIME_DIR": runtime}
                folder = client.socket_directory(environ)
                self.assertIs(type(folder), str)
                self.assertEqual(folder, str(pathlib.Path(runtime) / "recursion"))
                self.assertEqual(client.socket_path(environ), str(pathlib.Path(folder) / "control.sock"))
        if sys.platform == "darwin":
            for bad in ("//tmp//x/./", "relative/dir"):
                with self.subTest(runtime=bad), self.assertRaises(RuntimeDirRefused):
                    client.socket_directory({"XDG_RUNTIME_DIR": bad})
        default = f"/tmp/recursion-{os.getuid()}" if sys.platform == "darwin" else f"/run/user/{os.getuid()}"
        self.assertEqual(client.socket_directory({}), str(pathlib.Path(default) / "recursion"))
        self.assertEqual(client.socket_directory({"XDG_RUNTIME_DIR": ""}),
                         str(pathlib.Path(default) / "recursion"))


if __name__ == "__main__":
    unittest.main()
