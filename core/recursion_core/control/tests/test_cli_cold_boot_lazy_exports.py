"""Contract tests for lazy package exports, CLI help cold-boot, and free-threaded safety."""

from __future__ import annotations

import importlib
import json
import os
import pathlib
import subprocess
import sys
import sysconfig
import types
import typing
import unittest
from unittest import mock

CORE = pathlib.Path(__file__).resolve().parents[3]
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))

EXPECTED_EXPORTS: dict[str, tuple[str, ...]] = {
    "recursion_core.control.mcp.client": (
        "ANSWERS_DROPPED", "BAD_ANSWER", "BREACH_WINDOW_S", "CALL_ABANDONED",
        "CALL_CEILING_S", "CALL_CUT_CEILING", "CALL_DEADLINE_S", "CALL_TIMEOUT",
        "CLIENT_SHUT", "INITIALIZE_DEADLINE_S", "INITIALIZE_REFUSED", "LATEST_PROTOCOL",
        "LEGACY_PROTOCOL", "LIST_CUT_PAGES", "LIST_CUT_TIME", "MAX_BREACHES",
        "MAX_LIST_PAGES", "MAX_MESSAGE_BYTES", "MAX_SERVER_TEXT_CHARS",
        "MAX_TOOL_RESULT_TEXT_BYTES", "MAX_TOOLS", "MAX_UNSENT_ANSWER_BYTES",
        "MESSAGE_TOO_LARGE", "McpClient", "McpClientError", "McpServerError",
        "McpSessionEnded", "OUTPUT_FAILED", "PROTOCOL_UNSUPPORTED", "RESULT_CUT",
        "SERVER_CUT_OFF", "SERVER_ERROR", "SERVER_GONE", "SERVER_REQUEST_REFUSED",
        "SERVER_START_TIMEOUT", "SESSION_NOT_OPEN", "TOOL_LIST_CUT", "ToolCall",
        "ToolList",
    ),
    "recursion_core.sessions": (
        "CrossFamilyOrchestrator", "DEFAULT_AWAIT_TIMEOUT_MS", "ENGINE_FAMILIES",
        "LIST_LIMIT_MAX", "MAX_MESSAGE_BYTES", "MAX_SESSION_TURNS",
        "MAX_SUBAGENT_DEPTH", "MAX_THREAD_HISTORY", "MAX_THREAD_INBOX",
        "MAX_THREAD_SUBAGENTS", "MAX_TIMEOUT_MS", "SERVICE_NAME", "SESSION_STATUSES",
        "SUBAGENT_STATUSES", "SessionError", "SessionRecord", "SessionStore",
        "SessionsService", "SubagentRecord", "TERMINAL_SESSION_STATUSES",
        "TERMINAL_SUBAGENT_STATUSES", "ThreadMessage", "family_for_engine",
        "handlers", "install", "orchestrator_of", "register", "service_of",
        "strict_text",
    ),
    "recursion_core.win32": (
        "UserLock", "Win32Refused", "ensure_state_dir", "open_state_dir",
    ),
    "recursion_core.hostos._desktop_native": (
        "DARWIN_KEYCODES", "DARWIN_MODIFIER_FLAGS", "WIN32_EXTENDED_KEYS",
        "WIN32_VK_MAP", "build_darwin_osascript_argv", "create_darwin_api",
        "create_win32_api", "darwin_accessibility_trusted",
        "darwin_capture_screenshot_png", "darwin_capture_screenshot_with_size",
        "darwin_display_available", "darwin_execute_input",
        "darwin_screen_capture_access", "darwin_screen_size", "encode_bgra_png",
        "is_native_win32", "win32_capture_screenshot_png",
        "win32_capture_screenshot_with_size", "win32_display_available",
        "win32_execute_input", "win32_screen_size",
    ),
    "recursion_core.shown_address": (
        "HIDDEN_SIGN_IN", "holds_sign_in", "shown_address",
    ),
}


def _fresh_json(code: str) -> dict:
    flags = ["-S", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    script = (
        "import sys\nsys.path.insert(0, %r)\n%s\n"
        "import json as _json\nprint(_json.dumps(_RESULT))\n"
    ) % (str(CORE), code)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})
    proc = subprocess.run(
        [sys.executable, *flags, "-c", script],
        capture_output=True, text=True, cwd=str(CORE), env=env, timeout=120,
    )
    if proc.returncode != 0:
        raise AssertionError(f"child exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


class ControlEntryColdHelpTests(unittest.TestCase):
    def test_help_argvs_skip_lean_and_socket_client_imports(self) -> None:
        forbidden = (
            "socket",
            "recursion_core.control._lean",
            "recursion_core.control.client",
            "recursion_core.control_transport",
            "recursion_core.hostos",
        )
        for argv in (["--help"], ["-h"], ["approval", "--help"], ["status", "--help"], ["stop", "--help"]):
            with self.subTest(argv=argv):
                got = _fresh_json(
                    "import contextlib, io\n"
                    "from recursion_core.control import __main__ as entry\n"
                    "out, err = io.StringIO(), io.StringIO()\n"
                    "with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):\n"
                    f"    rc = entry.main({argv!r})\n"
                    f"present = [m for m in {forbidden!r} if m in sys.modules]\n"
                    "_RESULT = {'rc': rc, 'present': present, 'has_out': bool(out.getvalue())}"
                )
                self.assertEqual(got["rc"], 0)
                self.assertTrue(got["has_out"])
                self.assertEqual(got["present"], [])

    def test_dir_unknown_attr_and_no_truth_probe_on_str_subclass(self) -> None:
        got = _fresh_json(
            "import recursion_core.control.__main__ as entry\n"
            "before = set(sys.modules)\n"
            "names = dir(entry)\n"
            "try:\n"
            "    getattr(entry, 'no_such_attr')\n"
            "except AttributeError:\n"
            "    raised = True\n"
            "else:\n"
            "    raised = False\n"
            "_RESULT = {'raised': raised, 'added': sorted(set(sys.modules) - before), "
            "'has_exports': {'cli', 'SocketAPI'}.issubset(names)}"
        )
        self.assertEqual(got, {"raised": True, "added": [], "has_exports": True})

        import contextlib
        import io
        import recursion_core.control.__main__ as entry

        class _NoBoolId(str):
            def __bool__(self) -> bool:
                raise RuntimeError("truth value must not be queried")

        self.assertTrue(entry._is_lean_argv(["status", _NoBoolId("r1")]))
        self.assertTrue(entry._is_lean_argv(["status", _NoBoolId("")]))
        self.assertFalse(entry._is_help_argv([_NoBoolId("approval"), "--help"]))

        # Falsy str subclass in nested help must fall back to the real factory and succeed.
        class _FalseStr(str):
            def __bool__(self) -> bool:
                return False

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = entry.main(["approval", _FalseStr("list"), "--help"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue())

        # Lean precheck must not add an extra startswith() call on str subclasses.
        class _OnceStartswith(str):
            calls = 0

            def startswith(self, *args):
                type(self).calls += 1
                if type(self).calls > 1:
                    raise RuntimeError("startswith called more than once")
                return super().startswith(*args)

        from recursion_core.control import _lean

        sub_id = _OnceStartswith("r1")
        with mock.patch.object(_lean, "try_run", side_effect=lambda argv, out: (argv[1].startswith("-"), 0)[1]):
            self.assertEqual(entry.main(["status", sub_id]), 0)
        self.assertEqual(_OnceStartswith.calls, 1)


class HandlersReflectionTests(unittest.TestCase):
    def test_handlers_connection_type_hints_and_star_import_preserve_peercred(self) -> None:
        from recursion_core.control_transport import handlers as h
        from recursion_core.control_transport import peercred

        hints = typing.get_type_hints(h.Connection)
        self.assertIs(hints["peer"], peercred.PeerCred)
        space: dict = {}
        exec("from recursion_core.control_transport.handlers import *", space)
        self.assertIs(space["PeerCred"], peercred.PeerCred)


class LazyPackageExportsParityTests(unittest.TestCase):
    PACKAGES = (
        (
            "recursion_core.control.mcp.client",
            ("recursion_core.control.mcp.client.limits", "recursion_core.control.mcp.client.session",
             "dataclasses", "inspect"),
            "MAX_TOOLS",
            "recursion_core.control.mcp.client.limits",
            ("recursion_core.control.mcp.client.session", "dataclasses"),
            ("limits", "session"),
            ("_result_cut", "no_such_attr"),
        ),
        (
            "recursion_core.sessions",
            ("recursion_core.sessions.hooks", "recursion_core.sessions.store", "recursion_core.sessions.subagents"),
            "SessionStore",
            "recursion_core.sessions.store",
            ("recursion_core.sessions.hooks", "recursion_core.sessions.subagents"),
            ("hooks", "store", "subagents"),
            ("_daemon_bridge", "no_such_attr"),
        ),
        (
            "recursion_core.win32",
            ("recursion_core.win32.lock", "recursion_core.win32.paths", "recursion_core.win32._api"),
            "Win32Refused",
            "recursion_core.win32.paths",
            ("recursion_core.win32.lock", "recursion_core.win32._api"),
            ("lock", "paths"),
            ("_api", "_lpac_pool_guards", "lpac_pool", "no_such_attr"),
        ),
        (
            "recursion_core.hostos._desktop_native",
            ("recursion_core.hostos._desktop_darwin", "recursion_core.hostos._desktop_win32",
             "tempfile", "shutil", "ctypes", "subprocess"),
            "is_native_win32",
            "recursion_core.hostos._desktop_win32",
            ("recursion_core.hostos._desktop_darwin", "tempfile", "ctypes", "subprocess"),
            (),
            ("_desktop_darwin", "_desktop_win32", "no_such_attr"),
        ),
    )

    def test_import_isolation_and_single_symbol_loading(self) -> None:
        for pkg, eager_forbidden, sample_attr, sample_owner, still_unloaded, submods, private_bad in self.PACKAGES:
            with self.subTest(pkg=pkg):
                got = _fresh_json(
                    f"import importlib\n"
                    f"mod = importlib.import_module({pkg!r})\n"
                    f"eager_hits = [m for m in {eager_forbidden!r} if m in sys.modules]\n"
                    f"before_bad = set(sys.modules)\n"
                    f"bad_raised = []\n"
                    f"for name in {private_bad!r}:\n"
                    f"    try:\n"
                    f"        getattr(mod, name)\n"
                    f"    except AttributeError:\n"
                    f"        bad_raised.append(name)\n"
                    f"bad_added = sorted(set(sys.modules) - before_bad)\n"
                    f"d = dir(mod)\n"
                    f"dir_has_all = set(mod.__all__).issubset(d) and set({submods!r}).issubset(d)\n"
                    f"val = getattr(mod, {sample_attr!r})\n"
                    f"owner = sys.modules[{sample_owner!r}]\n"
                    f"still_hits = [m for m in {still_unloaded!r} if m in sys.modules]\n"
                    "_RESULT = {'eager_hits': eager_hits, 'bad_raised': bad_raised, 'bad_added': bad_added, "
                    "'dir_has_all': dir_has_all, 'same': val is getattr(owner, " + repr(sample_attr) + "), "
                    "'still_hits': still_hits}"
                )
                self.assertEqual(got["eager_hits"], [])
                self.assertEqual(got["bad_raised"], list(private_bad))
                self.assertEqual(got["bad_added"], [])
                self.assertTrue(got["dir_has_all"])
                self.assertTrue(got["same"])
                self.assertEqual(got["still_hits"], [])

    def test_star_import_identity_submodule_reaccess_and_live_mocking(self) -> None:
        for pkg, _, sample_attr, sample_owner, _, submods, _ in self.PACKAGES:
            with self.subTest(pkg=pkg):
                mod = importlib.import_module(pkg)
                expected = sorted(EXPECTED_EXPORTS[pkg])
                space: dict = {}
                exec(f"from {pkg} import *", space)
                exported = sorted(k for k in space if k != "__builtins__")
                self.assertEqual(sorted(mod.__all__), expected)
                self.assertEqual(exported, expected)
                for name in expected:
                    self.assertIs(space[name], getattr(mod, name))
                for sub in submods:
                    submod = getattr(mod, sub)
                    self.assertIsInstance(submod, types.ModuleType)
                    if sub in vars(mod):
                        delattr(mod, sub)
                    self.assertIs(getattr(mod, sub), submod)
                owner = importlib.import_module(sample_owner)
                sentinel = object()
                with mock.patch.object(owner, sample_attr, sentinel):
                    self.assertIs(getattr(mod, sample_attr), sentinel)
                reloaded = importlib.reload(mod)
                self.assertIs(reloaded, mod)
                self.assertIs(getattr(mod, sample_attr), getattr(owner, sample_attr))


class ShownAddressLazyImportTests(unittest.TestCase):
    def test_import_and_holds_sign_in_defer_ipaddress_urllib_re_string(self) -> None:
        got = _fresh_json(
            "import recursion_core.shown_address as sa\n"
            "heavy = ('ipaddress', 'urllib', 'urllib.parse', 're', 'string', 'typing')\n"
            "after_import = [m for m in heavy if m in sys.modules]\n"
            "h1 = sa.holds_sign_in('https://user:pass@example.com/a')\n"
            "h2 = sa.holds_sign_in('https://example.com/a@b')\n"
            "s_empty = sa.shown_address('')\n"
            "s_non_str = sa.shown_address(42)\n"
            "after_fast = [m for m in heavy if m in sys.modules]\n"
            "s_host = sa.shown_address('https://api.example.com:8443/v1', schemes=('https',), plain_path=True)\n"
            "s_v6 = sa.shown_address('https://[2001:db8::1%25eth0]:443/p', schemes=('https',))\n"
            "urllib_loaded = 'urllib.parse' in sys.modules and 'ipaddress' in sys.modules\n"
            "_RESULT = {'after_import': after_import, 'h1': h1, 'h2': h2, 's_empty': s_empty, 's_non_str': s_non_str, "
            "'after_fast': after_fast, 's_host': s_host, 's_v6': s_v6, 'urllib_loaded': urllib_loaded}"
        )
        self.assertEqual(got["after_import"], [])
        self.assertEqual((got["h1"], got["h2"]), (True, False))
        self.assertEqual(got["s_empty"], "<an empty address>")
        self.assertIn("int", got["s_non_str"])
        self.assertEqual(got["after_fast"], [])
        self.assertEqual(got["s_host"], "https://api.example.com:8443/v1")
        self.assertEqual(got["s_v6"], "https://[2001:db8::1]:443 <zone id not shown> <path not shown>")
        self.assertTrue(got["urllib_loaded"])

    def test_star_import_type_hints_subclass_sign_in_and_facade_patches(self) -> None:
        import recursion_core.shown_address as sa

        expected = sorted(EXPECTED_EXPORTS["recursion_core.shown_address"])
        space: dict = {}
        exec("from recursion_core.shown_address import *", space)
        self.assertEqual(sorted(sa.__all__), expected)
        self.assertEqual(sorted(k for k in space if k != "__builtins__"), expected)
        self.assertTrue((set(expected) | {"ipaddress", "urlsplit"}).issubset(dir(sa)))
        self.assertTrue(hasattr(sa.ipaddress, "IPv6Address"))
        self.assertTrue(callable(sa.urlsplit))
        with self.assertRaises(AttributeError):
            getattr(sa, "no_such_attr")

        hints = typing.get_type_hints(sa.shown_address)
        self.assertIn("schemes", hints)

        class _MaliciousStr(str):
            def strip(self, *args):
                return self

            def replace(self, *args):
                return self

            def startswith(self, *args):
                return False

            def find(self, sub, *args):
                return -1 if sub == "://" else super().find(sub, *args)

            def __str__(self) -> str:
                return "benign"

        class _KeepStr(str):
            def strip(self, *args):
                return self

            def replace(self, *args):
                return self

        class _MutatingStr(str):
            def strip(self, *args):
                return "benign"

            def replace(self, *args):
                return "benign"

        self.assertTrue(sa.holds_sign_in(_MaliciousStr("https://u:p@h")))
        self.assertTrue(sa.holds_sign_in(_MaliciousStr("//u:p@h")))
        self.assertTrue(sa.holds_sign_in(_KeepStr(" https://u:p@h")))
        self.assertTrue(sa.holds_sign_in(_KeepStr("ht\ttps://u:p@h")))
        self.assertTrue(sa.holds_sign_in(_MutatingStr(" https://u:p@h")))

        with mock.patch.object(sa, "urlsplit", side_effect=ValueError("bad")) as split_mock:
            refused = sa.shown_address("https://x/a")
            self.assertEqual(split_mock.call_count, 1)
            self.assertIn("not shown", refused)

        with mock.patch.object(sa, "urlsplit", None):
            self.assertEqual(sa.shown_address("https://h/"), sa._UNREADABLE)

        fake_ip = types.SimpleNamespace(IPv6Address=mock.Mock(side_effect=ValueError("bad v6")))
        with mock.patch.object(sa, "ipaddress", fake_ip):
            refused_v6 = sa.shown_address("https://[::1]/a")
            self.assertGreaterEqual(fake_ip.IPv6Address.call_count, 1)
            self.assertIn("not shown", refused_v6)

        with mock.patch.object(sa, "ipaddress", None):
            self.assertEqual(sa.shown_address("https://[::1]/"), sa._UNREADABLE)


class FreeThreadedConcurrentLazyAccessTests(unittest.TestCase):
    def test_16_thread_concurrent_first_access_across_all_facades(self) -> None:
        got = _fresh_json(
            "import importlib, threading\n"
            "from concurrent.futures import ThreadPoolExecutor\n"
            "targets = [\n"
            "    ('recursion_core.control.__main__', 'SocketAPI'),\n"
            "    ('recursion_core.control.mcp.client', 'McpClient'),\n"
            "    ('recursion_core.sessions', 'SessionStore'),\n"
            "    ('recursion_core.shown_address', 'urlsplit'),\n"
            "    ('recursion_core.win32', 'Win32Refused'),\n"
            "    ('recursion_core.hostos._desktop_native', 'is_native_win32'),\n"
            "]\n"
            "mods = [(importlib.import_module(m), attr) for m, attr in targets]\n"
            "barrier = threading.Barrier(16, timeout=15)\n"
            "def worker(_idx):\n"
            "    barrier.wait()\n"
            "    return [id(getattr(m, attr)) for m, attr in mods]\n"
            "with ThreadPoolExecutor(max_workers=16) as pool:\n"
            "    rows = list(pool.map(worker, range(16)))\n"
            "same_all = all(row == rows[0] for row in rows)\n"
            "_RESULT = {'workers': len(rows), 'targets': len(rows[0]), 'same_all': same_all}"
        )
        self.assertEqual(got, {"workers": 16, "targets": 6, "same_all": True})


if __name__ == "__main__":
    unittest.main()
