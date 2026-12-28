"""Modularization contract tests for recursion_core.daemon._crossos_plugins."""

from __future__ import annotations

import ast
import inspect
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_plugins, _crossos_plugins_install, _crossos_plugins_loader

DAEMON_DIR = Path(__file__).resolve().parents[1]
CORE_DIR = DAEMON_DIR.parents[1]
FACADE_MOD = "recursion_core.daemon._crossos_plugins"
MODULES = (
    DAEMON_DIR / "_crossos_plugins.py",
    DAEMON_DIR / "_crossos_plugins_install.py",
    DAEMON_DIR / "_crossos_plugins_loader.py",
)

EXPECTED_PUBLIC = {
    "CrossOSPluginLoaderHost", "build_crossos_plugin_host", "compose_crossos_hooks",
    "default_crossos_plugin_config_dir", "load_crossos_signed_plugins", "open_crossos_revocation_store",
    "wire_crossos_plugin_security",
}

EXPECTED_INTERNAL = {
    "PluginHost", "GilProbe", "_HOST_EXPORTS", "_FIND_SPEC", "_MAX_SIGNATURE_BYTES",
    "_INSTALL_CACHE_LOCK", "_INSTALL_CACHE", "_INSTALL_CACHE_MAX", "_WIN32_POOL_LOCK",
    "_WIN32_POOL", "_Win32PluginPool", "_LazyEmptyLinuxPluginHost", "_get_win32_pool",
    "_gil_probe_cls", "_missing_registrant", "_refusal", "_build_crossos_plugin_host",
    "_parse_install_bytes", "_win32_refusal_type", "_win32_read_plugin_file",
    "_win32_verify_and_read_package_files", "_decode_and_verify_signature",
    "_win32_prepare_one_plugin", "_load_plugins_win32", "_load_plugins_posix",
    "harden_crossos_revocation_sidecars",
}


def _imported_targets(tree: ast.AST, current_package: str = "recursion_core.daemon") -> set[str]:
    targets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            targets.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = current_package.split(".")
                up = node.level - 1
                head = ".".join(parts[: len(parts) - up] if up else parts)
                full_mod = f"{head}.{base}" if base else head
            else:
                full_mod = base
            if full_mod:
                targets.add(full_mod)
            targets.update(f"{full_mod}.{a.name}" if full_mod else a.name for a in node.names if a.name != "*")
    return targets


def _run_isolated(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(CORE_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
    cmd = [sys.executable, "-X", "utf8", "-B"]
    if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
        cmd.extend(["-X", "gil=0"])
    cmd.extend(["-c", script, *args])
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30, check=False)


class CrossOSPluginsModularContractTests(unittest.TestCase):
    def test_line_budget_and_pure_ascii(self) -> None:
        for path in (*MODULES, Path(__file__)):
            with self.subTest(module=path.name):
                raw = path.read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{path.name} has UTF-8 BOM")
                normalized = raw.replace(b"\r\n", b"\n")
                self.assertNotIn(b"\r", normalized, f"{path.name} has bare CR")
                self.assertTrue(normalized.endswith(b"\n"), f"{path.name} lacks final LF")
                lines = normalized.decode("ascii").splitlines()
                self.assertLessEqual(len(lines), 550, f"{path.name} exceeds 550 LOC: {len(lines)}")
                self.assertTrue(all(line.rstrip() == line for line in lines), f"{path.name} has trailing whitespace")

    def test_acyclic_stateless_helpers_and_lazy_import_safety(self) -> None:
        for sample in (
            "from . import _crossos_plugins\n",
            "from recursion_core.daemon import _crossos_plugins as fac\n",
            "from ..daemon import _crossos_plugins\n",
        ):
            self.assertIn(FACADE_MOD, _imported_targets(ast.parse(sample)))

        install_targets = _imported_targets(ast.parse((DAEMON_DIR / "_crossos_plugins_install.py").read_text("ascii")))
        loader_targets = _imported_targets(ast.parse((DAEMON_DIR / "_crossos_plugins_loader.py").read_text("ascii")))
        for forbidden in (FACADE_MOD, "recursion_core.daemon._crossos_plugins_loader"):
            self.assertFalse(any(t == forbidden or t.startswith(forbidden + ".") for t in install_targets))
        for forbidden in (FACADE_MOD, "recursion_core.daemon._crossos_plugins_install"):
            self.assertFalse(any(t == forbidden or t.startswith(forbidden + ".") for t in loader_targets))

        # Implementation modules own zero module-level mutable cache/pool state.
        for helper in (_crossos_plugins_install, _crossos_plugins_loader):
            for state_attr in ("_INSTALL_CACHE", "_INSTALL_CACHE_LOCK", "_WIN32_POOL", "_WIN32_POOL_LOCK",
                               "_Win32PluginPool", "_get_win32_pool"):
                self.assertFalse(hasattr(helper, state_attr), f"{helper.__name__} must not own {state_attr}")

        banned = {"win32", "fcntl", "cow_linux", "cow_darwin", "cow_win32", "lpac_pool",
                  "preexec_seam", "split_plane", "ring_lease"}
        for path in MODULES:
            tree = ast.parse(path.read_text(encoding="ascii"))
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    continue
                names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
                parts = {p for name in names for p in name.split(".")}
                self.assertNotIn("cryptography", parts)
                ancestors, cur = [], node
                while cur in parents:
                    cur = parents[cur]
                    ancestors.append(cur)
                if "typing" in parts:
                    self.assertTrue(any(
                        isinstance(n, ast.If) and isinstance(n.test, ast.Name) and n.test.id == "TYPE_CHECKING"
                        for n in ancestors
                    ), f"{path.name} imports typing outside TYPE_CHECKING")
                if parts & banned:
                    self.assertTrue(any(isinstance(n, ast.FunctionDef) for n in ancestors))
                    self.assertTrue(any(
                        isinstance(n, ast.Try)
                        and any(isinstance(h.type, ast.Name) and h.type.id == "ImportError" for h in n.handlers)
                        for n in ancestors
                    ))

    def test_plain_module_exports_introspection_and_type_hints(self) -> None:
        import typing

        self.assertIs(type(_crossos_plugins), types.ModuleType)
        self.assertEqual(set(_crossos_plugins.__all__), EXPECTED_PUBLIC)
        advertised = set(dir(_crossos_plugins))
        self.assertTrue(EXPECTED_PUBLIC <= advertised and EXPECTED_INTERNAL <= advertised)
        self.assertEqual(dict(_crossos_plugins.__annotations__), {
            "PluginHost": "Any", "GilProbe": "Any",
            "_INSTALL_CACHE": "dict[tuple[bytes, str], dict[str, Any]]",
            "_WIN32_POOL": "_Win32PluginPool | None",
        })
        for name in (
            "build_crossos_plugin_host", "compose_crossos_hooks", "default_crossos_plugin_config_dir",
            "load_crossos_signed_plugins", "wire_crossos_plugin_security", "_LazyEmptyLinuxPluginHost",
            "_Win32PluginPool", "_get_win32_pool", "_parse_install_bytes", "_decode_and_verify_signature",
            "_win32_refusal_type", "_win32_read_plugin_file", "_win32_verify_and_read_package_files",
            "_win32_prepare_one_plugin", "_load_plugins_win32", "_load_plugins_posix",
        ):
            obj = getattr(_crossos_plugins, name)
            self.assertEqual(obj.__module__, FACADE_MOD, name)
            if callable(obj) and not isinstance(obj, type):
                self.assertIs(obj.__globals__, _crossos_plugins.__dict__, name)
        for meth in ("__init__", "submit", "_run"):
            fn = getattr(_crossos_plugins._Win32PluginPool, meth)
            self.assertEqual(fn.__module__, FACADE_MOD, meth)
            self.assertIs(fn.__globals__, _crossos_plugins.__dict__, meth)

        pool_src = inspect.getsource(_crossos_plugins._Win32PluginPool)
        self.assertIn("class _Win32PluginPool:", pool_src)
        self.assertIn("def _parse_install_bytes(", inspect.getsource(_crossos_plugins._parse_install_bytes))
        self.assertIn("def _load_plugins_win32(", inspect.getsource(_crossos_plugins._load_plugins_win32))
        if sys.version_info >= (3, 13):
            self.assertTrue(hasattr(_crossos_plugins._Win32PluginPool, "__firstlineno__"))
            self.assertTrue(hasattr(_crossos_plugins._Win32PluginPool, "__static_attributes__"))

        ns = {"Any": typing.Any, "CoreHealth": object, "LoadedPlugin": object, "PluginLoader": object}
        for fn in (_crossos_plugins._load_plugins_win32, _crossos_plugins._load_plugins_posix):
            self.assertEqual(fn.__annotations__["probe"], "GilProbe")
            self.assertIs(typing.get_type_hints(fn, localns=ns)["probe"], type(None))
        sentinel_probe = type("SentinelGilProbe", (), {})
        with mock.patch.object(_crossos_plugins, "GilProbe", sentinel_probe):
            for fn in (_crossos_plugins._load_plugins_win32, _crossos_plugins._load_plugins_posix):
                self.assertIs(typing.get_type_hints(fn, localns=ns)["probe"], sentinel_probe)
        self.assertIs(typing.get_type_hints(_crossos_plugins._get_win32_pool)["return"], _crossos_plugins._Win32PluginPool)
        with mock.patch.object(_crossos_plugins, "_Win32PluginPool", dict):
            self.assertIs(typing.get_type_hints(_crossos_plugins._get_win32_pool)["return"], dict)

    def test_cold_import_orders_and_boot_diet_exclude_typing(self) -> None:
        script = (
            "import sys\n"
            "order = sys.argv[1]\n"
            "if order == 'install_first':\n"
            "    import recursion_core.daemon._crossos_plugins_install as i\n"
            "    import recursion_core.daemon._crossos_plugins_loader as h\n"
            "    import recursion_core.daemon._crossos_plugins as f\n"
            "elif order == 'loader_first':\n"
            "    import recursion_core.daemon._crossos_plugins_loader as h\n"
            "    import recursion_core.daemon._crossos_plugins as f\n"
            "    import recursion_core.daemon._crossos_plugins_install as i\n"
            "elif order == 'runtime_hooks':\n"
            "    from recursion_core.daemon import crossos_runtime\n"
            "    assert callable(crossos_runtime._compose_crossos_hooks)\n"
            "    f = sys.modules['recursion_core.daemon._crossos_plugins']\n"
            "else:\n"
            "    import recursion_core.daemon._crossos_plugins as f\n"
            "    import recursion_core.daemon._crossos_plugins_loader as h\n"
            "    import recursion_core.daemon._crossos_plugins_install as i\n"
            "assert f.PluginHost is None and f.GilProbe is None\n"
            "forbidden = ('typing', 'dataclasses', 'inspect', 'dis', 'ast', 'tokenize', 'numbers',\n"
            "             'recursion_core.daemon.plugins', 'recursion_core.daemon._crossos_plugin_host',\n"
            "             'recursion_core.plugin_security')\n"
            "hit = [m for m in forbidden if m in sys.modules]\n"
            "assert not hit, hit\n"
        )
        for order in ("install_first", "loader_first", "facade_first", "runtime_hooks"):
            with self.subTest(order=order):
                proc = _run_isolated(script, order)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_fresh_reimport_reload_without_sentinel_and_pool_semantics(self) -> None:
        script = (
            "import importlib, sys, threading\n"
            "from types import SimpleNamespace\n"
            "from unittest import mock\n"
            "from recursion_core.daemon import _crossos_plugins as f1\n"
            "f1._INSTALL_CACHE[(b'k', 'p')] = {'v': 1}\n"
            "p1 = f1._get_win32_pool()\n"
            "assert isinstance(p1, f1._Win32PluginPool) and f1._WIN32_POOL is p1\n"
            "# Fresh facade reimport gets brand-new cache, locks, pool slot, and class.\n"
            "sys.modules.pop('recursion_core.daemon._crossos_plugins')\n"
            "import recursion_core.daemon._crossos_plugins as f2\n"
            "assert f2._INSTALL_CACHE == {} and f2._INSTALL_CACHE is not f1._INSTALL_CACHE\n"
            "assert f2._INSTALL_CACHE_LOCK is not f1._INSTALL_CACHE_LOCK\n"
            "assert f2._WIN32_POOL_LOCK is not f1._WIN32_POOL_LOCK\n"
            "assert f2._WIN32_POOL is None and f2._Win32PluginPool is not f1._Win32PluginPool\n"
            "# Old facade getter still uses its own namespace, never f2's.\n"
            "f1._WIN32_POOL = None\n"
            "p1b = f1._get_win32_pool()\n"
            "assert f1._WIN32_POOL is p1b and f2._WIN32_POOL is None and isinstance(p1b, f1._Win32PluginPool)\n"
            "# Deleting _WIN32_POOL raises NameError; patching f2.sys works normally.\n"
            "with mock.patch.object(f2, 'sys', SimpleNamespace(platform='win32')):\n"
            "    p2 = f2._get_win32_pool()\n"
            "assert isinstance(p2, f2._Win32PluginPool)\n"
            "del f2._WIN32_POOL\n"
            "try:\n"
            "    f2._get_win32_pool()\n"
            "    raise AssertionError('expected NameError')\n"
            "except NameError:\n"
            "    pass\n"
            "f2._WIN32_POOL = p2\n"
            "# Reload refreshes cache, class, and callables even if public export was deleted.\n"
            "old_cache, old_cls, old_parse = f2._INSTALL_CACHE, f2._Win32PluginPool, f2._parse_install_bytes\n"
            "del f2.load_crossos_signed_plugins\n"
            "importlib.reload(f2)\n"
            "assert f2._INSTALL_CACHE is not old_cache and f2._INSTALL_CACHE == {}\n"
            "assert f2._Win32PluginPool is not old_cls and f2._parse_install_bytes is not old_parse\n"
            "assert f2._WIN32_POOL is None\n"
            "# Assigning a previous pool instance after reload is NOT silently coerced.\n"
            "f2._WIN32_POOL = p2\n"
            "assert f2._WIN32_POOL is p2\n"
            "# Concurrent pool init on 16 threads constructs exactly one pool.\n"
            "f2._WIN32_POOL = None\n"
            "barrier = threading.Barrier(16)\n"
            "got = []\n"
            "def worker():\n"
            "    barrier.wait()\n"
            "    got.append(f2._get_win32_pool())\n"
            "threads = [threading.Thread(target=worker) for _ in range(16)]\n"
            "for t in threads: t.start()\n"
            "for t in threads: t.join(10)\n"
            "assert len(got) == 16 and len({id(x) for x in got}) == 1 and got[0] is f2._WIN32_POOL\n"
        )
        proc = _run_isolated(script)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_saved_loader_uses_own_facade_and_cache_replacement_parity(self) -> None:
        harden_script = (
            "import sys\n"
            "from types import SimpleNamespace\n"
            "from unittest import mock\n"
            "from recursion_core.daemon import _crossos_plugin_host, _crossos_plugins as f1\n"
            "saved_loader = f1._load_plugins_win32\n"
            "def run_with(fn, fac):\n"
            "    closed, released = [], []\n"
            "    real = SimpleNamespace(release_handle=lambda h: released.append(h))\n"
            "    trust = SimpleNamespace(close=lambda: closed.append(True))\n"
            "    with (mock.patch.object(fac, '_win32_refusal_type', lambda: type('R', (Exception,), {})),\n"
            "          mock.patch.object(fac, '_win32_read_plugin_file', return_value=None),\n"
            "          mock.patch('recursion_core.daemon._local_endpoint_win32.win32_open_verified_directory',\n"
            "                     return_value=(real, 'H', 'S-1', frozenset(), 1)),\n"
            "          mock.patch('recursion_core.daemon._local_endpoint_win32.win32_list_verified_dir', return_value=[]),\n"
            "          mock.patch('recursion_core.plugin_security.TrustStore', return_value=trust),\n"
            "          mock.patch('recursion_core.plugin_security.PluginLoader', lambda *a, **kw: object())):\n"
            "        try:\n"
            "            fn('root', object(), SimpleNamespace(gil_enabled=lambda: True), revocation_store='rev.db')\n"
            "            return None, closed, released\n"
            "        except BaseException as exc:\n"
            "            return exc, closed, released\n"
            "# Lazy caching on f1 matches base.\n"
            "calls1, calls2 = [], []\n"
            "with mock.patch.object(_crossos_plugin_host, 'harden_crossos_revocation_sidecars', calls1.append):\n"
            "    assert run_with(saved_loader, f1)[0] is None and 'harden_crossos_revocation_sidecars' in f1.__dict__\n"
            "with mock.patch.object(_crossos_plugin_host, 'harden_crossos_revocation_sidecars', calls2.append):\n"
            "    assert run_with(saved_loader, f1)[0] is None\n"
            "assert calls1 == ['rev.db', 'rev.db'] and calls2 == []\n"
            "# Saved f1 loader uses f1's own hardening export even after f2 replaces sys.modules.\n"
            "f1.harden_crossos_revocation_sidecars = None\n"
            "sys.modules.pop('recursion_core.daemon._crossos_plugins')\n"
            "import recursion_core.daemon._crossos_plugins as f2\n"
            "f2_calls = []\n"
            "f2.harden_crossos_revocation_sidecars = f2_calls.append\n"
            "exc, closed, released = run_with(saved_loader, f1)\n"
            "assert isinstance(exc, TypeError) and closed == [True] and released == ['H'] and f2_calls == []\n"
            "# Replacing _mod with None raises AttributeError and closes trust.\n"
            "with mock.patch.object(f1, '_mod', None):\n"
            "    exc, closed, released = run_with(saved_loader, f1)\n"
            "    assert isinstance(exc, AttributeError) and closed == [True] and released == ['H']\n"
        )
        proc = _run_isolated(harden_script)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        payload = b'{"trusted_keys": {}, "grants": []}'
        rep_evict: dict[object, object] = {}

        class SwapOnPop(dict):
            def pop(self, key):
                val = super().pop(key)
                _crossos_plugins._INSTALL_CACHE = rep_evict
                return val

        old_evict = SwapOnPop({(b"old", "old"): {"v": 1}})
        with (mock.patch.object(_crossos_plugins, "_INSTALL_CACHE", old_evict),
              mock.patch.object(_crossos_plugins, "_INSTALL_CACHE_MAX", 1)):
            _crossos_plugins._parse_install_bytes(payload, "evict/install.json")
        self.assertEqual((len(old_evict), len(rep_evict)), (0, 1))
        self.assertIn((payload, "evict/install.json"), rep_evict)

        rep_contains: dict[object, object] = {}

        class SwapOnContains(dict):
            def __contains__(self, key):
                _crossos_plugins._INSTALL_CACHE = rep_contains
                return super().__contains__(key)

        old_contains = SwapOnContains({(b"old", "old"): {"v": 1}})
        with (mock.patch.object(_crossos_plugins, "_INSTALL_CACHE", old_contains),
              mock.patch.object(_crossos_plugins, "_INSTALL_CACHE_MAX", 1)):
            _crossos_plugins._parse_install_bytes(payload, "contains/install.json")
        self.assertEqual((len(old_contains), len(rep_contains)), (1, 1))
        self.assertIn((payload, "contains/install.json"), rep_contains)

    def test_whole_module_exception_and_midcall_monkeypatch_parity(self) -> None:
        from recursion_core.plugin_security import Refused as SecurityRefused

        class CustomErr(Exception):
            pass

        with mock.patch.object(_crossos_plugins, "threading", SimpleNamespace(Lock=lambda: (_ for _ in ()).throw(CustomErr()))):
            with self.assertRaises(CustomErr):
                _crossos_plugins._Win32PluginPool()
        with mock.patch.object(_crossos_plugins, "collections", SimpleNamespace(deque=lambda: (_ for _ in ()).throw(CustomErr()))):
            with self.assertRaises(CustomErr):
                _crossos_plugins._Win32PluginPool()

        with (mock.patch.object(_crossos_plugins, "InsecureSocketPath", CustomErr),
              mock.patch.object(_crossos_plugins, "_win32_refusal_type", lambda: type("R", (Exception,), {})),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_read_verified_file_in_dir",
                         side_effect=CustomErr("bad-link"))):
            with self.assertRaises(SecurityRefused) as ctx:
                _crossos_plugins._win32_read_plugin_file(object(), object(), "m.json", "S-1", frozenset(), 1024, label="p/m.json")
        self.assertEqual(ctx.exception.code, "plugin_file_untrusted")

        real_stub = SimpleNamespace(release_handle=lambda _h: None)
        with (mock.patch.object(_crossos_plugins, "sqlite3", SimpleNamespace(Error=CustomErr)),
              mock.patch.object(_crossos_plugins, "_win32_refusal_type", lambda: type("R", (Exception,), {})),
              mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", return_value=None),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_open_verified_directory",
                         return_value=(real_stub, object(), "S-1", frozenset(), 1)),
              mock.patch("recursion_core.plugin_security.TrustStore", side_effect=CustomErr("db"))):
            with self.assertRaises(SecurityRefused) as ctx_w:
                _crossos_plugins._load_plugins_win32("root", object(), SimpleNamespace(gil_enabled=lambda: True))
        self.assertEqual(ctx_w.exception.code, "revocation_store_invalid")

        with (mock.patch.object(_crossos_plugins, "sqlite3", SimpleNamespace(Error=CustomErr)),
              mock.patch("recursion_core.daemon.plugins.plugin_directory_verdict", return_value=None),
              mock.patch("recursion_core.daemon.plugins.read_install",
                         return_value={"trusted_keys": {}, "grants": {}, "reserved": object(), "registry_labels": {}}),
              mock.patch("recursion_core.plugin_security.TrustStore", side_effect=CustomErr("db"))):
            with self.assertRaises(SecurityRefused) as ctx_p:
                _crossos_plugins._load_plugins_posix("root", object(), SimpleNamespace(gil_enabled=lambda: True))
        self.assertEqual(ctx_p.exception.code, "revocation_store_invalid")

        old_cache, new_cache, real_loads = {}, {}, _crossos_plugins.json.loads
        payload = b'{"trusted_keys": {}, "grants": []}'
        with (mock.patch.object(_crossos_plugins, "_INSTALL_CACHE", old_cache),
              mock.patch.object(_crossos_plugins, "json", SimpleNamespace(
                  loads=lambda t: (setattr(_crossos_plugins, "_INSTALL_CACHE", new_cache), real_loads(t))[1],
              ))):
            _crossos_plugins._parse_install_bytes(payload, "swap/install.json")
        self.assertEqual(old_cache, {})
        self.assertIn((payload, "swap/install.json"), new_cache)

        built_args, sentinel = [], object()

        class SwapLock:
            def __enter__(self):
                _crossos_plugins._Win32PluginPool = lambda *, max_workers, idle_timeout_s: (
                    built_args.append((max_workers, idle_timeout_s)) or sentinel
                )
                _crossos_plugins.os = SimpleNamespace(cpu_count=lambda: 3)
                return self

            def __exit__(self, *_exc):
                return False

        with (mock.patch.object(_crossos_plugins, "_WIN32_POOL", None),
              mock.patch.object(_crossos_plugins, "_WIN32_POOL_LOCK", SwapLock()),
              mock.patch.object(_crossos_plugins, "_Win32PluginPool", _crossos_plugins._Win32PluginPool),
              mock.patch.object(_crossos_plugins, "os", _crossos_plugins.os)):
            self.assertIs(_crossos_plugins._get_win32_pool(), sentinel)
        self.assertEqual(built_args, [(3, 30.0)])

        sig_calls: list[tuple[str, int]] = []

        def sig_reader(_real, _h, leaf, _sid, _owners, max_bytes, **_kw):
            sig_calls.append((leaf, max_bytes))
            return b"sig"

        def manifest_reader(_real, _h, leaf, _sid, _owners, _max_bytes, **_kw):
            _crossos_plugins._MAX_SIGNATURE_BYTES = 23
            _crossos_plugins._win32_read_plugin_file = sig_reader
            return b"manifest"

        with (mock.patch.object(_crossos_plugins, "_win32_refusal_type", lambda: type("R", (Exception,), {})),
              mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", manifest_reader),
              mock.patch.object(_crossos_plugins, "_MAX_SIGNATURE_BYTES", 4096),
              mock.patch.object(_crossos_plugins, "_decode_and_verify_signature", return_value=(object(), "sig")),
              mock.patch.object(_crossos_plugins, "_win32_verify_and_read_package_files", return_value=(b"art", object())),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_open_verified_subdir", return_value=object())):
            _crossos_plugins._win32_prepare_one_plugin(real_stub, object(), "pkg", "root/pkg", "S-1", frozenset(), 1, object(), {})
        self.assertEqual(sig_calls, [("manifest.sig", 23)])

        posix_seen: list[tuple[str, object]] = []

        def posix_reader(_tree, leaf, max_bytes, **_kw):
            if leaf == "manifest.json":
                _crossos_plugins._MAX_SIGNATURE_BYTES = 42
                _crossos_plugins._decode_and_verify_signature = lambda d, m, s, ldr: (
                    posix_seen.append(("decode", (d, s))) or (object(), "s2")
                )
                return b"m"
            posix_seen.append((leaf, max_bytes))
            return b"sig" if leaf == "manifest.sig" else b"art"

        class DummyTree:
            def __init__(self, _p): pass
            def folder_info(self, _r): return object()
            def names(self, _r): return ["pkg"]
            def folder(self, _r): return 0
            def close(self): pass

        class DummyLoader:
            def __init__(self, *_a, **_kw): self._n = 0
            def load(self, *_a, **_kw):
                self._n += 1
                return SimpleNamespace(plugin_id=f"p{self._n}")

        with (mock.patch.object(_crossos_plugins, "_MAX_SIGNATURE_BYTES", 4096),
              mock.patch.object(_crossos_plugins, "_decode_and_verify_signature", _crossos_plugins._decode_and_verify_signature),
              mock.patch.object(_crossos_plugins, "os", SimpleNamespace(lstat=lambda *_a, **_kw: SimpleNamespace(st_mode=0o040700))),
              mock.patch("recursion_core.daemon.plugins.plugin_directory_verdict", return_value=None),
              mock.patch("recursion_core.daemon.plugins.read_install",
                         return_value={"trusted_keys": {}, "grants": {}, "reserved": object(), "registry_labels": {}}),
              mock.patch("recursion_core.plugin_security.TrustStore", return_value=SimpleNamespace(close=lambda: None)),
              mock.patch("recursion_core.plugin_security.PluginLoader", DummyLoader),
              mock.patch("recursion_core.plugin_security.loader._FolderTree", DummyTree),
              mock.patch("recursion_core.plugin_security.loader._owned_by_operator", return_value=True),
              mock.patch("recursion_core.plugin_security.loader.read_verified_posix_file", side_effect=posix_reader)):
            _crossos_plugins._load_plugins_posix("root", object(), SimpleNamespace(gil_enabled=lambda: True))
        self.assertEqual(posix_seen[:2], [("manifest.sig", 42), ("decode", ("pkg", b"sig"))])

        pkg_calls: list[str] = []

        def second_prep(_real, _h, dir_name, *_args):
            pkg_calls.append(f"second:{dir_name}")
            return (b"m2", "s2", b"a2", None, object())

        def first_prep(_real, _h, dir_name, *_args):
            pkg_calls.append(f"first:{dir_name}")
            _crossos_plugins._win32_prepare_one_plugin = second_prep
            return (b"m1", "s1", b"a1", None, object())

        with (mock.patch.object(_crossos_plugins, "_win32_refusal_type", lambda: type("R", (Exception,), {})),
              mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", return_value=None),
              mock.patch.object(_crossos_plugins, "_win32_prepare_one_plugin", first_prep),
              mock.patch.object(_crossos_plugins, "harden_crossos_revocation_sidecars", lambda _p: None),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_open_verified_directory",
                         return_value=(real_stub, object(), "S-1", frozenset(), 1)),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_list_verified_dir",
                         return_value=[("a", True, False), ("b", True, False)]),
              mock.patch("recursion_core.plugin_security.TrustStore", return_value=SimpleNamespace(close=lambda: None)),
              mock.patch("recursion_core.plugin_security.PluginLoader", DummyLoader)):
            _crossos_plugins._load_plugins_win32("root", object(), SimpleNamespace(gil_enabled=lambda: True))
        self.assertEqual(pkg_calls, ["first:a", "second:b"])


if __name__ == "__main__":
    unittest.main()
