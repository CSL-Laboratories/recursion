"""Runtime directory isolation for engine children, including native Windows allowlist behavior."""

import ntpath
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.child_env import policy
from recursion_core.child_env.tests import cells


XDG = "XDG_RUNTIME_DIR"
LEAVES = (
    "gui-device-token",
    "gui-device-token.tmp",
    "control.endpoint.json",
    "control.sock",
    "operator-reads.sock",
    "mcp-extensions.json",
)
ENGINES = ("claude_code", "codex", "grok", "gemini_cli")


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        if os.name == "nt":
            self.root = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))
            self.simulate_posix()
        else:
            self.root = Path(cells.owned_tmpdir("xdg-isolation-"))
            self.addCleanup(shutil.rmtree, self.root)
        self.home = self.root / "home"
        self.runtime = self.root / "runtime"
        self.recursion = self.runtime / "recursion"
        for folder in (self.home, self.runtime):
            folder.mkdir(mode=0o700)
        self.enterContext(mock.patch.object(policy, "_tmp_bases", return_value=[str(self.root)]))
        self.enterContext(mock.patch.object(policy, "_TMP", {}))
        self.enterContext(mock.patch.object(policy, "_RUNTIME", {}))

    def simulate_posix(self):
        # Keep real files and real lstat failures. Only supply the POSIX metadata and path rules Windows lacks.
        self.aliases = {}

        def resolve(path):
            if path == "/proc/self/cwd":
                return None, False, "value_perspective"
            real = self.aliases.get(path, os.path.realpath(path))
            return real, not os.path.exists(real), None

        def lstat(path):
            entry = os.lstat(path)
            if stat.S_ISDIR(entry.st_mode):
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000)
            return entry

        posix = SimpleNamespace(name="posix", path=os.path, getpid=os.getpid, geteuid=lambda: 1000,
                                lstat=lstat, rmdir=os.rmdir)
        self.enterContext(mock.patch.object(policy, "os", posix))
        self.enterContext(mock.patch.object(policy, "_posix_euid", return_value=1000))
        self.enterContext(mock.patch.object(policy, "_resolve", side_effect=resolve))
        self.enterContext(mock.patch.object(policy, "_private_parent", return_value=True))
        self.enterContext(mock.patch.object(policy, "_owned_chain", return_value=True))

    def build(self, path=None, *, engine="codex", overrides=None, **extra):
        parent = {XDG: str(self.runtime if path is None else path), **extra}
        return policy.build_child_env(engine, home=str(self.home), auth_mode="subscription",
                                      parent=parent, overrides=overrides)

    def assert_isolated(self, env):
        child = Path(env[XDG])
        self.assertTrue(child.name.startswith("recursion-child-runtime-"))
        self.assertFalse(child.resolve().is_relative_to(self.runtime.resolve()))
        self.assertTrue(child.is_dir())
        info = policy.os.lstat(str(child))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertEqual(info.st_uid, policy._posix_euid())
        self.assertTrue(policy._owned_chain(str(child)))
        for name in ("recursion", "recursion-daemon.lock", *LEAVES):
            self.assertFalse(os.path.lexists(child / name))
        return child

    def assert_exposure_handled(self, path):
        self.assert_isolated(self.build(path))
        with self.assertRaises(policy.EnvRefused) as caught:
            self.build(self.home, overrides={XDG: str(path)})
        self.assertEqual((caught.exception.name, caught.exception.cause), (XDG, "xdg_runtime_token_exposed"))

    def test_all_profiles_keep_the_allowlist_and_isolate_the_daemon_runtime(self):
        self.assertEqual(len(policy.BASE_NAMES), 32)
        self.assertIn(XDG, policy.BASE_NAMES)
        self.recursion.mkdir(mode=0o700)
        (self.recursion / "gui-device-token").touch()
        (self.recursion / "control.sock").touch()
        paths = set()
        for engine in ENGINES:
            with self.subTest(engine=engine):
                env = self.build(engine=engine, TMPDIR=str(self.runtime))
                child = self.assert_isolated(env)
                self.assertNotEqual(env[XDG], env["TMPDIR"])
                self.assertTrue(Path(env["TMPDIR"]).name.startswith("recursion-child-tmp-"))
                paths.add(child)
        self.assertEqual(paths, {Path(policy._RUNTIME[os.getpid()])})

    def test_empty_recursion_directory_is_exposed_before_token_publication(self):
        self.recursion.mkdir(mode=0o700)
        self.assertEqual(list(self.recursion.iterdir()), [])
        self.assert_exposure_handled(self.runtime)

    def test_daemon_lock_alone_is_exposed(self):
        (self.runtime / "recursion-daemon.lock").touch()
        self.assertFalse(self.recursion.exists())
        self.assert_exposure_handled(self.runtime)

    def test_each_direct_leaf_alone_is_exposed(self):
        for leaf in LEAVES:
            with self.subTest(leaf=leaf):
                marker = self.runtime / leaf
                marker.touch()
                try:
                    self.assertEqual(list(self.runtime.iterdir()), [marker])
                    self.assert_exposure_handled(self.runtime)
                finally:
                    marker.unlink()
                self.assertEqual(self.build()[XDG], str(self.runtime))

    def test_runtime_and_its_recursion_directory_with_each_leaf_are_exposed(self):
        self.recursion.mkdir(mode=0o700)
        for leaf in LEAVES:
            with self.subTest(leaf=leaf):
                marker = self.recursion / leaf
                marker.touch()
                try:
                    self.assert_exposure_handled(self.runtime)
                    self.assert_exposure_handled(self.recursion)
                finally:
                    marker.unlink()
                self.assertEqual(self.build(self.recursion)[XDG], str(self.recursion))

    def test_explicit_exposure_is_refused_for_every_profile(self):
        self.recursion.mkdir(mode=0o700)
        (self.recursion / "gui-device-token").touch()
        for engine in ENGINES:
            with self.subTest(engine=engine), self.assertRaises(policy.EnvRefused) as caught:
                self.build(self.home, engine=engine, overrides={XDG: str(self.runtime)})
            self.assertEqual((caught.exception.name, caught.exception.cause), (XDG, "xdg_runtime_token_exposed"))
            self.assertNotIn(str(self.runtime), str(caught.exception))
        self.assertEqual(policy._RUNTIME, {})
        self.assertEqual(self.build(overrides={XDG: str(self.home)})[XDG], str(self.home))

    def test_symlink_and_parent_traversal_resolve_before_inspection(self):
        self.recursion.mkdir(mode=0o700)
        (self.recursion / "gui-device-token").touch()
        alias = self.root / "alias"
        path = alias / ".."
        if os.name == "nt":
            self.aliases[str(path)] = str(self.runtime)
        else:
            alias.symlink_to(self.recursion, target_is_directory=True)
        self.assert_isolated(self.build(path))
        self.assert_isolated(self.build(self.recursion / ".."))
        with self.assertRaises(policy.EnvRefused) as caught:
            self.build(overrides={XDG: str(path)})
        self.assertEqual(caught.exception.cause, "xdg_runtime_token_exposed")

    def test_unreadable_recursion_fails_closed(self):
        original = policy.os.lstat
        target = self.recursion.resolve()

        def denied(path, *args, **kwargs):
            if Path(path) == target:
                raise PermissionError
            return original(path, *args, **kwargs)

        with mock.patch.object(policy.os, "lstat", side_effect=denied):
            self.assert_exposure_handled(self.runtime)
        self.assertEqual(self.build()[XDG], str(self.runtime))

    def test_resolution_error_is_exposed_but_original_value_errors_take_precedence(self):
        with mock.patch.object(policy, "_resolve", return_value=(None, False, "value_unreadable")):
            self.assertTrue(policy._xdg_hosts_gui_token(str(self.runtime)))
        with self.assertRaises(policy.EnvRefused) as caught:
            self.build(overrides={XDG: "/proc/self/cwd"})
        self.assertEqual((caught.exception.name, caught.exception.cause), (XDG, "value_perspective"))

    def test_benign_missing_and_empty_values_pass_through(self):
        self.assertEqual(list(self.runtime.iterdir()), [])
        for value in (str(self.runtime), str(self.runtime / "future"), ""):
            with self.subTest(value=value):
                self.assertEqual(self.build(value)[XDG], value)
                self.assertEqual(self.build(overrides={XDG: value})[XDG], value)
        self.assertEqual(policy._RUNTIME, {})

    def test_cached_directory_is_rechecked_on_reuse(self):
        (self.runtime / "control.sock").touch()
        first = self.assert_isolated(self.build())
        self.assertEqual(first, self.assert_isolated(self.build()))
        (first / "gui-device-token").touch()
        second = self.assert_isolated(self.build())
        self.assertNotEqual(first, second)
        second.rmdir()
        self.assertNotEqual(second, self.assert_isolated(self.build()))

    def test_exposed_base_and_its_clean_subdirectory_are_skipped_before_creation(self):
        (self.runtime / "control.sock").touch()
        sub = self.runtime / "sub"
        sub.mkdir(mode=0o700)
        safe_tmp = self.root / "runtime-safe"
        safe_tmp.mkdir(mode=0o700)
        for base in (self.runtime, sub):
            with self.subTest(base=base), mock.patch.object(policy, "_RUNTIME", {}):
                # Model the daemon's TMPDIR and fallback without changing the process environment.
                policy._tmp_bases.return_value = [str(base), str(safe_tmp)]
                with mock.patch.object(policy.tempfile, "mkdtemp", wraps=tempfile.mkdtemp) as create:
                    child = self.assert_isolated(self.build())
                create.assert_called_once_with(prefix="recursion-child-runtime-", dir=str(safe_tmp.resolve()))
                self.assertEqual(child.parent, safe_tmp.resolve())

    def test_only_exposed_base_refuses_before_creation(self):
        (self.runtime / "gui-device-token").touch()
        policy._tmp_bases.return_value = [str(self.runtime)]
        self.assert_unsafe_before_creation()

    def test_unrelated_exposure_name_in_shared_temp_base_does_not_block_launch(self):
        self.recursion.mkdir(mode=0o700)
        shared_tmp = self.root / "shared-tmp"
        shared_tmp.mkdir(mode=0o700)
        policy._tmp_bases.return_value = [str(shared_tmp)]
        for name in ("recursion", "control.sock", "mcp-extensions.json"):
            with self.subTest(entry=name), mock.patch.object(policy, "_RUNTIME", {}):
                clutter = shared_tmp / name
                if name == "recursion":
                    clutter.mkdir(mode=0o700)
                else:
                    clutter.touch()
                try:
                    child = self.assert_isolated(self.build())
                    self.assertEqual(child.parent, shared_tmp.resolve())
                finally:
                    if clutter.is_dir():
                        clutter.rmdir()
                    else:
                        clutter.unlink()
        # A running daemon's cached directory stays usable if unrelated clutter appears in /tmp later.
        first = self.assert_isolated(self.build())
        self.assertEqual(first.parent, shared_tmp.resolve())
        (shared_tmp / "recursion").mkdir(mode=0o700)
        self.assertEqual(self.assert_isolated(self.build()), first)

    def test_cached_directory_under_newly_exposed_runtime_root_is_replaced(self):
        safe_tmp = self.root / "safe"
        safe_tmp.mkdir(mode=0o700)
        policy._tmp_bases.return_value = [str(self.runtime), str(safe_tmp)]
        first = Path(policy._route_runtime_dir())
        self.assertEqual(first.parent, self.runtime.resolve())
        self.recursion.mkdir(mode=0o700)
        second = self.assert_isolated(self.build())
        self.assertEqual(second.parent, safe_tmp.resolve())
        self.assertEqual(policy._RUNTIME[os.getpid()], str(second))

    def test_cached_directory_under_clean_subdirectory_of_newly_exposed_runtime_is_replaced(self):
        sub = self.runtime / "sub"
        sub.mkdir(mode=0o700)
        policy._tmp_bases.return_value = [str(sub), str(self.root)]
        first = Path(policy._route_runtime_dir())
        self.assertEqual(first.parent, sub.resolve())
        self.recursion.mkdir(mode=0o700)
        self.assertEqual([entry.resolve() for entry in sub.iterdir()], [first.resolve()])
        self.assertEqual(self.assert_isolated(self.build()).parent, self.root.resolve())

    def test_new_directory_is_checked_before_caching(self):
        (self.runtime / "control.sock").touch()
        make = tempfile.mkdtemp

        def publish(**kwargs):
            path = make(**kwargs)
            (Path(path) / "control.sock").touch()
            return path

        with (mock.patch.object(policy.tempfile, "mkdtemp", side_effect=publish),
              self.assertRaises(policy.EnvRefused) as caught):
            self.build()
        self.assertEqual((caught.exception.name, caught.exception.cause), (XDG, "xdg_runtime_unsafe"))
        self.assertEqual(policy._RUNTIME, {})

    def test_no_private_base_refuses_before_creation(self):
        (self.runtime / "gui-device-token").touch()
        unsafe = self.root / "unsafe"
        unsafe.mkdir()
        policy._tmp_bases.return_value = [str(unsafe)]
        if os.name == "nt":
            policy._private_parent.return_value = False
        else:
            unsafe.chmod(0o777)
        self.assert_unsafe_before_creation()

    def assert_unsafe_before_creation(self):
        with (mock.patch.object(policy.tempfile, "mkdtemp") as create,
              self.assertRaises(policy.EnvRefused) as caught):
            self.build()
        create.assert_not_called()
        self.assertEqual((caught.exception.name, caught.exception.cause), (XDG, "xdg_runtime_unsafe"))
        self.assertEqual(policy._RUNTIME, {})


class WindowsRuntimeTests(unittest.TestCase):
    def test_parent_is_dropped_and_overrides_refused_in_any_case(self):
        if os.path is not ntpath:
            self.enterContext(mock.patch.object(policy, "os", SimpleNamespace(name="nt", path=ntpath)))
        for name in (XDG, XDG.lower(), "Xdg_Runtime_Dir"):
            with self.subTest(name=name):
                args = dict(home=r"C:\route\home", auth_mode="subscription", parent={name: r"C:\runtime"})
                env = policy.build_child_env("codex", **args)
                self.assertNotIn(XDG, {key.upper() for key in env})
                self.assertEqual(env.dropped, (name,))
                with self.assertRaises(policy.EnvRefused) as caught:
                    policy.build_child_env("codex", **args, overrides=args["parent"])
                self.assertEqual((caught.exception.name, caught.exception.cause), (name, "override_not_allowed"))
