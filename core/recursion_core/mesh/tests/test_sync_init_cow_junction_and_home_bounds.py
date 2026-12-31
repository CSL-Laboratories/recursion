"""Cold hash dispatch, empty ReFS clone roots and Windows route homes."""
from __future__ import annotations

import ntpath
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor, wait
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.child_env import policy
from recursion_core.vfs.cow_win32 import CowRefused, WinDevDriveRefsPoolBackend


def _cold_hashes():
    from recursion_core.mesh import two_store_sync as sync

    published = threading.Event()
    release = threading.Event()
    started = threading.Event()
    execute = SourceFileLoader.exec_module

    def pause_dispatch(loader, module):
        # Import machinery has published the module but has not executed its body.
        if module.__name__ == "recursion_core.plugin_security._native_dispatch":
            published.set()
            if not release.wait(10):
                raise TimeoutError("dispatch import was never released")
        return execute(loader, module)

    def concurrent_hash():
        started.set()
        return sync._blake3_hash(b"second")

    with patch.object(SourceFileLoader, "exec_module", pause_dispatch), ThreadPoolExecutor(2) as pool:
        first = pool.submit(sync._blake3_hash, b"first")
        try:
            if not published.wait(5):
                raise AssertionError("expected a cold dispatch import")
            second = pool.submit(concurrent_hash)
            if not started.wait(5):
                raise AssertionError("second hash did not start")
            # Give the second caller a chance to observe the in-progress import.
            wait([second], timeout=0.5)
        finally:
            release.set()
        for future, data in ((first, b"first"), (second, b"second")):
            if future.result() != sync._python_hash(data):
                raise AssertionError("wrong digest")


class HashInitializationTests(unittest.TestCase):
    def test_concurrent_first_hashes(self):
        # A fresh interpreter keeps previously imported dispatch modules and caches out of the test.
        flags = ["-B", "-X", f"utf8={sys.flags.utf8_mode}"]
        if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
            flags.extend(["-X", "gil=0"])
        script = f"from recursion_core.mesh.tests.{Path(__file__).stem} import _cold_hashes\n_cold_hashes()"
        result = subprocess.run(
            [sys.executable, *flags, "-c", script], cwd=Path(__file__).resolve().parents[3],
            env=dict(os.environ, RECURSION_NATIVE="0"), capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))


class EmptyCloneRootTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "empty"
        self.src.mkdir()
        self.backend = WinDevDriveRefsPoolBackend(self.root, volume_inspector=lambda _: ("ReFS", 1))
        self.addCleanup(self.backend.close)

    def test_empty_junction_refused_before_clone(self):
        self.assertFalse(self.src.is_symlink())
        with patch.object(os.path, "isjunction", lambda path: Path(path) == self.src):
            with self.assertRaises(CowRefused) as caught:
                self.backend.provision(self.src, 0)
        self.assertEqual(caught.exception.code, "E_COW_ESCAPE")
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_empty_reparse_point_cannot_enter_warm_pool(self):
        real = Path.lstat
        info = self.src.lstat()
        reparse = SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev,
                                  st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with patch.object(Path, "lstat", lambda path: reparse if path == self.src else real(path)):
            with self.assertRaises(CowRefused) as caught:
                self.backend.warm(self.src, 0)
        self.assertEqual(caught.exception.code, "E_COW_ESCAPE")
        self.assertEqual(self.backend.probe(self.src).warm_slots, 0)
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_empty_directory_still_clones(self):
        handle = self.backend.provision(self.src, 0)
        self.addCleanup(handle.release)
        self.assertEqual(list(handle.workspace.iterdir()), [])


class WindowsRouteHomeTests(unittest.TestCase):
    def build(self, home):
        windows = SimpleNamespace(name="nt", path=ntpath, fsencode=os.fsencode)
        with patch.object(policy, "os", windows):
            return policy.build_child_env("codex", home=home, auth_mode="subscription", parent={})

    def test_unsafe_home(self):
        for home in (
            r"C:\route\NUL", r"C:\aux.txt\home", r"C:\route\cOnOuT$.log",
            "C:/route/COM\xb9 .txt/home", r"C:\route\home:stream", r"C:\route:stream\home",
            r"C:\route\home.", "C:/route/home ", r"C:\dir.\home", r"C:\route\h?me",
            "C:\\route\\ho\tme", r"\\.\pipe\x", "//./pipe/x", r"\\?\GLOBALROOT\Device\x",
            r"\\server\share\lpt1.log", r"\\server\share\home:stream", r"\\server\share\..\home",
        ):
            with self.subTest(home=home):
                with self.assertRaises(policy.EnvRefused) as caught:
                    self.build(home)
                self.assertEqual((caught.exception.name, caught.exception.cause), ("HOME", "home_unsafe"))

    def test_safe_home_spelling_preserved(self):
        for home in (r"C:\route\.home", "C:/route/./home/", r"D:\COM10\null",
                     r"\\server\share\home", "//server/share/My Home"):
            with self.subTest(home=home):
                env = self.build(home)
                self.assertEqual(env["USERPROFILE"], home)
                self.assertEqual(env["APPDATA"], ntpath.join(home, "AppData", "Roaming"))
                self.assertEqual(env["LOCALAPPDATA"], ntpath.join(home, "AppData", "Local"))


if __name__ == "__main__":
    unittest.main()
