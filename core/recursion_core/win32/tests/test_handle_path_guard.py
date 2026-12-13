"""The handle-anchored path guard: text rules, the root check, and reads through one handle.

The Windows cases run on a real Windows host only (``sys.platform``, ``os.name`` and ``os.path`` all say
so): real NTFS junctions made with ``_winapi.CreateJunction``, real hard links made with ``os.link``, a real
alternate data stream, and a writer that holds the file. On any other host, including the simulated-Windows
run on a POSIX host (where ``os.path`` stays ``posixpath``), the same cases run against the POSIX backend with
links made by ``os.symlink``, and no Windows DLL is loaded. Only the cases that patch a Windows call need a
real Windows host.

The latency case reads one 41,984-byte file seven folders below the root, alternating the guard with a naive
read that calls ``os.lstat``, ``os.path.islink`` and ``os.path.isjunction`` on every folder from the drive
down and then opens the file, and prints the medians. On a real Windows host the guard must be the faster.
"""
from __future__ import annotations

import hashlib
import ntpath
import os
import shutil
import statistics
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock, skipUnless

from recursion_core.win32 import handle_path_guard as guard_module
from recursion_core.win32.handle_path_guard import (
    REASONS,
    GuardedRead,
    HandlePathGuard,
    PathRefused,
    VerifiedFile,
    native_windows,
    split_relative,
)

NATIVE = sys.platform == "win32" and os.name == "nt" and os.path is ntpath
WINDOWS_ONLY = "patches a kernel32 call: needs a real Windows host"
DEEP = "a/b/c/d/e/f/g/mod.py"
PAYLOAD_BYTES = 41984
LATENCY_ROUNDS = 150
STRESS_THREADS = 8
STRESS_ROUNDS = 60


class GuardTestCase(unittest.TestCase):
    """Builds a scratch tree: base/root (the guarded root) beside base/outside."""

    def setUp(self) -> None:
        scratch = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, scratch, True)
        self.base = os.path.realpath(scratch)
        self.root = os.path.join(self.base, "root")
        self.outside = os.path.join(self.base, "outside")
        os.makedirs(os.path.join(self.root, *DEEP.split("/")[:-1]))
        os.makedirs(os.path.join(self.outside, "inner"))
        self.payload = hashlib.sha256(b"payload").digest() * (PAYLOAD_BYTES // 32)
        self.write(DEEP, self.payload)
        self.write("plain.txt", b"plain")
        with open(os.path.join(self.outside, "secret.txt"), "wb") as handle:
            handle.write(b"secret")

    def write(self, relative: str, data: bytes) -> str:
        path = os.path.join(self.root, *relative.split("/"))
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def link_folder(self, target: str, link: str) -> None:
        """A junction on Windows, a symlink elsewhere; dropped before the tree is removed."""
        if NATIVE:
            import _winapi

            _winapi.CreateJunction(target, link)
        else:
            os.symlink(target, link, target_is_directory=True)
        self.addCleanup(os.rmdir if NATIVE else os.unlink, link)

    def assertRefused(self, reasons, call, *args) -> None:
        reasons = reasons if isinstance(reasons, tuple) else (reasons,)
        with self.assertRaises(PathRefused) as caught:
            call(*args)
        self.assertIn(caught.exception.reason, reasons)
        self.assertIn(caught.exception.reason, REASONS)

    def handle_count(self) -> int:
        if NATIVE:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            current = kernel32.GetCurrentProcess
            current.argtypes = ()
            current.restype = wintypes.HANDLE
            count = kernel32.GetProcessHandleCount
            count.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
            count.restype = wintypes.BOOL
            value = wintypes.DWORD()
            self.assertTrue(count(current(), ctypes.byref(value)))
            return value.value
        return len(os.listdir("/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"))


class LexicalTests(unittest.TestCase):
    def test_plain_relative_paths_split(self) -> None:
        self.assertEqual(split_relative("a/b/c.txt"), ("a", "b", "c.txt"))
        self.assertEqual(split_relative("a\\b\\c.txt"), ("a", "b", "c.txt"))
        self.assertEqual(split_relative(".git/config"), (".git", "config"))
        self.assertEqual(split_relative("CONSOLE.txt"), ("CONSOLE.txt",))

    def test_dot_segments_refused(self) -> None:
        for relative in ("..", ".", "a/../b", "./a", "a/./b", "a\\..\\b", "a/b/.."):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "dot_segment")

    def test_trailing_dot_or_space_refused(self) -> None:
        for relative in ("a.", "a ", "sub./f", "sub /f", "f...", "a/b. "):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "trailing_dot_or_space")

    def test_reserved_device_names_refused(self) -> None:
        names = ("CON", "prn.txt", "Aux", "NUL.tar.gz", "COM1", "com9.log", "LPT1", "lpt9", "COM0", "CONIN$",
                 "conout$.x", "sub/NUL", "COM" + chr(0xB9), "LPT" + chr(0xB3) + ".txt", "nul .txt")
        for relative in names:
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "reserved_name")

    def test_reserved_lookalikes_admitted(self) -> None:
        for relative in ("CONSOLE.txt", "NULL", "COM10", "LPT", "xCON", "auxiliary", "con-fig.py", "COMA"):
            with self.subTest(relative=relative):
                self.assertEqual(split_relative(relative), (relative,))

    def test_streams_and_drives_refused(self) -> None:
        for relative in ("f.txt:ads", "f.txt::$DATA", "C:..\\x", "C:x", "sub/f:z", "a/b:$I30:$INDEX_ALLOCATION"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "stream_or_drive")

    def test_absolute_and_unc_refused(self) -> None:
        for relative in ("/etc/passwd", "\\x", "\\\\?\\C:\\r\\..\\x", "\\\\server\\share\\x", "//server/share"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "absolute")

    def test_empty_segments_and_non_text_refused(self) -> None:
        cases = (("", "empty"), ("a//b", "empty_segment"), ("a/", "empty_segment"), ("a\\\\b", "empty_segment"),
                 (b"a", "not_text"), (None, "not_text"), (7, "not_text"))
        for relative, reason in cases:
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, reason)

    def test_bad_characters_refused(self) -> None:
        for relative in ("a*b", "a?b", "a<b", "a>b", "a|b", 'a"b', "a\x00b", "a\x1fb", "a\nb"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    split_relative(relative)
                self.assertEqual(caught.exception.reason, "bad_character")

    def test_backend_choice_follows_the_host(self) -> None:
        self.assertIs(native_windows(), NATIVE)
        self.assertNotIn("_winapi", guard_module.__dict__)


class RootTests(GuardTestCase):
    def test_relative_root_refused(self) -> None:
        self.assertRefused(("root_not_absolute", "root_not_local"), HandlePathGuard, "relative/root")
        if NATIVE:
            self.assertRefused("root_not_absolute", HandlePathGuard, self.root[:2] + "relative")
            self.assertRefused("root_not_local", HandlePathGuard, "\\\\server\\share\\root")

    def test_missing_root_and_non_text_refused(self) -> None:
        self.assertRefused("root_not_found", HandlePathGuard, os.path.join(self.base, "missing"))
        self.assertRefused("root_not_text", HandlePathGuard, 42)
        self.assertRefused("root_not_text", HandlePathGuard, "")

    def test_file_as_root_refused(self) -> None:
        self.assertRefused("not_a_directory", HandlePathGuard, os.path.join(self.root, "plain.txt"))

    def test_root_reparse_point_refused(self) -> None:
        link = os.path.join(self.base, "linked-root")
        self.link_folder(self.root, link)
        with self.assertRaises(PathRefused) as caught:
            HandlePathGuard(link)
        self.assertEqual(caught.exception.reason, "reparse_point")

    def test_root_below_a_link_refused(self) -> None:
        link = os.path.join(self.root, "j")
        self.link_folder(self.outside, link)
        with self.assertRaises(PathRefused) as caught:
            HandlePathGuard(os.path.join(link, "inner"))
        self.assertEqual(caught.exception.reason, "root_not_canonical")

    def test_root_swap_retires_the_guard(self) -> None:
        guard = HandlePathGuard(self.root)
        self.assertEqual(guard.open_read("plain.txt").data, b"plain")
        guard.verify_root()
        os.rename(self.root, self.root + "-moved")
        os.makedirs(self.root)
        self.write("plain.txt", b"impostor")
        with self.assertRaises(PathRefused) as caught:
            guard.verify_root()
        self.assertEqual(caught.exception.reason, "root_changed")
        self.assertTrue(guard.retired)
        self.assertRefused("root_changed", guard.open_read, "plain.txt")
        self.assertRefused("root_changed", guard.verify_path, "plain.txt")

    def test_root_checked_once_not_per_read(self) -> None:
        guard = HandlePathGuard(self.root)
        with mock.patch.object(HandlePathGuard, "_root_identity", side_effect=AssertionError("root again")):
            for _ in range(5):
                self.assertEqual(guard.open_read(DEEP).data, self.payload)
                self.assertEqual(guard.verify_path("plain.txt").size, 5)

    def test_root_spellings_admitted(self) -> None:
        spelled = self.root + os.sep
        if NATIVE:
            spelled = "\\\\?\\" + self.root.swapcase()
        self.assertEqual(HandlePathGuard(spelled).open_read("plain.txt").data, b"plain")


class ReadTests(GuardTestCase):
    def test_valid_read_comes_from_the_handle(self) -> None:
        guard = HandlePathGuard(self.root)
        result = guard.open_read(DEEP)
        self.assertIsInstance(result, GuardedRead)
        self.assertEqual(result.data, self.payload)
        self.assertEqual(result.file.relative, DEEP)
        self.assertEqual(result.file.size, PAYLOAD_BYTES)
        self.assertEqual(result.file.links, 1)
        self.assertEqual(guard.open_read(DEEP.replace("/", "\\")).data, self.payload)

    def test_verify_path_reports_without_reading(self) -> None:
        guard = HandlePathGuard(self.root)
        found = guard.verify_path(DEEP)
        self.assertIsInstance(found, VerifiedFile)
        self.assertEqual((found.size, found.links), (PAYLOAD_BYTES, 1))
        self.assertEqual(found, guard.open_read(DEEP).file)
        self.assertEqual(found.file_id, os.stat(os.path.join(self.root, *DEEP.split("/"))).st_ino & ((1 << 64) - 1))

    def test_case_follows_the_filesystem(self) -> None:
        guard = HandlePathGuard(self.root)
        if NATIVE:
            self.assertEqual(guard.open_read(DEEP.upper()).data, self.payload)
        else:
            self.assertRefused(("not_found", "escape"), guard.open_read, DEEP.upper())

    def test_hard_link_refused(self) -> None:
        first = self.write("linked.txt", b"linked")
        second = os.path.join(self.root, "second.txt")
        os.link(first, second)
        self.assertEqual(os.lstat(first).st_nlink, 2)
        guard = HandlePathGuard(self.root)
        for relative in ("linked.txt", "second.txt"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    guard.open_read(relative)
                self.assertEqual(caught.exception.reason, "hard_link")
        os.unlink(second)
        self.assertEqual(guard.open_read("linked.txt").data, b"linked")

    def test_link_in_a_folder_escaping_the_root_refused(self) -> None:
        self.link_folder(self.outside, os.path.join(self.root, "j"))
        guard = HandlePathGuard(self.root)
        for relative in ("j/secret.txt", "j\\secret.txt", "J/SECRET.TXT" if NATIVE else "j/secret.txt"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    guard.open_read(relative)
                self.assertEqual(caught.exception.reason, "escape")

    def test_link_in_a_folder_inside_the_root_refused(self) -> None:
        self.link_folder(os.path.join(self.root, *DEEP.split("/")[:-1]), os.path.join(self.root, "k"))
        guard = HandlePathGuard(self.root)
        self.assertRefused("escape", guard.open_read, "k/mod.py")
        self.assertEqual(guard.open_read(DEEP).data, self.payload)

    def test_final_component_link_refused(self) -> None:
        guard = HandlePathGuard(self.root)
        self.link_folder(self.outside, os.path.join(self.root, "dirlink"))
        self.assertRefused(("access_denied", "not_a_file", "reparse_point", "escape"), guard.open_read, "dirlink")
        if not NATIVE:
            os.symlink(os.path.join(self.root, "plain.txt"), os.path.join(self.root, "filelink.txt"))
            self.assertRefused(("reparse_point", "escape"), guard.open_read, "filelink.txt")

    def test_alternate_data_stream_refused(self) -> None:
        path = self.write("streamed.txt", b"main")
        target = path + ":ads"
        with open(target, "wb") as handle:
            handle.write(b"hidden")
        guard = HandlePathGuard(self.root)
        for relative in ("streamed.txt:ads", "streamed.txt:ads:$DATA", "streamed.txt::$DATA"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    guard.open_read(relative)
                self.assertEqual(caught.exception.reason, "stream_or_drive")
        self.assertEqual(guard.open_read("streamed.txt").data, b"main")

    def test_reserved_names_refused_before_any_open(self) -> None:
        if not NATIVE:
            self.write("CON.txt", b"device name as a file")
        guard = HandlePathGuard(self.root)
        with mock.patch.object(guard, "_open", side_effect=AssertionError("opened")):
            for relative in ("CON.txt", "nul", "COM1.log", "a/LPT9"):
                with self.subTest(relative=relative):
                    self.assertRefused("reserved_name", guard.open_read, relative)

    def test_dot_segments_refused_through_the_guard(self) -> None:
        guard = HandlePathGuard(self.root)
        for relative in ("../outside/secret.txt", "a/../plain.txt", "./plain.txt", "a\\..\\..\\outside\\secret.txt"):
            with self.subTest(relative=relative):
                with self.assertRaises(PathRefused) as caught:
                    guard.open_read(relative)
                self.assertEqual(caught.exception.reason, "dot_segment")

    def test_folder_and_missing_file_refused(self) -> None:
        guard = HandlePathGuard(self.root)
        self.assertRefused(("access_denied", "not_a_file"), guard.open_read, "a")
        self.assertRefused("not_found", guard.open_read, "missing.txt")
        self.assertRefused("not_found", guard.open_read, "missing/plain.txt")

    def test_too_large_refused(self) -> None:
        guard = HandlePathGuard(self.root, max_bytes=4)
        self.assertRefused("too_large", guard.open_read, "plain.txt")
        self.assertEqual(guard.verify_path("plain.txt").size, 5)
        self.assertEqual(HandlePathGuard(self.root, max_bytes=5).open_read("plain.txt").data, b"plain")

    def test_empty_file_reads_empty(self) -> None:
        self.write("empty.txt", b"")
        self.assertEqual(HandlePathGuard(self.root).open_read("empty.txt").data, b"")

    def test_held_writer(self) -> None:
        path = os.path.join(self.root, "plain.txt")
        guard = HandlePathGuard(self.root)
        with open(path, "r+b"):
            if NATIVE:
                self.assertRefused("busy", guard.open_read, "plain.txt")
            else:
                self.assertEqual(guard.open_read("plain.txt").data, b"plain")
        self.assertEqual(guard.open_read("plain.txt").data, b"plain")

    def test_single_pass_one_open_and_no_folder_walk(self) -> None:
        guard = HandlePathGuard(self.root)
        walkers = ("lstat", "stat", "scandir", "listdir")
        path_walkers = ("islink", "isjunction", "realpath", "exists", "isdir")
        patches = [mock.patch.object(os, name, side_effect=AssertionError(name)) for name in walkers]
        patches += [mock.patch.object(os.path, name, side_effect=AssertionError(name))
                    for name in path_walkers if hasattr(os.path, name)]
        if NATIVE:
            opens = mock.patch.object(guard._api, "CreateFileW", wraps=guard._api.CreateFileW)
        else:
            opens = mock.patch.object(os, "open", wraps=os.open)
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        with opens as counted:
            self.assertEqual(guard.open_read(DEEP).data, self.payload)
            self.assertEqual(counted.call_count, 1)
            guard.verify_path("plain.txt")
            self.assertEqual(counted.call_count, 2)

    def test_sequential_reads_and_refusals_leak_no_handles(self) -> None:
        first = self.write("linked.txt", b"linked")
        os.link(first, os.path.join(self.root, "second.txt"))
        guard = HandlePathGuard(self.root)
        mixed = (DEEP, "linked.txt", "missing.txt", "plain.txt", "a", "../x")
        for relative in mixed * 5:
            try:
                guard.open_read(relative)
            except PathRefused:
                pass
        before = self.handle_count()
        for relative in mixed * 50:
            try:
                guard.open_read(relative)
            except PathRefused:
                pass
        self.assertLessEqual(self.handle_count(), before)

    def test_eight_threads_share_one_guard(self) -> None:
        names = [f"m{index:02d}.py" for index in range(16)]
        expected = {name: name.encode() * 997 for name in names}
        for name, data in expected.items():
            self.write(name, data)
        first = self.write("linked.txt", b"linked")
        os.link(first, os.path.join(self.root, "second.txt"))
        self.link_folder(self.outside, os.path.join(self.root, "j"))
        guard = HandlePathGuard(self.root)
        refused = {"linked.txt": "hard_link", "j/secret.txt": "escape", "x/../m00.py": "dot_segment"}
        problems = []
        counts = []

        def work(seed: int) -> None:
            reads = refusals = 0
            gate.wait()
            for turn in range(STRESS_ROUNDS):
                name = names[(seed * 7 + turn) % len(names)]
                if guard.open_read(name).data != expected[name]:
                    problems.append(("bytes", name))
                reads += 1
                for relative, reason in refused.items():
                    try:
                        guard.open_read(relative)
                        problems.append(("admitted", relative))
                    except PathRefused as exc:
                        refusals += 1
                        if exc.reason != reason:
                            problems.append((relative, exc.reason))
            counts.append((reads, refusals))

        for round_number in range(2):
            gate = threading.Barrier(STRESS_THREADS)
            threads = [threading.Thread(target=work, args=(seed,)) for seed in range(STRESS_THREADS)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            if round_number == 0:
                before = self.handle_count()
        after = self.handle_count()
        self.assertEqual(problems, [])
        self.assertEqual(sum(reads for reads, _ in counts), 2 * STRESS_THREADS * STRESS_ROUNDS)
        self.assertLess(after - before, STRESS_THREADS)
        gil = getattr(sys, "_is_gil_enabled", lambda: True)()
        print(f"\nstress threads={STRESS_THREADS} calls={len(counts) * STRESS_ROUNDS * 4}"
              f" handles={before}->{after} problems={len(problems)} gil={gil}", file=sys.stderr)

    def test_latency_against_a_folder_walk(self) -> None:
        guard = HandlePathGuard(self.root)
        full = os.path.join(self.root, *DEEP.split("/"))

        def walk_and_read(path: str) -> bytes:
            chain = [path]
            while os.path.dirname(chain[-1]) != chain[-1]:
                chain.append(os.path.dirname(chain[-1]))
            for folder in reversed(chain):
                os.lstat(folder)
                if os.path.islink(folder) or os.path.isjunction(folder):
                    raise OSError("link on the way")
            with open(path, "rb") as handle:
                return handle.read()

        guarded, walked = [], []
        for _ in range(10):
            guard.open_read(DEEP)
            walk_and_read(full)
        for _ in range(LATENCY_ROUNDS):
            start = time.perf_counter_ns()
            data = guard.open_read(DEEP).data
            middle = time.perf_counter_ns()
            other = walk_and_read(full)
            guarded.append((middle - start) / 1e6)
            walked.append((time.perf_counter_ns() - middle) / 1e6)
            self.assertEqual(data, other)
        guard_p50, walk_p50 = statistics.median(guarded), statistics.median(walked)
        ratio = statistics.median(w / g for g, w in zip(guarded, walked))
        print(f"\nlatency n={LATENCY_ROUNDS} bytes={PAYLOAD_BYTES} depth=7 native={NATIVE}"
              f" guard_p50_ms={guard_p50:.3f} walk_p50_ms={walk_p50:.3f} paired_ratio_p50={ratio:.2f}x",
              file=sys.stderr)
        self.assertGreater(guard_p50, 0)
        if NATIVE:
            self.assertLess(guard_p50, walk_p50)


class WindowsCallTests(GuardTestCase):
    @skipUnless(NATIVE, WINDOWS_ONLY)
    def test_handle_released_when_osfhandle_fails(self) -> None:
        guard = HandlePathGuard(self.root)
        guard.open_read("plain.txt")
        before = self.handle_count()
        failing = mock.patch.object(guard._api, "open_osfhandle", side_effect=OSError(24, "too many open files"))
        with failing:
            for _ in range(20):
                self.assertRefused("open_failed", guard.open_read, "plain.txt")
        self.assertLessEqual(self.handle_count(), before)
        self.assertEqual(guard.open_read("plain.txt").data, b"plain")

    @skipUnless(NATIVE, WINDOWS_ONLY)
    def test_kernel32_calls_are_declared(self) -> None:
        api = guard_module._win32_api()
        self.assertIs(api, guard_module._win32_api())
        for name in ("CreateFileW", "GetFileInformationByHandle", "GetFileType", "GetFinalPathNameByHandleW",
                     "release"):
            with self.subTest(name=name):
                call = getattr(api, name)
                self.assertIsNotNone(call.argtypes)
                self.assertIsNotNone(call.restype)


if __name__ == "__main__":
    unittest.main(verbosity=2)
