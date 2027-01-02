"""Allocation, validation order and lock ownership contracts for host persistence."""

import plistlib
import tracemalloc
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.hostos import persistence as p
from recursion_core.win32.fake import RecordingFake


class PathTests(unittest.TestCase):
    def test_deep_paths_do_not_allocate_a_list_of_components(self):
        path = "/work" * 32768
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            start = tracemalloc.get_traced_memory()[0]
            result = p._validate_posix_path(path)
            args = p._plan_args(("run",), state_home=path)
            peak = tracemalloc.get_traced_memory()[1] - start
        finally:
            if not tracing:
                tracemalloc.stop()
        self.assertEqual((result, args), (path, ("run",)))
        # Allow for filesystem encoding and interpreter overhead, independent of segment count.
        self.assertLess(peak, 4 * len(path))

    def test_path_errors_precede_encoding_and_only_trailing_slashes_are_trimmed(self):
        encode = mock.Mock(return_value=b"encoded")
        absolute = "path must be a normalized absolute POSIX path"
        segments = "path must not contain empty, '.', or '..' segments"
        with mock.patch.object(p, "os", SimpleNamespace(fsencode=encode)):
            for paths, detail in (
                (("/", "relative/..", "/a//b\x00"), absolute),
                (("///", "//a", "/a//b/", "/./a", "/a/.", "/../a", "/a/..///"), segments),
            ):
                for path in paths:
                    with self.subTest(path=path), self.assertRaises(p.PersistenceRefused) as raised:
                        p._validate_posix_path(path)
                    self.assertEqual(raised.exception.as_dict(), {
                        "code": "request_invalid", "reason": "path_refused", "detail": detail,
                    })
            encode.assert_not_called()
            self.assertEqual(p._validate_posix_path("/a/.b/.../c..///"), "/a/.b/.../c..")
            encode.assert_called_once_with("/a/.b/.../c..")

    def test_lock_name_precedes_directory_checks(self):
        for name in ("", ".", "..", "a/b", "a\\b", "a\x00b"):
            with self.subTest(name=name), self.assertRaises(p.PersistenceRefused) as raised:
                p.LinuxPersistence().verify_and_acquire_lock("relative", lock_name=name)
            self.assertEqual(raised.exception.detail, "lock_name must be a single safe filename")

    def test_parent_segments_take_precedence_over_bad_argv_and_later_paths(self):
        for path in ("..", "../logs", "logs/..", "/logs/../here", "//../"):
            with self.subTest(path=path), self.assertRaises(p.PersistenceRefused) as raised:
                p.DarwinPersistence().plan_service(exec_args="run", state_home="/a..b", log_dir=path, plist="..")
            self.assertEqual((raised.exception.code, raised.exception.reason), ("request_invalid", "log_dir"))

    def test_unc_prefix_survives_repeated_separator_runs(self):
        for count in (1, 2, 3, 4097):
            sep = "\\" * count
            path = r"\\?\uNc\FileSrv" + sep + "Share" + sep + "Lock"
            self.assertEqual(p.canonical_lock_key(path), r"\\filesrv\share\lock")
            self.assertEqual(p.canonical_lock_key("D:" + sep + "Lock"), r"d:\lock")


class PersistenceTests(unittest.TestCase):
    def test_planners_honor_overrides_after_first_use(self):
        linux = p.LinuxPersistence()
        linux.plan_service()
        unit = SimpleNamespace(UNIT_NAME="custom.service", render_unit=mock.Mock(return_value="custom"))
        with mock.patch.object(p, "daemon_unit", unit), mock.patch.object(p, "plan_commands_linux", return_value=()):
            plan = linux.plan_service(exec_args=["/bin/test"])
        self.assertEqual((plan.unit_name, plan.artifact_text, plan.commands), ("custom.service", "custom", ()))
        unit.render_unit.assert_called_once_with(("/bin/test",), state_home=None)

        mac = p.DarwinPersistence()
        mac.plan_service()
        codec = SimpleNamespace(loads=plistlib.loads, dumps=mock.Mock(wraps=plistlib.dumps), FMT_XML=plistlib.FMT_XML)
        windows = SimpleNamespace(path=SimpleNamespace(isabs=lambda path: False))
        with mock.patch.object(p, "os", windows), mock.patch.object(p, "plistlib", codec):
            doc = plistlib.loads(mac.plan_service(state_home="/data", log_dir="/logs").artifact_text.encode())
        codec.dumps.assert_called_once()
        self.assertEqual(doc["EnvironmentVariables"]["XDG_STATE_HOME"], "/data")
        self.assertEqual(doc["StandardErrorPath"], "/logs/daemon.err.log")

    def test_release_without_listeners_unpublishes_before_propagating_failure(self):
        path = "/test/hostos-release.lock"
        seen = []

        def fail():
            seen.append(p.process_held_lock(path))
            raise OSError("close")

        lock = p.InstanceLock(path, "test", fail)
        self.assertIs(p.process_held_lock(path), lock)
        with self.assertRaisesRegex(OSError, "close"):
            lock.release()
        lock.release()
        self.assertFalse(lock.held)
        self.assertEqual(seen, [None])

    def test_failed_handoff_keeps_the_os_lock_until_listeners_finish(self):
        events = []
        lock = p.InstanceLock("/test/hostos-handoff.lock", "test", lambda: events.append("closed"))

        def decline(held):
            events.append(held.held)
            raise RuntimeError("declined")

        lock.add_release_listener(decline, take_ownership=True)
        lock.add_release_listener(lambda value: events.append(value))
        lock.release()
        self.assertEqual(events, [True, None, "closed"])

    def test_wrong_windows_root_refused_before_open_for_both_paths(self):
        backend = p.Win32Persistence()
        for check in (backend.verify_state_root, backend.verify_and_acquire_lock):
            fake = RecordingFake(user_sid="S-1-5-21-101-202-303-1001", local_appdata=r"D:\Local")
            with self.subTest(check=check), self.assertRaises(p.PersistenceRefused) as raised:
                check(r"D:\Other", api=fake)
            self.assertEqual(raised.exception.as_dict(), {
                "code": "request_invalid", "reason": "path_mismatch",
                "detail": r"expected D:\Other\Recursion, got D:\Local\Recursion",
            })
            self.assertFalse(any(call[0] == "open_root" for call in fake.calls))
            self.assertEqual(fake.open_handles(), [])
