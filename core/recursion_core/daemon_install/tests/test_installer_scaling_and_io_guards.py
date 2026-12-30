"""Installer regressions that run without systemd, launchd, or a live store."""

import contextlib
import errno
import importlib
import os
import plistlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon_install import InstallRefused, launchd, layout, unit
from recursion_core.plugin_security import stores

inst = importlib.import_module("recursion_core.daemon_install.install")


class LaunchPathTests(unittest.TestCase):
    def test_interpreter_directory_must_be_one_posix_path_entry(self):
        # Pass the vector directly: Windows 3.13+ treats a single leading slash as relative.
        for program in ("/opt/team:blue/bin/python", "/opt/bin:/python", "/:/python"):
            with self.subTest(program=program), self.assertRaises(InstallRefused) as caught:
                launchd.render_plist((program, "-I"), launchd.LABEL)
            self.assertEqual(caught.exception.kind, "exec_arg")
            self.assertIn("PATH", caught.exception.detail)

    def test_colons_outside_the_directory_do_not_change_path(self):
        args = ("/opt/release%%3/bin/py:thon", "key:value")
        doc = plistlib.loads(launchd.render_plist(args, launchd.LABEL))
        self.assertEqual(doc["ProgramArguments"], ["/opt/release%3/bin/py:thon", "key:value"])
        self.assertEqual(doc["EnvironmentVariables"]["PATH"], "/opt/release%3/bin:/usr/bin:/bin:/usr/sbin:/sbin")


class UnitScalingTests(unittest.TestCase):
    def test_continuation_boundaries(self):
        for raw, expected in (
            ("one \\\r\n  # ignored\\\r; ignored\0 \t two\\\n three ", "one  two three"),
            ("one\\\n# ignored at EOF", "one\\"),
            ("one\\\\\ntwo", "one\\\\"),
            ("one\\\\\\\ntwo", "one\\\\ two"),
            ("one\\ \ntwo", "one\\"),
            ("one\\\n  \t \ntwo", "one"),
            ("one\\\n\ufeff# ignored\n; ignored\\\n two", "one two"),
        ):
            with self.subTest(raw=raw):
                actual = unit.state_elsewhere(("[Service]\nEnvironmentFile=" + raw).encode(), "/home/me")
                self.assertEqual(actual, f"reads EnvironmentFile={expected}, which can set XDG_STATE_HOME")

    @staticmethod
    def _large_unit(n):
        segments = [f"part{i:05d}" + "x" * 64 for i in range(n)]
        lines = ["[Service]", "Environment=XDG_STATE_HOME=/away", "PassEnvironment=XDG_STATE_HOME",
                 "UnsetEnvironment=HOME XDG_STATE_HOME XDG_STATE_HOME=/away"]
        for i in range(n):
            lines.extend((f"EnvironmentFile=/old/{i}", f"PassEnvironment=OLD{i}",
                          f"UnsetEnvironment=DROP{i} PAIR{i}=old"))
        lines.extend(("EnvironmentFile=", "PassEnvironment= \t", "UnsetEnvironment=",
                      "EnvironmentFile=/" + "\\\n # skip\n\t; skip too\n ".join(segments)))
        for i in range(n):
            lines.extend((f"EnvironmentFile=/new/{i}", f"PassEnvironment=NEW{i}",
                          f"UnsetEnvironment=UNSET{i} PAIR{i}=new"))
        return ("\n".join(lines) + "\n").encode(), "/" + " ".join(segments)

    def test_large_directives_keep_exact_values_and_clear_both_kinds_of_unset(self):
        n = 3000
        data, first = self._large_unit(n)
        with mock.patch.object(unit, "_state_reason", wraps=unit._state_reason) as reason:
            result = unit.state_elsewhere(data, "/home/me")
        self.assertEqual(result, f"reads EnvironmentFile={first}, which can set XDG_STATE_HOME")
        reason.assert_called_once_with(
            "/home/me", None, {"XDG_STATE_HOME": "/away"},
            (first, *(f"/new/{i}" for i in range(n))),
            frozenset(f"NEW{i}" for i in range(n)), frozenset(f"UNSET{i}" for i in range(n)),
            frozenset(f"PAIR{i}=new" for i in range(n)),
        )
        data += b"EnvironmentFile=\n"
        self.assertEqual(unit.state_elsewhere(data, "/home/me"), "sets XDG_STATE_HOME=/away")
        data += b"PassEnvironment=XDG_STATE_HOME\nPassEnvironment=OTHER\n"
        self.assertEqual(unit.state_elsewhere(data, "/home/me"),
                         "passes the user manager's own XDG_STATE_HOME to the daemon (PassEnvironment)")
        data += b"PassEnvironment=\nUnsetEnvironment=XDG_STATE_HOME=/away\nUnsetEnvironment=OTHER\n"
        self.assertIsNone(unit.state_elsewhere(data, "/home/me"))

    def test_four_times_the_input_costs_less_than_quadratic_copying(self):
        # Minimum of repeated runs limits scheduling noise. Exclude input generation.
        def fastest(n):
            data, first = self._large_unit(n)
            expected = f"reads EnvironmentFile={first}, which can set XDG_STATE_HOME"
            samples = []
            for _ in range(2):
                start = time.perf_counter()
                result = unit.state_elsewhere(data, "/home/me")
                samples.append(time.perf_counter() - start)
                self.assertEqual(result, expected)
            return min(samples)

        small = fastest(2000)
        large = fastest(8000)
        self.assertLess(large, 9 * small + 0.05, (small, large))


def _file_io():
    """Real file operations, with missing POSIX flags and fchmod stubbed on Windows."""

    io = mock.Mock(wraps=os, path=os.path, O_WRONLY=os.O_WRONLY, O_CREAT=os.O_CREAT, O_EXCL=os.O_EXCL,
                   O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0), O_CLOEXEC=getattr(os, "O_CLOEXEC", 0))
    if not hasattr(os, "fchmod"):
        io.fchmod = mock.Mock()
    return io


def _stall_after_two_bytes(io):
    # A third call fails immediately, so even a broken loop cannot hang this suite.
    def write(fd, view):
        if io.write.call_count == 1:
            return os.write(fd, view[:2])
        if io.write.call_count == 2:
            return 0
        raise AssertionError("retried a zero-length write")

    io.write.side_effect = write


class WriteTests(unittest.TestCase):
    def test_partial_writes_and_interruptions_advance_by_bytes(self):
        for data in (b"abcdefgh", bytearray(b"abcdefgh"), memoryview(b"abcdefgh").cast("I")):
            with self.subTest(kind=type(data)), mock.patch.object(layout.os, "write") as write:
                write.side_effect = [InterruptedError(errno.EINTR, "signal"), 3, InterruptedError(), 1, 4]
                layout.write_all_fd(17, data)
                self.assertEqual([(fd, bytes(view)) for (fd, view), _ in write.call_args_list],
                                 [(17, chunk) for chunk in (b"abcdefgh", b"abcdefgh", b"defgh", b"defgh", b"efgh")])

    def test_empty_buffer_needs_no_write(self):
        with mock.patch.object(layout.os, "write") as write:
            layout.write_all_fd(17, b"")
            write.assert_not_called()

    def test_nonpositive_progress_fails_without_retry(self):
        for count in (0, -1):
            with self.subTest(count=count), mock.patch.object(layout.os, "write", side_effect=[2, count]) as write:
                with self.assertRaises(OSError) as caught:
                    layout.write_all_fd(17, b"abcdef")
                self.assertEqual(caught.exception.errno, errno.EIO)
                self.assertEqual(caught.exception.strerror, "short write made zero progress")
                self.assertEqual([bytes(call.args[1]) for call in write.call_args_list], [b"abcdef", b"cdef"])

    def test_unit_write_stall_removes_temp_without_publishing(self):
        for writer in (layout.write_exclusive, layout.replace_regular):
            with self.subTest(writer=writer.__name__), tempfile.TemporaryDirectory() as folder:
                target = Path(folder, "unit")
                if writer is layout.replace_regular:
                    target.write_bytes(b"original")
                io = _file_io()
                _stall_after_two_bytes(io)
                published = mock.Mock()
                with mock.patch.object(layout, "os", io), self.assertRaises(OSError) as caught:
                    writer(str(target), b"abcdef", 0o600, published=published)
                self.assertEqual(caught.exception.errno, errno.EIO)
                self.assertEqual([bytes(call.args[1]) for call in io.write.call_args_list], [b"abcdef", b"cdef"])
                io.close.assert_called_once_with(io.write.call_args.args[0])
                io.fsync.assert_not_called()
                io.link.assert_not_called()
                io.replace.assert_not_called()
                published.assert_not_called()
                expected = {"unit": b"original"} if writer is layout.replace_regular else {}
                self.assertEqual({p.name: p.read_bytes() for p in Path(folder).iterdir()}, expected)


class StoreTests(unittest.TestCase):
    def _failed_store(self, *, fail_stat):
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as cleanup:
            io = _file_io()
            if os.name == "nt":
                # Windows lacks dir_fd and cannot unlink an open file. Queue only the
                # unlink actually requested by the installer until its descriptor closes.
                fd = 42
                pending = []
                io.open.side_effect = lambda name, flags, mode, **kw: os.open(Path(folder, name), flags, mode)
                io.stat.side_effect = lambda name, **kw: os.stat(Path(folder, name), follow_symlinks=False)
                io.unlink.side_effect = lambda name, **kw: pending.append(Path(folder, name))
            else:
                fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                cleanup.callback(os.close, fd)
            _stall_after_two_bytes(io)
            if fail_stat:
                io.fstat.side_effect = OSError(errno.EIO, "first fstat failed")
            with contextlib.ExitStack() as held:
                run = inst._Run((), held)
                run.folders[folder] = (fd, inst.Ground(folder, folder, (), None, fd=fd))
                with (
                    mock.patch.object(inst, "os", io),
                    mock.patch.object(layout, "os", io),
                    mock.patch.object(inst, "_built", return_value=b"abcdef"),
                    self.assertRaises(InstallRefused) as caught,
                ):
                    run.store(os.path.join(folder, layout.BREAKER_FILE), stores.BREAKER_MAGIC, stores.create_breaker_store)
            self.assertEqual(caught.exception.kind, "store_not_created")
            error = caught.exception.__context__
            self.assertIsInstance(error, OSError)
            self.assertEqual(error.errno, errno.EIO)
            io.open.assert_called_once()
            part = io.open.call_args.args[0]
            self.assertTrue(part.startswith(f".{layout.BREAKER_FILE}.") and part.endswith(".tmp"))
            io.fstat.assert_called_once()
            out = io.fstat.call_args.args[0]
            io.close.assert_called_once_with(out)
            io.unlink.assert_called_once_with(part, dir_fd=fd)
            io.fsync.assert_not_called()
            io.link.assert_not_called()
            self.assertEqual(run.made, [])
            self.assertEqual(run.stores, [])
            if os.name == "nt":
                for path in pending:
                    path.unlink()
            self.assertEqual(os.listdir(folder), [])
            if fail_stat:
                io.write.assert_not_called()
                self.assertEqual(error.strerror, "first fstat failed")
            else:
                self.assertEqual(error.strerror, "short write made zero progress")
                self.assertEqual([bytes(call.args[1]) for call in io.write.call_args_list], [b"abcdef", b"cdef"])

    def test_store_write_stall_removes_temp_without_publication(self):
        self._failed_store(fail_stat=False)

    def test_first_fstat_failure_closes_and_removes_new_temp(self):
        self._failed_store(fail_stat=True)

    def test_known_identity_protects_a_replacement(self):
        io = _file_io()
        io.stat.return_value = mock.Mock(st_dev=1, st_ino=3)
        with mock.patch.object(inst, "os", io):
            inst._remove_entry(42, "part.tmp", (1, 2))
        io.stat.assert_called_once_with("part.tmp", dir_fd=42, follow_symlinks=False)
        io.unlink.assert_not_called()


if __name__ == "__main__":
    unittest.main()
