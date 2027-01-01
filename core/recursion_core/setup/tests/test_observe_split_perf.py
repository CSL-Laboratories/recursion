"""Observation boundaries, record compatibility and peak allocations."""

import datetime as dt
import errno
import json
import os
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.setup import observe


def _peak(call, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class CollectionTests(unittest.TestCase):
    def test_utc_timestamp_truncates_to_three_digits_without_rounding(self):
        for micros, suffix in ((0, "000"), (5099, "005"), (999999, "999")):
            clock = mock.Mock()
            clock.now.return_value = dt.datetime(2024, 2, 29, 23, 59, 59, micros, tzinfo=dt.timezone.utc)
            with mock.patch.object(observe, "dt", SimpleNamespace(datetime=clock, timezone=dt.timezone)):
                self.assertEqual(observe._now(), f"2024-02-29T23:59:59.{suffix}Z")
                clock.now.assert_called_once_with(dt.timezone.utc)

    def test_sealed_and_denied_files_never_reach_the_reader_or_record_writer(self):
        with tempfile.TemporaryDirectory() as home:
            sealed = Path(home, ".claude.json")
            denied = Path(home, ".codex", "auth.json")
            denied.parent.mkdir()
            for path in sealed, denied:
                path.write_bytes(b'{"model":"private"}')
            with (
                mock.patch.object(observe, "read_regular_file", side_effect=AssertionError),
                mock.patch.object(observe, "_persist", side_effect=AssertionError),
            ):
                report = observe.run(home=home, project=home, runner=lambda argv: 0)
                row = observe._inspect(str(denied), "json", home, home, set())
            for blocked in report["sources"][0]["files"][1], row:
                self.assertEqual((blocked["state"], blocked["detail"]), ("unknown", "not_opened"))
                self.assertIsNone(blocked["sha256"])
                self.assertNotIn("allow", blocked)
            self.assertEqual(sorted(os.listdir(home)), [".claude.json", ".codex"])

    def test_git_section_and_value_boundaries_across_long_lines(self):
        for length in (16383, 16384, 16385, 65537):
            with self.subTest(length=length):
                data = (b"[core]\nx = " + b"a" * length + b"\r[user]\rname = hidden\n"
                        b'[remote "x]y"]\r[User]\remail = present\rname = hidden\n'
                        b"#" + b" " * length + b"\rname = hidden\n"
                        b'[user "work"]\nname = hidden\n')
                self.assertEqual(observe._allow_git(data),
                                 {"user_email_present": True, "user_name_present": False})
        self.assertIsNone(observe._allow_git(b"[user]\nname=x\nemail=y\n" + b"\n" * 20000 + b"\xff"))

    def test_git_many_short_lines_keep_section_state_without_a_file_sized_line_list(self):
        data = b"[user]\nname = test\n" + b"# comment\n" * 40000 + b"email = test\n"
        result, peak = _peak(observe._allow_git, data)
        self.assertEqual(result, {"user_email_present": True, "user_name_present": True})
        self.assertLess(peak, len(data) + 256 * 1024)

    def test_git_carriage_returns_after_a_key_stay_in_the_value(self):
        data = b"[user]\nname=x" + b"\r" * 200000 + b"email=y\n"
        result, peak = _peak(observe._allow_git, data)
        self.assertEqual(result, {"user_email_present": False, "user_name_present": True})
        self.assertLess(peak, 4 * len(data))


class RecordTests(unittest.TestCase):
    def test_persist_writes_sorted_ascii_then_returns_the_current_record(self):
        with tempfile.TemporaryDirectory() as home:
            state = os.path.join(home, "state")
            record = os.path.join(state, "recursion", "observe", "record.json")
            report = {"generated_at": "stamp", "sources": [{"id": "\u00f1"}]}
            expected = ('{"code": "ok", "generated_at": "stamp", "record": ' + json.dumps(record)
                        + ', "sources": [{"id": "\\u00f1"}]}\n')

            def another_writer(path, raw, *, dir_fd):
                self.assertEqual(path, record)
                self.assertEqual(raw, expected.encode("ascii"))
                Path(path).write_bytes(b'{"code": "other"}\n')

            with mock.patch.object(observe, "_write_bytes", another_writer):
                self.assertEqual(observe._persist(state, home, report), '{"code": "other"}\n')

    def test_a_patched_link_check_stops_both_operations_before_open(self):
        with (
            mock.patch.object(observe, "_is_link", return_value=True) as check,
            mock.patch.object(observe.os, "open", side_effect=AssertionError),
        ):
            for operation, args in ((observe._read_record, ()), (observe._write_bytes, (b"x",))):
                with self.assertRaises(OSError) as caught:
                    operation("record.json", *args, dir_fd=7)
                self.assertEqual(caught.exception.errno, errno.ELOOP)
            self.assertEqual(check.call_args_list, [mock.call("record.json", dir_fd=7)] * 2)

    def test_short_reads_enforce_the_cap_before_decoding_and_always_close(self):
        for first, last, error in ((b"ab", b"cd", None), (b"\xff", b"b", errno.EINVAL),
                                   (b"\xff", b"bcde", errno.EFBIG)):
            with self.subTest(first=first, last=last):
                platform = SimpleNamespace(read=mock.Mock(side_effect=[first, last, b""]), close=mock.Mock())
                with mock.patch.object(observe, "os", platform), mock.patch.object(observe, "_RECORD_CAP", 4):
                    if error is None:
                        self.assertEqual(observe._read_record_fd(7, "record"), "abcd")
                    else:
                        with self.assertRaises(OSError) as caught:
                            observe._read_record_fd(7, "record")
                        self.assertEqual((caught.exception.errno, caught.exception.filename), (error, "record"))
                    platform.close.assert_called_once_with(7)

    def test_small_and_multiblock_record_readback_allocations(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "record.json")
            for size, limit in ((3072, 32768), (524288, 1310720)):
                with self.subTest(size=size):
                    data = b"x" * size
                    Path(path).write_bytes(data)
                    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                    text, peak = _peak(observe._read_record_fd, fd, path)
                    self.assertEqual(text, data.decode("ascii"))
                    self.assertLess(peak, limit)
