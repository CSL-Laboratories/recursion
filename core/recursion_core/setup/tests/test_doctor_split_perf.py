"""Doctor report parity, probe isolation and rendering space bounds."""

import datetime as dt
import os
import re
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.setup import doctor


class DoctorReportTests(unittest.TestCase):
    def test_injected_report_and_terminal_output(self):
        def broken():
            raise ValueError("bad\x1b[0m\r\nanswer")

        moment = dt.datetime(2028, 2, 29, 1, 2, 3, 9999, tzinfo=dt.timezone.utc)
        clock = SimpleNamespace(datetime=mock.Mock(), timezone=dt.timezone)
        clock.datetime.now.return_value = moment
        probes = {
            "platform.linux": lambda: {"state": "ok", "detail": "linux"},
            "interpreter.free_threaded": list,
            "systemd.user_manager": broken,
            "systemd.linger": list,
            "daemon.unit": list,
            "daemon.socket": list,
            "store.ledger": list,
            "store.breaker": list,
            "engine.binary": lambda: [
                {"state": "fail", "subject": "cli\x85one", "detail": "a  b\nc", "fix": "\x1b[31mretry"},
                {"state": "ok", "subject": 1, "detail": "missing name"},
            ],
            "store.sqlite": lambda: None,
        }
        with mock.patch.object(doctor, "dt", clock):
            report = doctor.run(probes)
        clock.datetime.now.assert_called_once_with(dt.timezone.utc)
        self.assertEqual(report, {
            "generated_at": "2028-02-29T01:02:03.009Z",
            "checks": [
                dict(id="platform.linux", subject=None, state="ok", detail="linux", fix=None),
                dict(id="systemd.user_manager", subject=None, state="unknown",
                     detail="ValueError: bad answer", fix=None),
                dict(id="engine.binary", subject="cli\x85one", state="fail", detail="a  b\nc", fix="\x1b[31mretry"),
                dict(id="engine.binary", subject=None, state="unknown", detail="missing name", fix=None),
                dict(id="store.sqlite", subject=None, state="unknown", detail="the probe returned no check", fix=None),
            ],
        })
        self.assertEqual(doctor.text(report), (
            "platform.linux: ok  linux\n"
            "systemd.user_manager: unknown  ValueError: bad answer\n"
            "engine.binary (cli one): fail  a  b c\n"
            "  next: retry\n"
            "engine.binary: unknown  missing name\n"
            "store.sqlite: unknown  the probe returned no check\n"
        ))
        self.assertEqual(doctor.exit_code(report), 1)

    def test_short_year_retains_platform_padding(self):
        moment = dt.datetime(42, 1, 2, 3, 4, 5, 678901, tzinfo=dt.timezone.utc)
        clock = SimpleNamespace(datetime=mock.Mock(), timezone=dt.timezone)
        clock.datetime.now.return_value = moment
        with mock.patch.object(doctor, "dt", clock):
            self.assertEqual(doctor._now(), moment.strftime("%Y") + "-01-02T03:04:05.678Z")

    def test_printable_shortcut_respects_limits_and_terminal_overrides(self):
        self.assertEqual(doctor._one_line("a  b\u03bb", -1), "a  b")
        self.assertEqual(doctor._one_line("a  b\u03bb", 0), "")
        with mock.patch.object(doctor, "_TERMINAL", re.compile("hide")):
            self.assertEqual(doctor._one_line("hidevisible", 3), "vis")
        with mock.patch.object(doctor, "re", SimpleNamespace(split=lambda pattern, s: s.split("|"))):
            self.assertEqual(doctor._one_line("one|two"), "one two")

    def test_str_subclass_cannot_bypass_sanitization(self):
        class Untrusted(str):
            def isprintable(self):
                return True

        value = Untrusted("\x1b]0;hidden\ntext\x07alpha\u2028beta\x9b2J")
        self.assertEqual(doctor._one_line(value), "alpha beta")

    def test_large_printable_fields_fit_in_one_output_buffer_plus_row_overhead(self):
        detail = "a  b" * 2048
        step = "fix " * 1024
        row = dict(id="store.ledger", state="warn", detail=detail, fix=step)
        report = {"checks": [row] * 32}
        expected = f"store.ledger: warn  {detail}\n  next: {step}\n" * 32
        started = not tracemalloc.is_tracing()
        if started:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            rendered = doctor.text(report)
            peak = tracemalloc.get_traced_memory()[1] - before
        finally:
            if started:
                tracemalloc.stop()
        self.assertEqual(rendered, expected)
        self.assertLess(peak, len(expected) + 64 * 1024)


class PluginProbeBoundaryTests(unittest.TestCase):
    def test_denied_side_file_stops_revocation_before_any_stat_or_snapshot(self):
        host = SimpleNamespace(path=os.path, lstat=mock.Mock())
        path = os.path.join("state", "test.sqlite3")
        with (
            mock.patch.object(doctor, "os", host),
            mock.patch.object(doctor, "_state_store_dir", return_value="state"),
            mock.patch.object(doctor, "_REVOCATION_FILE", "test.sqlite3"),
            mock.patch.object(doctor, "_denied", side_effect=lambda name: name == path + "-journal") as denied,
            mock.patch.object(doctor, "_store_refusal") as snapshot,
        ):
            body = doctor._LIVE["plugin.revocation"]()
        self.assertEqual(body, dict(state="unknown", detail="the revocation store is not read",
                                    fix=None, subject=None))
        denied.assert_called_with(path + "-journal")
        host.lstat.assert_not_called()
        snapshot.assert_not_called()

    def test_untrusted_folder_refuses_each_entry_without_inspecting_plugins(self):
        bad = ("bad", "plugins", "untrusted", "repair", ["one", "two"])
        with (
            mock.patch.object(doctor, "_folder_status", return_value=bad),
            mock.patch.object(doctor, "_revocation") as revocation,
            mock.patch.object(doctor, "_one_plugin") as inspect,
        ):
            rows = doctor._probe_plugins()
        self.assertEqual(rows, [
            dict(state="fail", detail="refused: untrusted", fix="repair", subject="one"),
            dict(state="fail", detail="refused: untrusted", fix="repair", subject="two"),
        ])
        revocation.assert_not_called()
        inspect.assert_not_called()

    def test_manifest_denied_after_directory_open_closes_handle_without_reading(self):
        directory = mock.Mock()
        plugins = SimpleNamespace(
            plugin_directory_verdict=lambda path: None, OPEN_DIRECTORY=object(), PluginRefused=RuntimeError,
            _read_owned=mock.Mock(return_value=directory),
        )
        loader = mock.Mock()
        source = os.path.join("plugins", "example")
        with (
            mock.patch.object(doctor, "_contains_denied_file", return_value=False),
            mock.patch.object(doctor, "_denied", side_effect=lambda path: path.endswith("manifest.json")),
        ):
            row = doctor._one_plugin(loader, source, plugins, None, RuntimeError, None, {})
        self.assertEqual(row, dict(state="unknown", detail="a plugin file is not read", fix=None, subject="example"))
        plugins._read_owned.assert_called_once_with(Path(source), plugins.OPEN_DIRECTORY)
        directory.close.assert_called_once_with()
        loader.doctor.assert_not_called()
