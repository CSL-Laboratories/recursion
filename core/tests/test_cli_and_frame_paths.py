"""Behavior and work bounds for core frame text, SQL splitting, display width and RPC envelopes."""
import json
import unittest
from unittest import mock


class CorePathTests(unittest.TestCase):
    def test_surrogates_use_one_substitution_on_plain_text(self):
        from recursion_core.daemon import control_adapter as adapter

        class Text(str):
            def __iter__(self):
                raise LookupError("custom iterator")

        clean = "e\u0301\U0001f680"
        self.assertTrue(hasattr(adapter, "_SURROGATE"))
        with mock.patch.object(adapter, "_SURROGATE", wraps=adapter._SURROGATE) as pattern:
            self.assertIs(adapter._frame_scalar(clean), clean)
            self.assertEqual(adapter._frame_scalar("\ud800\udfff"), "\ufffd\ufffd")
            self.assertEqual(pattern.sub.call_count, 2)
            with self.assertRaisesRegex(LookupError, "custom iterator"):
                adapter._frame_scalar(Text("x"))
        self.assertEqual(adapter._frame_scalar({"\ud800": 1, "\ufffd": 2}), {"\ufffd~2": 1, "\ufffd": 2})

    def test_sql_scans_delimiters_and_keeps_sqlite_boundaries(self):
        from recursion_core.events import db

        class SQL(str):
            def splitlines(self, keepends):
                raise LookupError("custom lines")

        self.assertIn("find", db._statements.__code__.co_names)
        parts = ["SELECT '\u03bb;';", "\r\n-- ;\nSELECT 2;", " /* ; */ SELECT 3"]
        self.assertEqual(list(db._statements("".join(parts))), parts)
        self.assertEqual(list(db._statements("")), [])
        with self.assertRaises(ValueError):
            list(db._statements("a\0;"))
        with self.assertRaisesRegex(LookupError, "custom lines"):
            list(db._statements(SQL("a;")))

    def test_condition_width_skips_only_printable_ascii(self):
        from recursion_core.tui import app

        row = app.TuiApp._ids_on_one_row
        self.assertTrue(all(app.cell_width(chr(i)) == 1 for i in range(32, 127)))
        with mock.patch.object(app, "cell_width", wraps=app.cell_width) as width:
            self.assertEqual(row("A", [("run=x", "")], 4), "A: x")
            self.assertEqual(row("A", [("run=x", "")], 3), "A: 1 not named here")
            width.assert_not_called()
            self.assertEqual(row("A", [("run=\u754c", "")], 4), "A: 1 not named here")
            self.assertTrue(width.called)
            width.reset_mock()
            row("\t", [("run=x", "")], 4)
            self.assertTrue(width.called)

    def test_envelopes_skip_json_only_for_known_shapes(self):
        from recursion_core.plugin_security import host_channel as channel

        class Number(int):
            pass

        for kind, field, empty in (("result", "value", None), ("core", "bytes_b64", "")):
            for ident in (0, 9, 10, channel.MAX_ID, True, Number(9), -1):
                expected = json.dumps({"type": kind, "id": ident, field: empty}, separators=(",", ":"))
                with mock.patch.object(channel.json, "dumps", wraps=json.dumps) as dumps:
                    self.assertEqual(channel._envelope(kind, field, ident, empty), len(expected.encode()))
                    self.assertEqual(dumps.called, type(ident) is not int or ident < 0)
        with self.assertRaises(TypeError):
            channel._envelope("result", "value", 1, set())
