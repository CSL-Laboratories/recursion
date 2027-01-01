"""Check bounded work and the observable results of reading settings."""

import datetime
import io
import os
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import settings


class Registry(dict):
    scans = 0

    def __iter__(self):
        self.scans += 1
        return super().__iter__()


class SettingsTables(unittest.TestCase):
    def test_one_registry_scan_for_nested_tables_and_new_declarations(self):
        rows = Registry.fromkeys(f"area{i}.deep.count" for i in range(50))
        doc = {f"area{i}": {"deep": {"count": i}} for i in range(50)}
        expected = [(f"area{i}.deep.count", i) for i in range(50)]
        with patch.object(settings, "DECLARED", rows):
            self.assertEqual(list(settings._flatten(doc)), expected)
            self.assertLessEqual(rows.scans, 1)
            rows["area0.deep"] = None
            self.assertEqual(list(settings._flatten(doc["area0"], "area0.")), [("area0.deep", {"count": 0})])
            rows.clear()
            self.assertEqual(list(settings._flatten(doc)), list(doc.items()))

    def test_same_object_is_rendered_once_but_equal_numbers_keep_their_types(self):
        values = {"count": settings.Value("count", 4, 4, "default"),
                  "ratio": settings.Value("ratio", 1, 1.0, "settings file")}
        loaded = settings.Loaded(None, values, ())
        with patch.object(settings, "_shown", wraps=settings._shown) as show:
            self.assertEqual(settings.lines(loaded), ["count = 4 (default 4; source: default)",
                                                       "ratio = 1 (default 1.0; source: settings file)"])
            self.assertEqual(show.call_count, 3)


@unittest.skipUnless(hasattr(os, "geteuid") and os.name != "nt", "requires the owner check")
class SettingsReads(unittest.TestCase):
    def read(self, raw, size):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_dev=1, st_ino=2,
                               st_nlink=1, st_size=size)
        stream = io.BytesIO(raw)
        with (patch.object(settings, "_file_info", return_value=info),
              patch.object(os, "open", return_value=7), patch.object(os, "fstat", return_value=info),
              patch.object(os, "fdopen", return_value=stream), patch.object(os, "close") as close,
              patch.object(stream, "read", wraps=stream.read) as read,
              patch.object(settings.tomllib, "loads", wraps=settings.tomllib.loads) as parse):
            result = settings._read(Path.cwd() / "settings.toml")
        close.assert_called_once_with(7)
        self.assertEqual(parse.call_count, int(len(raw) <= settings.MAX_BYTES))
        return result, [call.args[0] for call in read.call_args_list]

    def test_small_file_read_does_not_reserve_the_entire_limit(self):
        raw = b"version=1\n"
        result, sizes = self.read(raw, len(raw))
        self.assertEqual(result, ({"version": 1}, None))
        self.assertEqual(len(sizes), 1)
        self.assertLess(sizes[0], settings.MAX_BYTES)

    def test_size_hint_cannot_truncate_a_growing_file_or_bypass_the_limit(self):
        raw = b"version=1\nplugin_host.gil_check=false\n".ljust(settings.MAX_BYTES)
        result, sizes = self.read(raw, 10)
        self.assertEqual(result, ({"version": 1, "plugin_host": {"gil_check": False}}, None))
        self.assertEqual(sum(sizes), settings.MAX_BYTES + 1)
        self.assertEqual(self.read(raw + b" ", 0)[0], (None, "is larger than 65536 bytes"))
        self.assertEqual(self.read(b"version=1", len(raw) + 9)[0], ({"version": 1}, None))

    def test_unknown_keys_share_suggestions_without_reordering_warnings(self):
        doc = {"version": 1, "daemon": {"control_idle_m": 2, "stop_reserved_loca": 1},
               "plugin_host.gil_check": False}
        with (patch.object(settings, "settings_path", return_value=Path("settings.toml")),
              patch.object(settings, "_read", return_value=(doc, None)),
              patch.object(settings.difflib, "get_close_matches", wraps=settings.difflib.get_close_matches) as suggest):
            loaded = settings.load({})
        self.assertEqual(suggest.call_count, 2)
        self.assertIs(suggest.call_args_list[0].args[1], suggest.call_args_list[1].args[1])
        self.assertEqual([n.code for n in loaded.notes], ["settings_unknown_key"] * 3)
        self.assertIn("did you mean daemon.control_idle_ms?", loaded.notes[0].detail)
        self.assertIn("did you mean daemon.stop_reserved_local?", loaded.notes[1].detail)
        self.assertIn("quoted key", loaded.notes[2].detail)
        self.assertIs(loaded["plugin_host.gil_check"], True)

    def test_reloading_never_exposes_a_requested_risk_or_reuses_its_caps(self):
        row = settings.Setting("accept_risk.demo", tuple, (), "Fixture.", risk="Fixture.", never_model=True, meta=True)
        until = datetime.datetime.fromisoformat("2030-01-01T10:00:00+02:00")
        request = {"value": ["demo.private"], "until": until}
        plugin = {"look": "person_only"}
        doc = {"version": 1, "accept_risk": {"demo": request},
               "tiers": {"first_tier": {"plugins": {"demo.plugin": plugin}}}}
        with (patch.object(settings, "SETTINGS", (*settings.SETTINGS, row)),
              patch.object(settings, "DECLARED", {**settings.DECLARED, row.name: row}),
              patch.object(settings, "settings_path", return_value=Path("settings.toml")),
              patch.object(settings, "_read", side_effect=[(doc, None), ({"version": 1}, None)])):
            first = settings.load({})
            second = settings.load({})
        self.assertEqual(doc["tiers"]["first_tier"]["plugins"], {"demo.plugin": {"look": "person_only"}})
        plugin.clear()
        request["value"].clear()
        self.assertEqual(first.plugin_tiers["demo.plugin"]["look"], "person_only")
        self.assertEqual(first[row.name], ())
        self.assertNotIn("demo.private", repr(first) + str(settings.lines(first)))
        self.assertEqual(first.set_in_file(row.name).value, ("demo.private",))
        self.assertEqual(first.set_in_file(row.name).until.isoformat(), "2030-01-01T08:00:00+00:00")
        self.assertIsNone(second.set_in_file(row.name))
        self.assertEqual(second.plugin_tiers, {})


if __name__ == "__main__":
    unittest.main()
