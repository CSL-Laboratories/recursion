"""The plugin host's own reading of a wall record: a refusal counts only from the part of the wall that holds it.

Where Landlock refuses a kind of write by itself (every kind from Landlock ABI 1 on, truncation from ABI 3 on),
a record that credits the filter with the refusal shows the filter and not the wall, and below ABI 3 truncation
is credited to the filter alone; from ABI 6 on both distinct scopes are required and below ABI 6 none may appear.
Data only: no wall is put up and no process is started.
"""
import json
import re
import unittest
from pathlib import Path

from recursion_core import plugin_host
from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_security import host_channel as hc

try:
    import jsonschema
except ImportError:  # some interpreters have none: the schema's own cases are then skipped
    jsonschema = None

FOLDER = Path(__file__).resolve().parents[3].parent / "schemas" / "plugin" / "v1"
GOOD_ABI_2 = "good/wall.v1/h09-below-abi-3-the-filter-refuses-truncation.json"
GOOD_ABI_3 = "good/wall.v1/h01-a-proven-wall.json"
GOOD_ABI_6 = "good/wall.v1/h07-a-proven-wall-with-both-scopes.json"
BAD_TRUNCATION = "bad/wall.v1/b33-proven-crediting-truncation-to-the-filter-at-abi-3.json"
BAD_ALL_FILTER = "bad/wall.v1/b34-proven-at-abi-6-crediting-every-write-to-the-filter.json"
BAD_ABI2_LANDLOCK = "bad/wall.v1/b36-proven-below-abi-3-crediting-truncation-to-landlock.json"
BAD_DUP_SCOPES = "bad/wall.v1/b37-proven-at-abi-6-with-duplicate-scopes.json"
_SPELLED_MONTH = re.compile(r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b")


def fixture(name):
    return json.loads((FOLDER / "fixtures" / name).read_text(encoding="utf-8"))


class AFilterOnlyRecordIsNotProven(unittest.TestCase):
    def test_the_good_records_stay_proven(self):
        for name in (GOOD_ABI_2, GOOD_ABI_3, GOOD_ABI_6):
            with self.subTest(name):
                rec = fixture(name)
                self.assertEqual(plugin_host._wall_missing(rec, ""), [])
                self.assertTrue(wall_linux.attribution_ok(rec))

    def test_every_write_credited_to_the_filter_at_abi_6_is_missing(self):
        record = fixture(BAD_ALL_FILTER)
        self.assertEqual(record["landlock_abi"], 6)
        self.assertEqual(plugin_host._wall_missing(record, ""), ["writes." + kind for kind in wall_linux.WRITE_KINDS])
        self.assertFalse(wall_linux.attribution_ok(record))

    def test_truncation_credited_to_the_filter_from_abi_3_on_is_missing(self):
        for abi in (3, 4, 6):
            with self.subTest(abi=abi):
                record = fixture(BAD_TRUNCATION)
                record["landlock_abi"] = abi
                record["landlock_scopes"] = list(wall_linux.EXPECTED_SCOPES_ABI6) if abi >= 6 else []
                self.assertEqual(plugin_host._wall_missing(record, ""), ["writes.truncate"])
                self.assertFalse(wall_linux.attribution_ok(record))

    def test_below_abi_3_the_filter_alone_holds_truncation_and_nothing_else(self):
        record = fixture(GOOD_ABI_2)
        record["writes"]["open_for_write"] = "refused_by_filter"
        self.assertEqual(plugin_host._wall_missing(record, ""), ["writes.open_for_write"])
        self.assertFalse(wall_linux.attribution_ok(record))

        landlock_trunc = fixture(GOOD_ABI_2)
        landlock_trunc["writes"]["truncate"] = "refused_by_landlock"
        self.assertEqual(plugin_host._wall_missing(landlock_trunc, ""), ["writes.truncate"])
        self.assertFalse(wall_linux.attribution_ok(landlock_trunc))

    def test_scopes_are_enforced_by_abi_and_uniqueness(self):
        for bad_scopes in ([], ["signal"], ["signal", "signal"], ["abstract_unix_socket", "abstract_unix_socket"]):
            with self.subTest(abi=6, scopes=bad_scopes):
                record = fixture(GOOD_ABI_6)
                record["landlock_scopes"] = bad_scopes
                self.assertEqual(plugin_host._wall_missing(record, ""), ["landlock_scopes"])
                self.assertFalse(wall_linux.attribution_ok(record))
        for abi in (2, 3, 5):
            with self.subTest(abi=abi):
                record = fixture(GOOD_ABI_3 if abi >= 3 else GOOD_ABI_2)
                record["landlock_abi"] = abi
                record["landlock_scopes"] = ["signal"]
                self.assertEqual(plugin_host._wall_missing(record, ""), ["landlock_scopes"])
                self.assertFalse(wall_linux.attribution_ok(record))

    def test_an_abi_that_is_not_a_whole_number_reads_as_one_that_handles_truncation(self):
        for abi in ("2", None, 2.0, True):
            with self.subTest(abi=abi):
                record = fixture(GOOD_ABI_2)
                record["landlock_abi"] = abi
                missing = plugin_host._wall_missing(record, "")
                self.assertIn("writes.truncate", missing)
                self.assertIn("landlock_scopes", missing)
                self.assertFalse(wall_linux.attribution_ok(record))

    def test_the_words_say_which_part_is_missing_and_what_to_do(self):
        for name, what in ((BAD_ALL_FILTER, "12 kinds of write, each named at the end"),
                           (BAD_TRUNCATION, wall_linux.WORDS["truncate"])):
            with self.subTest(name):
                record = fixture(name)
                missing = plugin_host._wall_missing(record, "")
                detail = plugin_host._unproven_detail(record, missing)
                self.assertIn("its filter, not Landlock, refused " + what, detail)
                self.assertIn("(ABI %d)" % record["landlock_abi"], detail)
                self.assertIn("What you can do:", detail)
                self.assertLessEqual(len(detail), plugin_host._DETAIL_MAX)
                self.assertTrue(detail.endswith(" Missing: " + ", ".join(missing)), detail)

    def test_daemon_hello_carrying_wall_is_refused(self):
        with self.assertRaises(hc.ChannelRefusal) as caught:
            hc.check_message({"type": "hello", "channel": hc.CHANNEL, "wall": fixture(GOOD_ABI_3)}, receiver="host")
        self.assertEqual(caught.exception.code, "message_invalid")

    def test_changes_headings_for_wall_and_new_host_use_iso_dates(self):
        text = (FOLDER / "CHANGES.md").read_text(encoding="utf-8")
        for line in text.splitlines():
            if not line.startswith("## "):
                continue
            if "`wall.v1.json`" in line or ("`host.v1.json`" in line and "1.0-draft.10" in line):
                self.assertIsNone(_SPELLED_MONTH.search(line), f"spelled month in heading: {line!r}")
                self.assertRegex(line, r"\(\d{4}-\d{2}-\d{2}\)", f"missing ISO date in heading: {line!r}")

    @unittest.skipIf(jsonschema is None, "jsonschema is not installed")
    def test_the_schema_holds_the_same(self):
        validator = jsonschema.Draft202012Validator(json.loads((FOLDER / "wall.v1.json").read_text(encoding="utf-8")))
        for name in (GOOD_ABI_2, GOOD_ABI_3, GOOD_ABI_6):
            with self.subTest(name):
                self.assertEqual([error.message for error in validator.iter_errors(fixture(name))], [])
        for name, kw, at in (
            (BAD_TRUNCATION, "enum", "/writes/truncate"),
            (BAD_ALL_FILTER, "enum", "/writes/open_for_write"),
            (BAD_ABI2_LANDLOCK, "const", "/writes/truncate"),
            (BAD_DUP_SCOPES, "uniqueItems", "/landlock_scopes"),
        ):
            with self.subTest(name):
                seen = {(error.validator, "/" + "/".join(map(str, error.absolute_path)))
                        for error in validator.iter_errors(fixture(name))}
                self.assertIn((kw, at), seen)

    @unittest.skipIf(jsonschema is None, "jsonschema is not installed")
    def test_attribution_ok_agrees_with_wall_schema_across_all_wall_fixtures(self):
        validator = jsonschema.Draft202012Validator(json.loads((FOLDER / "wall.v1.json").read_text(encoding="utf-8")))
        index = json.loads((FOLDER / "fixtures/index.json").read_text(encoding="utf-8"))
        wall_rows = [row for row in index["fixtures"] if row["schema"].split("#")[0] == "wall.v1.json"]
        self.assertGreater(len(wall_rows), 20)
        for row in wall_rows:
            rec = fixture(row["file"])
            errors = list(validator.iter_errors(rec))
            attr_errors = [
                e for e in errors
                if (e.absolute_path and e.absolute_path[0] in ("writes", "landlock_scopes", "landlock_abi"))
            ]
            with self.subTest(fixture=row["file"]):
                if row["file"].startswith("good/"):
                    self.assertEqual(errors, [])
                    if rec.get("proven") is True:
                        self.assertTrue(wall_linux.attribution_ok(rec))
                else:
                    self.assertNotEqual(errors, [])
                    if rec.get("proven") is True and attr_errors and len(attr_errors) == len(errors):
                        self.assertFalse(wall_linux.attribution_ok(rec),
                                         f"attribution_ok accepted bad fixture {row['file']}")


if __name__ == "__main__":
    unittest.main()
