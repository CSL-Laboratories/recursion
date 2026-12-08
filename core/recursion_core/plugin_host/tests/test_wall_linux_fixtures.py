"""The proven good fixtures of wall.v1 against the schema and the code.

Every good wall.v1 fixture that the fixture index lists and that says proven carries every field the schema requires
of a proven record (the list is read from the schema file, so a field the schema comes to require cannot leave a
fixture behind), and names the program build_filter gives for its own arch, Landlock ABI, list and choice.
Standard library only: the conformance check validates each fixture whole with jsonschema.
"""
from __future__ import annotations

import json
import unittest

from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_host.tests.test_wall_linux import SCHEMA

FIXTURES = SCHEMA.parent / "fixtures"


def _schema() -> dict:
    return json.loads(SCHEMA.read_text(encoding="utf-8"))


def _required_of_a_proven_record(schema: dict) -> tuple[set, int]:
    """The fields the schema requires of a record that says proven: its own required list and the required list of
    every branch whose condition is proven true; and how many such branches it holds."""
    required, branches = set(schema.get("required", ())), 0
    for branch in [schema, *schema.get("allOf", ())]:
        condition = branch.get("if", {})
        if condition.get("properties", {}).get("proven", {}).get("const") is True:
            required |= set(branch.get("then", {}).get("required", ()))
            branches += 1
    return required, branches


def _proven_good_fixtures() -> list:
    index = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
    found = []
    for entry in index["fixtures"]:
        if entry["schema"].split("#")[0] == SCHEMA.name and entry["file"].startswith("good/"):
            fixture = json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8"))
            if fixture.get("proven") is True:
                found.append((entry["file"], fixture))
    return found


class EveryProvenGoodFixtureNamesWhatTheSchemaRequiresTests(unittest.TestCase):

    def test_the_schema_says_what_a_proven_record_requires(self):
        required, branches = _required_of_a_proven_record(_schema())
        self.assertGreaterEqual(branches, 1)
        self.assertIn("proven", required)

    def test_every_proven_good_fixture_names_every_field_required_of_a_proven_record(self):
        required, _ = _required_of_a_proven_record(_schema())
        fixtures = _proven_good_fixtures()
        self.assertTrue(fixtures, "the index lists no proven good wall.v1 fixture")
        for name, fixture in fixtures:
            with self.subTest(fixture=name):
                self.assertEqual(sorted(required - set(fixture)), [])

    def test_every_proven_good_fixture_names_the_program_build_filter_gives_for_its_own_inputs(self):
        shipped = wall_linux.load_allow_list()["rows"]
        for name, fixture in _proven_good_fixtures():
            with self.subTest(fixture=name):
                allow = fixture["allow_list"]
                self.assertEqual(allow["rows_not_shipped"], [])
                rows = [row for row in shipped if row["call"] not in allow["rows_taken_out"]]
                self.assertEqual(len(rows), allow["rows"])
                built = wall_linux.build_filter(fixture["arch"], fixture["landlock_abi"], rows,
                                                shared_wait=fixture.get("shared_wait"))
                self.assertEqual(fixture.get("filter_program"), built["filter_program"])
                self.assertEqual(fixture["shared_waits_allowed"], built["shared_waits"])


GENERATED_KINDS = ("m", "u", "v", "f")


def _differences(good, bad, at: str = "") -> list:
    """Each place where ``bad`` differs from ``good``: (added, removed or replaced, the JSON pointer)."""
    if isinstance(good, dict) and isinstance(bad, dict):
        found = []
        for key in sorted(set(good) | set(bad)):
            if key not in good:
                found.append(("added", f"{at}/{key}"))
            elif key not in bad:
                found.append(("removed", f"{at}/{key}"))
            else:
                found += _differences(good[key], bad[key], f"{at}/{key}")
        return found
    if isinstance(good, list) and isinstance(bad, list) and len(good) == len(bad):
        found = []
        for i, (one, other) in enumerate(zip(good, bad)):
            found += _differences(one, other, f"{at}/{i}")
        return found
    return [] if good == bad and type(good) is type(bad) else [("replaced", at)]


def _place_named(file_name: str) -> str:
    """The place of the record a generated fixture's file name names, as a JSON pointer: the words after the
    schema's own name, each a field (a dash for an underscore) or an index; 'then' names the branch of the schema
    the rule stands in, not a place of the record, and is left out."""
    stem = file_name[2:-len(".json")]
    rest = stem[len(SCHEMA.stem):].lstrip(".")
    return "".join("/" + word.replace("-", "_") for word in rest.split(".") if word and word != "then")


def _value_at(document, pointer: str):
    for step in pointer.split("/")[1:]:
        document = document[int(step)] if isinstance(document, list) else document[step]
    return document


def _names_its_place(kind: str, difference: tuple, place: str, good, bad) -> bool:
    how, at = difference
    if how == "replaced" and place.startswith(at + "/0"):
        # The place is in an entry of a list the good fixture holds empty: the list is made of that one entry.
        return _value_at(good, at) == [] and len(_value_at(bad, at)) == 1
    if kind == "m":
        return how == "removed" and at == place
    if kind == "u":
        return how == "added" and at.rsplit("/", 1)[0] == place
    return (how == "replaced" and (at == place or at.startswith(place + "/"))) or (how == "added" and at == place)


def _listed(kind: str) -> list:
    index = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
    return [entry["file"] for entry in index["fixtures"]
            if entry["schema"].split("#")[0] == SCHEMA.name and entry["file"].startswith(f"{kind}/{SCHEMA.stem}/")]


def _generated_bad_fixtures() -> list:
    return [file for file in _listed("bad")
            if file.rsplit("/", 1)[1][:2] in {f"{kind}-" for kind in GENERATED_KINDS}]


class EveryGeneratedBadFixtureIsOneGoodFixtureWithOneChangeTests(unittest.TestCase):
    """A generated bad fixture (m- a required field taken out, u- a field nobody defined added, v- a value outside
    its list, f- a fixed value replaced) proves its rule only while it breaks that rule alone. Each is one good
    fixture of the index with exactly the change its file name names (where the place is in an entry of a list the
    good fixture holds empty, that list made of the one entry), both read from the files: so when the good
    fixtures gain a field the schema comes to require, a generated fixture that was not made again with it differs
    from every good fixture at two places or more, and this test names it."""

    def test_the_index_lists_generated_bad_fixtures_of_each_kind(self):
        kinds = {file.rsplit("/", 1)[1][0] for file in _generated_bad_fixtures()}
        self.assertEqual(kinds, set(GENERATED_KINDS))

    def test_every_generated_bad_fixture_is_a_good_fixture_with_the_one_change_its_name_names(self):
        goods = {file: json.loads((FIXTURES / file).read_text(encoding="utf-8")) for file in _listed("good")}
        self.assertTrue(goods, "the index lists no good wall.v1 fixture")
        for file in _generated_bad_fixtures():
            name = file.rsplit("/", 1)[1]
            with self.subTest(fixture=name):
                bad = json.loads((FIXTURES / file).read_text(encoding="utf-8"))
                place = _place_named(name)
                near = {good: found for good, document in goods.items()
                        if len(found := _differences(document, bad)) == 1}
                matching = [good for good, found in near.items()
                            if _names_its_place(name[0], found[0], place, goods[good], bad)]
                self.assertTrue(matching, f"{name} is no listed good fixture with one change at {place or '/'}; "
                                          f"one change from: {near}")
