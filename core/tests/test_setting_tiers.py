"""Who may move a setting: the tier every row carries, and the rule no tier breaks, as a test over every row.

A model's move never widens what a model may move. So every row of ``settings.SETTINGS`` carries one of three
tiers (the model may set it; the model tunes it as it works; only the person), a row that does not say is the
person's alone, and a row that decides who moves what, or lets a risk happen, is the person's alone by structure.
The cases read only what the rows declare: a row the product declares later is judged here with no line of this
file changed, as the stand-in rows below show. Nothing here lets a model move anything.
"""
from __future__ import annotations

import json
import sys
import types
import unittest
from pathlib import Path
from types import MappingProxyType
from unittest import mock

from recursion_core import settings

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "schemas" / "settings" / "v1"
SOURCE = Path(settings.__file__).read_text(encoding="utf-8")
PRODUCT = settings.SETTINGS  # the product's own table, as this head declares it


def row(name: str = "stand_in.row", type_: type = int, default: object = 5, **fields) -> settings.Setting:
    """A stand-in row, declared the way a later slice declares a row of the product."""
    if type_ is int and "floor" not in fields and "choices" not in fields:
        fields.setdefault("floor", 0)
        fields.setdefault("ceiling", 10)
    return settings.Setting(name, type_, default, "A stand-in row of this test only.", **fields)


def tunable(**fields) -> settings.Setting:
    """A stand-in row a model may tune: bounded, a band inside its range, harmless, applied live."""
    base = dict(tier="model_tunes", band=(2, 8), harm="none", applies="live")
    return row("stand_in.tuned", **{**base, **fields})


def declare(case: unittest.TestCase, rows) -> None:
    """``rows`` are the product's table for the rest of ``case``; the product's own table is back after it."""
    rows = tuple(rows)
    for name, value in (("SETTINGS", rows), ("DECLARED", MappingProxyType({r.name: r for r in rows}))):
        patcher = mock.patch.object(settings, name, value)
        patcher.start()
        case.addCleanup(patcher.stop)


def the_table_faults() -> list[str]:
    """The one check every case below makes of the product's table as it stands when the case runs."""
    return settings.tier_faults(settings.SETTINGS)


def import_with(extra_rows: str) -> types.ModuleType:
    """The settings module's own source imported again, under another name, with ``extra_rows`` (source lines of
    ``Setting(...)``) added at the end of its table: what an import of a product that declared them does."""
    anchor = "\n)\nDECLARED = MappingProxyType("
    assert SOURCE.count(anchor) == 1, "the table's end is not where this test looks for it"
    text = SOURCE.replace(anchor, "\n" + extra_rows + anchor)
    name = "stand_in_settings_for_tiers"
    module = types.ModuleType(name)
    module.__file__ = settings.__file__
    sys.modules[name] = module
    try:
        exec(compile(text, settings.__file__, "exec"), module.__dict__)
    finally:
        del sys.modules[name]
    return module


class TheTierOfEveryRow(unittest.TestCase):
    def test_the_three_tiers_are_tokens_with_words_and_never_numbers(self) -> None:
        self.assertEqual(("model_sets", "model_tunes", "person_only"), settings.TIERS)
        self.assertEqual({"model_sets": "The model may set this for you",
                          "model_tunes": "The model tunes this as it works",
                          "person_only": "Only you change this"}, dict(settings.TIER_WORDS))
        self.assertEqual(set(settings.TIERS), set(settings.TIER_ORDER))
        self.assertEqual("person_only", settings.strictest("model_tunes", "person_only", "model_sets"))
        self.assertEqual("model_sets", settings.strictest("model_tunes", "model_sets"))

    def test_every_row_of_the_product_has_a_tier_and_keeps_the_rule(self) -> None:
        self.assertTrue(settings.SETTINGS)
        for r in settings.SETTINGS:
            with self.subTest(row=r.name):
                self.assertIn(r.tier, settings.TIERS)
                self.assertIn(r.tier_ceiling, settings.TIERS)
        self.assertEqual([], the_table_faults())

    def test_the_rows_on_this_head_are_the_persons_alone(self) -> None:
        for name in ("plugin_host.gil_check", "accept_risk.longest_hours"):
            with self.subTest(row=name):
                found = settings.DECLARED[name]
                self.assertEqual(("person_only", "person_only"), (found.tier, found.tier_ceiling))

    def test_a_row_that_does_not_say_its_tier_is_the_persons_alone(self) -> None:
        plain = settings.Setting("stand_in.plain", bool, True, "A stand-in row of this test only.")
        self.assertEqual(("person_only", "person_only"), (plain.tier, plain.tier_ceiling))
        self.assertEqual(("some", False, "both", False, None), (plain.harm, plain.noticeable, plain.direction,
                                                                plain.never_model, plain.band))
        declare(self, PRODUCT + (plain,))
        self.assertEqual([], the_table_faults())

    def test_a_ceiling_is_its_own_tier_unless_it_is_declared(self) -> None:
        self.assertEqual("model_sets", row(tier="model_sets").tier_ceiling)
        self.assertEqual("model_tunes", row(tier="model_sets", tier_ceiling="model_tunes", band=(1, 9), harm="none",
                                            applies="live").tier_ceiling)


class TheRuleNoTierBreaks(unittest.TestCase):
    """Each stand-in is added to the product's table, and the product's own check of its table is red."""

    def red(self, stand_in: settings.Setting, *words: str) -> str:
        declare(self, PRODUCT + (stand_in,))
        faults = the_table_faults()
        self.assertTrue(faults and all(repr(stand_in.name) in f for f in faults), faults)  # only the stand-in
        said = "; ".join(faults)
        self.assertIn(repr(stand_in.name), said)
        for word in words:
            self.assertIn(word, said)
        return said

    def test_a_row_that_lets_a_risk_happen_declared_model_sets_is_refused(self) -> None:
        self.red(row("stand_in.risky", bool, False, risk="It lets a stand-in risk happen.", never_model=True,
                     tier="model_sets"), "it lets a risk happen", "give it tier and tier_ceiling 'person_only'")

    def test_a_row_that_lets_a_risk_happen_must_be_marked_never_model(self) -> None:
        self.red(row("stand_in.risky", bool, False, risk="It lets a stand-in risk happen."),
                 "is not marked never_model; give it never_model=True")

    def test_a_risk_row_whose_ceiling_reaches_a_model_is_refused(self) -> None:
        self.red(row("stand_in.risky", bool, False, risk="It lets a stand-in risk happen.", never_model=True,
                     tier_ceiling="model_sets"), "it lets a risk happen")

    def test_a_tiers_row_in_a_model_tier_is_refused(self) -> None:
        for tier in ("model_sets", "model_tunes"):
            with self.subTest(tier=tier):
                self.red(row("tiers.stand_in", tier=tier, band=(1, 9), harm="none", applies="live"),
                         "it decides who moves what")

    def test_an_accept_risk_row_in_a_model_tier_is_refused(self) -> None:
        self.red(row("accept_risk.stand_in", tier="model_sets"), "it decides who moves what")

    def test_a_tiers_row_whose_ceiling_reaches_a_model_is_refused(self) -> None:
        self.red(row("tiers.stand_in", tier_ceiling="model_sets"), "it decides who moves what")

    def test_a_never_model_row_in_a_model_tier_is_refused(self) -> None:
        self.red(row(never_model=True, tier="model_sets"), "it is marked never_model")

    def test_a_tuned_row_with_every_bound_passes(self) -> None:
        for whole in (tunable(), tunable(tier="model_sets", tier_ceiling="model_tunes"),
                      row("stand_in.mode", str, "a", choices=("a", "b", "c"), tier="model_tunes", band=("a", "b"),
                          harm="none", applies="live"),
                      row("stand_in.flag", bool, True, tier="model_tunes", band=(True, False), harm="none",
                          applies="live")):
            with self.subTest(row=whole):
                declare(self, PRODUCT + (whole,))
                self.assertEqual([], the_table_faults())

    def test_a_tuned_row_without_a_band_is_refused(self) -> None:
        self.red(tunable(band=None), "has no band")

    def test_a_tuned_row_whose_band_leaves_its_range_is_refused(self) -> None:
        for band in ((0, 11), (8, 2), (2,), ("2", "8")):
            with self.subTest(band=band):
                self.red(tunable(band=band), "has a band that is not (floor, ceiling) inside its range")

    def test_a_tuned_choices_row_whose_band_names_another_choice_is_refused(self) -> None:
        self.red(row("stand_in.mode", str, "a", choices=("a", "b"), tier="model_tunes", band=("a", "z"),
                     harm="none", applies="live"), "has a band that is not a list of its own choices")

    def test_a_tuned_row_that_can_harm_is_refused(self) -> None:
        self.red(tunable(harm="some"), "its harm is 'some'")

    def test_a_tuned_row_with_an_open_range_is_refused(self) -> None:
        for open_row in (tunable(floor=None, band=None), tunable(ceiling=None, band=None),
                         row("stand_in.text", str, "x", tier="model_tunes", harm="none", applies="live")):
            with self.subTest(row=open_row):
                self.red(open_row, "has no closed choices and no floor and ceiling")

    def test_a_tuned_row_with_no_live_path_is_refused(self) -> None:
        self.red(tunable(applies="start"), "cannot be tuned")

    def test_a_row_the_person_may_raise_to_tuning_must_be_bounded_too(self) -> None:
        self.red(row(tier_ceiling="model_tunes"), "has no band", "its harm is 'some'", "cannot be tuned")

    def test_a_ceiling_below_its_tier_is_refused(self) -> None:
        self.red(row(tier="model_sets", tier_ceiling="person_only"), "below its tier")
        self.red(tunable(tier_ceiling="model_sets"), "below its tier")

    def test_a_band_on_a_row_no_model_tunes_is_refused(self) -> None:
        self.red(row(band=(1, 2)), "a band bounds only a model_tunes row")

    def test_a_tier_or_a_field_outside_its_words_is_refused(self) -> None:
        for bad, words in ((row(tier="ask_me"), "give each one of"), (row(tier=1), "give each one of"),
                           (row(harm="little"), "harm='little'"), (row(direction="up"), "direction='up'"),
                           (row(applies="soon"), "applies='soon'"), (row(noticeable=1), "noticeable=1"),
                           (row(never_model="yes"), "never_model='yes'")):
            with self.subTest(row=bad):
                self.red(bad, words)

    def test_a_row_declared_later_is_judged_with_no_new_code(self) -> None:
        # Declared the way a later slice declares rows: appended to the product's table, nothing else changed.
        later = (row("later.whole", tier="model_sets"),
                 row("later.tuned", tier="model_tunes", band=(2, 8), harm="none", applies="live"))
        declare(self, PRODUCT + later)
        self.assertEqual([], the_table_faults())
        declare(self, PRODUCT + later + (row("tiers.later", tier="model_tunes", band=(1, 2), harm="none",
                                                       applies="live"),))
        self.assertIn("'tiers.later' is the person's alone", "; ".join(the_table_faults()))


class TheImportRefusesAWrongTable(unittest.TestCase):
    def test_the_products_source_imports_with_its_own_table(self) -> None:
        module = import_with("")
        self.assertEqual([r.name for r in settings.SETTINGS], [r.name for r in module.SETTINGS])

    def test_a_table_with_a_meta_row_in_a_model_tier_is_refused_at_import_with_words(self) -> None:
        with self.assertRaises(ValueError) as caught:
            import_with('    Setting("tiers.stand_in", int, 1, "A stand-in row of this test only.", 0, 9, '
                        'tier="model_sets"),')
        self.assertEqual("DeclarationRefused", type(caught.exception).__name__)
        said = str(caught.exception)
        self.assertIn("so the core does not start", said)
        self.assertIn("'tiers.stand_in' is the person's alone", said)

    def test_a_table_with_a_risk_row_in_a_model_tier_is_refused_at_import(self) -> None:
        with self.assertRaises(ValueError) as caught:
            import_with('    Setting("stand_in.risky", bool, False, "A stand-in row of this test only.", '
                        'risk="It lets a stand-in risk happen.", never_model=True, tier="model_sets"),')
        self.assertIn("it lets a risk happen", str(caught.exception))


class ThePublishedPlacesSayTheTier(unittest.TestCase):
    def test_each_leaf_of_the_schema_carries_its_rows_tier_as_an_annotation(self) -> None:
        schema = json.loads((SCHEMA_DIR / "settings.v1.json").read_text(encoding="utf-8"))
        found = {}

        def walk(props: dict, prefix: str) -> None:
            for key, part in props.items():
                if prefix == "" and key == "version":
                    continue
                if part.get("type") == "object":
                    walk(part["properties"], prefix + key + ".")
                else:
                    found[prefix + key] = part.get("x-tier")

        walk(schema["properties"], "")
        self.assertEqual({r.name: r.tier for r in settings.SETTINGS}, found)

    def test_the_readme_table_says_each_rows_tier_in_words(self) -> None:
        readme = (SCHEMA_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("| Setting | Type | Default | What it does | Who may change it |", readme)
        for r in settings.SETTINGS:
            with self.subTest(row=r.name):
                line = next(l for l in readme.splitlines() if l.startswith(f"| `{r.name}` |"))
                self.assertTrue(line.endswith(f"| {settings.TIER_WORDS[r.tier]} |"), line)


if __name__ == "__main__":
    unittest.main()
