"""Who may move a setting: the tier every row carries, and the rule no tier breaks, as a test over every row.

A model's move never widens what a model may move. So every row of ``settings.SETTINGS`` carries one of three
tiers (the model may set it; the model tunes it as it works; only the person), a row that does not say is the
person's alone, and a row that decides who moves what, or lets a risk happen, is the person's alone by structure.
The cases read only what the rows declare: a row the product declares later is judged here with no line of this
file changed, as the stand-in rows below show. Nothing here lets a model move anything.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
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



class _Person(unittest.TestCase):
    """A person's settings file and an organization's policy file, each in this test's own temporary folder."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="tiers-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "config" / "recursion").mkdir(parents=True)
        (self.tmp / "policy").mkdir(mode=0o755)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp)}

    def person(self, text: str = "") -> settings.Loaded:
        path = self.tmp / "config" / "recursion" / "settings.toml"
        path.write_text("version = 1\n" + text, encoding="utf-8")
        os.chmod(path, 0o600)
        return settings.load(self.environ)

    def policy(self, text: str):
        from recursion_core.control import accept_risk
        path = self.tmp / "policy" / "policy.toml"
        path.write_text(text, encoding="utf-8")
        os.chmod(path, 0o644)
        return accept_risk.read_policy(str(path), system_uid=os.geteuid())

    def resolve(self, loaded, cls: str, plugin: str = "csl.one", policy=None, **declared) -> str:
        caps = None if policy is None else policy.first_tier
        return settings.tier_in_force(plugin, cls, loaded, policy_caps=caps, **declared)


@unittest.skipUnless(hasattr(os, "geteuid"), "the settings file is read only where there is an owner check")
class TheClassFirstValuesAreRowsThePersonSets(_Person):
    def test_the_four_rows_exist_the_persons_alone_with_their_first_values(self) -> None:
        expect = {"look": ("model_sets", ("model_sets", "model_tunes", "person_only")),
                  "work": ("person_only", ("person_only", "model_sets", "model_tunes")),
                  "reach": ("person_only", ("person_only",)), "risk": ("person_only", ("person_only",))}
        for cls, (first, choices) in expect.items():
            with self.subTest(cls=cls):
                r = settings.DECLARED["tiers.first_tier." + cls]
                self.assertEqual((str, first, choices, "person_only", "person_only"),
                                 (r.type, r.default, r.choices, r.tier, r.tier_ceiling))
        loaded = self.person()
        self.assertEqual({cls: first for cls, (first, _) in expect.items()},
                         {cls: loaded["tiers.first_tier." + cls] for cls in expect})

    def test_reach_and_risk_cannot_be_set_to_anything_but_person_only(self) -> None:
        for cls in ("reach", "risk"):
            for value in ("model_sets", "model_tunes"):
                with self.subTest(cls=cls, value=value):
                    loaded = self.person(f'[tiers.first_tier]\n{cls} = "{value}"\n')
                    self.assertEqual(("person_only", settings.SOURCE_DEFAULT),
                                     (loaded["tiers.first_tier." + cls], loaded.values["tiers.first_tier." + cls].source))
                    self.assertEqual([settings.OUT_OF_RANGE], [n.code for n in loaded.notes])
                    self.assertIn("allowed: one of 'person_only'; the default 'person_only' stays in force",
                                  loaded.notes[0].detail)
                    with self.assertRaises(settings.TierAboveClass):
                        self.resolve(loaded, cls, tier=value)

    def test_the_command_shows_the_four_rows_with_their_source(self) -> None:
        self.person('[tiers.first_tier]\nwork = "model_sets"\n')
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.environ):
            settings.main([], out=out, err=io.StringIO())
        shown = out.getvalue().splitlines()
        self.assertIn("tiers.first_tier.look = 'model_sets' (default 'model_sets'; source: default)", shown)
        self.assertIn("tiers.first_tier.work = 'model_sets' (default 'person_only'; source: settings file)", shown)
        self.assertIn("tiers.first_tier.reach = 'person_only' (default 'person_only'; source: default)", shown)
        self.assertIn("tiers.first_tier.risk = 'person_only' (default 'person_only'; source: default)", shown)

    def test_a_look_row_with_no_tier_starts_at_the_class_value_and_the_person_moves_it(self) -> None:
        self.assertEqual("model_sets", self.resolve(self.person(), "look"))
        self.assertEqual("person_only", self.resolve(self.person('[tiers.first_tier]\nlook = "person_only"\n'), "look"))

    def test_the_table_per_plugin_narrows_one_plugin_only(self) -> None:
        loaded = self.person('[tiers.first_tier.plugins."csl.one"]\nlook = "person_only"\n')
        self.assertEqual([], [n.code for n in loaded.notes])
        self.assertEqual("person_only", self.resolve(loaded, "look", "csl.one"))
        self.assertEqual("model_sets", self.resolve(loaded, "look", "csl.two"))
        self.assertEqual("person_only", self.resolve(loaded, "look", "csl.one", tier="model_tunes"))
        self.assertEqual("model_tunes", self.resolve(loaded, "look", "csl.two", tier="model_tunes"))

    def test_a_plugin_line_looser_than_the_class_row_does_not_loosen_it(self) -> None:
        loaded = self.person('[tiers.first_tier]\nlook = "person_only"\n'
                             '[tiers.first_tier.plugins."csl.one"]\nlook = "model_sets"\n')
        self.assertEqual([], [n.code for n in loaded.notes])
        self.assertEqual("person_only", self.resolve(loaded, "look", "csl.one", tier="model_tunes"))
        self.assertEqual("person_only", self.resolve(loaded, "look", "csl.one"))
        self.assertEqual("person_only", self.resolve(loaded, "look", "csl.two", tier="model_tunes"))
        loaded = self.person('[tiers.first_tier]\nwork = "model_sets"\n'
                             '[tiers.first_tier.plugins."csl.one"]\nwork = "model_tunes"\n')
        declared = dict(tier="model_tunes", bounded=True, harm="none")
        self.assertEqual("model_sets", self.resolve(loaded, "work", "csl.one", **declared))
        self.assertEqual("model_sets", self.resolve(loaded, "work", "csl.two", **declared))

    def test_a_plugin_line_stricter_than_the_class_row_narrows_that_plugin_only(self) -> None:
        loaded = self.person('[tiers.first_tier]\nlook = "model_tunes"\n'
                             '[tiers.first_tier.plugins."csl.one"]\nlook = "model_sets"\n')
        self.assertEqual("model_sets", self.resolve(loaded, "look", "csl.one", tier="model_tunes"))
        self.assertEqual("model_tunes", self.resolve(loaded, "look", "csl.two", tier="model_tunes"))
        loaded = self.person('[tiers.first_tier]\nwork = "model_sets"\n'
                             '[tiers.first_tier.plugins."csl.one"]\nwork = "person_only"\n')
        declared = dict(tier="model_tunes", bounded=True, harm="none")
        self.assertEqual("person_only", self.resolve(loaded, "work", "csl.one", **declared))
        self.assertEqual("model_sets", self.resolve(loaded, "work", "csl.two", **declared))

    def test_the_strictest_of_the_class_row_and_the_plugin_line_for_every_pair(self) -> None:
        tiers = (None, "model_tunes", "model_sets", "person_only")  # None: not written
        for row in tiers:
            for line in tiers:
                text = "" if row is None else f'[tiers.first_tier]\nlook = "{row}"\n'
                text += "" if line is None else f'[tiers.first_tier.plugins."csl.one"]\nlook = "{line}"\n'
                loaded = self.person(text)
                written = [t for t in (row, line) if t is not None]
                with self.subTest(row=row, line=line):
                    self.assertEqual(settings.strictest("model_tunes", *written),
                                     self.resolve(loaded, "look", "csl.one", tier="model_tunes"))
                    self.assertEqual(settings.strictest("model_tunes", *([] if row is None else [row])),
                                     self.resolve(loaded, "look", "csl.two", tier="model_tunes"))
                    self.assertEqual(settings.strictest(row or "model_sets", *written),
                                     self.resolve(loaded, "look", "csl.one"))

    def test_the_table_per_plugin_is_checked_by_the_class_row_and_says_what_it_skips(self) -> None:
        loaded = self.person('[tiers.first_tier.plugins."csl.one"]\nlook = "everyone"\nreach = "model_sets"\n'
                             '[tiers.first_tier.plugins."Not An Id"]\nlook = "person_only"\n')
        codes = sorted(n.code for n in loaded.notes)
        self.assertEqual(sorted([settings.OUT_OF_RANGE, settings.UNKNOWN_KEY, settings.UNKNOWN_KEY]), codes)
        said = "\n".join(str(n) for n in loaded.notes)
        self.assertIn("tiers.first_tier.plugins.\"csl.one\".look: found 'everyone'; allowed: one of 'model_sets', "
                      "'model_tunes', 'person_only'; it is not in force", said)
        self.assertIn("is not a class a person caps for one plugin (look or work)", said)
        self.assertIn("is not a plugin id", said)
        self.assertEqual({}, dict(loaded.plugin_tiers))
        self.assertEqual("model_sets", self.resolve(loaded, "look", "csl.one"))

    def test_an_id_that_names_no_installed_plugin_changes_nothing_and_is_shown_unused(self) -> None:
        loaded = self.person('[tiers.first_tier.plugins."csl.gone"]\nwork = "person_only"\n')
        self.assertEqual(['tiers.first_tier.plugins."csl.gone".work = \'person_only\' (source: settings file); '
                          'unused: no plugin of this id is installed, so it changes nothing'],
                         settings.plugin_tier_lines(loaded, installed={"csl.one"}))
        self.assertEqual("model_tunes", self.resolve(loaded, "work", "csl.one", tier="model_tunes", bounded=True,
                                                     harm="none"))
        self.assertTrue(all(v.source == settings.SOURCE_DEFAULT for v in loaded.values.values()))

    def test_a_declaration_stricter_than_the_class_value_keeps_its_own(self) -> None:
        loaded = self.person()
        self.assertEqual("person_only", self.resolve(loaded, "look", tier="person_only"))
        loaded = self.person('[tiers.first_tier]\nlook = "model_tunes"\n')
        self.assertEqual("person_only", self.resolve(loaded, "look", tier="person_only"))
        self.assertEqual("model_sets", self.resolve(loaded, "look", tier="model_sets"))

    def test_a_bounded_harmless_work_row_declared_model_tunes_stands_until_the_person_caps_it(self) -> None:
        declared = dict(tier="model_tunes", bounded=True, harm="none")
        self.assertEqual("model_tunes", self.resolve(self.person(), "work", **declared))
        capped = self.person('[tiers.first_tier]\nwork = "person_only"\n')
        self.assertEqual("person_only", self.resolve(capped, "work", **declared))
        self.assertEqual("person_only", self.resolve(capped, "work", "csl.two", **declared))
        self.assertEqual("model_sets", self.resolve(self.person('[tiers.first_tier]\nwork = "model_sets"\n'), "work",
                                                    **declared))

    def test_a_work_row_above_its_ceiling_is_refused_with_its_code(self) -> None:
        loaded = self.person()
        for declared in (dict(tier="model_tunes", bounded=True, harm="some"), dict(tier="model_tunes", harm="none"),
                         dict(tier="model_sets", bounded=True), dict(tier="model_sets")):
            with self.subTest(**declared):
                with self.assertRaises(settings.TierAboveClass) as caught:
                    self.resolve(loaded, "work", **declared)
                self.assertEqual("plugin_settings_tier_above_class", caught.exception.code)
                self.assertIn("plugin_settings_tier_above_class: the plugin csl.one declares a work setting",
                              str(caught.exception))

    def test_a_look_row_declared_model_tunes_stands_and_the_persons_look_value_caps_it(self) -> None:
        self.assertEqual("model_tunes", self.resolve(self.person(), "look", tier="model_tunes"))
        loaded = self.person('[tiers.first_tier]\nlook = "model_sets"\n')
        self.assertEqual("model_sets", self.resolve(loaded, "look", tier="model_tunes"))

    def test_a_row_of_reach_or_risk_is_never_in_a_model_tier(self) -> None:
        loaded = self.person()
        for cls in ("reach", "risk"):
            with self.subTest(cls=cls):
                self.assertEqual("person_only", self.resolve(loaded, cls))
                self.assertEqual("person_only", self.resolve(loaded, cls, tier="person_only"))
                for tier in ("model_sets", "model_tunes"):
                    with self.assertRaises(settings.TierAboveClass):
                        self.resolve(loaded, cls, tier=tier, bounded=True, harm="none")

    def test_a_row_with_no_tier_of_its_own_never_goes_above_its_class_ceiling(self) -> None:
        loaded = self.person('[tiers.first_tier]\nwork = "model_tunes"\n')
        self.assertEqual("person_only", self.resolve(loaded, "work"))  # not bounded, harm not declared none
        self.assertEqual("model_tunes", self.resolve(loaded, "work", bounded=True, harm="none"))

    def test_a_policy_line_lowering_look_wins_over_the_persons_model_sets(self) -> None:
        loaded = self.person('[tiers.first_tier]\nlook = "model_sets"\n')
        policy = self.policy('[tiers.first_tier]\nlook = "person_only"\n')
        self.assertEqual((), policy.notes)
        self.assertEqual("person_only", self.resolve(loaded, "look", policy=policy))
        self.assertEqual("person_only", self.resolve(loaded, "look", policy=policy, tier="model_tunes"))

    def test_a_policy_cap_of_person_only_wins_over_every_declaration_and_every_persons_value(self) -> None:
        policy = self.policy('[tiers.first_tier]\nlook = "person_only"\nwork = "person_only"\n')
        for text in ("", '[tiers.first_tier]\nlook = "model_tunes"\nwork = "model_tunes"\n',
                     '[tiers.first_tier.plugins."csl.one"]\nlook = "model_tunes"\n'):
            loaded = self.person(text)
            for cls, declared in (("look", {}), ("look", dict(tier="model_tunes")), ("work", dict(
                    tier="model_tunes", bounded=True, harm="none")), ("work", dict(tier="model_sets", bounded=True,
                                                                                    harm="none"))):
                with self.subTest(file=text, cls=cls, **declared):
                    self.assertEqual("person_only", self.resolve(loaded, cls, policy=policy, **declared))

    def test_a_policy_line_that_raises_is_refused_at_start_with_words_naming_the_file(self) -> None:
        policy = self.policy('[tiers.first_tier]\nwork = "model_tunes"\nlook = "model_tunes"\nreach = "model_sets"\n'
                             'colour = "person_only"\n')
        self.assertEqual({}, dict(policy.first_tier))
        path = str(self.tmp / "policy" / "policy.toml")
        said = "\n".join(policy.notes)
        for line in (f'the policy file {path}: [tiers.first_tier] work = "model_tunes" would let a model move more '
                     "than person_only, the shipped value; a policy only narrows",
                     f'the policy file {path}: [tiers.first_tier] look = "model_tunes" would let a model move more '
                     "than model_sets",
                     f'the policy file {path}: [tiers.first_tier] reach = "model_sets" would let a model move more',
                     f"the policy file {path}: [tiers.first_tier] colour names no class this version knows"):
            self.assertIn(line, said)
        from recursion_core.control import accept_risk
        start = accept_risk.start_lines(self.person(), self.environ, policy=policy)
        self.assertIn(settings.WARNED + policy.notes[0], start)
        loaded = self.person()
        self.assertEqual("model_tunes", self.resolve(loaded, "work", policy=policy, tier="model_tunes", bounded=True,
                                                     harm="none"))

    def test_a_policy_file_that_cannot_be_read_caps_every_class_at_person_only(self) -> None:
        policy = self.policy("this is not [ toml\n")
        self.assertEqual({cls: "person_only" for cls in settings.CLASSES}, dict(policy.first_tier))
        self.assertEqual("person_only", self.resolve(self.person(), "look", policy=policy, tier="model_tunes"))

    def test_the_shipped_first_value_left_alone_caps_nothing(self) -> None:
        loaded = self.person('[tiers.first_tier]\nreach = "person_only"\n')  # another row written; work left alone
        self.assertEqual(settings.SOURCE_DEFAULT, loaded.values["tiers.first_tier.work"].source)
        self.assertEqual("model_tunes", self.resolve(loaded, "work", tier="model_tunes", bounded=True, harm="none"))



class MetaIsDeclaredAndTheStricterSideIsDeclared(unittest.TestCase):
    """A row that decides who moves what says so (``meta``); nothing is inferred from its name."""

    def faults(self, *stand_ins: settings.Setting) -> str:
        declare(self, PRODUCT + stand_ins)
        return "; ".join(the_table_faults())

    def test_the_products_rows_that_decide_who_moves_what_are_declared_meta(self) -> None:
        meta = {r.name for r in PRODUCT if r.meta}
        self.assertEqual({"accept_risk.longest_hours", "tiers.first_tier.look", "tiers.first_tier.work",
                          "tiers.first_tier.reach", "tiers.first_tier.risk"}, meta)
        self.assertFalse(settings.DECLARED["plugin_host.gil_check"].meta)
        self.assertFalse(row().meta)

    def test_a_core_row_under_a_meta_name_without_meta_is_refused(self) -> None:
        for name in ("plugins.x", "tiers.x", "accept_risk.x"):
            with self.subTest(row=name):
                said = self.faults(row(name))
                self.assertIn(f"the row {name!r} is the person's alone: its name begins", said)
                self.assertIn("it is not declared meta; give it meta=True", said)

    def test_a_meta_row_in_a_model_tier_is_refused(self) -> None:
        for stand_in in (row("stand_in.meta", meta=True, tier="model_sets"),
                         row("stand_in.meta", meta=True, tier_ceiling="model_sets"),
                         row("plugins.x", meta=True, tier="model_tunes", band=(1, 2), harm="none", applies="live")):
            with self.subTest(row=stand_in):
                self.assertIn("it is declared meta, so it decides who moves what", self.faults(stand_in))

    def test_a_meta_row_that_is_the_persons_alone_passes(self) -> None:
        self.assertEqual("", self.faults(row("plugins.x", meta=True), row("stand_in.meta", meta=True)))

    def test_meta_is_true_or_false(self) -> None:
        self.assertIn("meta='yes'", self.faults(row(meta="yes")))

    def test_only_a_number_row_names_its_stricter_side(self) -> None:
        self.assertEqual("", self.faults(row("stand_in.int", direction="higher_is_stricter"),
                                         row("stand_in.low", direction="lower_is_stricter"),
                                         row("stand_in.real", float, 0.5, floor=0.0, ceiling=1.0,
                                             direction="lower_is_stricter")))
        for stand_in in (row("stand_in.mode", str, "a", choices=("a", "b"), direction="lower_is_stricter"),
                         row("stand_in.mode", str, "a", choices=("a", "b"), direction="higher_is_stricter"),
                         row("stand_in.flag", bool, True, direction="higher_is_stricter"),
                         row("stand_in.text", str, "x", direction="lower_is_stricter")):
            with self.subTest(row=stand_in):
                self.assertIn("has no stricter side, so give it direction='both'", self.faults(stand_in))

    def test_the_three_directions_and_no_other(self) -> None:
        self.assertEqual(("both", "higher_is_stricter", "lower_is_stricter"), settings.DIRECTIONS)
        self.assertIn("direction='tighten_only'", self.faults(row(direction="tighten_only")))


RISK_STAND_IN = settings.Setting(
    "accept_risk.stand_in_tiers", bool, False, "Whether the stand-in risk is accepted; a row of this test only.",
    risk="This lets the stand-in do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.stand_in_tiers", never_model=True, meta=True)
# A row of each tier and a row that lets a risk happen, so that a line with one fixed token cannot pass.
SHOWN_STAND_INS = (row("stand_in.sets", tier="model_sets"), tunable(), RISK_STAND_IN)


@unittest.skipUnless(hasattr(os, "geteuid"), "the settings file is read only where there is an owner check")
class EachRowSaysItsTierWhereItIsShown(_Person):
    """The command and the start log give one line per row, ``tier: <row name> <token>``, after today's lines,
    which keep their text: the rows' own lines, the person's caps per plugin and the lines for risk rows the file
    sets."""

    FILE = '[accept_risk]\nstand_in_tiers = true\n[tiers.first_tier.plugins."csl.one"]\nlook = "person_only"\n'

    def setUp(self) -> None:
        super().setUp()
        self.environ["XDG_STATE_HOME"] = str(self.tmp / "state")
        declare(self, PRODUCT + SHOWN_STAND_INS)
        from recursion_core.control import accept_risk
        self.accept_risk = accept_risk
        self.none = accept_risk.Policy(str(self.tmp / "no-policy.toml"), False, frozenset(), None)
        patcher = mock.patch.object(accept_risk, "read_policy", return_value=self.none)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start_log(self) -> list[tuple[str, str]]:
        from recursion_core.daemon import __main__ as daemon_main

        class Reached(Exception):
            pass
        with mock.patch.dict(os.environ, self.environ), \
                mock.patch.object(daemon_main, "require_posix"), \
                mock.patch.object(daemon_main, "require_free_threaded"), \
                mock.patch.object(daemon_main, "refuse_engine_user"), \
                mock.patch.object(daemon_main, "check_operator_linger"), \
                mock.patch.object(daemon_main.logging, "basicConfig"), \
                mock.patch.object(daemon_main.signal, "signal"), \
                mock.patch.object(daemon_main, "UserLock"), \
                mock.patch.object(daemon_main, "Registry", side_effect=Reached), \
                self.assertLogs("recursion_core.daemon", "INFO") as logs, \
                self.assertRaises(Reached):
            daemon_main.main()
        return [(record.levelname, record.getMessage()) for record in logs.records]

    def set_lines(self, loaded) -> list[str]:
        return self.accept_risk.start_lines(loaded, self.environ, policy=self.none)

    def test_every_row_has_its_tier_line_in_the_tables_order_with_its_token(self) -> None:
        loaded = self.person(self.FILE)
        shown = settings.tier_lines(loaded)
        self.assertEqual([f"tier: {r.name} {r.tier}" for r in settings.SETTINGS], shown)
        self.assertEqual([r.name for r in settings.SETTINGS], list(loaded.values))
        for line in shown:
            with self.subTest(line=line):
                word, name, token = line.split(" ")
                self.assertEqual(("tier:", settings.DECLARED[name].tier), (word, token))
                self.assertIn(token, settings.TIERS)
        self.assertEqual(["tier: stand_in.sets model_sets", "tier: stand_in.tuned model_tunes",
                          "tier: accept_risk.stand_in_tiers person_only"], shown[-3:])

    def test_the_command_prints_the_rows_then_their_tiers_then_the_caps_then_the_set_lines(self) -> None:
        loaded = self.person(self.FILE)
        out = io.StringIO()
        code = settings.main([], environ=self.environ, out=out, err=io.StringIO())
        rows, tiers = settings.lines(loaded), settings.tier_lines(loaded)
        caps, last = settings.plugin_tier_lines(loaded), self.set_lines(loaded)
        self.assertEqual(1, len(caps))
        self.assertTrue(any("is set in your settings file to true and is NOT in force" in line for line in last))
        self.assertEqual((0, rows + tiers + caps + last), (code, out.getvalue().splitlines()[2:]))

    def test_the_start_log_gives_each_tier_line_at_info_after_every_settings_line(self) -> None:
        loaded = self.person(self.FILE)
        records = self.start_log()
        messages = [message for _, message in records]
        logged = [message for message in messages if message.startswith("settings: ")]
        self.assertEqual(["settings: " + line for line in settings.lines(loaded) + self.set_lines(loaded)], logged)
        tiers = [record for record in records if record[1].startswith("tier: ")]
        self.assertEqual([("INFO", line) for line in settings.tier_lines(loaded)], tiers)
        first = messages.index(tiers[0][1])
        self.assertEqual([message for _, message in tiers], messages[first:first + len(tiers)])
        self.assertEqual(logged, [message for message in messages[:first] if message.startswith("settings: ")])

    def test_with_no_risk_row_set_the_start_logs_settings_lines_are_the_lines_of_lines(self) -> None:
        loaded = self.person("[plugin_host]\ngil_check = false\n")
        records = self.start_log()
        self.assertEqual(["settings: " + line for line in settings.lines(loaded)],
                         [message for _, message in records if message.startswith("settings: ")])
        self.assertEqual([("INFO", line) for line in settings.tier_lines(loaded)],
                         [record for record in records if record[1].startswith("tier: ")])


if __name__ == "__main__":
    unittest.main()
