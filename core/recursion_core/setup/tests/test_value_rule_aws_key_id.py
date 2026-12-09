"""CSL-952: an AWS access key id is withheld by its own shape; words that only start with asia or akia show.

Made-up values only: every key id here is built at run time from its head and the word FAKE, never a real key.
"""

from __future__ import annotations

import unittest

from recursion_core.setup import value_rule

_HEADS = ("AKIA", "ASIA")


def _key_id(head: str) -> str:
    # The head, then 16 capitals and digits that begin with FAKE: the shape of a key id, never a real one.
    return head + "FAKE" + "0123456789" + "AB"


class AwsKeyIdShapeTests(unittest.TestCase):
    def assertWithheld(self, value: str) -> None:
        self.assertTrue(value_rule.credential_shaped(value), value)
        self.assertEqual(value_rule.name_value(value), value_rule.WITHHELD)
        self.assertEqual(value_rule.model_value(value, []), value_rule.WITHHELD)
        self.assertEqual(value_rule.mode_value(value, {value}), value_rule.UNKNOWN)

    def test_a_key_id_is_withheld_alone_and_after_any_separator(self) -> None:
        for head in _HEADS:
            key = _key_id(head)
            self.assertEqual(len(key), 20)
            for value in (key, key + ":part", "aws:" + key, "user=" + key, "x@" + key, "aws-" + key,
                          "aws_" + key, "aws." + key, "profile/" + key + "/rest", "a " + key, "a," + key):
                with self.subTest(value=value):
                    self.assertWithheld(value)

    def test_a_key_id_is_withheld_inside_an_address_or_quotes(self) -> None:
        for head in _HEADS:
            key = _key_id(head)
            for value in ("https://models.example.test/v1/" + key, "https://h.example.test/?id=" + key + "&x=1",
                          '"' + key + '"', "'" + key + "'", "(" + key + ")", "[" + key + "]"):
                with self.subTest(value=value):
                    self.assertTrue(value_rule.credential_shaped(value), value)

    def test_a_key_id_glued_to_other_letters_or_digits_is_withheld(self) -> None:
        for head in _HEADS:
            key = _key_id(head)
            for value in ("aws" + key, "AWS" + key, "7" + key, key + "tail", key + "MORE1", "x" + key + "y"):
                with self.subTest(value=value):
                    self.assertWithheld(value)

    def test_words_that_start_with_asia_or_akia_show(self) -> None:
        names = ("asia-east1", "asia-southeast1-mirror", "Asiago", "asian-fonts", "akiak", "akiapolaau",
                 "Akia-tool", "ASIA_PACIFIC", "AKIA", "ASIA", "asia.mirror.example", "MALAYSIAPACIFICREGIONS")
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(value_rule.credential_shaped(name))
                self.assertEqual(value_rule.name_value(name), name)
        models = ("asia-northeast1/gemini-2.5-flash", "https://asia-northeast1.example.test/v1", "akia-small-v2",
                  "Asiago-7b")
        for model in models:
            with self.subTest(model=model):
                self.assertEqual(value_rule.model_value(model, []), model)

    def test_the_two_words_are_off_the_case_blind_list(self) -> None:
        self.assertNotIn("akia", value_rule.CREDENTIAL_PREFIXES)
        self.assertNotIn("asia", value_rule.CREDENTIAL_PREFIXES)


if __name__ == "__main__":
    unittest.main()
