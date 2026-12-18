"""RT5-D F-13a: the reference approval model consumes only an int revision.

``conformance/rules.py`` compared ``(revision, digest)`` with the record's by ``==``, and in Python ``True == 1``
and ``1.0 == 1``, so ``consume(True, ...)`` consumed an approval of revision 1. The core refuses both
(``approvals/model.py``); the reference model now refuses them ``approval_mismatch`` and leaves the record
``approved``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
RULES = ROOT / "conformance" / "rules.py"
VECTOR = (ROOT / "schemas" / "control" / "v1" / "vectors" / "approval.lifecycle"
          / "s02-a-plugin-effect-approved-on-the-command-line.json")


def _rules():
    if not RULES.is_file():
        raise unittest.SkipTest("conformance/rules.py is not in this tree")
    name = "rt5d_conformance_rules"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, RULES)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _approved() -> dict:
    return copy.deepcopy(json.loads(VECTOR.read_text(encoding="utf-8"))["steps"][1]["record"])


class ReferenceModelRevision(unittest.TestCase):
    def setUp(self):
        self.rules = _rules()

    def test_the_vector_record_is_an_approved_plugin_effect_of_revision_one(self):
        record = _approved()
        self.assertEqual((1, "approved", "plugin_effect"), (record["revision"], record["state"], record["source"]))

    def test_a_bool_or_float_revision_is_not_the_approved_revision(self):
        for revision in (True, 1.0):
            with self.subTest(revision=revision):
                record = _approved()
                model = self.rules.ApprovalModel(record)
                with self.assertRaises(self.rules.Refused) as caught:
                    model.consume(revision, record["digest"], None)
                self.assertEqual("approval_mismatch", caught.exception.code)
                self.assertEqual("approved", model.record["state"])

    def test_an_int_revision_consumes(self):
        record = _approved()
        model = self.rules.ApprovalModel(record)
        model.consume(1, record["digest"], None)
        self.assertEqual("consumed", model.record["state"])

    def test_an_int_subclass_other_than_bool_and_a_wrong_int_are_refused(self):
        class Revision(int):
            pass

        for revision in (Revision(1), 2, 0):
            with self.subTest(revision=revision):
                record = _approved()
                model = self.rules.ApprovalModel(record)
                with self.assertRaises(self.rules.Refused) as caught:
                    model.consume(revision, record["digest"], None)
                self.assertEqual("approval_mismatch", caught.exception.code)
                self.assertEqual("approved", model.record["state"])


if __name__ == "__main__":
    unittest.main()
