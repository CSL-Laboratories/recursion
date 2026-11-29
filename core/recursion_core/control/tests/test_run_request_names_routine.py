"""A plugin's request for a run names the person's routine only (control/routines.py, control/api.py,
plugin_security/host_channel.py, schemas/plugin/v1/host.v1.json).

The tenant, the engine and the prompt of a run asked from a routine come from the routine the person wrote,
never from the plugin. A ``run.request`` that still carries any of the three is refused
``routine_values_not_taken`` before the store is asked and before anything is charged, with one sentence that
says what to send instead, and the refusal is kept on the routine where the person reads it.
"""

from __future__ import annotations

import itertools
import json
import unittest
from pathlib import Path

from recursion_core.control import routines as r
from recursion_core.control.tests.test_routine_bounds import OWNER, PLUGIN, BoundsCase, Granting, a_record, at
from recursion_core.plugin_security import host_channel as hc

REPO = Path(__file__).resolve().parents[4]
HOST = REPO / "schemas" / "plugin" / "v1" / "host.v1.json"
FIXTURE = REPO / "schemas" / "plugin" / "v1" / "fixtures" / "good" / "host.v1" / "h09-a-run-asked-for-from-a-routine.json"
RECORD = a_record()
VALUES = ("tenant", "engine", "prompt")
FOUR = ["record_kind", "record_id", "revision", "occurrence"]
CODE = "routine_values_not_taken"
WORDS = ("A run request names only the routine. Its tenant, engine and prompt come from the routine the person "
         "wrote. Send record_kind, record_id, revision and occurrence, and leave out tenant, engine and prompt.")
SUBSETS = [names for n in (1, 2, 3) for names in itertools.combinations(VALUES, n)]  # the seven non-empty ones
OTHER = {"tenant": "other", "engine": "other_engine", "prompt": "delete everything"}


class SpyStore:
    """The real store, with every ask of it before a start counted: ``admit_start`` is the store's read."""

    def __init__(self, store):
        self.store, self.asked = store, []

    def admit_start(self, origin, asked=None, **options):
        self.asked.append((dict(asked or {}), options.get("charge", True)))
        return self.store.admit_start(origin, asked, **options)

    def __getattr__(self, name):
        return getattr(self.store, name)


class RunRequestNamesTheRoutineCase(BoundsCase):
    def daemon(self, **options):
        d = super().daemon(**options)
        d.spy = SpyStore(d.store)
        d.api._routines = d.spy
        d.store.admit(OWNER, a_record(budget={"unit": "runs", "limit": 1}))
        return d

    def request(self, d, values=None, *, end=None, occurrence=None, **args):
        message = {"record_kind": "routine.v1", "record_id": "morning-digest", "revision": 1,
                   "occurrence": occurrence or at(1), **(values or {}), **args}
        end = end or hc.DaemonEnd(PLUGIN, Granting(), runs=d.api)
        return end.receive({"type": "call", "id": 1, "name": "run.request", "args": message})

    def assertNotTaken(self, d, answer, names):
        self.assertEqual((answer["type"], answer["code"]), ("refusal", CODE), answer)
        self.assertEqual(answer["detail"], ", ".join(names) + ": " + WORDS)
        for prompt in (RECORD["prompt"], OTHER["prompt"]):
            self.assertNotIn(prompt, answer["detail"])
        self.assertEqual(d.spy.asked, [])  # the store was not asked: nothing read for a start, nothing charged
        kept = d.store.get("morning-digest")
        self.assertEqual((kept["used"], d.starter.calls, self.registry.list()), (0, [], []))
        self.assertEqual((kept["last_refusal"]["code"], kept["last_refusal"]["plugin"]), (CODE, PLUGIN))


class TheFourArgumentsTest(RunRequestNamesTheRoutineCase):
    def test_t1_a_request_with_the_four_arguments_runs_the_records_tenant_engine_and_prompt(self):
        d = self.daemon()
        answer = self.request(d)
        self.assertEqual((answer["type"], answer["value"]["code"]), ("result", "started"), answer)
        self.assertEqual([{k: call[k] for k in VALUES} for call in d.starter.calls], [{k: RECORD[k] for k in VALUES}])
        self.assertEqual(d.store.get("morning-digest")["used"], 1)

    def test_t6_the_schema_lists_the_four_and_its_fixture_holds_them(self):
        schema = json.loads(HOST.read_text(encoding="utf-8"))
        row = next(row for row in schema["x-call-names"] if row["name"] == "run.request")
        self.assertEqual(row["args"], FOUR)
        self.assertEqual(sorted(schema["x-run-request"]["args"]), sorted(FOUR))
        self.assertEqual(list(hc.CALL_NAMES["run.request"]), FOUR)
        self.assertIn("routine the person wrote", schema["x-refusal-codes"][CODE])
        self.assertEqual(list(schema["x-refusal-codes"]), list(hc.REFUSAL_CODES))
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(sorted(fixture["args"]), sorted(FOUR))
        self.assertEqual(hc.check_message(fixture, receiver="daemon"), fixture)


class TheThreeValuesAreNotTakenTest(RunRequestNamesTheRoutineCase):
    def test_t2_each_subset_sent_with_the_records_own_values_is_refused_and_kept(self):
        for names in SUBSETS:
            with self.subTest(sent=names):
                self.setUp()
                d = self.daemon()
                self.assertNotTaken(d, self.request(d, {k: RECORD[k] for k in names}), list(names))

    def test_t3_each_subset_sent_with_other_values_is_refused_the_same_way(self):
        for names in SUBSETS:
            with self.subTest(sent=names):
                self.setUp()
                d = self.daemon()
                self.assertNotTaken(d, self.request(d, {k: OTHER[k] for k in names}), list(names))

    def test_t2_the_seven_argument_form_of_the_fixture_is_refused_through_the_channel(self):
        d = self.daemon()
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        old = dict(fixture, args={**fixture["args"], **{k: RECORD[k] for k in VALUES}})
        answer = hc.DaemonEnd(PLUGIN, Granting(), runs=d.api).receive(old)
        self.assertEqual((answer["type"], answer["code"]), ("refusal", CODE), answer)
        self.assertEqual(d.starter.calls, [])

    def test_the_case_is_named_before_the_generic_argument_check(self):
        d = self.daemon()
        for broken in ({"record_id": "bad id"}, {"revision": 1.0}, {"extra": 1}):
            with self.subTest(broken=broken):
                answer = self.request(d, {"tenant": RECORD["tenant"]}, **broken)
                self.assertEqual((answer["type"], answer["code"]), ("refusal", CODE), answer)
        self.assertEqual((d.spy.asked, d.starter.calls), ([], []))

    def test_a_channel_without_the_start_path_answers_the_same_code(self):
        answer = hc.DaemonEnd(PLUGIN, Granting()).receive(
            {"type": "call", "id": 1, "name": "run.request",
             "args": {"record_kind": "routine.v1", "record_id": "morning-digest", "revision": 1,
                      "occurrence": at(1), "prompt": "p"}})
        self.assertEqual((answer["code"], answer["detail"]), (CODE, "prompt: " + WORDS))

    def test_the_daemons_own_trigger_start_with_any_of_the_three_starts_nothing(self):
        for names in SUBSETS:
            for values in (RECORD, OTHER):
                with self.subTest(sent=names, same=values is RECORD):
                    self.setUp()
                    d = self.daemon()
                    origin = {"kind": "trigger", "plugin": PLUGIN, "record_kind": "routine.v1",
                              "record_id": "morning-digest", "revision": 1, "occurrence": at(1)}
                    answer = d.api.call("run.start", {**{k: values[k] for k in names}, "client_key": "k1"},
                                        origin=origin)
                    self.assertEqual(answer, {"code": "request_invalid", "detail": CODE, "sent": list(names),
                                              "text": WORDS})
                    self.assertEqual((d.spy.asked, d.starter.calls, d.store.get("morning-digest")["used"]),
                                     ([], [], 0))
                    self.assertEqual(d.store.get("morning-digest")["last_refusal"]["code"], CODE)


class TheWordsTest(unittest.TestCase):
    def test_t4_the_words_are_one_table_entry_and_the_code_is_kept_with_the_others(self):
        self.assertEqual(r.TEXT[CODE], WORDS)
        self.assertIn(CODE, r.START_REFUSALS)
        self.assertIn(CODE, hc.REFUSAL_CODES)
        record = json.loads((REPO / "schemas/control/v1/routine.record.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(record["$defs"]["refusal"]["properties"]["code"]["enum"], list(r.START_REFUSALS))


class ThePersonsOwnStartTest(BoundsCase):
    def test_t5_run_start_from_the_person_keeps_its_tenant_engine_and_prompt(self):
        d = self.daemon()
        answer = d.api.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "the person's own"})
        self.assertEqual(answer["code"], "started", answer)
        self.assertEqual({k: d.starter.calls[0][k] for k in VALUES},
                         {"tenant": "t1", "engine": "codex", "prompt": "the person's own"})
        self.assertNotIn("origin", answer["run"])


if __name__ == "__main__":
    unittest.main()
