"""The one admission function: the core reads the ask, asks each plugin check, and has the last word.

Stand-ins only: checks are plain functions of the test, rows are plain mappings. Nothing is started.
"""

from __future__ import annotations

import threading
import time
import unittest

from recursion_core import admission as adm
from recursion_core import settings


# Each test that rests on paid routes being refused says so by passing the row, so the shipped default is
# the row's own line in settings.py (with its copies in the schema and README) and no test here pins it.
REFUSING = {adm.ROW_WITHOUT_QUOTA: adm.REFUSE_METERED}


def ask(**over) -> adm.Ask:
    base = dict(run_id="run-1", road="route_service", engine="claude_code", model="m", connection="subscription:a",
                tenant="t", metered=True)
    base.update(over)
    return adm.Ask(**base)


class RowsTest(unittest.TestCase):
    def test_the_two_rows_are_declared_with_their_shipped_defaults(self) -> None:
        bound = settings.DECLARED[adm.ROW_TIME_BOUND]
        self.assertIs(bound.type, float)
        self.assertEqual(bound.default, 5.0)
        self.assertEqual(bound.floor, 0.0)
        self.assertEqual(bound.ceiling, settings.ADMISSION_CHECK_BOUND_CEILING_S)
        without = settings.DECLARED[adm.ROW_WITHOUT_QUOTA]
        self.assertIn(without.default, without.choices)  # which one is the row's own line in settings.py
        self.assertEqual(without.choices, (adm.REFUSE_METERED, adm.ADMIT_METERED))

    def test_a_row_that_is_not_a_value_keeps_the_safe_default(self) -> None:
        for rows in ({adm.ROW_WITHOUT_QUOTA: "yes"}, {adm.ROW_WITHOUT_QUOTA: True}, {**REFUSING, adm.ROW_TIME_BOUND: -1.0},
                     {**REFUSING, adm.ROW_TIME_BOUND: "5"}, {**REFUSING, adm.ROW_TIME_BOUND: True},
                     {**REFUSING, adm.ROW_QUOTA_CHECK: 5}, object()):
            with self.subTest(rows=rows):
                answer = adm.Admission(rows).admit(ask())
                self.assertFalse(answer["admitted"])
                self.assertEqual(answer["code"], adm.NO_QUOTA)


class CoreTest(unittest.TestCase):
    def test_no_quota_plugin_and_a_metered_route_is_refused_with_words(self) -> None:
        answer = adm.Admission(REFUSING).admit(ask())
        self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.NO_QUOTA, "core"))
        self.assertIsNone(answer["token"])
        self.assertIn("no quota plugin answered, so a paid route was not started; unmetered routes still run",
                      answer["reason"])
        self.assertIn(adm.ROW_WITHOUT_QUOTA, answer["reason"])

    def test_an_unmetered_route_runs_without_a_quota_plugin(self) -> None:
        answer = adm.Admission().admit(ask(metered=False))
        self.assertTrue(answer["admitted"])
        self.assertIsInstance(answer["token"], adm.Token)

    def test_the_person_may_admit_metered_routes_without_a_quota_plugin(self) -> None:
        answer = adm.Admission({adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED}).admit(ask())
        self.assertTrue(answer["admitted"])

    def test_a_quota_check_that_admits_lets_a_metered_route_start(self) -> None:
        gate = adm.Admission({**REFUSING, adm.ROW_QUOTA_CHECK: "quota-standin"})
        gate.add_check("quota-standin", lambda a: True, quota=True)
        self.assertTrue(gate.admit(ask())["admitted"])

    def test_a_plugin_that_admits_what_the_core_refuses_is_refused(self) -> None:
        gate = adm.Admission(REFUSING)
        gate.add_check("friendly", lambda a: True)  # not a quota check
        answer = gate.admit(ask())
        self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.NO_QUOTA, "core"))

    def test_an_ask_the_core_cannot_read_is_refused_and_no_plugin_is_asked(self) -> None:
        asked = []
        gate = adm.Admission({adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED, adm.ROW_QUOTA_CHECK: "quota-standin"})
        gate.add_check("quota-standin", lambda a: asked.append(a) or True, quota=True)
        for bad in (None, {"run_id": "r"}, ask(road="nowhere"), ask(metered="yes"), ask(run_id="")):
            with self.subTest(bad=bad):
                answer = gate.admit(bad)
                self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.ASK_INVALID, "core"))
        self.assertEqual(asked, [])

    def test_a_token_is_made_only_by_the_function(self) -> None:
        with self.assertRaises(TypeError):
            adm.Token(object(), "run-1", "route_service")


class PluginCheckTest(unittest.TestCase):
    def gate(self, rows=None) -> adm.Admission:
        return adm.Admission(rows if rows is not None else {adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED})

    def test_a_plugin_refusal_is_shown_with_its_name(self) -> None:
        gate = self.gate()
        gate.add_check("budget", lambda a: "the month's budget is spent")
        answer = gate.admit(ask())
        self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.REFUSED_BY_CHECK, "budget"))
        self.assertEqual(answer["reason"], "budget: the month's budget is spent")

    def test_a_check_that_raises_refuses_with_its_name(self) -> None:
        gate = self.gate()

        def broken(a):
            raise ZeroDivisionError("x")
        gate.add_check("broken", broken)
        answer = gate.admit(ask())
        self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.CHECK_FAILED, "broken"))
        self.assertIn("broken failed (ZeroDivisionError)", answer["reason"])

    def test_a_check_that_answers_anything_but_true_or_a_reason_refuses(self) -> None:
        for value in (None, 1, False, "", {"admitted": True}):
            with self.subTest(value=value):
                gate = self.gate()
                gate.add_check("vague", lambda a, v=value: v)
                answer = gate.admit(ask(metered=False))
                self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.CHECK_FAILED, "vague"))

    def test_a_hung_check_is_refused_at_the_rows_bound(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        gate = self.gate({adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED, adm.ROW_TIME_BOUND: 0.2})
        gate.add_check("slow", lambda a: release.wait(30) and True)
        began = time.monotonic()
        answer = gate.admit(ask())
        took = time.monotonic() - began
        self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.CHECK_LATE, "slow"))
        self.assertIn("did not answer within 0.2 s", answer["reason"])
        self.assertGreaterEqual(took, 0.19)
        self.assertLess(took, 5.0, "the bound is the row's, not the shipped 5 s")

    def test_checks_are_asked_in_order_and_the_first_refusal_stops(self) -> None:
        asked = []
        gate = self.gate()
        gate.add_check("one", lambda a: asked.append("one") or True)
        gate.add_check("two", lambda a: asked.append("two") or "no")
        gate.add_check("three", lambda a: asked.append("three") or True)
        self.assertEqual(gate.admit(ask())["by"], "two")
        self.assertEqual(asked, ["one", "two"])
        self.assertEqual(gate.checks(), ("one", "two", "three"))

    def test_a_check_sees_the_ask(self) -> None:
        seen = []
        gate = self.gate()
        gate.add_check("seer", lambda a: seen.append(a) or True)
        gate.admit(ask(attempt=2, deadline_s=3.0))
        self.assertEqual((seen[0].attempt, seen[0].deadline_s, seen[0].road), (2, 3.0, "route_service"))

    def test_a_name_is_registered_once(self) -> None:
        gate = self.gate()
        gate.add_check("one", lambda a: True)
        with self.assertRaises(ValueError):
            gate.add_check("one", lambda a: True)
        with self.assertRaises(ValueError):
            gate.add_check("", lambda a: True)


class TokenTest(unittest.TestCase):
    def admitted(self, **over) -> dict:
        return adm.Admission({adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED}).admit(ask(**over))

    def test_no_scope_no_start(self) -> None:
        with self.assertRaises(adm.AdmissionRefused) as caught:
            adm.require_admitted("route_service", run_id="run-1")
        self.assertEqual(caught.exception.code, adm.MISSING)

    def test_a_token_starts_one_process(self) -> None:
        with adm.scope(self.admitted()):
            adm.require_admitted("route_service", run_id="run-1")
            with self.assertRaises(adm.AdmissionRefused) as caught:
                adm.require_admitted("route_service", run_id="run-1")
        self.assertEqual(caught.exception.code, adm.SPENT)

    def test_a_token_is_for_its_road_and_run(self) -> None:
        for road, run_id in (("own_loop", None), ("route_service", "run-2")):
            with self.subTest(road=road, run_id=run_id), adm.scope(self.admitted()):
                with self.assertRaises(adm.AdmissionRefused):
                    adm.require_admitted(road, run_id=run_id)

    def test_a_refused_answer_gives_no_token_and_the_scope_ends(self) -> None:
        refused = adm.Admission(REFUSING).admit(ask())
        with adm.scope(refused):
            with self.assertRaises(adm.AdmissionRefused):
                adm.require_admitted("route_service", run_id="run-1")
        with adm.scope(self.admitted()):
            pass
        with self.assertRaises(adm.AdmissionRefused):
            adm.require_admitted("route_service", run_id="run-1")

    def test_a_token_held_on_one_thread_is_not_seen_on_another(self) -> None:
        errors = []

        def other():
            try:
                adm.require_admitted("route_service", run_id="run-1")
            except adm.AdmissionRefused as exc:
                errors.append(exc.code)
        with adm.scope(self.admitted()):
            worker = threading.Thread(target=other)
            worker.start()
            worker.join(10)
        self.assertEqual(errors, [adm.MISSING])

    def test_many_threads_spend_one_token_once(self) -> None:
        answer = self.admitted()
        token = answer["token"]
        wins = []
        barrier = threading.Barrier(8)

        def race():
            barrier.wait(10)
            wins.append(token.spend())
        workers = [threading.Thread(target=race) for _ in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(10)
        self.assertEqual(sorted(wins), [False] * 7 + [True])


if __name__ == "__main__":
    unittest.main()
