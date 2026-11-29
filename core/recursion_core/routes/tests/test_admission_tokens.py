"""A token the admission function did not make for this very run never starts it.

Each case hands a road an answer that is not the one the function made for the run the road is starting:
a spent one, another run's, another road's, one cached for several runs, a copy, one built by hand, one
whose fields were rewritten. The route service and the evaluation harness's direct arm each refuse them,
and of eight threads that spend one admission for one run exactly one starts it.

Stand-ins only: the fake launcher of the route tests and a stand-in for eval's process call; nothing is
started and nothing is sent. Every folder is a temporary folder of the test's own.
"""

import copy
import dataclasses
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import admission as adm
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_ok, request

ADMITTING = {adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED}
THREADS = 8


class Answers:
    """An admission stand-in that hands back the answer under test, whatever it is asked."""

    def __init__(self, value):
        self.value = value

    def admit(self, ask):
        return self.value(ask) if callable(self.value) else self.value


def real(run_id, road="route_service"):
    """The function's own answer for an ask of another run (or road) than the one a road will start."""
    return adm.Admission(ADMITTING).admit(adm.Ask(run_id=run_id, road=road, engine="claude_code", model="m",
                                                  connection="subscription:login-A", tenant="t", metered=True))


def route_service(admission, rid="run-B"):
    """How many launches one request makes, and its code."""
    clock = FakeClock()
    launcher = FakeLauncher([claude_ok() for _ in range(THREADS)], clock)
    service = RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *a: "x", {"PATH": "/usr/bin"})},
                           ConnectionBreaker(clock), clock, admission=admission)
    req = request()
    req["request_id"] = rid
    res = service.handle(req)
    return len(launcher.calls), res.get("code"), str(res.get("detail"))


def eval_arm(admission):
    """How many processes the direct arm starts for one trial, and what it raised."""
    from eval import arms
    with tempfile.TemporaryDirectory(prefix="admission-tokens-") as tmp:
        started = []
        task = SimpleNamespace(id="t", prompt="p", timeout_s=5.0, standin_plan=lambda: {})
        done = {"stdout": "", "stderr": "", "timed_out": False, "exit": 0, "signal": None, "seconds": 0.0}
        with mock.patch.object(arms.scratch_mod, "environment", return_value={"HOME": tmp, "PATH": "/usr/bin:/bin"}), \
                mock.patch.object(arms, "settings_in_effect", return_value=[]), \
                mock.patch.object(arms, "run_process", lambda argv, **kw: started.append(argv) or done):
            try:
                arms.DirectArm("claude_code", model="m", admission=admission).run(
                    task, Path(tmp), SimpleNamespace(tmpdir=Path(tmp)), 1)
                raised = ""
            except arms.ArmRefused as exc:
                raised = str(exc)
    return len(started), raised


class RouteServiceTokenTests(unittest.TestCase):
    def assert_not_started(self, out):
        starts, code, detail = out
        self.assertEqual(starts, 0, detail)
        self.assertEqual(code, "launch_refused", detail)
        return detail

    def test_a_spent_answer_does_not_start_another_run(self):
        answer = real("run-A")
        with adm.scope(answer):
            adm.require_admitted("route_service")
        detail = self.assert_not_started(route_service(Answers(answer), "run-B"))
        self.assertIn("admission_", detail)

    def test_another_runs_answer_does_not_start_this_run(self):
        detail = self.assert_not_started(route_service(Answers(real("run-A")), "run-B"))
        self.assertTrue(detail.startswith("admission_missing: "), detail)
        rewritten = real("run-A")
        rewritten["token"].run_id = "run-B"  # the token's fields are for reading: the kept ask decides
        self.assert_not_started(route_service(Answers(rewritten), "run-B"))

    def test_another_roads_answer_does_not_start_a_route_run(self):
        detail = self.assert_not_started(route_service(Answers(real("run-B", road="eval_direct")), "run-B"))
        self.assertTrue(detail.startswith("admission_missing: "), detail)

    def test_one_answer_cached_for_three_runs_starts_none_of_them(self):
        answer = real("run-1")
        for rid in ("run-10", "run-11", "run-12"):
            self.assert_not_started(route_service(Answers(answer), rid))

    def test_a_token_the_function_did_not_make_does_not_start_a_run(self):
        made = real("run-B")
        twin = dict(made, token=copy.copy(made["token"]))
        by_hand = {"admitted": True, "token": adm.Token(adm._MINT, "run-B", "route_service"), "code": None,
                   "reason": "", "by": "core"}
        bare = object.__new__(adm.Token)
        bare.run_id, bare.road, bare._spent, bare._lock = "run-B", "route_service", False, threading.Lock()
        for name, answer in (("a copy", twin), ("built with the mint by hand", by_hand),
                             ("made without its constructor", dict(by_hand, token=bare))):
            with self.subTest(name):
                self.assert_not_started(route_service(Answers(answer), "run-B"))

    def test_a_subclass_of_the_token_cannot_be_made(self):
        with self.assertRaises(TypeError):
            type("Sub", (adm.Token,), {"spend": lambda self: True})

    def test_a_copy_of_a_token_is_refused_at_the_process_call(self):
        answer = real("run-B", road="own_loop")
        twin = dict(answer, token=copy.copy(answer["token"]))
        with adm.scope(twin):
            with self.assertRaises(adm.AdmissionRefused) as caught:
                adm.require_admitted("own_loop", run_id="run-B")
        self.assertEqual(caught.exception.code, adm.MISSING)
        with adm.scope(answer):
            self.assertIs(adm.require_admitted("own_loop", run_id="run-B"), answer["token"])

    def test_eight_threads_spending_one_admission_for_one_run_start_it_once(self):
        # Through the route service: one answer, made by the function for this very run, handed to eight
        # requests of that run at once.
        gate, kept, lock = adm.Admission(ADMITTING), {}, threading.Lock()

        def once(ask):
            with lock:
                if "answer" not in kept:
                    kept["answer"] = gate.admit(ask)
                return kept["answer"]

        clock = FakeClock()
        launcher = FakeLauncher([claude_ok() for _ in range(THREADS)], clock)
        service = RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *a: "x", {"PATH": "/usr/bin"})},
                               ConnectionBreaker(clock), clock, admission=Answers(once))
        barrier, results = threading.Barrier(THREADS), []

        def go():
            barrier.wait(10)
            req = request()
            req["request_id"] = "run-8"
            results.append(service.handle(req)["code"])

        workers = [threading.Thread(target=go) for _ in range(THREADS)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual(len(results), THREADS)
        self.assertEqual(len(launcher.calls), 1, results)
        self.assertEqual(results.count("launch_refused"), THREADS - 1, results)
        # At the process call: eight threads hold the one token for one run; one of them spends it.
        answer = real("run-9", road="route_process")
        barrier, spent = threading.Barrier(THREADS), []

        def spend():
            with adm.scope(answer):
                barrier.wait(10)
                try:
                    adm.require_admitted("route_process", run_id="run-9")
                    spent.append("started")
                except adm.AdmissionRefused as exc:
                    spent.append(exc.code)

        workers = [threading.Thread(target=spend) for _ in range(THREADS)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual(sorted(spent), sorted(["started"] + [adm.SPENT] * (THREADS - 1)))


class EvalArmTokenTests(unittest.TestCase):
    def test_a_copy_made_before_the_first_use_does_not_start_a_second_eval_process(self):
        gate, twins = adm.Admission(ADMITTING), []

        def admit_and_copy(ask):
            answer = gate.admit(ask)
            twins.append(dict(answer, token=copy.copy(answer["token"])))
            return answer

        self.assertEqual(eval_arm(Answers(admit_and_copy)), (1, ""))
        starts, raised = eval_arm(Answers(twins[0]))
        self.assertEqual(starts, 0, raised)
        self.assertIn("admission_missing", raised)

    def test_a_token_made_without_its_constructor_does_not_start_an_eval_process(self):
        bare = object.__new__(adm.Token)
        bare.run_id, bare.road, bare._spent, bare._lock = "eval-t-1", "eval_direct", False, threading.Lock()
        starts, raised = eval_arm(Answers({"admitted": True, "token": bare, "code": None, "reason": "", "by": "core"}))
        self.assertEqual(starts, 0, raised)

    def test_another_eval_runs_answer_is_refused_and_starts_nothing(self):
        gate = adm.Admission(ADMITTING)
        starts, raised = eval_arm(Answers(lambda ask: gate.admit(dataclasses.replace(ask, run_id="eval-t-2"))))
        self.assertEqual(starts, 0, raised)
        self.assertIn(": admission_missing: ", raised)


class SeveralAsksOfOneRunTests(unittest.TestCase):
    """One run may be asked for more than once (a fallback attempt after a refused engine): each admitted ask
    has a token of its own, each spent once, and a later ask never takes the place of an earlier one."""

    @staticmethod
    def ask(attempt):
        return adm.Ask(run_id="run-F", road="route_process", engine="claude_code", model="m",
                       connection="subscription:login-A", tenant="t", metered=True, attempt=attempt)

    def spend(self, answer):
        with adm.scope(answer):
            try:
                adm.require_admitted("route_process", run_id="run-F")
                return "started"
            except adm.AdmissionRefused as exc:
                return exc.code

    def test_two_admitted_asks_of_one_run_each_start_once(self):
        gate = adm.Admission(ADMITTING)
        first, second = gate.admit(self.ask(0)), gate.admit(self.ask(1))
        self.assertTrue(adm.read_answer(first, self.ask(0))["admitted"])
        self.assertTrue(adm.read_answer(second, self.ask(1))["admitted"])
        self.assertEqual([self.spend(first), self.spend(second)], ["started", "started"])
        for answer in (first, second):
            self.assertIn(self.spend(answer), (adm.SPENT, adm.MISSING))

    def test_eight_threads_spending_two_tokens_of_one_run_start_it_twice(self):
        gate = adm.Admission(ADMITTING)
        answers = (gate.admit(self.ask(0)), gate.admit(self.ask(1)))
        barrier, results = threading.Barrier(THREADS), []

        def go(answer):
            barrier.wait(10)
            results.append(self.spend(answer))

        workers = [threading.Thread(target=go, args=(answers[i % 2],)) for i in range(THREADS)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual(results.count("started"), 2, results)
        self.assertEqual(results.count(adm.SPENT), THREADS - 2, results)


if __name__ == "__main__":
    unittest.main()
