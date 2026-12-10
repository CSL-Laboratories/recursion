"""The approval gate on the event store, asked again by a store subscriber, and two gates on one store at once.

The event store tells its subscribers of a commit on the committing thread, once that commit has ended. A
subscriber that asks the gate how a run stands, or whether a digest was refused, while the gate's call is still
running must be answered, and the gate's call must return. Each case runs on the shared fake of the event store
(``events.db.FakeStore``) and on the real ``EventStore`` over a file in a temporary folder the test makes. Every
call that could hang runs on a worker thread joined with a bound, so a hang ends as a failure, never as a stuck
run; a store whose call hung is left as it is, not closed. Threads only; no process is started.
"""

from __future__ import annotations

import pathlib
import shutil
import tempfile
import threading
import unittest

from recursion_core.plugin_security import ApprovalGate, Refused
from recursion_core.plugin_security import approval as gate_module
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN, Clock, authenticate, effect

BOUND = 5  # seconds: the bound on a call that would hang; a figure of this test, never of the gate
KINDS = ("fake", "real")


def _run(run_id: str, intent: str) -> dict:
    return effect(kind="note.post", amount=0, run_id=run_id, payload={"intent": intent})


def _has_fcntl() -> bool:
    try:
        import fcntl  # noqa: F401 - the real event store takes its writer lock with it
    except ImportError:
        return False
    return True


def _rows(store) -> dict:
    with store.transaction() as tx:
        return {approval_id: state for approval_id, state
                in tx.execute("SELECT approval_id, state FROM approvals_records")}


class _OnBothStores(unittest.TestCase):
    def setUp(self) -> None:
        self.stuck = False

    def store(self, kind: str):
        """A store of this kind and its clock; it is closed at the end unless a call on it hung."""
        from recursion_core.events.db import EventStore, FakeStore
        clock = Clock()
        if kind == "fake":
            store, folder = FakeStore(clock=lambda: float(clock.now)), None
        else:
            if not _has_fcntl():
                self.skipTest("the real event store runs where fcntl does")
            folder = tempfile.mkdtemp(prefix="gate-reentry-")
            store = EventStore(pathlib.Path(folder) / "events.db", clock=lambda: float(clock.now))

        def close() -> None:
            if self.stuck:
                return  # a thread still waits inside this store: closing it could wait as well
            store.close()
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)

        self.addCleanup(close)
        return store, clock

    def gate(self, store, clock, drawn: list, **figures) -> ApprovalGate:
        return ApprovalGate(lambda approval_id, digest, raw: drawn.append(approval_id), authenticate, clock,
                            store=store, **figures)

    def returns(self, call):
        """``call()`` on a worker thread joined with the bound: ("ok", value), ("refused", code) or ("raised",
        type name); a call still running at the bound fails the test."""
        out: list = []

        def work() -> None:
            try:
                out.append(("ok", call()))
            except Refused as refused:
                out.append(("refused", refused.code))
            except BaseException as exc:  # noqa: BLE001 - reported to the test, never left on the thread
                out.append(("raised", type(exc).__name__))

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        worker.join(BOUND)
        if worker.is_alive():
            self.stuck = True
            self.fail(f"the call did not return within {BOUND} seconds: the gate waits on itself while a store "
                      "subscriber asks it")
        return out[0]

    def listen(self, store, ask) -> list:
        """Subscribe ``ask`` to the store; each commit it is told of appends what the gate answered it."""
        heard: list = []

        def subscriber(events) -> None:
            try:
                heard.append(ask())
            except BaseException as exc:  # noqa: BLE001 - what the subscriber met is what the test reads
                heard.append(("raised", type(exc).__name__))

        unsubscribe = store.subscribe(subscriber)
        self.addCleanup(lambda: None if self.stuck else unsubscribe())
        return heard


class ASubscriberThatAsksTheGateTests(_OnBothStores):
    def test_a_request_returns_while_a_subscriber_asks_how_the_run_stands(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                heard = self.listen(store, lambda: gate.run_state("run-1"))
                result = self.returns(lambda: gate.request(_run("run-1", "a")))
                self.assertEqual(result[0], "ok", result)
                approval_id = result[1][0]
                self.assertEqual(drawn, [approval_id])
                self.assertEqual(heard[0], {"state": "waiting_approval", "approval_id": approval_id,
                                            "says": gate_module.SAYS["waiting_approval"]})

    def test_a_request_returns_while_a_subscriber_asks_whether_its_digest_was_refused(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                digest = gate_module.effect_digest(_run("run-1", "a"))
                heard = self.listen(store, lambda: gate.is_vetoed(digest))
                result = self.returns(lambda: gate.request(_run("run-1", "a")))
                self.assertEqual(result, ("ok", (drawn[0], digest)))
                self.assertEqual(heard[0], False)

    def test_an_approving_decision_returns_while_a_subscriber_asks_how_the_run_stands(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                approval_id, digest = gate.request(_run("run-1", "a"))
                heard = self.listen(store, lambda: gate.run_state("run-1"))
                result = self.returns(lambda: gate.decide(approval_id, digest, OPERATOR_TOKEN, True))
                self.assertEqual(result, ("ok", "approved"))
                self.assertEqual(drawn, [approval_id])
                self.assertEqual(heard[0], None)  # approved and not yet ended: the run does not wait
                self.assertEqual(_rows(store)[approval_id], "approved")

    def test_a_vetoing_decision_returns_while_a_subscriber_asks_whether_the_digest_was_refused(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                approval_id, digest = gate.request(_run("run-1", "a"))
                heard = self.listen(store, lambda: gate.is_vetoed(digest))
                result = self.returns(lambda: gate.decide(approval_id, digest, OPERATOR_TOKEN, False))
                self.assertEqual(result, ("ok", "vetoed"))
                self.assertEqual(drawn, [approval_id])
                self.assertEqual(heard[0], True)

    def test_a_read_past_the_deadline_that_writes_the_expiry_returns_while_a_subscriber_asks(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                approval_id, _ = gate.request(_run("run-1", "a"))
                heard = self.listen(store, lambda: gate.run_state("run-1"))
                clock.now += gate_module.APPROVAL_DEADLINE_SECONDS
                stalled = {"state": "stalled", "approval_id": approval_id, "says": gate_module.SAYS["stalled"]}
                self.assertEqual(self.returns(lambda: gate.run_state("run-1")), ("ok", stalled))
                self.assertEqual(drawn, [approval_id])
                self.assertEqual(heard[0], stalled)
                self.assertEqual(_rows(store)[approval_id], "expired")

    def test_a_take_past_the_deadline_that_writes_the_expiry_returns_while_a_subscriber_asks(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                approval_id, digest = gate.request(_run("run-1", "a"))
                gate.decide(approval_id, digest, OPERATOR_TOKEN, True)
                heard = self.listen(store, lambda: gate.run_state("run-1"))
                clock.now += gate_module.APPROVAL_DEADLINE_SECONDS
                result = self.returns(lambda: gate.take(approval_id, _run("run-1", "a")))
                self.assertEqual(result, ("refused", "approval_expired"))
                self.assertEqual(heard[0], {"state": "stalled", "approval_id": approval_id,
                                            "says": gate_module.SAYS["stalled"]})
                self.assertEqual(_rows(store)[approval_id], "expired")


class ASubscriberThatWritesThroughTheGateTests(_OnBothStores):
    """A subscriber that asks, answers or takes once through the same gate, from inside each kind of call."""

    def once(self, store, call) -> list:
        """Subscribe ``call`` for the first commit the store tells of only; what it answered is listed."""
        told: list = []

        def first():
            told.append(None)
            return call() if len(told) == 1 else None

        return self.listen(store, first)

    def test_a_request_returns_while_a_subscriber_makes_another_request(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gate = self.gate(store, clock, drawn)
                answered = self.once(store, lambda: gate.request(_run("run-2", "b")))
                result = self.returns(lambda: gate.request(_run("run-1", "a")))
                self.assertEqual(result[0], "ok", result)
                inner = answered[0][0]
                self.assertEqual(sorted(drawn), sorted([result[1][0], inner]))
                self.assertEqual(_rows(store), {result[1][0]: "pending", inner: "pending"})

    def test_a_decision_returns_while_a_subscriber_answers_another_approval(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                gate = self.gate(store, clock, [])
                first, first_digest = gate.request(_run("run-1", "a"))
                second, second_digest = gate.request(_run("run-2", "b"))
                answered = self.once(store, lambda: gate.decide(second, second_digest, OPERATOR_TOKEN, True))
                result = self.returns(lambda: gate.decide(first, first_digest, OPERATOR_TOKEN, True))
                self.assertEqual(result, ("ok", "approved"))
                self.assertEqual(answered[0], "approved")
                self.assertEqual(_rows(store), {first: "approved", second: "approved"})

    def test_a_take_that_writes_an_expiry_returns_while_a_subscriber_takes_another_approval(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                gate = self.gate(store, clock, [])
                late, late_digest = gate.request(_run("run-1", "a"))
                gate.decide(late, late_digest, OPERATOR_TOKEN, True)
                clock.now += gate_module.APPROVAL_DEADLINE_SECONDS
                live, live_digest = gate.request(_run("run-2", "b"))
                gate.decide(live, live_digest, OPERATOR_TOKEN, True)
                answered = self.once(store, lambda: gate.take(live, _run("run-2", "b")))
                result = self.returns(lambda: gate.take(late, _run("run-1", "a")))
                self.assertEqual(result, ("refused", "approval_expired"))
                self.assertEqual(answered[0], live_digest)
                self.assertEqual(_rows(store), {late: "expired", live: "consumed"})


class TwoGatesOnOneStoreTests(_OnBothStores):
    """With a store the gate's lock is not taken: the store's transaction alone keeps two calls apart."""

    PAIRS = 16

    def test_two_gates_answering_the_same_approvals_at_once_decide_each_once(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                first = self.gate(store, clock, drawn)
                second = self.gate(store, clock, drawn, declare_tables=False)
                asked = [first.request(_run("run-1", f"i{n}")) for n in range(self.PAIRS)]
                start = threading.Barrier(2 * self.PAIRS)
                answers: dict = {}
                guard = threading.Lock()

                def answer(gate, approval_id, digest, approve) -> None:
                    start.wait(BOUND)
                    try:
                        got = ("ok", gate.decide(approval_id, digest, OPERATOR_TOKEN, approve))
                    except Refused as refused:
                        got = ("refused", refused.code)
                    with guard:
                        answers.setdefault(approval_id, []).append(got)

                threads = [threading.Thread(target=answer, args=(gate, approval_id, digest, approve), daemon=True)
                           for approval_id, digest in asked
                           for gate, approve in ((first, True), (second, False))]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(BOUND)
                if any(thread.is_alive() for thread in threads):
                    self.stuck = True
                    self.fail(f"a decision did not return within {BOUND} seconds")
                rows = _rows(store)
                for approval_id, _ in asked:
                    got = sorted(answers[approval_id])
                    self.assertEqual(len(got), 2, got)
                    self.assertEqual(got[1], ("refused", "approval_already_decided"), got)
                    self.assertEqual(got[0][0], "ok", got)
                    self.assertEqual(rows[approval_id], got[0][1])  # the one answer given is the one kept

    def test_two_gates_requesting_at_once_lose_no_request(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock = self.store(kind)
                drawn: list = []
                gates = (self.gate(store, clock, drawn), self.gate(store, clock, drawn, declare_tables=False))
                start = threading.Barrier(2 * self.PAIRS)
                made: list = []
                guard = threading.Lock()

                def ask(gate, intent) -> None:
                    start.wait(BOUND)
                    approval_id, _ = gate.request(_run("run-1", intent))
                    with guard:
                        made.append(approval_id)

                threads = [threading.Thread(target=ask, args=(gates[n % 2], f"r{n}"), daemon=True)
                           for n in range(2 * self.PAIRS)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(BOUND)
                if any(thread.is_alive() for thread in threads):
                    self.stuck = True
                    self.fail(f"a request did not return within {BOUND} seconds")
                self.assertEqual(len(made), 2 * self.PAIRS)
                self.assertEqual(len(set(made)), 2 * self.PAIRS)
                self.assertEqual(sorted(drawn), sorted(made))
                self.assertEqual({approval_id: _rows(store)[approval_id] for approval_id in made},
                                 dict.fromkeys(made, "pending"))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
