"""Hardening tests for approvals effects, queue lifecycle/validation, and SoundgateBarrier."""

from __future__ import annotations

import json
import sqlite3
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.approvals import effects, store
from recursion_core.approvals.effects import EffectRefused, lines_of, record_problems, text_of
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.approvals.soundgate import (
    BarrierMode, EffectClass, PrincipalKind, Reason, SoundgateBarrier, SoundgateConfigError, SoundgatePolicy, Verdict,
)

VECTORS = Path(__file__).resolve().parents[4] / "schemas" / "control" / "v1" / "vectors"
OWNER = {"kind": "owner", "id": "local"}


def _plugin_effect() -> dict:
    return {
        "schema": "csl-effect/vNext",
        "kind": "order.place",
        "plugin_id": "paper_trader",
        "run_id": "run-001",
        "connection": "conn-1",
        "scope": {
            "account": "acct-1",
            "venue": "paper",
            "contract_family": "equity",
            "adapter": "paper_v1",
            "environment": "paper",
        },
        "currency": "USD",
        "amount_minor": 100,
        "payload": {"symbol": "TEST", "qty": 1},
    }


def _engine_effect() -> dict:
    return {
        "kind": "engine_tool",
        "engine": "local",
        "session_id": None,
        "run_id": "run-1",
        "tool": "read",
        "cwd": None,
        "input": {"path": "a.txt"},
    }


class _MemoryStore:
    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript(store.DDL)
        self._tx_lock = threading.Lock()
        self.events: list = []

    def register_tables(self, *_args) -> None:
        return None

    @contextmanager
    def transaction(self):
        with self._tx_lock:
            with self.db:
                yield self

    def execute(self, *args):
        return self.db.execute(*args).fetchall()

    def append(self, event) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.db.close()


class EffectsHardeningTests(unittest.TestCase):
    def test_text_of_rejects_nonfinite_floats(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            for display in (False, True):
                with self.subTest(bad=bad, display=display):
                    with self.assertRaises(EffectRefused) as caught:
                        text_of({"n": bad}, display=display)
                    self.assertEqual(caught.exception.code, "number_out_of_range")

    def test_lines_of_validates_plugin_effect_shape_and_canonical_payload(self) -> None:
        good = _plugin_effect()
        self.assertTrue(lines_of("plugin_effect", good))
        cases = (
            ("effect", dict(good, amount_minor=-1)),
            ("effect", dict(good, scope={})),
            ("effect", dict(good, schema="other")),
            ("noncanonical_value", dict(good, payload={"n": 1.5})),
            ("noncanonical_value", dict(good, payload={"note": "caf\u00e9"})),
        )
        for code, bad in cases:
            with self.subTest(code=code):
                with self.assertRaises(EffectRefused) as caught:
                    lines_of("plugin_effect", bad)
                self.assertEqual(caught.exception.code, code)

    def test_record_problems_handles_malformed_sources_openings_and_revisions(self) -> None:
        bound = effects.bind("engine_tool", _engine_effect())
        valid = {
            "approval_id": "apr-1", "session_id": None, "run_id": "run-1", "turn_id": None,
            "source": "engine_tool", "effect": bound.effect, "digest_form": bound.digest_form,
            "digest": bound.digest, "display": [], "rendered_form": effects.LINES_FORM,
            "rendered": bound.rendered, "requested_at": "2026-12-01T00:00:00.000Z",
            "expires_at": "2026-12-01T00:15:00.000Z", "state": "pending",
            "opened_by": [{"principal": OWNER, "surface": "cli", "revision": 1, "at": "2026-12-01T00:01:00.000Z"}],
            "answered_by": None, "answer": None, "answered_at": None, "revision": 1,
        }
        self.assertEqual(record_problems(valid), [])
        for bad_opened in (1, "bad", {}, [None], [42], [{}]):
            with self.subTest(opened_by=bad_opened):
                problems = record_problems(dict(valid, opened_by=bad_opened))
                self.assertEqual(problems.count("opened_by"), 1)
        self.assertIn("opened_by", record_problems(dict(valid, revision=None)))
        self.assertIn("opened_by", record_problems(dict(valid, revision=True)))
        unhashable_source = record_problems(dict(valid, source=[]))
        self.assertIn("effect", unhashable_source)
        self.assertIn("digest_form", unhashable_source)


class QueueHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = _MemoryStore()
        self.addCleanup(self.store.close)
        self.now = 1000.0

    def test_other_queue_insert_wakes_sleeping_deadline_worker(self) -> None:
        q_worker = ApprovalQueue(clock=lambda: self.now, deadlines={"plugin_effect": 5})
        q_writer = ApprovalQueue(clock=lambda: self.now, deadlines={"plugin_effect": 5})
        q_worker.attach(self.store, declare_tables=False)
        q_writer.attach(self.store, declare_tables=False)
        entered_wait = threading.Event()
        real_wait = q_worker._wake.wait

        def observed_wait(timeout=None):
            if timeout is None:
                entered_wait.set()
            return real_wait(timeout)

        with mock.patch.object(q_worker._wake, "wait", side_effect=observed_wait):
            q_worker.start(SimpleNamespace(store=self.store))
            self.addCleanup(q_worker.stop)
            self.assertTrue(entered_wait.wait(5), "worker did not enter indefinite wait")
            self.now = 1010.0
            approval_id = q_writer.request("plugin_effect", _plugin_effect(), run_id="run-001")
            # Advance clock past deadline and verify the previously idle worker wakes and expires it.
            self.now = 1020.0
            q_writer.request("plugin_effect", dict(_plugin_effect(), amount_minor=200), run_id="run-001")
            settled = q_worker.wait(approval_id, timeout=5)
        self.assertIsNotNone(settled)
        self.assertEqual(settled["state"], "expired")

    def test_malformed_direct_answer_in_never_corrupts_or_mutates_record(self) -> None:
        queue = ApprovalQueue(clock=lambda: self.now)
        queue.attach(self.store, declare_tables=False)
        approval_id = queue.request("plugin_effect", _plugin_effect(), run_id="run-001")
        with self.store.transaction() as tx:
            opened = queue.open_in(tx, OWNER, {"approval_id": approval_id, "surface": "cli"})["approval"]
        base = {
            "approval_id": approval_id, "surface": "cli", "expected_revision": opened["revision"],
            "digest": opened["digest"], "answer": "approve",
        }
        bad_cases = (
            ("answer", dict(base, answer="invalid")),
            ("answer", dict(base, answer=None)),
            ("expected_revision", dict(base, expected_revision=True)),
            ("expected_revision", dict(base, expected_revision=1.0)),
            ("expected_revision", dict(base, expected_revision=0)),
            ("surface", dict(base, surface="bogus")),
            ("surface", dict(base, surface=["cli"])),
            ("digest", dict(base, digest="")),
            ("digest", dict(base, digest=123)),
            ("answer", {k: v for k, v in base.items() if k != "answer"}),
            ("expected_revision", {k: v for k, v in base.items() if k != "expected_revision"}),
        )
        for detail, params in bad_cases:
            with self.subTest(detail=detail, params=params):
                callbacks: list = []
                with self.store.transaction() as tx:
                    ans = queue.answer_in(tx, OWNER, params, callbacks.append)
                self.assertEqual(ans, {"code": "request_invalid", "detail": detail})
                self.assertEqual(callbacks, [])
        with self.store.transaction() as tx:
            still = store.load(tx, approval_id)
        self.assertEqual(still["state"], "pending")

    def test_unexpected_worker_termination_clears_ready_without_stopping_queue(self) -> None:
        queue = ApprovalQueue(clock=lambda: self.now)
        queue.attach(self.store, declare_tables=False)
        queue.start(SimpleNamespace(store=self.store))
        self.addCleanup(queue.stop)
        worker = queue._worker
        with mock.patch.object(queue, "sweep", side_effect=SystemExit):
            queue._wake.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(queue.ready)
        restarted = queue.start(SimpleNamespace(store=self.store))
        self.assertEqual(restarted["code"], "worker_restarted")
        self.assertTrue(queue.ready)

    def test_unattached_queue_methods_refuse_with_store_absent(self) -> None:
        queue = ApprovalQueue(clock=lambda: self.now)
        for call in (
            lambda: queue.wait("apr-1", timeout=0),
            lambda: queue.consume("apr-1", 1, "0" * 64, None),
            lambda: queue.list_page({}),
            lambda: queue.sweep(),
            lambda: queue.recover(),
        ):
            with self.assertRaises(ApprovalRefused) as caught:
                call()
            self.assertEqual(caught.exception.code, "store_absent")
        self.assertEqual(queue._done, {})
        self.assertEqual(queue._done_waiters, {})


class SoundgateHardeningTests(unittest.TestCase):
    def test_async_sink_is_refused_and_coroutine_returning_sink_cannot_allow(self) -> None:
        seen: list = []

        async def async_sink(record):
            seen.append(record)

        async def async_gen_sink(record):
            seen.append(record)
            yield record

        def gen_sink(record):
            seen.append(record)
            yield record

        class CallableAsyncGen:
            async def __call__(self, record):
                seen.append(record)
                yield record

        class CallableGen:
            def __call__(self, record):
                seen.append(record)
                yield record

        for bad_sink in (async_sink, async_gen_sink, gen_sink, CallableAsyncGen(), CallableGen()):
            with self.subTest(bad_sink=type(bad_sink).__name__):
                with self.assertRaises(SoundgateConfigError):
                    SoundgateBarrier(PrincipalKind.PLUGIN, bad_sink)

        for label, wrapper in (
            ("coroutine", lambda record: async_sink(record)),
            ("asyncgen", lambda record: async_gen_sink(record)),
            ("generator", lambda record: gen_sink(record)),
        ):
            with self.subTest(wrapper=label):
                barrier = SoundgateBarrier(PrincipalKind.REMOTE, wrapper, SoundgatePolicy(audit_timeout_s=5.0))
                self.addCleanup(lambda b=barrier: b.retire(timeout=10))
                decision = barrier.evaluate(EffectClass.WORKSPACE_WRITE, approved=True)
                self.assertEqual((decision.verdict, decision.reason), (Verdict.DENY, Reason.AUDIT_FAILED))
                self.assertFalse(barrier.release_session_hold())
                barrier.retire(timeout=10)
                snap = barrier.snapshot()
                self.assertEqual(snap.delivered, 0)
                self.assertGreaterEqual(snap.audit_failures, 2)
        self.assertEqual(seen, [])

    def test_interrupted_decision_registration_emits_override_and_cleans_waiting(self) -> None:
        records: list = []

        def sink(record):
            records.append(record)

        class InterruptOnAdd(set):
            def add(self, item):
                super().add(item)
                raise KeyboardInterrupt("interrupted")

        barrier = SoundgateBarrier(PrincipalKind.LOCAL_INTERACTIVE, sink, SoundgatePolicy(audit_timeout_s=5.0))
        self.addCleanup(lambda: barrier.retire(timeout=10))
        barrier._waiting = InterruptOnAdd()
        with self.assertRaises(KeyboardInterrupt):
            barrier.evaluate(EffectClass.PROCESS_EXEC, approved=True)
        self.assertEqual(len(barrier._waiting), 0)
        barrier.retire(timeout=10)
        self.assertEqual([(r.kind, r.refers_to) for r in records], [("decision", None), ("override", 1)])
        self.assertEqual(barrier.snapshot().pending_audit, 0)

    def test_with_mode_rejects_unhashable_principals_with_config_error(self) -> None:
        policy = SoundgatePolicy()
        for bad in ([], {}, set(), "remote", None):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(SoundgateConfigError):
                    policy.with_mode(bad, BarrierMode.PER_CALL)


if __name__ == "__main__":
    unittest.main()
