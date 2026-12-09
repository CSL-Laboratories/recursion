"""Smaller points of the approval queue, the model and the lines. Each test here is red before the change it
names and green after it, unless its docstring says it holds what must stay. Every thread a test starts is a
daemon with a bounded join; that a thread waits is shown by a latch, not by a sleep.
"""

from __future__ import annotations

import threading
import types
import unittest
from unittest import mock

from recursion_core.approvals import effects, model
from recursion_core.approvals import queue as queue_module
from recursion_core.approvals import store as rows
from recursion_core.approvals.tests.test_queue import needs_fakes
from recursion_core.approvals.tests.test_review1 import _Base

BOUND = 10  # seconds: the bound on a broken test, never a figure of the queue


def _context(store) -> types.SimpleNamespace:
    return types.SimpleNamespace(store=store)


@needs_fakes
class StopDuringTheBacklogTests(_Base):
    def test_a_stop_while_the_start_offers_its_backlog_makes_the_start_say_stopped(self) -> None:
        queue = self.queue
        self.plugin_request()
        self.plugin_request()  # two requests no surface took: the start offers both, once its worker runs
        offered: list = []

        def stopper(record) -> None:
            offered.append(record["approval_id"])
            queue.stop()  # a subscriber may stop the queue: the start it runs inside publishes nothing after it

        queue.subscribe_requested(stopper)
        answer = queue.start(_context(self.store))
        self.assertEqual(answer, {"code": "stopped", "says": queue_module.START_SAYS["stopped"]})
        self.assertEqual(len(offered), 1, "the start went on offering after the queue was stopped")
        self.assertFalse(queue.ready)
        self.assertFalse(queue._worker_alive())


@needs_fakes
class SetAsideWakesItsWaitersTests(_Base):
    def test_a_waiter_of_a_row_the_sweep_sets_aside_returns_none(self) -> None:
        queue = self.queue
        approval_id = self.plugin_request()
        read, outcome = threading.Event(), []
        real_load = rows.load
        waiter: list = []

        def load(tx, wanted):
            held = real_load(tx, wanted)
            if waiter and threading.current_thread() is waiter[0] and wanted == approval_id:
                read.set()  # the waiter has read the row as pending: from here it waits on its event
            return held

        def wait() -> None:
            try:
                outcome.append(queue.wait(approval_id))  # no timeout: only the queue can end this wait
            except BaseException as exc:  # noqa: BLE001 - kept for the assertion below
                outcome.append(type(exc).__name__)

        thread = threading.Thread(target=wait, daemon=True)
        waiter.append(thread)

        def let_go() -> None:  # a waiter left waiting (red) is woken, so no thread outlives the test
            event = queue._done.get(approval_id)
            if event is not None:
                event.set()
            thread.join(BOUND)

        with mock.patch.object(rows, "load", load):
            thread.start()
            self.addCleanup(let_go)
            self.assertTrue(read.wait(BOUND))
            with self.store.transaction() as tx:
                tx.execute("UPDATE approvals_records SET record = ? WHERE approval_id = ?", ("{broken", approval_id))
            self.clock.now += 10 ** 7  # its deadline has passed: the sweep finds the row and cannot read it
            with self.assertLogs(queue_module.log, "ERROR"):
                self.assertEqual(queue.sweep(), [])
            thread.join(BOUND)
        self.assertFalse(thread.is_alive(), "the waiter of a row set aside was never woken")
        self.assertEqual(outcome, [None])


@needs_fakes
class ConsumeRevisionTypeTests(_Base):
    def approved_record(self) -> dict:
        approval_id = self.plugin_request()
        self.approve(approval_id)
        with self.store.transaction() as tx:
            record = rows.load(tx, approval_id)
        self.assertEqual(record["state"], "approved")
        return record

    def test_a_revision_that_is_not_an_int_is_refused_even_when_it_compares_equal(self) -> None:
        record = self.approved_record()
        for revision in (record["revision"] == 1, float(record["revision"])):
            with self.subTest(revision=revision):
                self.assertEqual(revision, record["revision"])  # equal by value, not the same type
                with self.assertRaises(model.ApprovalRefused) as refused:
                    model.consume(record, None, revision, record["digest"], None)
                self.assertEqual(refused.exception.code, "approval_mismatch")

    def test_the_int_revision_is_consumed(self) -> None:
        """What must stay."""
        record = self.approved_record()
        self.assertEqual(model.consume(record, None, record["revision"], record["digest"], None)["state"], "consumed")


class ContinuationLineTests(unittest.TestCase):
    def test_a_continuation_line_is_its_piece_after_two_spaces_within_the_line_cap(self) -> None:
        """What must stay: the published rules (``conformance/rules.py``) cut the text into pieces of
        ``LINE_PIECE`` characters and start each continuation line with two spaces, so such a line holds up to
        ``LINE_PIECE`` + 2 characters, inside ``LINE_MAX``. The core draws the same lines; the words say so."""
        text = "a" * (2 * effects.LINE_PIECE)
        lines = effects._wrap(text, "untrusted")
        self.assertEqual([len(line["text"]) for line in lines], [effects.LINE_PIECE, effects.LINE_PIECE + 2])
        self.assertTrue(all(len(line["text"]) <= effects.LINE_MAX for line in lines))
        self.assertTrue(lines[1]["text"].startswith("  "))
        self.assertEqual("".join([lines[0]["text"]] + [line["text"][2:] for line in lines[1:]]), text)
        self.assertIn("4,002", effects.__doc__)


if __name__ == "__main__":
    unittest.main()
