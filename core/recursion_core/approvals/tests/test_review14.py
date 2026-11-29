"""Smaller points of the approval queue, the model and the lines. Each test here is red before the change it
names and green after it, unless its docstring says it holds what must stay. Every thread a test starts is a
daemon with a bounded join; that a thread waits is shown by a latch, not by a sleep.
"""

from __future__ import annotations

import types
import unittest

from recursion_core.approvals import queue as queue_module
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


if __name__ == "__main__":
    unittest.main()
