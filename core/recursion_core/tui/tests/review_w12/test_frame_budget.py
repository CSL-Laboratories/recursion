"""Deterministic callback fence and token-during-paint regressions."""

import threading
import unittest
from unittest import mock

from recursion_core.tui.frame_budget import FrameScheduler, VirtualClock


class BudgetReviewTests(unittest.TestCase):
    def test_stop_resume_fences_dequeued_callback(self):
        parked, release = threading.Event(), threading.Event()
        calls = []
        count = 0

        def clock():
            nonlocal count
            count += 1
            if count == 2:  # after dequeue, before callback admission
                parked.set()
                if not release.wait(5):
                    raise RuntimeError("test did not release the clock")
            return 0

        scheduler = FrameScheduler(clock=clock, cost_ns_per_op=1)
        scheduler.offer("viewport", "old", 1, lambda *_: calls.append("old"))
        worker = threading.Thread(target=scheduler.run_frame)
        worker.start()
        try:
            self.assertTrue(parked.wait(5))
            scheduler.stop()
            scheduler.resume()
            release.set()
            worker.join(5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(calls, [])
        finally:
            release.set()
            worker.join(5)

    def test_stop_waits_for_admitted_callback(self):
        entered, release, waiting, stopped = (threading.Event() for _ in range(4))
        scheduler = FrameScheduler(clock=VirtualClock())

        def callback(*_):
            entered.set()
            release.wait(5)

        scheduler.offer("viewport", "busy", 1, callback)
        original = scheduler._idle.wait

        def wait(*args, **kwargs):
            waiting.set()
            return original(*args, **kwargs)

        def stop():
            scheduler.stop()
            stopped.set()

        worker = threading.Thread(target=scheduler.run_frame)
        stopper = threading.Thread(target=stop)
        with mock.patch.object(scheduler._idle, "wait", side_effect=wait):
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                stopper.start()
                self.assertTrue(waiting.wait(5))
                self.assertFalse(stopped.is_set())
                release.set()
                stopper.join(5)
                worker.join(5)
                self.assertTrue(stopped.is_set())
                self.assertFalse(worker.is_alive())
            finally:
                release.set()
                worker.join(5)
                if stopper.ident is not None:
                    stopper.join(5)

    def test_tokens_during_patch_wait_for_next_frame(self):
        scheduler = FrameScheduler(clock=VirtualClock())
        painted = []

        def paint():
            painted.append(1)
            for _ in range(3):
                scheduler.note_token()

        scheduler.on_patch = paint
        scheduler.note_token()
        for expected in range(1, 5):
            self.assertEqual(scheduler.run_frame(), 1)
            self.assertEqual(len(painted), expected)
            self.assertEqual(scheduler.pending(), 1)
        self.assertEqual(list(scheduler.frame_patches), [1, 1, 1, 1])
        scheduler.on_patch = None
        scheduler.run_frame()
        self.assertEqual(scheduler.pending(), 0)

    def test_callback_exception_releases_stop_wait(self):
        scheduler = FrameScheduler(clock=VirtualClock())

        def fail(*_):
            raise ValueError("callback failed")

        scheduler.offer("viewport", "failure", 1, fail)
        with self.assertRaises(ValueError):
            scheduler.run_frame()
        self.assertIsNone(scheduler._running)
        scheduler.stop()
