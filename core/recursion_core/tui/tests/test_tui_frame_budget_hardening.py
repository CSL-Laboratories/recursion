"""Hardening tests for 120 Hz FrameScheduler invariants and EventLog atomicity/UTF-8 serialization."""

from __future__ import annotations

import threading
import unittest
from unittest import mock

from recursion_core.tui import events, frame_budget as fb
from recursion_core.tui import frame_oracle as fo


class FrameBudgetHardeningTests(unittest.TestCase):
    def test_reentrant_run_frame_is_refused_and_preserves_running_guard(self) -> None:
        sched = fb.FrameScheduler(clock=fb.VirtualClock(), budget_ops=1)
        entered = threading.Event()
        release = threading.Event()
        inner_errors: list = []

        def outer(_offset: int, _count: int) -> None:
            try:
                sched.run_frame()
            except RuntimeError as exc:
                inner_errors.append(str(exc))
            entered.set()
            release.wait(5)

        sched.offer(fb.INPUT_ECHO, "outer", 1, outer)
        sched.offer(fb.VIEWPORT, "inner", 1, lambda *_: None)
        presenter = threading.Thread(target=sched.run_frame)
        presenter.start()
        self.assertTrue(entered.wait(5))
        stop_done = threading.Event()
        stopper = threading.Thread(target=lambda: (sched.stop(), stop_done.set()))
        stopper.start()
        self.assertFalse(stop_done.wait(0.05), "stop returned while outer callback was still active")
        release.set()
        presenter.join(5)
        stopper.join(5)
        self.assertTrue(stop_done.is_set())
        self.assertEqual(inner_errors, ["frame already in progress"])
        self.assertEqual(list(sched.frame_ops), [1])
        self.assertEqual(sched._slot_spent, 1)

    def test_deferred_patch_does_not_block_runnable_viewport_work(self) -> None:
        sched = fb.FrameScheduler(clock=fb.VirtualClock())
        order: list = []

        def on_patch() -> None:
            order.append("patch")
            sched.note_token()
            sched.offer(fb.VIEWPORT, "draw", 1, lambda *_: order.append("draw"))
            sched.offer(fb.PREFETCH, "later", 1, lambda *_: order.append("later"))
            sched.offer(fb.HOUSEKEEPING, "last", 1, lambda *_: order.append("last"))

        sched.on_patch = on_patch
        sched.note_token()
        sched.run_frame()
        self.assertEqual(order, ["patch", "draw", "later", "last"])
        self.assertEqual(list(sched.frame_patches), [1])
        self.assertEqual(sched.pending(), 1)
        sched.on_patch = lambda: order.append("patch2")
        sched.run_frame()
        self.assertEqual(order[-1], "patch2")

    def test_retired_patch_does_not_clear_resumed_epoch_coalescing_flag(self) -> None:
        sched = fb.FrameScheduler(clock=fb.VirtualClock())
        entered = threading.Event()
        release = threading.Event()
        orig_patch = sched._patch

        def slow_patch(offset: int, count: int) -> None:
            entered.set()
            release.wait(5)
            orig_patch(offset, count)

        sched._patch = slow_patch
        sched.note_token()
        presenter = threading.Thread(target=sched.run_frame)
        presenter.start()
        self.assertTrue(entered.wait(5))
        stopper = threading.Thread(target=sched.stop)
        stopper.start()
        # Wait until epoch 1 is retired and stop is waiting for the in-flight patch.
        while sched.active is not None:
            threading.Event().wait(0.001)
        e2 = sched.resume()
        self.assertEqual(e2, 2)
        self.assertTrue(sched.note_token(epoch=e2))
        release.set()
        presenter.join(5)
        stopper.join(5)
        # Second token in epoch 2 must coalesce into the already-queued epoch 2 patch.
        self.assertTrue(sched.note_token(epoch=e2))
        self.assertEqual(sched.pending(), 1)
        self.assertEqual(sched.coalesced, 1)
        self.assertEqual(sched.run_frame(), 1)
        self.assertEqual(sched.run_frame(), 0)

    def test_stats_snapshot_during_in_flight_frame_stays_oracle_consistent(self) -> None:
        clock = fb.VirtualClock()
        sched = fb.FrameScheduler(clock=clock, budget_ops=16)
        for _ in range(18):
            sched.run_frame()
            clock.advance(fb.SLOT_NS_120HZ)
        clock.advance(fb.SLOT_NS_120HZ)  # one skipped slot before frame 19
        entered = threading.Event()
        release = threading.Event()

        def hold(_offset: int, _count: int) -> None:
            entered.set()
            release.wait(5)

        sched.offer(fb.INPUT_ECHO, "hold", 1, hold)
        presenter = threading.Thread(target=sched.run_frame)
        presenter.start()
        self.assertTrue(entered.wait(5))
        mid = sched.stats()
        release.set()
        presenter.join(5)
        after = sched.stats()
        self.assertEqual((mid["attempts"], mid["skipped"]), (18, 0))
        self.assertEqual((after["attempts"], after["skipped"]), (19, 1))
        results = b'{"id": "U3.1", "verdict": "PASS", "ms": 1}\n'
        for sample in (mid, after):
            sidecar = fo.make_sidecar(sample, results)
            verdict = fo.judge(sidecar, results)
            self.assertEqual(verdict.code, fo.PASS, verdict)

    def test_cost_exceeding_period_is_refused_while_equal_cost_runs(self) -> None:
        with self.assertRaisesRegex(ValueError, "cost_ns_per_op exceeds period_ns"):
            fb.FrameScheduler(clock=fb.VirtualClock(), cost_ns_per_op=fb.SLOT_NS_120HZ + 1)
        with self.assertRaisesRegex(ValueError, "cost_ns_per_op exceeds period_ns"):
            fb.FrameScheduler(clock=fb.VirtualClock(), cost_ns_per_op=fb.SLOT_NS_120HZ + 1, budget_ops=4)
        clock = fb.VirtualClock()
        sched = fb.FrameScheduler(clock=clock, cost_ns_per_op=fb.SLOT_NS_120HZ)
        ran: list = []
        sched.offer(fb.INPUT_ECHO, "one", 1, lambda o, c: ran.append((o, c)))
        self.assertEqual(sched.run_frame(), 1)
        self.assertEqual(ran, [(0, 1)])

    def test_retired_zero_share_work_increments_dropped_once(self) -> None:
        now = [0]
        calls = [0]

        def clock() -> int:
            calls[0] += 1
            if calls[0] == 3:
                sched.stop()
            return now[0]

        sched = fb.FrameScheduler(clock=clock, cost_ns_per_op=fb.SLOT_NS_120HZ, budget_ops=10)

        def burn(_offset: int, _count: int) -> None:
            now[0] = fb.SLOT_NS_120HZ

        sched.offer(fb.INPUT_ECHO, "burn", 1, burn)
        sched.note_token()
        self.assertEqual(sched.run_frame(), 1)
        self.assertEqual((sched.patches, sched.pending(), sched.dropped), (0, 0, 1))


class EventLogHardeningTests(unittest.TestCase):
    def test_failed_append_preserves_sequence_and_seal_state(self) -> None:
        log = events.EventLog()
        args = (0, "notice", "recursion", "live", "msg", "msg", "runs")
        self.assertEqual(log.append(*args).seq, 1)
        with mock.patch.object(events, "Event", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                log.append(*args)
            with self.assertRaises(MemoryError):
                log.append_last(*args)
        self.assertFalse(log.sealed)
        self.assertEqual(log.since_cursor(1), ([], 0, 1))
        second = log.append(*args)
        self.assertEqual(second.seq, 2)
        self.assertEqual([e.seq for e in log], [1, 2])

    def test_to_jsonl_escapes_lone_surrogates_for_strict_utf8(self) -> None:
        log = events.EventLog()
        samples = ("a\ud800b", "c\udfffd", "mix\\\ud800\u2028\u2029\u0085\u00e9")
        for text in samples:
            log.append(0, "notice", "recursion", "live", text, text, "runs")
        wire = events.to_jsonl(log).encode("utf-8")
        decoded = wire.decode("utf-8")
        self.assertEqual(len(decoded.splitlines()), len(samples))
        self.assertEqual(events.from_jsonl(decoded), list(log))


if __name__ == "__main__":
    unittest.main()
