"""Regression tests for pair validation, reentrant clocks and bounded scheduling."""

import collections
import threading
import time
import unittest
from queue import SimpleQueue

from recursion_core.fleet import arbitration as arb


N = 50
BOUND = N + 8
THREADS = 16
BAD_NUMBERS = (float("nan"), float("inf"), float("-inf"), True, False, "1", None)


def _panel():
    return [arb.JudgeProfile(f"j{i}", 0.75, tuple((row >> i) & 1 for row in range(8))) for i in range(3)]


class ArbitrationTests(unittest.TestCase):
    def test_invalid_winner_rejected_before_scoring_or_discard(self):
        artifacts = {"a": "return 0", "b": "return 1", "c": "return 2"}
        panel = _panel()

        class UnhashableStr(str):
            __hash__ = None

        bad_winners = (
            ("c", "c"), ("a", "c"), ("c", "a"), ("unknown", "unknown"),
            (collections.UserString("a"), "a"), (UnhashableStr("a"), "a"),
        )
        for ab, ba in bad_winners:
            for spans in (("return 0",), ()):
                with self.subTest(ab=ab, ba=ba, spans=spans):
                    vote = arb.PairwiseVote("j0", "a", "b", ab, ba, spans)
                    with self.assertRaises(arb.ArbitrationError) as caught:
                        arb.score_pairwise(artifacts, panel, [vote])
                    self.assertEqual(caught.exception.code, arb.E_ARB_PANEL_INVALID)
                    self.assertEqual(caught.exception.detail, "invalid pair winner")

    def test_duplicate_pair_order_independent_and_invalid_quote_containers_discarded(self):
        artifacts = {"a": "alpha", "b": "beta"}
        panel = _panel()
        grounded = arb.PairwiseVote("j0", "a", "b", "a", "a", ("alpha",))
        ungrounded = arb.PairwiseVote("j0", "a", "b", "a", "a", ("missing",))
        for pair in ([ungrounded, grounded], [grounded, ungrounded], [ungrounded, ungrounded]):
            with self.subTest(pair=pair):
                with self.assertRaises(arb.ArbitrationError) as caught:
                    arb.score_pairwise(artifacts, panel, pair)
                self.assertEqual(caught.exception.code, arb.E_ARB_PANEL_INVALID)
        for bad_spans in ("aaa", b"alpha", iter(()), 1):
            with self.subTest(bad_spans=bad_spans):
                result = arb.score_pairwise(artifacts, panel, [arb.PairwiseVote("j0", "a", "b", "a", "a", bad_spans)])
                self.assertFalse(result.decisive)
                self.assertIsNone(result.winner_id)
                self.assertEqual(result.discarded_votes, 1)
                self.assertEqual(result.reason, arb.E_ARB_CARA_UNGROUNDED)

    def test_exact_rational_alarm_window_and_huge_denominators(self):
        sched = arb.FairArbitrationScheduler()
        for _ in range(7):
            sched.record_alarm("agent:a", 1e308)
        self.assert_alarm_error(sched.check_alarm_rate, N)

        mixed = arb.FairArbitrationScheduler(clock=lambda: 2**63)
        for offset in (3601, 3600, 3599, 1, 0):
            mixed.record_alarm("agent:a", 2**63 - offset)
        self.assertEqual(mixed.check_alarm_rate(N, 3600.0), 0.06)

        wide = arb.FairArbitrationScheduler(clock=lambda: 10**400)
        wide.record_alarm("agent:a", 10**400)
        self.assertAlmostEqual(wide.check_alarm_rate(N, 1e308), 7.2e-307)
        self.assertAlmostEqual(wide.check_alarm_rate(10**400, 1e-300), 3.6e-97)

    def run_workers(self, count, work, timeout=15):
        failures = SimpleQueue()

        def worker(index):
            try:
                work(index)
            except BaseException as exc:
                failures.put(exc)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(count)]
        deadline = time.monotonic() + timeout
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))
        if not failures.empty():
            raise failures.get()
        self.assertFalse([t.name for t in threads if t.is_alive()], "scheduler deadlock")

    def test_clock_can_reenter_scheduler(self):
        def clock():
            scheduler.enqueue("tick")
            scheduler.record_alarm("tick", 3600)
            self.assertEqual(scheduler.pop_next(), "tick")
            return 3600

        scheduler = arb.FairArbitrationScheduler(clock=clock)
        self.run_workers(1, lambda _: self.assertEqual(scheduler.check_alarm_rate(N), 0.02), timeout=3)

    def assert_alarm_error(self, call, *args, detail=""):
        with self.assertRaises(arb.ArbitrationError) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, arb.E_ARB_ALARM_CEILING)
        self.assertEqual(caught.exception.detail, detail)

    def test_invalid_alarm_inputs(self):
        scheduler = arb.FairArbitrationScheduler()
        for count in (*BAD_NUMBERS, 1.5, 50.0, 0, -5):
            with self.subTest(n_agents=count):
                self.assert_alarm_error(scheduler.check_alarm_rate, count, detail="invalid alarm window")
        for width in (*BAD_NUMBERS, 0, -1):
            with self.subTest(window_s=width):
                self.assert_alarm_error(scheduler.check_alarm_rate, N, width, detail="invalid alarm window")
        for at in BAD_NUMBERS:
            with self.subTest(at_s=at):
                self.assert_alarm_error(scheduler.record_alarm, "agent", at)
        scheduler.record_alarm("agent", 3600)
        scheduler.record_alarm("agent", 0)
        self.assertEqual(scheduler.check_alarm_rate(N), 0.02)

    def test_invalid_clock_values(self):
        class Clock:
            def __bool__(self):
                return False

            def __call__(self):
                return now

        scheduler = arb.FairArbitrationScheduler(clock=Clock())
        for now in BAD_NUMBERS:
            with self.subTest(now=now):
                self.assert_alarm_error(scheduler.check_alarm_rate, N, detail="invalid alarm clock")

    def test_invalid_priority_cannot_insert_or_promote(self):
        scheduler = arb.FairArbitrationScheduler()
        scheduler.enqueue("first")
        scheduler.enqueue("second")
        for priority in (*BAD_NUMBERS, 1.5, 100.0):
            for agent in ("second", "new"):
                with self.subTest(priority=priority, agent=agent):
                    with self.assertRaises(arb.ArbitrationError):
                        scheduler.enqueue(agent, priority)
        self.assertEqual(scheduler.pop_next(), "first")
        self.assertEqual(scheduler.pop_next(), "second")
        self.assertIsNone(scheduler.pop_next())

    def test_bounded_wait_under_persistent_priority(self):
        for hogs in (1, 5):
            with self.subTest(hogs=hogs):
                scheduler = arb.FairArbitrationScheduler()
                last = {f"agent:{i}": 0 for i in range(N)}
                urgent = {f"agent:{i}" for i in range(hogs)}
                for step in range(1, 10 * BOUND + 1):
                    for agent in last:
                        scheduler.enqueue(agent, priority=100 if agent in urgent else 0)
                    chosen = scheduler.pop_next()
                    if step <= hogs:
                        self.assertIn(chosen, urgent)
                    self.assertLessEqual(step - last[chosen], BOUND)
                    last[chosen] = step
                    self.assertLess(step - min(last.values()), BOUND)

    def test_concurrent_service_and_alarm_ceiling(self):
        scheduler = arb.FairArbitrationScheduler(clock=lambda: 3600)
        agents = [f"agent:{i}" for i in range(N)]
        priority = {agent: 100 if i < 5 else 0 for i, agent in enumerate(agents)}
        barrier = threading.Barrier(THREADS, timeout=5)
        batches = 32
        waits = {agent: [] for agent in agents}

        class TrackedWaiters(dict):
            def __delitem__(self, agent):
                # Measure at dispatch under the scheduler lock. Threads can return
                # out of order or pause before requeueing a served agent.
                start, _ = self[agent]
                waits[agent].append(scheduler._round + 1 - start)
                super().__delitem__(agent)

        scheduler._waiting = TrackedWaiters()

        def work(index):
            barrier.wait()
            for agent in agents[index::THREADS]:
                scheduler.enqueue(agent, priority[agent])
            if index < 6:
                scheduler.record_alarm(agents[index], 3600)
            for batch in range(batches):
                if batch == batches // 2:
                    barrier.wait()  # All six-alarm checks must finish before the seventh write.
                    if index == 6:
                        scheduler.record_alarm(agents[index], 3600)
                # Start each batch of 58 pops with all 50 agents pending.
                barrier.wait()
                for _ in range(index, BOUND, THREADS):
                    chosen = scheduler.pop_next()
                    scheduler.enqueue(chosen, priority[chosen])
                    if batch < batches // 2:
                        self.assertEqual(scheduler.check_alarm_rate(N), 0.12)
                    else:
                        self.assert_alarm_error(scheduler.check_alarm_rate, N)

        self.run_workers(THREADS, work)
        self.assertEqual(sum(map(len, waits.values())), batches * BOUND)
        self.assertCountEqual([scheduler.pop_next() for _ in agents], agents)
        self.assertIsNone(scheduler.pop_next())
        for agent, samples in waits.items():
            self.assertGreaterEqual(len(samples), batches + 1, agent)  # Includes final drain.
            self.assertLessEqual(max(samples), BOUND, agent)


if __name__ == "__main__":
    unittest.main()
