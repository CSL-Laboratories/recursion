"""Replayable registry histories and leased route probes, without a running daemon."""

import math
import os
import random
import sqlite3
import tempfile
import threading
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from recursion_core import daemon
from recursion_core.daemon.breaker import DurableRouteBreaker
from recursion_core.events.db import sqlite_wal_refusal
from recursion_core.plugin_security import breaker as store
from recursion_core.routes import ConnectionBreaker, contract as c


_NEED_LOCK = unittest.skipUnless(
    os.name == "posix" and daemon.fcntl is not None and hasattr(os, "getuid"),
    "daemon.Registry requires POSIX locking and ownership checks",
)
_NEED_WAL = unittest.skipUnless(sqlite_wal_refusal() is None, "store requires a WAL-safe SQLite")
_IDS = ("r2", "R", "r10", "r", "_", "0", "x" * 64)
_ENDS = ("terminated", "lost_reboot")


@_NEED_LOCK
class RegistryProperties(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def check_rows(self, registry, expected):
        ordered = [expected[key] for key in sorted(expected)]
        self.assertEqual(registry.all(), ordered)
        for row in ordered:
            actual = registry.get(row.run_id)
            self.assertEqual(actual, row)
            if row.stop_requested:
                self.assertIs(actual.stop_requested, True)
                self.assertNotEqual(actual.state, "running")

    def history(self, seed, wal):
        rng = random.Random(seed)
        directory = self.root / str(seed)
        expected = {}
        stale = {}
        pending = {}
        # Interleave independent run histories. Some runs end before their first
        # Stop, some after, and one stays live as a control for the other rows.
        for i, key in enumerate(rng.sample(_IDS, 5)):
            steps = ["add"] + rng.choices(["unknown", "running"], k=rng.randrange(4))
            steps.append("running")
            if i == 0:
                pending[key] = deque(steps)
                continue
            if i <= 2:
                steps += ["stop", "reload", "stale", "unknown", "stale", "stop"]
            end, other = _ENDS if i % 2 else reversed(_ENDS)
            steps += [end, "reload", "unknown", "stop", "stale", other]
            pending[key] = deque(steps)

        registry = daemon.Registry(directory, wal_mode=wal)
        try:
            step = 0
            while pending:
                key = rng.choice(list(pending))
                op = pending[key].popleft()
                if not pending[key]:
                    del pending[key]
                step += 1
                with self.subTest(seed=seed, step=step, key=key, op=op):
                    if op == "add":
                        boot = rng.choice([None, "boot-a", "boot-b"])
                        expected[key] = daemon.Run(
                            key, f"recursion-run-{key}.service", False, "starting", boot, ""
                        )
                        self.assertEqual(registry.add(key, boot), expected[key])
                    elif op == "reload":
                        registry.close()
                        registry = daemon.Registry(directory, wal_mode=wal)
                    elif op == "stop":
                        registry.request_stop(key)
                        row = expected[key]
                        state = row.state if row.state in _ENDS else "stopping"
                        expected[key] = replace(row, stop_requested=True, state=state)
                    else:
                        row = expected[key]
                        detail = f"{step}-{key}-" + "d" * rng.choice([0, 12, 501])
                        if op == "stale":
                            old = stale[key]
                            self.assertFalse(old.stop_requested)
                            self.assertEqual(old.state, "running")
                            registry.state(old.run_id, old.state, detail)
                            state = "stopping"
                        else:
                            registry.state(key, op, detail)
                            state = op
                        if row.state not in _ENDS:
                            expected[key] = replace(row, state=state, detail=detail[:500])
                        if op == "running":
                            stale[key] = registry.get(key)
                    self.check_rows(registry, expected)
        finally:
            registry.close()
        with closing(daemon.Registry(directory, wal_mode=wal)) as reopened:
            self.check_rows(reopened, expected)

    def test_interleaved_stop_and_terminal_histories(self):
        for seed in (713, 9821):
            self.history(seed, wal=False)

    @_NEED_WAL
    def test_interleaved_histories_with_wal(self):
        for seed in (713, 9821):
            self.history(seed, wal=True)

    def test_refusals_preserve_every_row_and_listing_order_across_restart(self):
        rng = random.Random(1513)
        expected = {}
        with closing(daemon.Registry(self.root)) as registry:
            states = ("running", *_ENDS, "unknown", "stopping", "terminated", "starting")
            for key, state in zip(rng.sample(_IDS, len(_IDS)), states, strict=True):
                registry.add(key, "original")
                if state == "stopping":
                    registry.request_stop(key)
                elif state != "starting":
                    registry.state(key, state)
                expected[key] = daemon.Run(
                    key, f"recursion-run-{key}.service", state == "stopping", state, "original", ""
                )
                self.check_rows(registry, expected)
            self.assertNotEqual(list(expected), sorted(expected))
            for key in rng.sample(_IDS, len(_IDS)):
                with self.subTest(duplicate=key), self.assertRaises(sqlite3.IntegrityError):
                    registry.add(key, "replacement")
                self.check_rows(registry, expected)
            for key in ("", "x" * 65, "r\n", "r/2", "r\x00", "r\xe9", 2, None):
                with self.subTest(invalid=key), self.assertRaises(ValueError):
                    registry.add(key, "invalid")
                self.check_rows(registry, expected)
            with self.assertRaises(KeyError):
                registry.request_stop("missing")
            registry.state("missing", "running")
            with self.assertRaises(KeyError):
                registry.get("missing")
            self.check_rows(registry, expected)
        with closing(daemon.Registry(self.root)) as reopened:
            self.check_rows(reopened, expected)


class Clock:
    """Only the driver advances time, between completed batches of requests."""

    now = 100.0

    def __call__(self):
        return self.now

    def advance_to(self, instant):
        if instant < self.now:
            raise ValueError("clock moved backwards")
        self.now = instant


_ROUTE = ("subscription:shared", "model-x", "tenant")
_NORMAL = dict(admitted=True, code=None, probe=None, retry_at=None, key=None)
_WORKERS = 12


def limit(scope="connection", *, model=_ROUTE[1], reset_at=None):
    signal = c.limit_signal(scope, "test.typed", model=model, reset_at=reset_at)
    return {"code": c.PLAN_LIMIT, "limit": signal}


def refusal(code, until, key):
    return dict(admitted=False, code=code, probe=None, retry_at=until, key=key)


class BreakerProperties(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.seen = set()

    def check_probe(self, answer, key):
        token = answer["probe"]
        self.assertIsInstance(token, str)
        self.assertTrue(token)
        self.assertNotIn(token, self.seen)
        self.seen.add(token)
        self.assertEqual(answer, dict(_NORMAL, probe=token, key=key))
        return token

    def test_first_typed_limit_after_non_tripping_prefix(self):
        # N is exactly one typed signal. No number of untyped errors counts.
        conn, model, tenant = _ROUTE
        for seed in (51, 831, 7943):
            rng = random.Random(seed)
            breaker = ConnectionBreaker(self.clock, cooldown_s=7)
            for cycle in range(12):
                with self.subTest(seed=seed, cycle=cycle):
                    prefix = [
                        {"code": c.PLAN_LIMIT, "limit": {"scope": "connection"}},
                        {"code": c.PLAN_LIMIT, "limit": {"scope": "model", "source": "vendor"}},
                        {"code": c.ENGINE_ERROR, "limit": limit()["limit"]},
                        {"code": c.DEADLINE_EXCEEDED}, {"code": None},
                    ]
                    rng.shuffle(prefix)
                    for outcome in prefix[:rng.randrange(len(prefix) + 1)]:
                        self.assertEqual(breaker.record(*_ROUTE, outcome), "none")
                        self.clock.advance_to(self.clock() + rng.randrange(9))
                        self.assertEqual(breaker.state(conn), "closed")
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)
                    scope = rng.choice(["connection", "model"])
                    bucket = model if scope == "model" else None
                    key = f"{conn}#model:{model}" if bucket else conn
                    self.assertEqual(breaker.state(conn, bucket), "closed")
                    self.assertEqual(breaker.record(*_ROUTE, limit(scope)), "opened")
                    self.assertEqual(breaker.state(conn, bucket), "open")
                    blocked = refusal(c.BREAKER_OPEN, self.clock() + 7, key)
                    self.assertEqual(breaker.admit(conn, model, "peer"), blocked)
                    self.assertEqual(breaker.admit(conn, "other", tenant), _NORMAL if bucket else blocked)
                    breaker.reset(conn, bucket)
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)

    def test_seeded_recovery_backoff_and_exact_boundaries(self):
        conn = _ROUTE[0]
        for seed in (135, 828, 4441):
            self.seen.clear()  # Probe identities are local to one breaker.
            rng = random.Random(seed)
            base = rng.randint(2, 6)
            cap = 3 * base
            breaker = ConnectionBreaker(self.clock, cooldown_s=base, max_cooldown_s=cap,
                                        max_open_s=31, probe_grace_s=2)
            for cycle in range(6):
                self.assertEqual(breaker.state(conn), "closed")
                self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)
                probe = None
                delay = base
                trips = rng.randint(4, 8)
                for trip in range(trips):
                    with self.subTest(seed=seed, cycle=cycle, trip=trip):
                        offset = rng.choice([1, 11, 100]) if cycle % 2 and trip else None
                        reset = self.clock() + offset if offset else None
                        until = self.clock() + (min(offset, 31) if offset else delay)
                        self.assertEqual(breaker.record(*_ROUTE, limit(reset_at=reset), probe), "opened")
                        delay = min(cap, delay * 2)
                        for instant in (self.clock(), math.nextafter(until, -math.inf)):
                            self.clock.advance_to(instant)
                            self.assertEqual(breaker.state(conn), "open")
                            self.assertEqual(breaker.admit(*_ROUTE), refusal(c.BREAKER_OPEN, until, conn))
                        self.clock.advance_to(until)
                        self.assertEqual(breaker.state(conn), "half_open")
                        deadline = rng.randint(1, 15)
                        answer = breaker.admit(*_ROUTE, deadline_s=deadline)
                        probe = self.check_probe(answer, conn)
                        expires = until + (deadline + 2)
                        self.clock.advance_to(math.nextafter(expires, -math.inf))
                        busy = refusal(c.PROBE_IN_FLIGHT, expires, conn)
                        self.assertEqual(breaker.admit(*_ROUTE), busy)
                        if rng.randrange(2):
                            error = {"code": c.ENGINE_ERROR}
                            self.assertEqual(breaker.record(*_ROUTE, error, probe), "probe_released")
                            self.assertEqual(breaker.state(conn), "half_open")
                            probe = self.check_probe(breaker.admit(*_ROUTE), conn)
                self.assertEqual(breaker.record(*_ROUTE, {"code": None}, probe), "closed")
                self.assertEqual(breaker.state(conn), "closed")
                self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)

    def test_model_probes_resolve_out_of_order_without_cross_talk(self):
        conn, _, tenant = _ROUTE
        models = [f"model-{i}" for i in range(8)]
        for seed in (107, 921, 3017):
            rng = random.Random(seed)
            breaker = ConnectionBreaker(self.clock, cooldown_s=4, probe_lease_s=30)
            self.seen.clear()
            pending = {}
            expected = {}
            for model in models:
                outcome = limit("model", model=model)
                self.assertEqual(breaker.record(conn, model, tenant, outcome), "opened")
            self.clock.advance_to(self.clock() + 4)
            for model in rng.sample(models, len(models)):
                key = f"{conn}#model:{model}"
                pending[model] = self.check_probe(breaker.admit(conn, model, tenant), key)
                expected[model] = ("half_open", refusal(c.PROBE_IN_FLIGHT, self.clock() + 30, key))

            actions = ["success", "limit", "reset", "error"] * 2
            rng.shuffle(actions)
            for model, action in zip(rng.sample(models, len(models)), actions, strict=True):
                with self.subTest(seed=seed, model=model, action=action):
                    self.clock.advance_to(self.clock() + 0.5)
                    token = pending.pop(model)
                    route = (conn, model, tenant)
                    key = f"{conn}#model:{model}"
                    if action == "limit":
                        outcome = limit("model", model=model)
                        self.assertEqual(breaker.record(*route, outcome, token), "opened")
                        expected[model] = ("open", refusal(c.BREAKER_OPEN, self.clock() + 8, key))
                    elif action == "error":
                        error = {"code": c.ENGINE_ERROR}
                        self.assertEqual(breaker.record(*route, error, token), "probe_released")
                        self.check_probe(breaker.admit(*route), key)
                        expected[model] = ("half_open", refusal(c.PROBE_IN_FLIGHT, self.clock() + 30, key))
                    else:
                        if action == "reset":
                            breaker.reset(conn, model)
                        effect = "none" if action == "reset" else "closed"
                        self.assertEqual(breaker.record(*route, {"code": None}, token), effect)
                        expected[model] = ("closed", _NORMAL)
                    self.assertEqual(breaker.state(conn), "closed")
                    for bucket, (state, answer) in expected.items():
                        self.assertEqual(breaker.state(conn, bucket), state)
                        self.assertEqual(breaker.admit(conn, bucket, "peer"), answer)

    def race(self, pool, breaker, rng):
        # Each worker has a different deadline. All losers must see the
        # winner's deadline plus grace, even when the old lease just expired.
        conn, model, _ = _ROUTE
        deadlines = rng.sample(range(1, 25), _WORKERS)
        start = threading.Barrier(len(deadlines), timeout=4)

        def attempt(index):
            start.wait()
            return breaker.admit(conn, model, f"tenant-{index}", deadline_s=deadlines[index])

        answers = list(pool.map(attempt, range(len(deadlines)), timeout=5))
        winners = [i for i, answer in enumerate(answers) if answer["admitted"]]
        self.assertEqual(len(winners), 1, answers)
        winner = winners[0]
        token = self.check_probe(answers[winner], conn)
        expires = self.clock() + deadlines[winner] + 2
        busy = refusal(c.PROBE_IN_FLIGHT, expires, conn)
        for i, answer in enumerate(answers):
            if i != winner:
                self.assertEqual(answer, busy)
        self.assertEqual(breaker.state(conn), "half_open")
        self.assertEqual(breaker.admit("subscription:independent", model, "peer"), _NORMAL)
        return (conn, model, f"tenant-{winner}"), token, expires

    def test_concurrent_lease_turnover_and_late_results(self):
        rng = random.Random(437)
        conn = _ROUTE[0]
        breaker = ConnectionBreaker(self.clock, cooldown_s=3, probe_grace_s=2)
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            for cycle in range(8):
                with self.subTest(cycle=cycle):
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)
                    self.assertEqual(breaker.record(*_ROUTE, limit()), "opened")
                    self.clock.advance_to(self.clock() + 3)
                    route, token, expires = self.race(pool, breaker, rng)
                    for _ in range(rng.randint(1, 4)):
                        self.clock.advance_to(math.nextafter(expires, -math.inf))
                        self.assertEqual(breaker.admit(*_ROUTE), refusal(c.PROBE_IN_FLIGHT, expires, conn))
                        self.clock.advance_to(expires)
                        old_route, old_token = route, token
                        route, token, expires = self.race(pool, breaker, rng)
                        self.assertEqual(breaker.record(*old_route, {"code": None}, old_token), "none")
                        self.assertEqual(breaker.admit(*_ROUTE), refusal(c.PROBE_IN_FLIGHT, expires, conn))
                    self.assertEqual(breaker.record(*route, {"code": None}, token), "closed")
                    self.assertEqual(breaker.state(conn), "closed")
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)

    def test_daemon_probe_races_keep_store_and_route_in_step(self):
        rng = random.Random(811)
        conn = _ROUTE[0]
        # As in the daemon's ProbeTests, supply a private SQLite connection
        # without invoking platform-specific launcher or file ownership checks.
        db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE tripped (connection TEXT PRIMARY KEY, event_type TEXT NOT NULL)")
        with patch.object(store, "open_store", return_value=db):
            stored = self.enterContext(closing(store.ConnectionBreaker("unused", clock=self.clock)))
        inner = ConnectionBreaker(self.clock, cooldown_s=5, probe_grace_s=2)
        breaker = DurableRouteBreaker(inner, stored)
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            for cycle in range(5):
                with self.subTest(cycle=cycle):
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)
                    self.assertEqual(breaker.record(*_ROUTE, limit()), "opened")
                    self.clock.advance_to(self.clock() + 5)
                    route, token, _ = self.race(pool, breaker, rng)
                    self.assertEqual(breaker.record(*route, limit(), token), "opened")
                    self.assertTrue(stored.tripped(conn))
                    until = self.clock() + 10
                    self.assertEqual(breaker.admit(*_ROUTE), refusal(c.BREAKER_OPEN, until, conn))
                    self.clock.advance_to(until)
                    route, token, _ = self.race(pool, breaker, rng)
                    self.assertTrue(stored.tripped(conn))
                    self.assertEqual(breaker.record(*route, {"code": None}, token), "closed")
                    self.assertFalse(stored.tripped(conn))
                    self.assertEqual(breaker.state(conn), "closed")
                    self.assertEqual(breaker.admit(*_ROUTE), _NORMAL)


if __name__ == "__main__":
    unittest.main()
