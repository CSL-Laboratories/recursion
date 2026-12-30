"""Durability and budget contracts of the connection breaker and the session store.

The breaker is three modules, and each owns one part of the rule:

* ``plugin_security/breaker.py`` keeps trips, trip revisions (the epoch) and probe leases in SQLite;
* ``routes/breaker.py`` keeps the cooldown and the one half-open probe in memory;
* ``daemon/breaker.py`` joins them, so a trip outlives the daemon that saw it.

``sessions/store.py`` keeps sessions, subagents and mailboxes in memory under one lock. It has no file, so
its half of this module is about budgets, revisions, deadlines and refusals that must change nothing.

Every store here is a real SQLite file. Faults are real too: a trigger that aborts a statement, a renamed
table, a damaged row. Clocks are fakes, no test sleeps for a result, and no test needs a POSIX call, so the
module runs whole on Windows and Linux, with and without the GIL.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from unittest import mock

from recursion_core.daemon import breaker as daemon_breaker
from recursion_core.plugin_security import ConnectionBreaker as StoredBreaker
from recursion_core.plugin_security import Refused, create_breaker_store
from recursion_core.routes import ConnectionBreaker as RouteBreaker
from recursion_core.routes import contract as c
from recursion_core.sessions import SessionError, SessionStore

CONN, OTHER, MODEL, TENANT = "subscription:login-a", "subscription:login-b", "model-x", "tenant-1"
LEASE_S = COOLDOWN_S = 10.0
JOIN_S = 60.0


class FakeClock:
    def __init__(self, now: object = 100.0) -> None:
        self.now = now

    def __call__(self):
        return self.now


def plan_limit() -> dict:
    """A fresh typed limit outcome. ``record`` writes ``retry_at`` into it, so it is never shared."""
    return {"code": c.PLAN_LIMIT, "limit": c.limit_signal("connection", "test.typed")}


class ContractCase(unittest.TestCase):
    def refused(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(Refused) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def session_refused(self, code: str, detail: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(SessionError) as caught:
            fn(*args, **kwargs)
        self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))

    def granted(self, fn, *args, **kwargs):
        """Call what the contract must allow, so that a refusal is a failure naming its code, not an error."""
        try:
            return fn(*args, **kwargs)
        except (Refused, SessionError) as exc:
            self.fail(f"{fn.__name__} was refused: {exc}")

    def race(self, *jobs) -> list:
        """Start every job at one barrier. A typed refusal is a result; any other error fails the test."""
        barrier, results, broken = threading.Barrier(len(jobs)), [None] * len(jobs), []

        def run(index, job) -> None:
            try:
                barrier.wait(JOIN_S)
                results[index] = job()
            except (Refused, SessionError) as exc:
                results[index] = exc
            except BaseException as exc:
                broken.append(f"job {index}: {type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=run, args=item, daemon=True) for item in enumerate(jobs)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(JOIN_S)
        self.assertFalse([t.name for t in threads if t.is_alive()], "a racing thread never finished")
        self.assertEqual(broken, [])
        return results


class StoreCase(ContractCase):
    def setUp(self) -> None:
        folder = tempfile.mkdtemp(prefix="csl-brksess-")
        self.addCleanup(shutil.rmtree, folder)  # strict: a handle left open fails here on Windows
        self.path = os.path.join(folder, "breaker.sqlite3")
        create_breaker_store(self.path)
        self.clock = FakeClock()

    def open(self, lease_s: float = LEASE_S) -> StoredBreaker:
        stored = StoredBreaker(self.path, clock=self.clock, probe_lease_seconds=lease_s)
        self.addCleanup(stored.close)
        return stored

    def sql(self, statement: str, *values) -> list:
        """One statement on a connection of its own, as another process would run it."""
        with closing(sqlite3.connect(self.path, isolation_level=None, timeout=30)) as db:
            return db.execute(statement, values).fetchall()

    def abort_on(self, event: str) -> None:
        self.sql(f"CREATE TRIGGER fault BEFORE {event} BEGIN SELECT RAISE(ABORT, 'injected fault'); END")

    def revision(self, connection: str = CONN) -> int:
        return self.sql("SELECT revision FROM probes WHERE connection=?", connection)[0][0]


class StoredTripEpochTests(StoreCase):
    """The trip revision and the probe lease, across handles that share one file."""

    def test_each_trip_advances_the_epoch_and_a_reopened_store_continues_it(self) -> None:
        first = self.open()
        for expected in (1, 2):
            self.assertTrue(first.report(CONN, "plan_limit"))
            self.assertEqual(self.revision(), expected)
        first.close()
        self.open().report(CONN, "rate_limit")
        self.assertEqual(self.revision(), 3, "the epoch must not restart with the process")

    def test_a_trip_seen_by_another_handle_voids_the_outstanding_lease(self) -> None:
        prober, reporter = self.open(), self.open()
        reporter.report(CONN, "plan_limit")
        stale = prober.begin_probe(CONN)
        reporter.report(CONN, "usage_window_exhausted")
        self.assertFalse(prober.reset_after_probe(CONN, stale, True), "a stale epoch cleared a newer trip")
        self.assertTrue(reporter.tripped(CONN))
        fresh = self.granted(reporter.begin_probe, CONN)  # the new epoch has its own lease at once
        self.assertTrue(reporter.reset_after_probe(CONN, fresh, True))
        self.assertFalse(prober.tripped(CONN))

    def test_a_lease_ends_exactly_at_its_expiry(self) -> None:
        holder, rival = self.open(), self.open()
        holder.report(CONN, "plan_limit")
        lease = holder.begin_probe(CONN)
        self.clock.now += LEASE_S - 0.5
        self.refused("probe_lease_held", rival.begin_probe, CONN)
        self.clock.now += 0.5
        self.assertFalse(holder.reset_after_probe(CONN, lease, True), "a lease was honoured at its expiry")
        self.assertTrue(holder.tripped(CONN))
        self.assertEqual(len(self.granted(rival.begin_probe, CONN)), 32)

    def test_only_the_literal_true_counts_as_a_successful_probe(self) -> None:
        stored = self.open()
        stored.report(CONN, "plan_limit")
        for claim in (1, "ok", [True], None, False):
            with self.subTest(claim=claim):
                lease = self.granted(stored.begin_probe, CONN)
                self.assertFalse(stored.reset_after_probe(CONN, lease, claim))
                self.assertTrue(stored.tripped(CONN))

    def test_closing_a_handle_frees_its_own_claims_and_no_other(self) -> None:
        leaving, staying, late = self.open(), self.open(), self.open()
        for connection in (CONN, OTHER):
            leaving.report(connection, "plan_limit")
        leaving.begin_probe(CONN)
        kept = staying.begin_probe(OTHER)
        leaving.close()
        self.assertEqual(len(self.granted(late.begin_probe, CONN)), 32)
        self.refused("probe_lease_held", late.begin_probe, OTHER)
        self.assertTrue(staying.reset_after_probe(OTHER, kept, True))


class StoredAtomicityTests(StoreCase):
    """A statement that fails part-way leaves the file as it was, and damage is refused."""

    def test_a_trip_whose_epoch_write_fails_is_not_half_recorded(self) -> None:
        stored = self.open()
        self.abort_on("INSERT ON probes")
        with self.assertRaises(sqlite3.Error):
            stored.report(CONN, "plan_limit")
        self.assertEqual(self.sql("SELECT * FROM tripped"), [], "a trip was kept without its epoch")
        self.sql("DROP TRIGGER fault")
        self.assertTrue(stored.report(CONN, "plan_limit"))
        self.assertEqual(self.revision(), 1)

    def test_a_reset_that_fails_keeps_both_the_trip_and_the_lease(self) -> None:
        stored = self.open()
        stored.report(CONN, "plan_limit")
        lease = stored.begin_probe(CONN)
        self.abort_on("DELETE ON tripped")
        with self.assertRaises(sqlite3.Error):
            stored.reset_after_probe(CONN, lease, True)
        self.assertTrue(stored.tripped(CONN))
        self.sql("DROP TRIGGER fault")
        self.assertTrue(stored.reset_after_probe(CONN, lease, True), "a failed reset spent the lease")
        self.assertFalse(stored.tripped(CONN))

    def test_a_binding_that_fails_ends_its_transaction(self) -> None:
        stored = self.open()
        self.abort_on("INSERT ON runs")
        with self.assertRaises(sqlite3.Error):
            stored.bind_run("run-1", CONN, "host", "prov", "m1")
        self.assertFalse(stored._db.in_transaction, "the write lock outlived the failed binding")
        self.refused("run_unknown", stored.check, "run-1", CONN, "host")
        self.sql("DROP TRIGGER fault")
        stored.bind_run("run-1", CONN, "host", "prov", "m1")
        self.assertEqual(stored.check("run-1", CONN, "host"), {"provider": "prov", "model_version": "m1"})

    def test_a_damaged_store_is_refused_and_never_repaired_in_place(self) -> None:
        with open(self.path, "rb") as handle:
            good = handle.read()
        for name, content in (("empty", b""), ("cut short", good[:4096]), ("no header", b"\0" * 100 + good[100:])):
            with self.subTest(damage=name):
                with open(self.path, "wb") as handle:
                    handle.write(content)
                self.refused("breaker_store_invalid", self.open)
                with open(self.path, "rb") as handle:
                    self.assertEqual(handle.read(), content)
        with open(self.path, "wb") as handle:
            handle.write(good)
        for statement in ("UPDATE meta SET v='csl-breaker-store/v1'", "DELETE FROM meta"):
            with self.subTest(damage=statement):
                self.sql(statement)
                self.refused("breaker_store_invalid", self.open)

    def test_a_lease_whose_window_is_damaged_or_in_the_future_never_clears_a_trip(self) -> None:
        stored = self.open()
        stored.report(CONN, "plan_limit")
        for column in ("issued", "expires"):
            with self.subTest(column=column):
                lease = self.granted(stored.begin_probe, CONN)
                self.sql(f"UPDATE probes SET {column}=NULL")
                self.assertFalse(stored.reset_after_probe(CONN, lease, True))
                self.assertTrue(stored.tripped(CONN))
        # A monotonic clock restarts with the host, so an old row can carry a later issue time.
        lease = self.granted(stored.begin_probe, CONN)
        self.clock.now -= 50.0
        self.assertFalse(stored.reset_after_probe(CONN, lease, True))
        self.assertTrue(stored.tripped(CONN))

    def test_an_unusable_clock_is_an_error_that_spends_nothing(self) -> None:
        stored = self.open()
        stored.report(CONN, "plan_limit")
        lease = stored.begin_probe(CONN)
        for reading in (float("nan"), float("inf"), True, "100", 10 ** 400):
            with self.subTest(kind=type(reading).__name__), mock.patch.object(self.clock, "now", reading):
                with self.assertRaises(ValueError):
                    stored.reset_after_probe(CONN, lease, True)
        self.assertTrue(stored.tripped(CONN))
        self.assertTrue(stored.reset_after_probe(CONN, lease, True), "a bad reading spent the lease")


class StoredConcurrencyTests(StoreCase):
    def test_racing_handles_get_one_lease_between_them(self) -> None:
        handles = [self.open() for _ in range(6)]
        handles[0].report(CONN, "plan_limit")
        results = self.race(*(lambda h=h: (h, h.begin_probe(CONN)) for h in handles))
        won = [r for r in results if isinstance(r, tuple)]
        self.assertEqual(len(won), 1, results)
        self.assertEqual({r.code for r in results if isinstance(r, Refused)}, {"probe_lease_held"})
        holder, lease = won[0]
        self.assertTrue(holder.reset_after_probe(CONN, lease, True))

    def test_racing_trips_and_resets_lose_no_epoch(self) -> None:
        shared, prober, rounds = [self.open(), self.open()], self.open(), 6

        def trip(handle):
            return [handle.report(CONN, "rate_limit") for _ in range(rounds)]

        def probe():
            seen = set()
            for _ in range(rounds * 2):
                try:
                    prober.reset_after_probe(CONN, prober.begin_probe(CONN), True)
                except Refused as exc:
                    seen.add(exc.code)
            return seen

        *trips, codes = self.race(*(lambda h=h: trip(h) for h in shared * 3), probe)
        self.assertEqual(trips, [[True] * rounds] * 6)
        self.assertLessEqual(codes, {"connection_not_tripped"})
        self.assertEqual(self.revision(), 6 * rounds)
        shared[0].report(CONN, "plan_limit")
        self.assertTrue(all(handle.tripped(CONN) for handle in (*shared, prober)))


class DurableRouteBreakerTests(StoreCase):
    """The daemon's breaker over a real store. A restart is a new pair over the same file."""

    def setUp(self) -> None:
        super().setUp()
        quiet = mock.patch.object(daemon_breaker.log, "disabled", True)
        quiet.start()
        self.addCleanup(quiet.stop)

    def boot(self, lease_s: float = LEASE_S):
        stored = self.open(lease_s)
        route = RouteBreaker(self.clock, cooldown_s=COOLDOWN_S, max_cooldown_s=4 * COOLDOWN_S)
        return daemon_breaker.DurableRouteBreaker(route, stored), stored

    def trip_and_cool(self, breaker) -> None:
        self.assertEqual(breaker.record(CONN, MODEL, TENANT, plan_limit()), "opened")
        self.clock.now += COOLDOWN_S

    def test_a_restart_fences_the_connection_until_one_probe_succeeds(self) -> None:
        before, stored = self.boot()
        before.record(CONN, MODEL, TENANT, plan_limit())
        stored.close()
        after, _ = self.boot()
        first = after.admit(CONN, MODEL, TENANT)
        self.assertFalse(first["admitted"], "a restart forgot the trip")
        self.assertEqual((first["code"], first["retry_at"]), (c.BREAKER_OPEN, self.clock.now + COOLDOWN_S))
        self.clock.now += COOLDOWN_S
        probe = after.admit(CONN, MODEL, TENANT)["probe"]
        self.assertIsNotNone(probe)
        self.assertEqual(after.admit(CONN, MODEL, "tenant-2")["code"], c.PROBE_IN_FLIGHT)
        self.assertEqual(after.record(CONN, MODEL, TENANT, {"code": None}, probe), "closed")
        self.assertEqual(self.sql("SELECT * FROM tripped"), [])

    def test_an_unreadable_store_refuses_admission_and_is_read_again(self) -> None:
        self.open().report(CONN, "plan_limit")
        breaker, _ = self.boot()
        self.sql("ALTER TABLE tripped RENAME TO hidden")
        blind = breaker.admit(CONN, MODEL, TENANT)
        self.assertFalse(blind["admitted"], "a store that cannot be read was taken as not tripped")
        self.assertEqual((blind["code"], blind["retry_at"]), (c.BREAKER_OPEN, None))
        self.sql("ALTER TABLE hidden RENAME TO tripped")
        self.assertEqual(breaker.admit(CONN, MODEL, TENANT)["retry_at"], self.clock.now + COOLDOWN_S)

    def test_a_probe_from_before_a_newer_trip_cannot_close_it(self) -> None:
        breaker, stored = self.boot()
        self.trip_and_cool(breaker)
        old = breaker.admit(CONN, MODEL, TENANT)["probe"]
        self.assertEqual(breaker.record(CONN, MODEL, "tenant-2", plan_limit()), "opened")
        self.assertEqual(breaker.record(CONN, MODEL, TENANT, {"code": None}, old), "none")
        self.assertEqual(breaker.state(CONN), "open")
        self.assertTrue(stored.tripped(CONN))
        self.assertEqual(self.revision(), 2)

    def test_a_probe_that_outlives_the_store_lease_still_clears_its_own_trip(self) -> None:
        breaker, stored = self.boot(lease_s=5.0)
        self.trip_and_cool(breaker)
        probe = breaker.admit(CONN, MODEL, TENANT, deadline_s=60.0)["probe"]
        self.clock.now += 20.0  # past the store's lease, inside the route's
        self.assertEqual(breaker.record(CONN, MODEL, TENANT, {"code": None}, probe), "closed")
        self.assertFalse(stored.tripped(CONN))

    def test_a_trip_the_store_will_not_clear_is_never_shown_closed(self) -> None:
        breaker, stored = self.boot()
        rival = self.open()
        self.trip_and_cool(breaker)
        rival.begin_probe(CONN)  # another handle owns the one store lease
        probe = breaker.admit(CONN, MODEL, TENANT)["probe"]
        self.assertEqual(breaker.record(CONN, MODEL, TENANT, {"code": None}, probe), "none")
        self.assertEqual(breaker.state(CONN), "open")
        self.assertTrue(stored.tripped(CONN))

    def test_the_cooldown_doubles_to_its_cap_and_ends_on_the_exact_tick(self) -> None:
        breaker, _ = self.boot()
        probe = None
        for factor in (1, 2, 4, 4):
            with self.subTest(factor=factor):
                self.assertEqual(breaker.record(CONN, MODEL, TENANT, plan_limit(), probe), "opened")
                ends = self.clock.now + factor * COOLDOWN_S
                self.clock.now = ends - 0.5
                early = breaker.admit(CONN, MODEL, TENANT)
                self.assertEqual((early["code"], early["retry_at"]), (c.BREAKER_OPEN, ends))
                self.clock.now = ends
                probe = breaker.admit(CONN, MODEL, TENANT)["probe"]
                self.assertIsNotNone(probe, "the cooldown outlasted its own retry_at")

    def test_racing_requests_after_the_cooldown_admit_one_probe(self) -> None:
        breaker, stored = self.boot()
        self.trip_and_cool(breaker)
        answers = self.race(*(lambda t=t: breaker.admit(CONN, MODEL, f"tenant-{t}") for t in range(8)))
        probes = [a["probe"] for a in answers if a["admitted"]]
        self.assertEqual(len(probes), 1, answers)
        self.assertEqual({a["code"] for a in answers if not a["admitted"]}, {c.PROBE_IN_FLIGHT})
        self.assertEqual(breaker.record(CONN, MODEL, TENANT, {"code": None}, probes[0]), "closed")
        self.assertFalse(stored.tripped(CONN))


class SessionStoreContractTests(ContractCase):
    def setUp(self) -> None:
        self.clock = FakeClock()

    def store(self, **limits) -> SessionStore:
        return SessionStore(clock=self.clock, **limits)

    @staticmethod
    def spawn(store, parent: str, thread: str):
        return store.register_subagent(
            parent_run_id=parent, parent_thread_id=thread, target_engine="codex", role="worker", prompt="work")

    def test_the_turn_budget_is_exact_and_a_refused_turn_binds_no_run(self) -> None:
        store = self.store(max_session_turns=2)
        for name in ("full", "spare"):
            store.create_session(engine="codex", session_id=name)
        store.record_turn("full", "one")
        last, _ = store.record_turn("full", "two")
        self.session_refused("conflict", "max_turns_exceeded", store.record_turn, "full", "three", run_id="run-3")
        self.assertEqual(store.get_session("full"), last)
        self.assertEqual(len(self.granted(store.record_turn, "spare", "one", run_id="run-3")[0].turns), 1)

    def test_the_prompt_budget_counts_encoded_bytes(self) -> None:
        store = self.store(max_message_bytes=8)
        store.create_session(engine="codex", session_id="s")
        self.assertEqual(store.record_turn("s", "\u00e9" * 4)[1]["prompt"], "\u00e9" * 4)
        for over in ("\u00e9" * 5, "a" * 9):
            self.session_refused("request_invalid", "prompt_too_large", store.record_turn, "s", over)
        self.assertEqual(store.get_session("s").revision, 2)

    def test_text_that_is_not_exact_utf8_is_refused_and_changes_nothing(self) -> None:
        class Lookalike(str):
            pass

        store = self.store()
        before = store.create_session(engine="codex", session_id="s")
        for prompt in (Lookalike("work"), "cut \ud83d", "", b"work", None):
            with self.subTest(prompt=ascii(prompt)):
                self.session_refused("request_invalid", "prompt", store.record_turn, "s", prompt)
        self.session_refused("request_invalid", "session_id", store.create_session, engine="codex",
                             session_id=Lookalike("t"))
        self.assertEqual(store.list_sessions(), ([before], None))

    def test_revisions_advance_by_one_and_the_creation_time_never_moves(self) -> None:
        store = self.store()
        store.create_session(engine="codex", session_id="s")
        self.clock.now = 105.0
        store.record_turn("s", "one", expected_revision=1)
        self.clock.now = 110.0
        ended = store.mark_session_status("s", "ended")
        self.assertEqual((ended.revision, ended.created_at, ended.updated_at), (3, 100.0, 110.0))
        self.assertEqual([turn["created_at"] for turn in ended.turns], [105.0])
        self.session_refused("conflict", "stale_revision", store.record_turn, "s", "two", expected_revision=2)
        self.assertEqual(store.get_session("s"), ended)

    def test_a_stopping_session_takes_no_work_and_an_ended_one_can_resume(self) -> None:
        store = self.store()
        root = store.create_session(engine="codex", session_id="s").thread_id
        store.mark_session_status("s", "stopping")
        self.session_refused("conflict", "session_not_active", store.record_turn, "s", "late")
        self.session_refused("conflict", "thread_stopped", self.spawn, store, "s", root)
        store.mark_session_status("s", "ended")
        self.session_refused("conflict", "thread_stopped", self.spawn, store, "s", root)
        self.assertEqual(self.granted(store.record_turn, "s", "resume")[0].status, "active")
        self.assertEqual(self.granted(self.spawn, store, "s", root).status, "running")

    def test_a_first_terminal_result_is_final_and_frees_one_budget_slot(self) -> None:
        store = self.store(max_thread_subagents=2)
        root = store.create_session(engine="codex", session_id="s").thread_id
        first, _ = self.spawn(store, "s", root), self.spawn(store, "s", root)
        self.session_refused("delegation_limit", "max_thread_subagents_exceeded", self.spawn, store, "s", root)
        done = store.complete_subagent(first.subagent_id, result="answer")
        self.clock.now += 5.0
        late = store.complete_subagent(first.subagent_id, status="failed", error="late")
        self.assertEqual((late, late.completed_at, late.error), (done, 100.0, None))
        self.assertEqual(self.granted(self.spawn, store, "s", root).status, "running")

    def test_an_await_deadline_is_measured_on_the_monotonic_clock_only(self) -> None:
        def wall() -> float:
            if waiting:
                raise AssertionError("the await deadline read the wall clock")
            return 100.0

        waiting, ticks = [], iter(range(0, 1000, 5))
        store = SessionStore(clock=wall, monotonic=lambda: next(ticks) / 1000.0)
        root = store.create_session(engine="codex", session_id="s").thread_id
        child = self.spawn(store, "s", root)
        waiting.append(True)
        self.assertEqual(store.await_subagent(child.subagent_id, 0.02), (child, True))

    def test_a_full_inbox_refuses_without_spending_a_sequence_number(self) -> None:
        store = self.store(max_inbox=2)
        root = store.create_session(engine="codex", session_id="s").thread_id
        child = self.spawn(store, "s", root).subagent_id
        send = {"thread_id": root, "from_agent_id": "s", "to_agent_id": child, "body": "hi"}
        self.assertEqual([store.send_message(**send).seq for _ in range(2)], [1, 2])
        self.session_refused("busy", "inbox_full", store.send_message, **send)
        self.assertEqual(len(store.recv_messages(thread_id=root, agent_id=child, limit=1)[2]), 1)
        self.assertEqual(store.send_message(**send).seq, 3)
        self.assertEqual([m.seq for m in store.thread_messages(root)], [1, 2, 3])

    def test_racing_turns_at_one_revision_commit_once(self) -> None:
        store = self.store()
        store.create_session(engine="codex", session_id="s")
        results = self.race(*(
            lambda i=i: store.record_turn("s", f"turn {i}", expected_revision=1) for i in range(12)))
        self.assertEqual(sum(isinstance(r, tuple) for r in results), 1, results)
        self.assertEqual({r.detail for r in results if isinstance(r, SessionError)}, {"stale_revision"})
        self.assertEqual((store.get_session("s").revision, len(store.get_session("s").turns)), (2, 1))

    def test_racing_spawns_stop_at_the_subagent_budget(self) -> None:
        store = self.store(max_thread_subagents=5)
        root = store.create_session(engine="codex", session_id="s").thread_id
        results = self.race(*(lambda: self.spawn(store, "s", root) for _ in range(12)))
        refusals = [r.detail for r in results if isinstance(r, SessionError)]
        self.assertEqual(refusals, ["max_thread_subagents_exceeded"] * 7)
        self.assertEqual(len(store.descendant_subagents(root, active_only=True)), 5)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
