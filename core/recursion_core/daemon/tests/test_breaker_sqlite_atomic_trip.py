"""Regressions for breaker SQLite durable trip epochs and atomic initialization.

Covers both ``recursion_core.daemon.breaker`` and ``recursion_core.plugin_security.breaker`` on
real on-disk SQLite databases across POSIX and Windows NTFS, including free-threaded runs.
"""
from __future__ import annotations

import contextlib
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.daemon import PlatformUnsupported
from recursion_core.daemon import breaker as daemon_breaker
from recursion_core.plugin_security import ConnectionBreaker as StoredBreaker
from recursion_core.plugin_security import Refused, create_breaker_store
from recursion_core.plugin_security import breaker as ps_breaker
from recursion_core.routes import ConnectionBreaker as RouteBreaker
from recursion_core.routes import contract as c

LINUX = sys.platform.startswith("linux")
CONN = "subscription:atomic-login"
MODEL = "model-x"
TENANT = "tenant-1"
LIMIT = {"code": c.PLAN_LIMIT, "limit": c.limit_signal("connection", "test.epoch")}


class DeterministicClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += float(delta)


@contextlib.contextmanager
def _open_breaker_store_env():
    """Run real open_breaker_store unmodified on Linux; bypass only Linux-only guards on Windows."""
    if LINUX:
        yield
        return

    def _make_dir(path):
        Path(path).mkdir(parents=True, exist_ok=True)
        return Path(path)

    with (
        mock.patch.object(daemon_breaker, "require_launcher_platform", lambda: None),
        mock.patch.object(daemon_breaker, "private_dir", side_effect=_make_dir),
        mock.patch.object(daemon_breaker, "_require_own_file", lambda path, *, required: None),
    ):
        yield


class DurableTripEpochTests(unittest.TestCase):
    """An older probe handle must never clear or renew over a newer durable trip."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-epoch-breaker-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        if os.name == "posix":
            os.chmod(self.tmp, 0o700)
        self.store_dir = self.tmp / "plugin-security"
        self.store_dir.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(self.store_dir, 0o700)
        self.db_path = self.store_dir / "breaker.sqlite3"
        create_breaker_store(str(self.db_path))
        self.clock = DeterministicClock()

    def _open_stored(self, *, lease_s: float = 30.0) -> StoredBreaker:
        handle = StoredBreaker(str(self.db_path), clock=self.clock, probe_lease_seconds=lease_s)
        self.addCleanup(handle.close)
        return handle

    def _open_durable(self, *, lease_s: float = 30.0, cooldown_s: float = 10.0):
        stored = self._open_stored(lease_s=lease_s)
        inner = RouteBreaker(self.clock, cooldown_s=cooldown_s)
        return daemon_breaker.DurableRouteBreaker(inner, stored), stored

    def test_plugin_security_stale_probe_cannot_renew_over_newer_trip(self) -> None:
        a = self._open_stored(lease_s=30.0)
        b = self._open_stored(lease_s=30.0)
        a.bind_run("run-1", CONN, "host", "claude_code", MODEL)
        self.assertTrue(a.report(CONN, "plan_limit"))
        self.assertEqual(a.trip_revision(CONN), 1)
        self.assertEqual(a.last_reported_revision(CONN), 1)

        lease_a = a.begin_probe(CONN)
        self.assertEqual(a.lease_revision(CONN, lease_a), 1)

        # Handle B writes a newer durable trip; revision advances to 2 and clears A's claim.
        self.assertTrue(b.report(CONN, "rate_limit"))
        self.assertEqual(b.trip_revision(CONN), 2)
        self.assertEqual(b.last_reported_revision(CONN), 2)

        # A's original lease fails, and conditional renewal pinned to revision 1 fails closed.
        self.assertFalse(a.reset_after_probe(CONN, lease_a, True))
        with self.assertRaises(Refused) as caught:
            a.begin_probe(CONN, expected_revision=1)
        self.assertEqual(caught.exception.code, "trip_revision_mismatch")
        self.assertTrue(a.tripped(CONN))
        self.assertTrue(b.tripped(CONN))
        with self.assertRaises(Refused) as check_err:
            b.check("run-1", CONN, "host")
        self.assertEqual(check_err.exception.code, "connection_tripped")

    def test_plugin_security_expired_lease_renews_only_on_same_revision(self) -> None:
        a = self._open_stored(lease_s=10.0)
        b = self._open_stored(lease_s=10.0)
        a.report(CONN, "plan_limit")
        lease_a = a.begin_probe(CONN)
        rev = a.lease_revision(CONN, lease_a)
        self.assertEqual(rev, 1)

        self.clock.advance(15.0)
        self.assertFalse(a.reset_after_probe(CONN, lease_a, True))
        self.assertTrue(b.tripped(CONN))

        renewed = a.begin_probe(CONN, expected_revision=rev)
        self.assertEqual(a.lease_revision(CONN, renewed), rev)
        self.assertTrue(a.reset_after_probe(CONN, renewed, True))
        self.assertFalse(a.tripped(CONN))
        self.assertFalse(b.tripped(CONN))
        self.assertIsNone(a.trip_revision(CONN))

    def test_plugin_security_newer_trip_between_renewal_and_reset_survives(self) -> None:
        a = self._open_stored(lease_s=10.0)
        b = self._open_stored(lease_s=10.0)
        a.report(CONN, "plan_limit")
        lease_a = a.begin_probe(CONN)
        rev = a.lease_revision(CONN, lease_a)
        self.clock.advance(15.0)
        self.assertFalse(a.reset_after_probe(CONN, lease_a, True))

        renewed = a.begin_probe(CONN, expected_revision=rev)
        # B commits a newer trip before A spends its renewed lease.
        b.report(CONN, "usage_window_exhausted")
        self.assertEqual(b.trip_revision(CONN), 2)

        self.assertFalse(a.reset_after_probe(CONN, renewed, True))
        self.assertTrue(a.tripped(CONN))
        self.assertTrue(b.tripped(CONN))

    def test_plugin_security_expected_revision_validation_and_live_lease_protection(self) -> None:
        a = self._open_stored(lease_s=10.0)
        b = self._open_stored(lease_s=10.0)
        a.report(CONN, "plan_limit")
        for bad in (True, False, -1, "1", 1.5):
            with self.subTest(expected_revision=bad):
                with self.assertRaises(ValueError):
                    a.begin_probe(CONN, expected_revision=bad)

        lease_a = a.begin_probe(CONN)
        rev = a.lease_revision(CONN, lease_a)
        self.clock.advance(15.0)
        # B acquires a fresh live lease on the same trip revision.
        lease_b = b.begin_probe(CONN)
        self.assertFalse(a.reset_after_probe(CONN, lease_a, True))
        with self.assertRaises(Refused) as caught:
            a.begin_probe(CONN, expected_revision=rev)
        self.assertEqual(caught.exception.code, "probe_lease_held")
        # B's live lease remains intact and clears the trip cleanly.
        self.assertTrue(b.reset_after_probe(CONN, lease_b, True))
        self.assertFalse(a.tripped(CONN))

    def test_daemon_older_probe_cannot_clear_newer_durable_trip_from_other_handle(self) -> None:
        durable_a, stored_a = self._open_durable(lease_s=30.0, cooldown_s=10.0)
        durable_b, stored_b = self._open_durable(lease_s=30.0, cooldown_s=10.0)

        # Handle A records trip 1 and later admits a connection probe against revision 1.
        self.assertEqual(durable_a.record(CONN, MODEL, TENANT, dict(LIMIT)), "opened")
        self.assertEqual(stored_a.trip_revision(CONN), 1)
        self.clock.advance(11.0)
        admit_a = durable_a.admit(CONN, MODEL, TENANT, deadline_s=60.0)
        self.assertTrue(admit_a["admitted"] and admit_a["probe"])

        # Handle B records a newer durable trip (revision 2) while A's probe is in flight.
        self.assertEqual(durable_b.record(CONN, MODEL, TENANT, dict(LIMIT)), "opened")
        self.assertEqual(stored_b.trip_revision(CONN), 2)

        # Handle A's older probe succeeds: must fail closed and preserve B's newer durable trip.
        with self.assertLogs("recursion_core.daemon.breaker", "ERROR"):
            effect = durable_a.record(CONN, MODEL, TENANT, {"code": None}, admit_a["probe"])
        self.assertEqual(effect, "none")
        self.assertTrue(stored_a.tripped(CONN))
        self.assertTrue(stored_b.tripped(CONN))
        self.assertEqual(stored_b.trip_revision(CONN), 2)
        self.assertNotEqual(durable_a.state(CONN), "closed")
        self.assertEqual(durable_a.admit(CONN, MODEL, TENANT)["code"], c.BREAKER_OPEN)

        # After cooldown, a fresh probe admitted against revision 2 clears the trip cleanly.
        self.clock.advance(60.0)
        admit_a2 = durable_a.admit(CONN, MODEL, TENANT, deadline_s=60.0)
        self.assertTrue(admit_a2["admitted"] and admit_a2["probe"])
        self.assertEqual(durable_a.record(CONN, MODEL, TENANT, {"code": None}, admit_a2["probe"]), "closed")
        self.assertFalse(stored_a.tripped(CONN))
        self.assertFalse(stored_b.tripped(CONN))

    def test_daemon_expired_lease_renews_on_same_trip_but_refuses_newer_trip(self) -> None:
        durable_a, stored_a = self._open_durable(lease_s=10.0, cooldown_s=5.0)
        durable_b, stored_b = self._open_durable(lease_s=10.0, cooldown_s=5.0)

        # Case 1: Same durable trip, lease expired -> renewal succeeds with warning.
        durable_a.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.clock.advance(6.0)
        probe_1 = durable_a.admit(CONN, MODEL, TENANT, deadline_s=120.0)["probe"]
        self.clock.advance(20.0)
        with self.assertLogs("recursion_core.daemon.breaker", "WARNING"):
            self.assertEqual(durable_a.record(CONN, MODEL, TENANT, {"code": None}, probe_1), "closed")
        self.assertFalse(stored_a.tripped(CONN))

        # Case 2: Expired lease + newer trip from handle B -> renewal fails closed.
        durable_a.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.assertEqual(stored_a.trip_revision(CONN), 2)
        self.clock.advance(6.0)
        probe_2 = durable_a.admit(CONN, MODEL, TENANT, deadline_s=120.0)["probe"]
        self.clock.advance(20.0)
        durable_b.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.assertEqual(stored_b.trip_revision(CONN), 3)
        with self.assertLogs("recursion_core.daemon.breaker", "ERROR"):
            effect = durable_a.record(CONN, MODEL, TENANT, {"code": None}, probe_2)
        self.assertEqual(effect, "none")
        self.assertTrue(stored_b.tripped(CONN))
        self.assertEqual(stored_b.trip_revision(CONN), 3)

    def test_daemon_failed_begin_probe_fallback_still_honors_durable_revision(self) -> None:
        durable_a, stored_a = self._open_durable(lease_s=30.0, cooldown_s=5.0)
        durable_b, stored_b = self._open_durable(lease_s=30.0, cooldown_s=5.0)

        durable_a.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.assertEqual(stored_a.trip_revision(CONN), 1)
        self.clock.advance(6.0)
        with (
            mock.patch.object(stored_a, "begin_probe", side_effect=sqlite3.OperationalError("busy")),
            self.assertLogs("recursion_core.daemon.breaker", "ERROR"),
        ):
            probe_a = durable_a.admit(CONN, MODEL, TENANT, deadline_s=60.0)["probe"]
        self.assertIsNotNone(probe_a)

        # Handle B writes revision 2 while A's unleasable probe is still running.
        durable_b.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.assertEqual(stored_b.trip_revision(CONN), 2)

        with self.assertLogs("recursion_core.daemon.breaker", "ERROR"):
            effect = durable_a.record(CONN, MODEL, TENANT, {"code": None}, probe_a)
        self.assertEqual(effect, "none")
        self.assertTrue(stored_b.tripped(CONN))
        self.assertEqual(stored_b.trip_revision(CONN), 2)

    def test_daemon_clear_then_retrip_blocks_older_probe(self) -> None:
        durable_a, stored_a = self._open_durable(lease_s=10.0, cooldown_s=5.0)
        stored_b = self._open_stored(lease_s=10.0)
        stored_c = self._open_stored(lease_s=10.0)

        durable_a.record(CONN, MODEL, TENANT, dict(LIMIT))
        self.clock.advance(6.0)
        probe_a = durable_a.admit(CONN, MODEL, TENANT, deadline_s=120.0)["probe"]
        self.clock.advance(15.0)

        # Handle B clears revision 1, then handle C records a brand-new trip (revision 2).
        lease_b = stored_b.begin_probe(CONN)
        self.assertTrue(stored_b.reset_after_probe(CONN, lease_b, True))
        self.assertFalse(stored_b.tripped(CONN))
        self.assertTrue(stored_c.report(CONN, "plan_limit"))
        self.assertEqual(stored_c.trip_revision(CONN), 2)

        with self.assertLogs("recursion_core.daemon.breaker", "ERROR"):
            effect = durable_a.record(CONN, MODEL, TENANT, {"code": None}, probe_a)
        self.assertEqual(effect, "none")
        self.assertTrue(stored_a.tripped(CONN))
        self.assertTrue(stored_c.tripped(CONN))


class AtomicSqliteInitTests(unittest.TestCase):
    """Concurrent initialization must never wipe a winner DB, leak temp files, or expose half-made DBs."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-init-breaker-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        if os.name == "posix":
            os.chmod(self.tmp, 0o700)
        self.clock = DeterministicClock()

    def _leftover_temps(self, directory: Path) -> list[str]:
        return sorted(
            p.name for p in directory.iterdir()
            if p.name.endswith(".tmp") or p.name.endswith(".init")
            or ".tmp-" in p.name or ".init-" in p.name
        )

    def test_plugin_security_create_breaker_store_concurrent_barrier_race(self) -> None:
        store_dir = self.tmp / "ps-barrier"
        store_dir.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(store_dir, 0o700)
        db_path = store_dir / "breaker.sqlite3"

        creators = 8
        readers = 4
        barrier = threading.Barrier(creators + readers)
        creator_results: list[str] = []
        reader_errors: list[str] = []
        result_lock = threading.Lock()

        def create_worker() -> None:
            barrier.wait(timeout=10.0)
            try:
                create_breaker_store(str(db_path))
                outcome = "created"
            except FileExistsError:
                outcome = "exists"
            except BaseException as exc:
                outcome = f"error:{type(exc).__name__}:{exc}"
            with result_lock:
                creator_results.append(outcome)

        def reader_worker() -> None:
            barrier.wait(timeout=10.0)
            for _ in range(10):
                try:
                    handle = StoredBreaker(str(db_path), clock=self.clock)
                except Refused as exc:
                    if exc.code != "breaker_store_missing":
                        with result_lock:
                            reader_errors.append(f"refused:{exc.code}:{exc.detail}")
                except BaseException as exc:
                    with result_lock:
                        reader_errors.append(f"error:{type(exc).__name__}:{exc}")
                else:
                    try:
                        _ = handle.tripped(CONN)
                    finally:
                        handle.close()
                    return

        threads = [threading.Thread(target=create_worker) for _ in range(creators)]
        threads += [threading.Thread(target=reader_worker) for _ in range(readers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30.0)
            self.assertFalse(t.is_alive(), "worker thread hung")

        self.assertEqual(creator_results.count("created"), 1, creator_results)
        self.assertEqual(creator_results.count("exists"), creators - 1, creator_results)
        self.assertEqual(reader_errors, [])
        self.assertEqual(self._leftover_temps(store_dir), [])

        handle = StoredBreaker(str(db_path), clock=self.clock)
        self.addCleanup(handle.close)
        self.assertTrue(handle.report(CONN, "plan_limit"))
        self.assertTrue(handle.tripped(CONN))

    def test_plugin_security_create_breaker_store_coordinated_post_lexists_race(self) -> None:
        store_dir = self.tmp / "ps-coord"
        store_dir.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(store_dir, 0o700)
        db_path = store_dir / "breaker.sqlite3"

        real_lexists = os.path.lexists
        both_checked = threading.Barrier(2)
        winner_committed = threading.Event()
        thread_b_id: list[int] = []

        def hooked_lexists(path):
            exists = real_lexists(path)
            if os.fspath(path) == str(db_path) and not exists:
                both_checked.wait(timeout=10.0)
                if thread_b_id and threading.get_ident() == thread_b_id[0]:
                    self.assertTrue(winner_committed.wait(timeout=10.0))
            return exists

        outcomes: dict[str, str] = {}

        def run_a() -> None:
            create_breaker_store(str(db_path))
            handle = StoredBreaker(str(db_path), clock=self.clock)
            try:
                handle.bind_run("run-win", CONN, "host", "claude_code", MODEL)
                handle.fault_run("run-win")
                handle.report(CONN, "plan_limit")
            finally:
                handle.close()
            outcomes["a"] = "created"
            winner_committed.set()

        def run_b() -> None:
            thread_b_id.append(threading.get_ident())
            try:
                create_breaker_store(str(db_path))
                outcomes["b"] = "created"
            except FileExistsError:
                outcomes["b"] = "exists"
            except BaseException as exc:
                outcomes["b"] = f"error:{type(exc).__name__}:{exc}"

        with mock.patch.object(ps_breaker.os.path, "lexists", side_effect=hooked_lexists):
            ta = threading.Thread(target=run_a)
            tb = threading.Thread(target=run_b)
            tb.start()
            ta.start()
            ta.join(timeout=30.0)
            tb.join(timeout=30.0)

        self.assertEqual(outcomes, {"a": "created", "b": "exists"})
        self.assertEqual(self._leftover_temps(store_dir), [])
        verify = StoredBreaker(str(db_path), clock=self.clock)
        self.addCleanup(verify.close)
        self.assertTrue(verify.tripped(CONN))
        with self.assertRaises(Refused) as caught:
            verify.check("run-win", CONN, "host")
        self.assertEqual(caught.exception.code, "run_faulted")

    def test_plugin_security_create_breaker_store_cleans_temp_on_failure(self) -> None:
        store_dir = self.tmp / "ps-fail"
        store_dir.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(store_dir, 0o700)
        db_path = store_dir / "breaker.sqlite3"

        with mock.patch.object(ps_breaker.sqlite3, "connect", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                create_breaker_store(str(db_path))
        self.assertFalse(os.path.lexists(db_path))
        self.assertEqual(list(store_dir.iterdir()), [])

    def test_daemon_open_breaker_store_coordinated_post_lexists_never_wipes_winner(self) -> None:
        state_dir = self.tmp / "daemon-coord"
        db_path = daemon_breaker.store_path(state_dir)
        real_lexists = os.path.lexists
        both_checked = threading.Barrier(2)
        winner_committed = threading.Event()
        loser_ready = threading.Event()
        loser_tid: list[int] = []
        results: dict[str, object] = {}

        def hooked_lexists(path):
            exists = real_lexists(path)
            if os.fspath(path) == str(db_path) and not exists:
                if loser_tid and threading.get_ident() == loser_tid[0]:
                    loser_ready.set()
                    both_checked.wait(timeout=10.0)
                    self.assertTrue(winner_committed.wait(timeout=10.0))
                else:
                    self.assertTrue(loser_ready.wait(timeout=10.0))
                    both_checked.wait(timeout=10.0)
            return exists

        def caller_a() -> None:
            stored, created = daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
            try:
                stored.bind_run("run-a", CONN, "host", "claude_code", MODEL)
                stored.fault_run("run-a")
                stored.report(CONN, "plan_limit")
                results["a_created"] = created
            finally:
                stored.close()
                winner_committed.set()

        def caller_b() -> None:
            loser_tid.append(threading.get_ident())
            try:
                stored, created = daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
                try:
                    results["b_created"] = created
                    results["b_tripped"] = stored.tripped(CONN)
                    try:
                        stored.check("run-a", CONN, "host")
                        results["b_check"] = "ok"
                    except Refused as exc:
                        results["b_check"] = exc.code
                finally:
                    stored.close()
            except BaseException as exc:
                results["b_error"] = f"{type(exc).__name__}:{exc}"

        with _open_breaker_store_env(), mock.patch.object(daemon_breaker.os.path, "lexists", side_effect=hooked_lexists):
            tb = threading.Thread(target=caller_b)
            ta = threading.Thread(target=caller_a)
            tb.start()
            ta.start()
            ta.join(timeout=30.0)
            tb.join(timeout=30.0)

        self.assertNotIn("b_error", results)
        self.assertIs(results.get("a_created"), True)
        self.assertIs(results.get("b_created"), False)
        self.assertIs(results.get("b_tripped"), True)
        self.assertEqual(results.get("b_check"), "run_faulted")
        self.assertEqual(self._leftover_temps(db_path.parent), [])

        # A fresh reopen confirms all committed rows from the winner survived intact.
        with _open_breaker_store_env():
            verify, created = daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
            self.addCleanup(verify.close)
        self.assertFalse(created)
        self.assertTrue(verify.tripped(CONN))
        with self.assertRaises(Refused) as caught:
            verify.check("run-a", CONN, "host")
        self.assertEqual(caught.exception.code, "run_faulted")

    def test_daemon_open_breaker_store_multithreaded_barrier_no_wipe_or_collision(self) -> None:
        state_dir = self.tmp / "daemon-barrier"
        workers = 8
        barrier = threading.Barrier(workers)
        created_flags: list[bool] = []
        errors: list[str] = []
        lock = threading.Lock()

        def open_and_write(idx: int) -> None:
            barrier.wait(timeout=10.0)
            try:
                stored, created = daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
                try:
                    stored.bind_run(f"run-{idx}", CONN, "host", "claude_code", MODEL)
                    if idx == 0:
                        stored.report(CONN, "plan_limit")
                finally:
                    stored.close()
                with lock:
                    created_flags.append(created)
            except BaseException as exc:
                with lock:
                    errors.append(f"worker-{idx}:{type(exc).__name__}:{exc}")

        with _open_breaker_store_env():
            threads = [threading.Thread(target=open_and_write, args=(i,)) for i in range(workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30.0)
                self.assertFalse(t.is_alive(), "open_breaker_store worker hung")

        self.assertEqual(errors, [])
        self.assertEqual(created_flags.count(True), 1, created_flags)
        self.assertEqual(created_flags.count(False), workers - 1, created_flags)
        db_path = daemon_breaker.store_path(state_dir)
        self.assertEqual(self._leftover_temps(db_path.parent), [])

        with _open_breaker_store_env():
            verify, created = daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
            self.addCleanup(verify.close)
        self.assertFalse(created)
        self.assertTrue(verify.tripped(CONN))
        lease = verify.begin_probe(CONN)
        self.assertTrue(verify.reset_after_probe(CONN, lease, True))
        for i in range(workers):
            self.assertEqual(
                verify.check(f"run-{i}", CONN, "host"),
                {"provider": "claude_code", "model_version": MODEL},
            )

    def test_daemon_open_breaker_store_cleans_temp_on_create_failure(self) -> None:
        state_dir = self.tmp / "daemon-fail"
        db_path = daemon_breaker.store_path(state_dir)

        def fail_after_creating(tmp_path: str) -> None:
            Path(tmp_path).write_bytes(b"partial")
            Path(f"{tmp_path}-wal").write_bytes(b"partial-wal")
            raise sqlite3.OperationalError("simulated init failure")

        with (
            _open_breaker_store_env(),
            mock.patch.object(daemon_breaker, "create_breaker_store", side_effect=fail_after_creating),
        ):
            with self.assertRaises(sqlite3.OperationalError):
                daemon_breaker.open_breaker_store(state_dir, clock=self.clock)

        self.assertFalse(os.path.lexists(db_path))
        self.assertEqual(list(db_path.parent.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows platform refusal check")
    def test_daemon_open_breaker_store_still_refuses_platform_unsupported_on_windows(self) -> None:
        state_dir = self.tmp / "win-refuse"
        with self.assertRaisesRegex(PlatformUnsupported, "platform_unsupported"):
            daemon_breaker.open_breaker_store(state_dir, clock=self.clock)
        self.assertFalse(state_dir.exists())


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
