"""Equivalence, precedence, authorizer, and concurrency contracts for ConnectionBreaker.check."""

from __future__ import annotations

import os
import sqlite3
import threading
import unittest

from recursion_core.plugin_security import ConnectionBreaker, Refused, create_breaker_store
from recursion_core.plugin_security.tests.support import temp_dir


def _reference_check(db: sqlite3.Connection, run_id, connection, plugin_id) -> dict:
    """Three-query reference oracle matching the original ConnectionBreaker.check semantics."""
    bound = db.execute(
        "SELECT connection, plugin_id, provider, model_version FROM runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    if bound is None:
        raise Refused("run_unknown")
    if bound[1] != plugin_id:
        raise Refused("run_not_owned")
    if bound[0] != connection:
        raise Refused("run_connection_mismatch")
    if db.execute("SELECT 1 FROM faulted WHERE run_id=?", (run_id,)).fetchone():
        raise Refused("run_faulted")
    if db.execute("SELECT 1 FROM tripped WHERE connection=?", (connection,)).fetchone():
        raise Refused("connection_tripped")
    return {"provider": bound[2], "model_version": bound[3]}


def _capture_outcome(fn, *args):
    try:
        return ("ok", fn(*args))
    except Refused as exc:
        return ("refused", exc.code)
    except Exception as exc:
        return ("error", type(exc).__name__)


class _CountingDb:
    def __init__(self, inner: sqlite3.Connection) -> None:
        self._inner = inner
        self.queries: list[str] = []

    def execute(self, sql: str, *args):
        self.queries.append(sql)
        return self._inner.execute(sql, *args)

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


class BreakerCheckEquivalenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = os.path.join(temp_dir(self), "breaker.db")
        create_breaker_store(self.path)
        self.now = 100.0
        self.breaker = ConnectionBreaker(self.path, clock=lambda: self.now, probe_lease_seconds=30.0)
        self.addCleanup(self.breaker.close)

    def _assert_matches_oracle(self, run_id, connection, plugin_id) -> None:
        expected = _capture_outcome(_reference_check, self.breaker._db, run_id, connection, plugin_id)
        actual = _capture_outcome(self.breaker.check, run_id, connection, plugin_id)
        self.assertEqual(actual, expected, (run_id, connection, plugin_id))

    def test_exhaustive_precedence_matrix_matches_oracle(self) -> None:
        self.breaker.bind_run("run-ok", "conn-ok", "plug-a", "prov-a", "model-1")
        self.breaker.bind_run("run-fault", "conn-ok", "plug-a", "prov-a", "model-2")
        self.breaker.bind_run("run-trip", "conn-trip", "plug-a", "prov-b", "model-3")
        self.breaker.bind_run("run-both", "conn-trip", "plug-a", "prov-b", "model-4")
        self.breaker.fault_run("run-fault")
        self.breaker.fault_run("run-both")
        self.breaker.fault_run("run-unbound-fault")
        self.breaker.report("conn-trip", "rate_limit")

        cases = [
            # Exact precedence checks: unknown > not_owned > conn_mismatch > faulted > tripped.
            ("run-missing", "conn-trip", "plug-other", ("refused", "run_unknown")),
            ("run-unbound-fault", "conn-trip", "plug-a", ("refused", "run_unknown")),
            ("run-both", "conn-wrong", "plug-wrong", ("refused", "run_not_owned")),
            ("run-both", "conn-wrong", "plug-a", ("refused", "run_connection_mismatch")),
            ("run-both", "conn-trip", "plug-a", ("refused", "run_faulted")),
            ("run-fault", "conn-ok", "plug-a", ("refused", "run_faulted")),
            ("run-trip", "conn-trip", "plug-a", ("refused", "connection_tripped")),
            ("run-ok", "conn-wrong", "plug-a", ("refused", "run_connection_mismatch")),
            ("run-ok", "conn-ok", "plug-wrong", ("refused", "run_not_owned")),
            ("run-ok", "conn-ok", "plug-a", ("ok", {"provider": "prov-a", "model_version": "model-1"})),
        ]
        for run_id, conn, plug, want in cases:
            with self.subTest(run_id=run_id, conn=conn, plug=plug):
                self._assert_matches_oracle(run_id, conn, plug)
                self.assertEqual(_capture_outcome(self.breaker.check, run_id, conn, plug), want)

        # Returned dict must be a fresh copy isolated from caller mutation.
        first = self.breaker.check("run-ok", "conn-ok", "plug-a")
        first["provider"] = "tampered"
        self.assertEqual(self.breaker.check("run-ok", "conn-ok", "plug-a")["provider"], "prov-a")

    def test_single_select_and_strict_read_only_authorizer(self) -> None:
        self.breaker.bind_run("run-1", "conn-a", "plug-a", "prov", "model-1")
        real_db = self.breaker._db
        allowed_tables = {"runs", "faulted", "tripped"}
        seen_actions: list[tuple[int, str | None]] = []

        def authorizer(action, arg1, arg2, dbname, source):
            seen_actions.append((action, arg1))
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_READ and arg1 in allowed_tables:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        counter = _CountingDb(real_db)
        self.breaker._db = counter
        real_db.set_authorizer(authorizer)
        try:
            self.assertEqual(
                self.breaker.check("run-1", "conn-a", "plug-a"),
                {"provider": "prov", "model_version": "model-1"},
            )
            self.assertEqual(len(counter.queries), 1)
            self.assertTrue(any(act == sqlite3.SQLITE_READ and tbl == "runs" for act, tbl in seen_actions))
            self.assertTrue(any(act == sqlite3.SQLITE_READ and tbl == "faulted" for act, tbl in seen_actions))
            self.assertTrue(any(act == sqlite3.SQLITE_READ and tbl == "tripped" for act, tbl in seen_actions))
        finally:
            real_db.set_authorizer(None)
            self.breaker._db = real_db

    def test_str_subclass_and_non_str_connection_match_oracle(self) -> None:
        self.breaker.bind_run("run-1", "conn-a", "plug-a", "prov", "m1")
        self.breaker.report("conn-other", "plan_limit")

        class LyingStr(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

        class EqObject:
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

        self._assert_matches_oracle("run-1", LyingStr("conn-other"), "plug-a")
        self._assert_matches_oracle("run-1", LyingStr("conn-a"), "plug-a")
        self._assert_matches_oracle("run-1", EqObject(), "plug-a")

    def test_concurrent_freethreaded_checks_and_mutations(self) -> None:
        for i in range(16):
            self.breaker.bind_run(f"run-{i}", f"conn-{i % 4}", "plug-a", "prov", f"m-{i}")
        self.breaker.fault_run("run-0")
        barrier = threading.Barrier(8)
        errors: list[BaseException] = []

        def checker(idx: int) -> None:
            barrier.wait(timeout=10)
            try:
                for step in range(80):
                    rid = f"run-{(idx + step) % 16}"
                    cid = f"conn-{(idx + step) % 4}"
                    try:
                        res = self.breaker.check(rid, cid, "plug-a")
                        self.assertEqual(res["provider"], "prov")
                        self.assertNotEqual(rid, "run-0")
                    except Refused as exc:
                        self.assertIn(exc.code, {"run_faulted", "connection_tripped"})
                        if rid == "run-0":
                            self.assertEqual(exc.code, "run_faulted")
            except BaseException as exc:
                errors.append(exc)

        def mutator() -> None:
            barrier.wait(timeout=10)
            try:
                for step in range(25):
                    conn = f"conn-{(step % 3) + 1}"
                    self.breaker.report(conn, "rate_limit")
                    try:
                        lease = self.breaker.begin_probe(conn)
                    except Refused:
                        continue
                    self.breaker.reset_after_probe(conn, lease, True)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=checker, args=(i,)) for i in range(6)]
        threads += [threading.Thread(target=mutator) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])

    def test_oracle_is_non_vacuous_under_fault_injection(self) -> None:
        self.breaker.bind_run("run-both", "conn-trip", "plug-a", "prov", "m1")
        self.breaker.fault_run("run-both")
        self.breaker.report("conn-trip", "plan_limit")

        def buggy_swapped_precedence(run_id, connection, plugin_id):
            if self.breaker.tripped(connection):
                raise Refused("connection_tripped")
            return _reference_check(self.breaker._db, run_id, connection, plugin_id)

        self.assertNotEqual(
            _capture_outcome(_reference_check, self.breaker._db, "run-both", "conn-trip", "plug-a"),
            _capture_outcome(buggy_swapped_precedence, "run-both", "conn-trip", "plug-a"),
        )


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
