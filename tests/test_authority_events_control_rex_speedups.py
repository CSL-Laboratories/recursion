"""Parity and concurrency regressions for authority ledger totals, events store authorizer/readers,
and control method canonical digests and answer isolation.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_ROOT = REPO_ROOT / "core"
if str(CORE_ROOT) not in sys.path:
    sys.path.insert(0, str(CORE_ROOT))

from recursion_core.control import methods  # noqa: E402
from recursion_core.control.methods import _fast as methods_fast  # noqa: E402
from recursion_core.events import db as events_db  # noqa: E402
from recursion_core.plugin_security import Refused  # noqa: E402
from recursion_core.plugin_security import authority as authority_mod  # noqa: E402
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E401, E402

ANCHOR = "11" * 32
ARTIFACT_DIGEST = hashlib.sha256(b"demo-plugin-artifact").hexdigest()
SCOPE = {
    "account": "paper-acct",
    "venue": "paper",
    "contract_family": "demo-futures",
    "adapter": "demo-adapter",
    "environment": "paper",
}
CALL_ARGS = {
    "plugin_id": "demo.plugin",
    "artifact_sha256": ARTIFACT_DIGEST,
    "scope": SCOPE,
    "kind": "order.submit",
    "provider": "demo-provider",
    "model_version": "demo-model-1",
    "currency": "USD",
}


def _make_envelope(profile_id: str = "prof-1", *, total: int = 10_000, max_effect: int = 5_000,
                   actions=("order.submit",), signature: str = "aa" * 64, **overrides) -> dict:
    body = {
        "schema": authority_mod.PROFILE_SCHEMA,
        "profile_id": profile_id,
        "issuer": "installer",
        "plugin_id": "demo.plugin",
        "artifact_sha256": ARTIFACT_DIGEST,
        "scope": dict(SCOPE),
        "provider": "demo-provider",
        "model_version": "demo-model-1",
        "actions": list(actions) if isinstance(actions, list) else (list(actions) if actions == ("order.submit",) else actions),
        "permission": "order",
        "not_before": 0,
        "expires_at": 2_000_000,
        "budgets": {"currency": "USD", "max_effect_minor": max_effect, "total_minor": total},
    }
    body.update(overrides)
    return {"profile": body, "signature": signature}


def _make_event(log: str = "ses-parity", kind: str = "result", payload: dict | None = None, **extra) -> dict:
    out = {
        "session_id": log,
        "run_id": "run-1",
        "turn_id": None,
        "type": kind,
        "source": "core",
        "trust": "trusted",
        "payload": {} if payload is None else payload,
    }
    out.update(extra)
    return out


def _reference_canonical_text(value, depth: int = 0) -> str:
    """Pure-Python RFC 8785 reference oracle independent of the fast JSONEncoder path."""
    if depth > methods.MAX_DEPTH:
        raise methods.NoCanonicalText("depth")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) in (int, float):
        return methods._number(value)
    if isinstance(value, str):
        return methods._string_by_character(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_reference_canonical_text(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise methods.NoCanonicalText("key")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            methods._string_by_character(k) + ":" + _reference_canonical_text(value[k], depth + 1)
            for k in keys
        ) + "}"
    raise methods.NoCanonicalText("type")


class AuthorityTotalsAndCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        setUpModule()
        self.folder = tempfile.mkdtemp(prefix="auth-totals-test-")
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.ledger = os.path.join(self.folder, "ledger.db")
        authority_mod.create_ledger(self.ledger, ANCHOR)
        self.clock_now = 1_000_000
        self.auth = authority_mod.Authority(ANCHOR, self.ledger, lambda: self.clock_now)
        self.addCleanup(self.auth.close)
        self.verify_calls = 0
        self.parse_calls = 0
        orig_verify = authority_mod.verify
        orig_parse = authority_mod.parse

        def counted_verify(anchor, sig, raw):
            self.verify_calls += 1
            return sig == "aa" * 64

        def counted_parse(raw):
            self.parse_calls += 1
            return orig_parse(raw)

        authority_mod.verify = counted_verify
        authority_mod.parse = counted_parse
        self.addCleanup(setattr, authority_mod, "verify", orig_verify)
        self.addCleanup(setattr, authority_mod, "parse", orig_parse)

    def _charge(self, env: dict, amount: int, key: str, **kw) -> dict:
        args = dict(CALL_ARGS)
        args.update(kw)
        return self.auth.charge(env, amount_minor=amount, idempotency_key=key, **args)

    def _assert_totals_match_sum(self) -> None:
        with contextlib.closing(sqlite3.connect(self.ledger)) as conn:
            expected = dict(conn.execute(
                "SELECT profile_id, SUM(amount_minor) FROM charges GROUP BY profile_id"
            ).fetchall())
            actual = dict(conn.execute(
                "SELECT profile_id, spent_minor FROM profile_totals"
            ).fetchall())
        self.assertEqual(actual, expected)

    def test_profile_totals_triggers_match_sum_across_insert_delete_update_and_rollback(self) -> None:
        env_a = _make_envelope("prof-a", total=1_000, max_effect=500)
        env_b = _make_envelope("prof-b", total=1_000, max_effect=500)
        self.assertEqual(self._charge(env_a, 300, "a-1")["spent_minor"], 300)
        self.assertEqual(self._charge(env_a, 400, "a-2")["spent_minor"], 700)
        self.assertEqual(self._charge(env_b, 250, "b-1")["spent_minor"], 250)
        self._assert_totals_match_sum()

        # Rolled-back charges (budget exceeded, replay, and failing commit_guard) must not drift totals.
        with self.assertRaises(Refused) as ctx:
            self._charge(env_a, 400, "a-over")
        self.assertEqual(ctx.exception.code, "budget_total_exceeded")
        with self.assertRaises(Refused) as ctx:
            self._charge(env_a, 100, "a-1")
        self.assertEqual(ctx.exception.code, "effect_replayed")

        class _BoomGuard:
            def __enter__(self):
                raise RuntimeError("abort transaction")

            def __exit__(self, *exc):
                return False

        with self.assertRaises(RuntimeError):
            self._charge(env_a, 100, "a-guard", commit_guard=_BoomGuard())
        self._assert_totals_match_sum()

        # SQL UPDATE on amount_minor and cross-profile move must keep both profiles exact.
        self.auth._db.execute("UPDATE charges SET amount_minor = 150 WHERE idempotency_key = 'a-2'")
        self._assert_totals_match_sum()
        self.assertEqual(self._charge(env_a, 500, "a-3")["spent_minor"], 950)
        self.auth._db.execute("UPDATE charges SET profile_id = 'prof-b', amount_minor = 200 WHERE idempotency_key = 'a-1'")
        self._assert_totals_match_sum()
        self.assertEqual(self._charge(env_b, 100, "b-2")["spent_minor"], 550)

        # SQL DELETE on individual rows and entire table must decrement and prune zero rows.
        self.auth._db.execute("DELETE FROM charges WHERE idempotency_key = 'a-3'")
        self._assert_totals_match_sum()
        self.auth._db.execute("DELETE FROM charges")
        self._assert_totals_match_sum()
        self.assertEqual(self._charge(env_a, 500, "a-fresh")["spent_minor"], 500)
        self._assert_totals_match_sum()

    def test_legacy_ledger_without_profile_totals_backfills_on_open(self) -> None:
        env = _make_envelope("prof-legacy", total=1_000, max_effect=500)
        self._charge(env, 400, "leg-1")
        self._charge(env, 350, "leg-2")
        self.auth.close()

        # Simulate a pre-existing ledger before profile_totals and its triggers existed.
        with contextlib.closing(sqlite3.connect(self.ledger, isolation_level=None)) as conn:
            conn.execute("DROP TRIGGER charges_total_ai")
            conn.execute("DROP TRIGGER charges_total_ad")
            conn.execute("DROP TRIGGER charges_total_au")
            conn.execute("DROP TABLE profile_totals")
            conn.execute("INSERT INTO charges VALUES ('leg-3', 'prof-legacy', 100)")

        reopened = authority_mod.Authority(ANCHOR, self.ledger, lambda: self.clock_now)
        self.addCleanup(reopened.close)
        self.auth = reopened
        self._assert_totals_match_sum()
        with self.assertRaises(Refused) as ctx:
            self._charge(env, 151, "leg-over")
        self.assertEqual(ctx.exception.code, "budget_total_exceeded")
        self.assertEqual(self._charge(env, 150, "leg-exact")["remaining_minor"], 0)
        self._assert_totals_match_sum()

    def test_verified_cache_skips_reparse_and_preserves_immutability_and_shape_rules(self) -> None:
        env = _make_envelope("prof-cache", total=5_000, max_effect=1_000)
        first = self._charge(env, 100, "c-1")
        self.assertEqual((self.verify_calls, self.parse_calls), (1, 1))
        second = self._charge(env, 200, "c-2")
        self.assertEqual((self.verify_calls, self.parse_calls), (1, 1))
        self.assertEqual((first["spent_minor"], second["spent_minor"]), (100, 300))

        # Cached profile snapshot returned by _check_profile is detached from the cache entry.
        parsed, digest = self.auth._check_profile(env)
        self.assertEqual((self.verify_calls, self.parse_calls), (1, 1))
        parsed["scope"]["account"] = "tampered"
        parsed["actions"].append("order.cancel")
        parsed2, digest2 = self.auth._check_profile(env)
        self.assertEqual(digest2, digest)
        self.assertEqual(parsed2["scope"]["account"], "paper-acct")
        self.assertEqual(parsed2["actions"], ["order.submit"])

        # Tuple actions must still be refused even when canonical bytes hit the warm cache.
        tuple_env = {"profile": dict(env["profile"], actions=("order.submit",)), "signature": env["signature"]}
        with self.assertRaises(Refused) as ctx:
            self._charge(tuple_env, 100, "c-tuple")
        self.assertEqual(ctx.exception.code, "profile_actions")

        # A signature-only None cache entry still parses, validates, and upgrades cleanly.
        env_planted = _make_envelope("prof-planted", total=1_000, max_effect=500, signature="bb" * 64)
        raw_planted = authority_mod.canonical(env_planted["profile"])
        with self.auth._verified_lock:
            self.auth._verified[(env_planted["signature"], raw_planted)] = None
        res = self._charge(env_planted, 200, "c-planted")
        self.assertEqual(res["spent_minor"], 200)
        self.assertEqual(self.verify_calls, 1)  # skipped verify via planted cache entry

        # Unhashable kind must raise Refused (not TypeError).
        for bad_kind in (["order.submit"], {}, ("order.submit",), 123, None):
            with self.subTest(bad_kind=bad_kind), self.assertRaises(Refused) as ctx:
                self._charge(env, 10, "c-bad-kind", kind=bad_kind)
            self.assertEqual(ctx.exception.code, "profile_action_not_permitted")

        # Signed-but-invalid profile must never be cached as a validated profile.
        bad_env = _make_envelope("prof-bad", budgets={"currency": "USD", "max_effect_minor": 900, "total_minor": 500})
        for idx in range(2):
            with self.assertRaises(Refused) as ctx:
                self._charge(bad_env, 10, f"c-bad-{idx}")
            self.assertEqual(ctx.exception.code, "profile_budgets")

    def test_concurrent_charges_and_readers_preserve_profile_totals_integrity(self) -> None:
        env = _make_envelope("prof-conc", total=5_000, max_effect=100)
        barrier = threading.Barrier(9)
        ok_count = 0
        over_count = 0
        lock = threading.Lock()
        errors: list[BaseException] = []
        stop_reader = threading.Event()

        def charger(tid: int) -> None:
            nonlocal ok_count, over_count
            try:
                barrier.wait(timeout=30.0)
                for idx in range(15):
                    try:
                        self._charge(env, 100, f"t{tid}-k{idx}")
                        with lock:
                            ok_count += 1
                    except Refused as exc:
                        self.assertEqual(exc.code, "budget_total_exceeded")
                        with lock:
                            over_count += 1
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def reader() -> None:
            try:
                with contextlib.closing(sqlite3.connect(self.ledger, timeout=30.0)) as conn:
                    barrier.wait(timeout=30.0)
                    while not stop_reader.is_set():
                        # Single read snapshot transaction: profile_totals must match SUM(charges).
                        conn.execute("BEGIN")
                        try:
                            s = conn.execute(
                                "SELECT COALESCE(SUM(amount_minor), 0) FROM charges WHERE profile_id='prof-conc'"
                            ).fetchone()[0]
                            t = conn.execute(
                                "SELECT COALESCE((SELECT spent_minor FROM profile_totals WHERE profile_id='prof-conc'), 0)"
                            ).fetchone()[0]
                            if s != t:
                                raise AssertionError(f"totals drift: sum={s} totals={t}")
                        finally:
                            conn.execute("COMMIT")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        writers = [threading.Thread(target=charger, args=(t,)) for t in range(8)]
        rthread = threading.Thread(target=reader)
        for th in writers:
            th.start()
        rthread.start()
        for th in writers:
            th.join(30.0)
        stop_reader.set()
        rthread.join(30.0)

        self.assertEqual(errors, [])
        self.assertEqual(ok_count, 50)
        self.assertEqual(over_count, 70)
        self._assert_totals_match_sum()


class EventsDbAuthorizerEnvelopeReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = events_db.FakeStore()
        self.addCleanup(lambda: self.store.closed or self.store.close())
        self.store.register_tables("items", 1, "CREATE TABLE items_kv (k TEXT PRIMARY KEY, v TEXT)")

    def test_sticky_authorizer_skips_repeated_installs_and_blocks_all_forbidden_sql(self) -> None:
        real_conn = self.store._conn
        auth_sets = []

        class CountingConn:
            def set_authorizer(self, cb):
                auth_sets.append(cb)
                return real_conn.set_authorizer(cb)

            def __getattr__(self, name):
                return getattr(real_conn, name)

        self.store._conn = CountingConn()
        try:
            with self.store.transaction() as tx:
                for i in range(25):
                    tx.execute("INSERT INTO items_kv VALUES (?, ?)", (f"k{i}", f"v{i}"))
                self.assertEqual(len(auth_sets), 1)
                for i in range(25):
                    rows = tx.execute("SELECT v FROM items_kv WHERE k = ?", (f"k{i}",))
                    self.assertEqual(rows, [(f"v{i}",)])
                self.assertEqual(len(auth_sets), 1)

            # After helper SQL (append, receipt_put, receipt_get, COMMIT, BEGIN), cached unrestricted
            # statements must be expired so tx.execute still blocks every forbidden operation.
            with self.store.transaction() as tx:
                tx.append(_make_event())
                tx.receipt_put("t1", "session.turn", "cmd-00000001", "a" * 64, {"code": "ok"})
                self.assertIsNotNone(tx.receipt_get("t1", "session.turn", "cmd-00000001"))
                # Also warm an unrestricted helper query directly on the connection.
                self.assertEqual(len(real_conn.execute("SELECT * FROM receipts").fetchall()), 1)
                for bad_sql in (
                    "SELECT * FROM receipts",
                    "DELETE FROM receipts",
                    "SELECT * FROM event_log",
                    "INSERT INTO event_log (log_id, seq, event) VALUES ('ses-x', 99, '{}')",
                    "SELECT * FROM store_meta",
                    "SELECT name FROM sqlite_master",
                    "COMMIT",
                    "ROLLBACK",
                    "BEGIN IMMEDIATE",
                    "PRAGMA query_only=OFF",
                    "ATTACH DATABASE ':memory:' AS other",
                ):
                    with self.subTest(bad_sql=bad_sql):
                        with self.assertRaises(sqlite3.DatabaseError) as ctx:
                            tx.execute(bad_sql)
                        self.assertEqual(ctx.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
                # Legitimate lane SQL still passes after forbidden attempts.
                self.assertEqual(tx.execute("SELECT count(*) FROM items_kv"), [(25,)])
        finally:
            self.store._conn = real_conn

        # Read-only reader path still blocks every write and helper-table read.
        self.assertEqual(self.store.read("SELECT count(*) FROM items_kv"), [(25,)])
        self.assertEqual(self.store.read("SELECT count(*) FROM event_log"), [(1,)])
        for bad_read in (
            "INSERT INTO items_kv VALUES ('x', 'y')",
            "UPDATE items_kv SET v = 'z'",
            "DELETE FROM items_kv",
            "SELECT * FROM receipts",
            "PRAGMA query_only=OFF",
        ):
            with self.subTest(bad_read=bad_read):
                with self.assertRaises(sqlite3.DatabaseError) as ctx:
                    self.store.read(bad_read)
                self.assertEqual(ctx.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)

        # Registering another lane resets authorizer state cleanly and admits only declared tables.
        self.store.register_tables("extra", 1, "CREATE TABLE extra_tbl (id INT)")
        with self.store.transaction() as tx:
            tx.execute("INSERT INTO extra_tbl VALUES (7)")
            self.assertEqual(tx.execute("SELECT id FROM extra_tbl"), [(7,)])

    def test_authorizer_is_cleared_before_commit_and_rollback_so_interrupts_are_not_swallowed(self) -> None:
        real_conn = self.store._conn
        events: list[tuple[str, object]] = []
        active_auth = [None]
        arm_interrupt = [False]

        class TracingConn:
            def set_authorizer(self, cb):
                active_auth[0] = cb
                events.append(("auth", cb is not None))
                if cb is None:
                    return real_conn.set_authorizer(None)

                def guarded(*args):
                    if arm_interrupt[0]:
                        raise KeyboardInterrupt("simulated interrupt inside authorizer")
                    return cb(*args)

                return real_conn.set_authorizer(guarded)

            def execute(self, sql, *args):
                if sql in ("COMMIT", "ROLLBACK"):
                    events.append((sql, active_auth[0] is not None))
                return real_conn.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(real_conn, name)

        self.store._conn = TracingConn()
        try:
            # Armed interrupt in the authorizer must never fire during COMMIT.
            with self.store.transaction() as tx:
                tx.execute("INSERT INTO items_kv VALUES ('c1', 'v1')")
                arm_interrupt[0] = True
            arm_interrupt[0] = False
            self.assertIn(("COMMIT", False), events)
            self.assertIsNone(self.store._failed)
            self.assertIsNone(self.store._auth_conn)

            # Same for ROLLBACK on handler failure: authorizer is cleared before ROLLBACK runs.
            events.clear()
            with self.assertRaises(RuntimeError):
                with self.store.transaction() as tx:
                    tx.execute("INSERT INTO items_kv VALUES ('c2', 'v2')")
                    arm_interrupt[0] = True
                    raise RuntimeError("abort")
            arm_interrupt[0] = False
            self.assertIn(("ROLLBACK", False), events)
            self.assertIsNone(self.store._failed)
            self.assertFalse(real_conn.in_transaction)
            self.assertEqual(self.store.read("SELECT k FROM items_kv ORDER BY k"), [("c1",)])
        finally:
            arm_interrupt[0] = False
            real_conn.set_authorizer(None)
            self.store._conn = real_conn

    def test_huge_int_rejected_pre_group_and_unhashable_fields_raise_value_error(self) -> None:
        # Unhashable type/source/trust must raise ValueError, never TypeError.
        for field, expected in (("type", "type_unknown"), ("source", "source_unknown"), ("trust", "trust_unknown")):
            for bad in (["core"], {"a": 1}):
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError) as ctx:
                    events_db._envelope(_make_event(**{field: bad}))
                self.assertEqual(str(ctx.exception), expected)

        # Oversized integer exceeding int_max_str_digits fails pre-group in dict and list containers.
        huge = 10**5000
        for bad_payload in ({"huge": huge}, {"items": [1, huge]}, {"nested": {"huge": huge}}):
            with self.subTest(bad_payload=type(next(iter(bad_payload.values()))).__name__), self.assertRaises(ValueError):
                events_db._envelope(_make_event(payload=bad_payload))

        gate = threading.Event()
        entered = threading.Event()
        outcomes: dict[str, object] = {}

        def holder() -> None:
            with self.store.transaction() as tx:
                entered.set()
                gate.wait(5.0)
                tx.append(_make_event(log="ses-hold"))

        def good_caller() -> None:
            try:
                outcomes["good"] = self.store.commit_ready([_make_event(log="ses-grp", payload={"ok": 1})])
            except BaseException as exc:  # noqa: BLE001
                outcomes["good"] = exc

        def bad_caller() -> None:
            try:
                outcomes["bad"] = self.store.commit_ready([_make_event(log="ses-grp", payload={"huge": huge})])
            except BaseException as exc:  # noqa: BLE001
                outcomes["bad"] = exc

        th_h = threading.Thread(target=holder)
        th_h.start()
        self.assertTrue(entered.wait(5.0))
        th_g = threading.Thread(target=good_caller)
        th_b = threading.Thread(target=bad_caller)
        th_g.start()
        th_b.start()
        th_b.join(5.0)
        gate.set()
        th_h.join(5.0)
        th_g.join(5.0)
        self.assertIsInstance(outcomes.get("bad"), ValueError)
        self.assertEqual(outcomes.get("good"), (1,))
        self.assertEqual(self.store.read("SELECT count(*) FROM event_log WHERE log_id = 'ses-grp'"), [(1,)])

    def test_envelope_direct_clone_matches_wire_and_isolates_mutations(self) -> None:
        class SubStr(str):
            pass

        class SubInt(int):
            pass

        class SubDict(dict):
            pass

        samples = [
            _make_event(payload={"a": 1, "b": [True, False, None, "hello", "\u00e9\U0001f600"]}),
            _make_event(payload={"floats": [0.0, -0.0, 1.0, 1e-7, 1e21, -3.5]}),
            _make_event(payload={"sub": SubDict({SubStr("k"): SubInt(42)})}),
            _make_event(causation_id="cause-1", correlation_id="corr-1", command_id="cmd-00000001", payload={"x": []}),
        ]
        for ev in samples:
            cloned = events_db._envelope(ev)
            expected = json.loads(events_db._wire(ev))
            self.assertEqual(cloned, expected)
            self.assertEqual(events_db._dumps(cloned), events_db._wire(expected))

        # Mutation isolation on nested containers.
        live_list = [1, {"nested": "orig"}]
        live = _make_event(payload={"items": live_list})
        cloned = events_db._envelope(live)
        live_list.append(999)
        live_list[1]["nested"] = "mutated"
        self.assertEqual(cloned["payload"]["items"], [1, {"nested": "orig"}])

        # Refusals: non-finite floats, depth overflow, bad keys, non-JSON values, invalid optional ids.
        for bad_payload, exc_type in (
            ({"v": float("nan")}, ValueError),
            ({"v": float("inf")}, ValueError),
            ({"v": float("-inf")}, ValueError),
            ({"v": (1, 2)}, TypeError),
            ({"v": {1, 2}}, TypeError),
            ({1: "int-key"}, TypeError),
        ):
            with self.assertRaises(exc_type):
                events_db._envelope(_make_event(payload=bad_payload))
        deep: object = 1
        for _ in range(events_db.MAX_DEPTH):
            deep = [deep]
        with self.assertRaises(ValueError):
            events_db._envelope(_make_event(payload={"deep": deep}))
        with self.assertRaises(ValueError):
            events_db._envelope(_make_event(command_id="short"))

    def test_seq_cache_and_timestamp_cache_exact_parity(self) -> None:
        # Interleaved logs + caught failure in one transaction.
        with self.store.transaction() as tx:
            self.assertEqual(tx.append(_make_event(log="ses-a")), 1)
            self.assertEqual(tx.append(_make_event(log="ses-b")), 1)
            self.assertEqual(tx.append(_make_event(log="ses-a")), 2)
            prev_limit = self.store._conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2048)
            try:
                with self.assertRaises(sqlite3.DataError):
                    tx.append(_make_event(log="ses-a", payload={"big": "x" * 4096}))
            finally:
                self.store._conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, prev_limit)
            self.assertEqual(tx.append(_make_event(log="ses-a")), 3)
            self.assertEqual(tx.append(_make_event(log="ses-b")), 2)

        # commit_ready group across logs continues gaplessly.
        seqs = self.store.commit_ready([_make_event(log="ses-a"), _make_event(log="ses-b"), _make_event(log="ses-a")])
        self.assertEqual(seqs, (4, 3, 5))

        # Timestamp cache parity across negative seconds (second -1 sentinel collision), zero, and positive boundaries.
        events_db._TS_CACHE = (None, "")
        self.assertEqual(events_db._timestamp(-0.5), "1969-12-31T23:59:59.500Z")
        events_db._TS_CACHE = (None, "")
        self.assertEqual(events_db._timestamp(-1.0), "1969-12-31T23:59:59.000Z")
        for ts in (-1.0, -0.5, 0.0, 0.001, 0.999, 1.0, 1700000000.123, 1700000000.987, 1700000001.005, 1700000000.000):
            whole = int(ts * 1000)
            expected = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(whole // 1000)) + ".%03dZ" % (whole % 1000)
            self.assertEqual(events_db._timestamp(ts), expected)

    def test_concurrent_readers_and_writer_with_clean_close(self) -> None:
        with self.store.transaction() as tx:
            for i in range(20):
                tx.execute("INSERT INTO items_kv VALUES (?, ?)", (f"k{i}", f"v{i}"))
        barrier = threading.Barrier(9)
        errors: list[BaseException] = []

        def reader(tid: int) -> None:
            try:
                barrier.wait(timeout=30.0)
                for idx in range(200):
                    rows = self.store.read("SELECT v FROM items_kv WHERE k = ?", (f"k{idx % 20}",))
                    if rows != [(f"v{idx % 20}",)]:
                        raise AssertionError(f"unexpected row on reader {tid}: {rows}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def writer() -> None:
            try:
                barrier.wait(timeout=30.0)
                for idx in range(30):
                    with self.store.transaction() as tx:
                        tx.append(_make_event(log="ses-conc", payload={"n": idx}))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=reader, args=(i,)) for i in range(8)]
        threads.append(threading.Thread(target=writer))
        for th in threads:
            th.start()
        for th in threads:
            th.join(30.0)
        self.assertEqual(errors, [])
        self.assertEqual(self.store.read("SELECT count(*) FROM event_log WHERE log_id = 'ses-conc'"), [(30,)])
        self.store.close()
        self.assertEqual(self.store._reader_conns, [])
        with self.assertRaises(events_db.StoreError) as ctx:
            self.store.read("SELECT 1")
        self.assertEqual(str(ctx.exception), "store_closed")


class ControlMethodsDigestAndCopyTests(unittest.TestCase):
    def test_canonical_text_and_payload_digest_bit_identical_to_rfc8785_oracle(self) -> None:
        class BackwardsStr(str):
            def __lt__(self, other):
                return str.__gt__(self, other)

        class SubInt(int):
            pass

        cases = [
            {"z": 1, "a": [True, False, None, 0, -1, methods.MAX_INT, -methods.MAX_INT]},
            {"nested": {"b": ("x", "y\n\t\"\\\x00\x1f\x7f"), "a": {"utf8": "caf\u00e9 \U0001f600 \u2028\u2029"}}},
            {"\uffff": 1, "\ue000": 2, "\U0001f600": 3, "a": 4, "\u00e9": 5},
            {"zero": 0.0, "neg_zero": -0.0, "one": 1.0, "neg_one": -1.0, "tiny": 1e-7, "big": 1e15 + 0.25, "pi": 3.141592653589793},
            {BackwardsStr("a"): 1, BackwardsStr("b"): 2},
            {"empty_dict": {}, "empty_list": [], "empty_tuple": ()},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertEqual(methods.canonical_text(payload), _reference_canonical_text(payload))
                with_cid = dict(payload, command_id="cmd-00000001")
                without_cid = {k: v for k, v in payload.items() if k != "command_id"}
                expected_digest = hashlib.sha256(_reference_canonical_text(without_cid).encode("utf-8")).hexdigest()
                self.assertEqual(methods.payload_digest(with_cid), expected_digest)
                self.assertEqual(methods.payload_digest(without_cid), expected_digest)

        # -0.0 and 0 and 1.0 and 1 produce identical canonical digests.
        self.assertEqual(methods.payload_digest({"n": -0.0}), methods.payload_digest({"n": 0}))
        self.assertEqual(methods.payload_digest({"n": 1.0}), methods.payload_digest({"n": 1}))

        # Exact refusals: lone surrogates, out-of-range ints/floats, non-finite floats, subclasses, depth > MAX_DEPTH.
        for bad in (
            {"a": "\ud800"},
            {"a": ["ok", "\udfff"]},
            {"a": methods.MAX_INT + 1},
            {"a": -methods.MAX_INT - 1},
            {"a": float("nan")},
            {"a": float("inf")},
            {"a": float("-inf")},
            {"a": float(2**54)},
            {"a": 1e21},
            {"sub_int": SubInt(7)},
            {1: "bad-key"},
        ):
            with self.subTest(bad=bad), self.assertRaises(methods.NoCanonicalText):
                methods.canonical_text(bad)

        ok_deep: object = "leaf"
        for _ in range(methods.MAX_DEPTH):
            ok_deep = [ok_deep]
        self.assertEqual(methods.canonical_text(ok_deep), _reference_canonical_text(ok_deep))
        too_deep = [ok_deep]
        with self.assertRaises(methods.NoCanonicalText):
            methods.canonical_text(too_deep)

    def test_command_dispatch_single_copy_and_mutation_isolation(self) -> None:
        # 1. Serializing store (events.db.FakeStore): skips copy.deepcopy on plain answers, isolates all mutations.
        store = events_db.FakeStore()
        self.addCleanup(store.close)
        shared_handler_obj: dict = {}
        calls = 0

        def handler(ctx, params):
            nonlocal calls
            calls += 1
            shared_handler_obj.clear()
            shared_handler_obj.update({"code": "ok", "items": [{"n": calls, "tags": ["a", "b"]}]})
            ctx.after_commit(lambda: shared_handler_obj["items"].append({"n": 999}))
            return shared_handler_obj

        table = methods.MethodTable()
        table.store = store
        table.register("session.turn", handler, tenant=methods.INSTALL_TENANT)
        table.freeze()

        params = {"command_id": "cmd-00000001", "files": [{"path": "a.py", "size": 10}]}
        with mock.patch.object(methods_fast.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            first = table.dispatch("session.turn", params, None, None)
            self.assertEqual(deep.call_count, 0)
            self.assertEqual(first, {"code": "ok", "items": [{"n": 1, "tags": ["a", "b"]}]})
            # Mutate the caller's returned object; replay must remain untouched.
            first["items"][0]["tags"].append("caller-mutated")
            replay = table.dispatch("session.turn", params, None, None)
            self.assertEqual(deep.call_count, 0)
            self.assertEqual(replay, {"code": "ok", "items": [{"n": 1, "tags": ["a", "b"]}]})
            self.assertEqual(calls, 1)

        # Command-id reuse with different payload still returns conflict.
        conflict = table.dispatch("session.turn", {"command_id": "cmd-00000001", "files": []}, None, None)
        self.assertEqual(conflict, {"code": "conflict", "detail": "command_id_reused"})

        # Float and non-ASCII key params work end-to-end through _command fallback path.
        float_ans = table.dispatch("session.turn", {"command_id": "cmd-00000002", "ratio": -0.0, "\uffff": 1}, None, None)
        self.assertEqual(float_ans["code"], "ok")
        float_rep = table.dispatch("session.turn", {"command_id": "cmd-00000002", "ratio": 0, "\uffff": 1}, None, None)
        self.assertEqual(float_rep, float_ans)

        # Shared-container DAG answers still fall back to copy.deepcopy and preserve object identity.
        shared_node = {"k": 1}
        dag_table = methods.MethodTable()
        dag_table.store = store
        dag_table.register("session.queue", lambda ctx, p: {"code": "ok", "left": shared_node, "right": shared_node},
                           tenant=methods.INSTALL_TENANT)
        dag_table.freeze()
        with mock.patch.object(methods_fast.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            dag_ans = dag_table.dispatch("session.queue", {"command_id": "cmd-00000003"}, None, None)
            self.assertEqual(deep.call_count, 1)
        self.assertIs(dag_ans["left"], dag_ans["right"])
        self.assertIsNot(dag_ans["left"], shared_node)

        # 2. Custom reference-retaining store (without _RECEIPT_SERIALIZES): caller mutations cannot corrupt stored receipt.
        kept: dict = {}

        class RefStore:
            @contextlib.contextmanager
            def transaction(self):
                class Tx:
                    def receipt_get(self, t, m, c):
                        return kept.get((t, m, c))

                    def receipt_put(self, t, m, c, d, a):
                        kept[(t, m, c)] = (d, a)

                yield Tx()

        ref_table = methods.MethodTable()
        ref_table.store = RefStore()
        ref_table.register("session.turn", lambda ctx, p: {"code": "ok", "nested": [1, 2]}, tenant=methods.INSTALL_TENANT)
        ref_table.freeze()
        got1 = ref_table.dispatch("session.turn", {"command_id": "cmd-00000009", "x": 1}, None, None)
        got1["nested"].append(99)
        got2 = ref_table.dispatch("session.turn", {"command_id": "cmd-00000009", "x": 1}, None, None)
        self.assertEqual(got2, {"code": "ok", "nested": [1, 2]})
        self.assertIsNot(got1["nested"], got2["nested"])


if __name__ == "__main__":
    unittest.main()
