"""VG-28 chaos round: one regression case per hardened path (CSL-238).

Each class names the bug it holds. Every case runs on a POSIX host, on a Windows host and under
``child_env/tests/test_simulated_windows.py``: the store cases open the database through
``EventStore._open`` directly (the constructor's ``flock`` is POSIX only), the NT spellings are read with
``os.name`` set for the call, and nothing here needs ``cryptography`` or ``jsonschema``.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import settings as S
from recursion_core.approvals import queue as Q
from recursion_core.control.registry import InMemoryRunRegistry, JoinRefused, StaleGeneration
from recursion_core.events import db as D
from recursion_core.plugin_security import Authority, Refused, TrustStore, create_ledger, create_revocation_store
from recursion_core.plugin_security.manifest import Grant
from recursion_core.setup import deny, observe

ROOT = Path(__file__).resolve().parents[4]
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
NAN, INF = float("nan"), float("inf")


def _scratch(case: unittest.TestCase) -> str:
    folder = tempfile.mkdtemp(prefix="vg28-")
    case.addCleanup(shutil.rmtree, folder, True)
    return folder


def _rules():
    if not (ROOT / "conformance" / "rules.py").is_file():
        raise unittest.SkipTest("conformance/rules.py is not beside this core (an installed core)")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from conformance import rules
    return rules


def _nested(depth: int, leaf, wrap):
    value = leaf
    for _ in range(depth):
        value = wrap(value)
    return value


# ----------------------------------------------------------------------------- BUG-1: a damaged store
class StoreCorruptTests(unittest.TestCase):
    def _open(self, path: str) -> D.EventStore:
        store = object.__new__(D.EventStore)
        store._setup(path, None)
        store._open()
        self.addCleanup(store._conn.close)
        return store

    def _made(self, change=None) -> str:
        path = os.path.join(_scratch(self), "events.sqlite3")
        made = object.__new__(D.EventStore)
        made._setup(path, None)
        made._open()
        made._conn.close()
        conn = sqlite3.connect(path, isolation_level=None)
        try:
            if change is not None:
                conn.execute(change)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()
        for suffix in ("-wal", "-shm"):
            if os.path.exists(path + suffix):
                os.unlink(path + suffix)
        return path

    def _refused(self, path: str) -> None:
        store = object.__new__(D.EventStore)
        store._setup(path, None)
        with self.assertRaises(D.StoreError) as caught:
            store._open()
        self.assertEqual(str(caught.exception), "store_corrupt")

    def test_a_sound_store_opens_and_counts_its_epoch(self) -> None:
        path = self._made()
        self.assertEqual(self._open(path)._epoch, 2)

    def test_a_truncated_file_is_store_corrupt(self) -> None:
        path = self._made()
        with open(path, "r+b") as handle:
            handle.truncate(os.path.getsize(path) // 2)
        self._refused(path)

    def test_an_overwritten_page_is_store_corrupt(self) -> None:
        path = self._made()
        with open(path, "r+b") as handle:
            handle.seek(4096)
            handle.write(b"\xff" * 4096)
        self._refused(path)

    def test_a_missing_meta_table_is_store_corrupt(self) -> None:
        self._refused(self._made("DROP TABLE store_meta"))

    def test_a_missing_epoch_row_is_store_corrupt(self) -> None:
        self._refused(self._made("DELETE FROM store_meta WHERE key = 'epoch'"))


# ----------------------------------------------------------------------------- BUG-2: timestamps with no platform clock
class TimestampTests(unittest.TestCase):
    CASES = {
        0: "1970-01-01T00:00:00.000Z",
        -86400: "1969-12-31T00:00:00.000Z",
        -62135596800: "0001-01-01T00:00:00.000Z",
        951782400: "2000-02-29T00:00:00.000Z",
        32535216000: "3001-01-01T00:00:00.000Z",
        253402300799: "9999-12-31T23:59:59.000Z",
    }
    REFUSED = (INF, -INF, NAN, True, False, None, "0", 1e20, -1e20, 253402300800, -62135596801)

    def test_the_event_timestamp_is_pure_integer_arithmetic(self) -> None:
        for seconds, text in self.CASES.items():
            with self.subTest(seconds=seconds):
                self.assertEqual(D._timestamp(seconds), text)
        self.assertEqual(D._timestamp(1.25), "1970-01-01T00:00:01.250Z")
        rng = random.Random(238)
        for _ in range(2000):
            seconds = rng.uniform(-62135596800, 253402300799)
            whole = int(seconds * 1000)
            moment = EPOCH + datetime.timedelta(milliseconds=whole)
            # Fields, not strftime: %Y does not pad a year below 1000 on every C library.
            expected = (f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:"
                        f"{moment.minute:02d}:{moment.second:02d}.{whole % 1000:03d}Z")
            self.assertEqual(D._timestamp(seconds), expected)

    def test_the_event_timestamp_refuses_what_has_no_calendar_day(self) -> None:
        for seconds in self.REFUSED:
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                D._timestamp(seconds)

    def test_the_approval_timestamp_takes_the_same_range(self) -> None:
        for seconds, text in self.CASES.items():
            with self.subTest(seconds=seconds):
                self.assertEqual(Q.timestamp_of(seconds), text)
        self.assertEqual(Q.timestamp_of(-86400.5), "1969-12-30T23:59:59.500Z")
        for seconds in (INF, -INF, NAN, True, None, "0", 1e20, -1e20):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                Q.timestamp_of(seconds)


# ----------------------------------------------------------------------------- BUG-3: the authority's clock and rollback
ANCHOR = "11" * 32
SOURCE = b"VALUE = 42\n"


def _profile():
    body = {
        "schema": "csl-authority-profile/vNext", "profile_id": "prof-1", "issuer": "installer",
        "plugin_id": "demo.plugin", "artifact_sha256": hashlib.sha256(SOURCE).hexdigest(),
        "scope": {"account": "paper-acct", "venue": "paper", "contract_family": "fake-futures",
                  "adapter": "fake-adapter", "environment": "paper"},
        "provider": "fake-provider", "model_version": "fake-model-1", "actions": ["order.submit"],
        "permission": "order", "not_before": 100, "expires_at": 200,
        "budgets": {"currency": "USD", "max_effect_minor": 5000, "total_minor": 10000},
    }
    return {"profile": body, "signature": "00" * 64}


class _EndsTheTransaction:
    """A commit guard whose entry finds the transaction already ended by SQLite, then fails."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.execute("ROLLBACK")
        raise RuntimeError("guard_failed")

    def __exit__(self, *exc):
        return False


class _NoTransactionFlag:
    """A connection double with no ``in_transaction``, whose charge insert fails."""

    def __init__(self, db):
        self.db = db

    def execute(self, sql, *args):
        if sql.startswith("INSERT INTO charges"):
            raise sqlite3.IntegrityError("insert_failed")
        return self.db.execute(sql, *args)

    def close(self):
        self.db.close()


class AuthorityChargeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = os.path.join(_scratch(self), "ledger.sqlite3")
        create_ledger(self.path, ANCHOR)
        self.now = [150]
        self.auth = Authority(ANCHOR, self.path, self._clock)
        self.auth._verify = lambda signature, raw: True  # the signature verdict only; no key exists here
        self.addCleanup(self.auth.close)

    def _clock(self):
        value = self.now[0]
        if isinstance(value, BaseException):
            raise value
        return value

    def _charge(self, key="idem-1", guard=None):
        p = _profile()["profile"]
        return self.auth.charge(
            _profile(), plugin_id=p["plugin_id"], artifact_sha256=p["artifact_sha256"], scope=p["scope"],
            kind="order.submit", provider=p["provider"], model_version=p["model_version"], currency="USD",
            amount_minor=1, idempotency_key=key, commit_guard=guard)

    def _charges(self) -> int:
        db = sqlite3.connect(self.path)
        try:
            return db.execute("SELECT COUNT(*) FROM charges").fetchone()[0]
        finally:
            db.close()

    def test_a_clock_that_raises_before_the_lock_is_clock_invalid(self) -> None:
        self.now[0] = RuntimeError("clock_down")
        with self.assertRaises(Refused) as caught:
            self._charge()
        self.assertEqual(caught.exception.code, "clock_invalid")
        self.assertEqual(self._charges(), 0)

    def test_a_transaction_sqlite_already_ended_keeps_the_first_error(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "guard_failed"):
            self._charge(guard=_EndsTheTransaction(self.auth._db))
        self.assertEqual(self._charges(), 0)
        self.assertEqual(self._charge(key="idem-2")["spent_minor"], 1)

    def test_a_connection_without_in_transaction_keeps_the_first_error(self) -> None:
        real = self.auth._db
        self.auth._db = _NoTransactionFlag(real)
        try:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "insert_failed"):
                self._charge()
        finally:
            self.auth._db = real
        self.assertFalse(real.in_transaction)
        self.assertEqual(self._charges(), 0)
        self.assertEqual(self._charge(key="idem-2")["spent_minor"], 1)


# ----------------------------------------------------------------------------- BUG-4: trust store rows and grant flags
KID = "ed25519:" + "ab" * 16


class TrustStoreRowTests(unittest.TestCase):
    def _store(self, rows) -> str:
        path = os.path.join(_scratch(self), "revoked.sqlite3")
        create_revocation_store(path)
        db = sqlite3.connect(path, isolation_level=None)
        try:
            db.executemany("INSERT INTO revoked VALUES (?, ?)", rows)
        finally:
            db.close()
        return path

    def test_a_valid_row_is_read_both_ways(self) -> None:
        path = self._store([(KID, 3)])
        for read_only in (False, True):
            with self.subTest(read_only=read_only):
                trust = TrustStore({}, revocation_store=path, read_only=read_only)
                self.assertIn(KID, trust.revoked)
                if trust._db is not None:
                    trust._db.close()

    def test_an_invalid_key_id_is_refused_both_ways(self) -> None:
        for kid in (None, "not-a-kid", "ed25519:" + "AB" * 16, 7):
            for read_only in (False, True):
                with self.subTest(kid=kid, read_only=read_only):
                    path = self._store([(kid, 1)])
                    with self.assertRaises(Refused) as caught:
                        TrustStore({}, revocation_store=path, read_only=read_only)
                    self.assertEqual(caught.exception.code, "revocation_store_invalid")

    def test_a_grant_takes_only_a_bool_acknowledgement(self) -> None:
        fields = dict(plugin_id="demo.plugin", artifact_sha256="0" * 64, signer_key_id=None, permissions=("order",))
        self.assertTrue(Grant(**fields, unsigned_order_acknowledged=True).unsigned_order_acknowledged)
        for flag in (1, "yes", [1], 1.0):
            with self.subTest(flag=flag), self.assertRaises(Refused) as caught:
                Grant(**fields, unsigned_order_acknowledged=flag)
            self.assertEqual(caught.exception.code, "grant_invalid")


# ----------------------------------------------------------------------------- BUG-5: the published set's cold start
class ColdStartRaceTests(unittest.TestCase):
    REF = "common.v1.json#/$defs/epoch_seconds"

    def test_eight_threads_on_a_cold_set_all_agree(self) -> None:
        rules = _rules()
        self.addCleanup(rules._READ_LOCATIONS.clear)
        self.addCleanup(rules._READ.clear)
        for trial in range(12):
            rules._READ.clear()
            rules._READ_LOCATIONS.clear()
            barrier = threading.Barrier(8)
            answers, errors = [], []

            def worker():
                try:
                    barrier.wait()
                    answers.append(rules.fits(self.REF, 5))
                except BaseException as exc:  # noqa: BLE001  the finding is any exception at all
                    errors.append(repr(exc))

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
            with self.subTest(trial=trial):
                self.assertEqual(errors, [])
                self.assertEqual(answers, [True] * 8)


# ----------------------------------------------------------------------------- BUG-6, BUG-7, BUG-8 and V-2: fits() and friends
class FitsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = _rules()

    def _set(self, schema) -> dict:
        return {"t.json": {"$schema": self.rules._DIALECT, **schema} if isinstance(schema, dict) else schema}

    def _fits(self, schema, value) -> bool:
        return self.rules.fits("t.json", value, self._set(schema))

    def test_a_reference_that_is_not_text_is_a_value_error(self) -> None:
        for ref in (None, 1, b"common.v1.json", ["common.v1.json"]):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                self.rules.fits(ref, 1)

    def test_deep_nesting_is_refused_not_a_recursion_error(self) -> None:
        deep_schema = _nested(1500, {"type": "integer"}, lambda inner: {"items": inner})
        with self.assertRaises(ValueError):
            self._fits(deep_schema, [])
        deep_list = _nested(1500, 1, lambda inner: [inner])
        with self.assertRaises(ValueError):
            self._fits({"items": True}, deep_list)
        for name in ("text_of", "unnormalised", "normalised"):
            with self.subTest(name=name), self.assertRaises(self.rules.Refused) as caught:
                getattr(self.rules, name)(deep_list)
            self.assertEqual(caught.exception.code, "too_deep")

    def test_non_finite_numbers_fit_nowhere(self) -> None:
        self.assertFalse(self.rules.fits("common.v1.json#/$defs/epoch_seconds", INF))
        self.assertFalse(self.rules.fits("common.v1.json#/$defs/epoch_seconds", NAN))
        self.assertTrue(self.rules.fits("common.v1.json#/$defs/epoch_seconds", 5))
        cases = (
            ({"type": "number"}, NAN), ({"type": "number"}, -INF),
            ({"type": "object"}, {"x": NAN}), ({}, NAN), ({"minimum": 0}, NAN),
            ({"type": "array"}, [INF]), ({"type": "array"}, [[{"deep": [1, -INF]}]]),
            ({"properties": {"a": {"type": "array"}}}, {"a": [0.5, NAN]}),
        )
        for schema, value in cases:
            with self.subTest(schema=schema, value=value):
                self.assertFalse(self._fits(schema, value))
        self.assertFalse(self._fits(True, NAN))
        for schema, value in (({"type": "object"}, {"x": 1.5}), ({"type": "array"}, [0.25, 3]), ({}, 2.5), (True, -1.5)):
            with self.subTest(schema=schema, value=value):
                self.assertTrue(self._fits(schema, value))

    def test_non_finite_bounds_and_non_text_names_are_not_schemas(self) -> None:
        for schema in ({"minimum": NAN}, {"maximum": INF}, {"properties": {1: True}}, {"$defs": {2: {}}}):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                self._fits(schema, 1)

    def test_an_opening_must_name_an_integer_revision(self) -> None:
        good = {"principal": "p", "surface": "tui", "revision": 1}
        self.assertNotIn("opened_by", self.rules.approval_problems({"revision": 1, "opened_by": [good]}))
        for record in ({"revision": 1, "opened_by": [dict(good, revision=True)]},
                       {"revision": True, "opened_by": [good]},
                       {"revision": None, "opened_by": [good]},
                       {"revision": "1", "opened_by": [good]},
                       {"revision": 1, "opened_by": [1]},
                       {"revision": 1, "opened_by": ["opening"]}):
            with self.subTest(record=record):
                self.assertIn("opened_by", self.rules.approval_problems(record))


# ----------------------------------------------------------------------------- BUG-9 and BUG-10: setup/observe.py
class ObserveTests(unittest.TestCase):
    def _require(self, state_home: str) -> None:
        folder = _scratch(self)
        observe._require(folder, folder, state_home)

    def test_a_dot_dot_part_is_refused_whichever_slash_divides_it(self) -> None:
        with self.assertRaises(observe.ObserveRefused) as caught:
            self._require("/x/sub/../esc")
        self.assertEqual(caught.exception.code, "state_home_unknown")
        # As Windows divides it: the backslash is os.sep and the forward slash os.altsep.
        with mock.patch.object(os, "sep", "\\"), mock.patch.object(os, "altsep", "/"):
            for state_home in ("/x/sub/../esc", "/x/./esc", "/x\\sub/..\\esc"):
                with self.subTest(state_home=state_home), self.assertRaises(observe.ObserveRefused) as caught:
                    self._require(state_home)
                self.assertEqual(caught.exception.code, "state_home_unknown")

    def test_deep_allow_files_answer_none(self) -> None:
        self.assertIsNone(observe._allow_json(b"[" * 100000 + b"]" * 100000))
        self.assertIsNone(observe._allow_json(b"{\"a\": " * 100000 + b"1" + b"}" * 100000))
        self.assertIsNone(observe._allow_toml(b"x = " + b"[" * 100000 + b"]" * 100000))
        self.assertIsNone(observe._allow_json(b"\xff"))
        self.assertEqual(observe._allow_json(b"{\"a\": 1}") is None, False)

    def test_a_plain_folder_is_not_a_link(self) -> None:
        folder = _scratch(self)
        self.assertFalse(observe._path_is_link_or_junction(folder))
        self.assertFalse(observe._stat_is_reparse(os.lstat(folder)))
        self.assertTrue(observe._real_dir(folder))
        link = os.path.join(folder, "link")
        try:
            os.symlink(folder, link)
        except (OSError, NotImplementedError):
            self.skipTest("this host cannot make a symlink")
        self.assertTrue(observe._path_is_link_or_junction(link))
        self.assertTrue(observe._stat_is_reparse(os.lstat(link)))
        self.assertFalse(observe._real_dir(link))

    def test_the_record_mode_is_set_while_its_path_lock_is_held(self) -> None:
        path = os.path.join(_scratch(self), "record.json")
        real_chmod, held = os.chmod, []

        def spy_chmod(target, mode, *args, **kwargs):
            if target == path:
                held.append(observe._nt_lock_key(path) in observe._NT_PATH_LOCKS)
            return real_chmod(target, mode, *args, **kwargs)

        with mock.patch.object(os, "name", "nt"), mock.patch.object(os, "chmod", side_effect=spy_chmod):
            observe._write_bytes(path, b"{}\n", dir_fd=None)
        self.assertEqual(held, [True])
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), b"{}\n")

    def test_a_record_path_seen_as_a_junction_keeps_its_mode(self) -> None:
        path = os.path.join(_scratch(self), "record.json")
        real_chmod, real_check, touched = os.chmod, observe._path_is_link_or_junction, []

        def spy_chmod(target, mode, *args, **kwargs):
            if target == path:
                touched.append(mode)
            return real_chmod(target, mode, *args, **kwargs)

        with mock.patch.object(os, "name", "nt"), mock.patch.object(os, "chmod", side_effect=spy_chmod), \
                mock.patch.object(observe, "_path_is_link_or_junction", side_effect=lambda p: p == path or real_check(p)):
            observe._write_bytes(path, b"{}\n", dir_fd=None)
        self.assertEqual(touched, [])


# ----------------------------------------------------------------------------- BUG-11 and V-3: setup/deny.py
class DenyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = os.path.realpath(_scratch(self))
        os.makedirs(os.path.join(self.home, ".claude"))
        os.makedirs(os.path.join(self.home, ".codex"))

    def test_nt_stream_suffixes_are_read_off_each_part(self) -> None:
        with mock.patch.object(os, "name", "nt"):
            self.assertEqual(deny._strip_nt_streams("/h/.claude/.credentials.json::$DATA"), "/h/.claude/.credentials.json")
            self.assertEqual(deny._strip_nt_streams("/h/.codex/auth.json:stream:$DATA"), "/h/.codex/auth.json")
            self.assertEqual(deny._strip_nt_streams("/h/.claude::$INDEX_ALLOCATION/x"), "/h/.claude/x")
            self.assertEqual(deny._strip_nt_streams("/h/plain/name"), "/h/plain/name")
        with mock.patch.object(os, "name", "posix"):
            self.assertEqual(deny._strip_nt_streams("/h/a:b"), "/h/a:b")

    def test_nt_stream_suffixes_are_read_off_parts_split_by_either_separator(self) -> None:
        with mock.patch.object(os, "name", "nt"), mock.patch.object(os, "sep", "\\"), \
                mock.patch.object(os, "altsep", "/"):
            self.assertEqual(deny._strip_nt_streams("\\h\\.claude::$INDEX_ALLOCATION\\x"), "\\h\\.claude\\x")
            self.assertEqual(deny._strip_nt_streams("/h/.claude::$INDEX_ALLOCATION/x"), "/h/.claude/x")
            self.assertEqual(deny._strip_nt_streams("\\h/.codex:s\\auth.json::$DATA"), "\\h/.codex\\auth.json")

    def test_a_stream_of_an_absent_denied_file_is_denied_on_nt(self) -> None:
        with mock.patch.object(os, "name", "nt"):
            for tail in (".claude/.credentials.json::$DATA", ".claude/.credentials.json:$DATA",
                         ".claude/.credentials.json:stream", ".codex/auth.json::$DATA"):
                with self.subTest(tail=tail):
                    self.assertTrue(deny.is_denied(os.path.join(self.home, tail), self.home))
            self.assertFalse(deny.is_denied(os.path.join(self.home, "notes.txt::$DATA"), self.home))

    def test_another_spelling_of_an_existing_folder_reaches_the_denied_entry(self) -> None:
        alias = os.path.join(_scratch(self), "alias")
        try:
            os.symlink(os.path.join(self.home, ".claude"), alias)
        except (OSError, NotImplementedError):
            self.skipTest("this host cannot make a symlink")
        entries = deny.denied_paths(self.home)
        self.assertTrue(deny._alias(os.path.join(alias, ".credentials.json"), entries))
        self.assertTrue(deny._alias(os.path.join(alias, ".credentials.json", "deeper"), entries))
        self.assertFalse(deny._alias(os.path.join(alias, "settings.json"), entries))
        self.assertFalse(deny._alias(alias, entries))  # an existing folder with nothing below it
        self.assertFalse(deny._alias(os.path.join(_scratch(self), "elsewhere", ".credentials.json"), entries))


# ----------------------------------------------------------------------------- BUG-12: settings._bounded
class BoundedTests(unittest.TestCase):
    ROW = S.Setting("vg28.flag", bool, False, "A flag for the test.")

    def test_extreme_offsets_are_quoted_not_an_overflow(self) -> None:
        for text in ("9999-12-31T23:59:59-23:59", "0001-01-01T00:00:00+23:59"):
            with self.subTest(until=text):
                until = tomllib.loads(f"until = {text}")["until"]
                self.assertEqual(S._bounded(self.ROW, {"value": True, "until": until}), (None, S._QUOTED))

    def test_an_ordinary_offset_is_read_in_utc(self) -> None:
        until = tomllib.loads("until = 2026-12-11T10:00:00+02:00")["until"]
        value, moment = S._bounded(self.ROW, {"value": True, "until": until})
        self.assertIs(value, True)
        self.assertEqual(moment, datetime.datetime(2026, 12, 11, 8, 0, tzinfo=datetime.timezone.utc))


# ----------------------------------------------------------------------------- BUG-13: control/registry.py
class RegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = InMemoryRunRegistry()
        self.first = self.registry.put({"run_id": "r1", "state": "running"})

    def test_a_bool_generation_is_stale(self) -> None:
        with self.assertRaises(StaleGeneration):
            self.registry.put({"run_id": "r2", "state": "running", "generation": False})
        self.assertIsNone(self.registry.get("r2"))
        with self.assertRaises(StaleGeneration):
            self.registry.put({"run_id": "r1", "state": "running", "generation": True})
        with self.assertRaises(StaleGeneration):
            self.registry.join_member("r1", True, "m1", 7)
        self.assertEqual(self.registry.get("r1")["generation"], self.first["generation"])
        self.assertEqual(self.registry.put({"run_id": "r1", "state": "running", "generation": 1})["generation"], 2)

    def test_a_bool_pid_is_refused(self) -> None:
        with self.assertRaises(JoinRefused):
            self.registry.join_member("r1", self.first["generation"], "m1", True)
        self.assertEqual(self.registry.join_member("r1", self.first["generation"], "m1", 7)["generation"], 2)

    def test_a_page_limit_is_a_non_negative_int(self) -> None:
        for run_id in ("r2", "r3", "r4", "r5"):
            self.registry.put({"run_id": run_id, "state": "running"})
        for limit in (-1, -2, True, False, 1.0, None):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.registry.list_page(None, limit)
        ok, runs = self.registry.list_page(None, 0)
        self.assertTrue(ok)
        self.assertEqual([run["run_id"] for run in runs], ["r1"])
        self.assertEqual(len(self.registry.list_page(None, 10)[1]), 5)


if __name__ == "__main__":
    unittest.main()
