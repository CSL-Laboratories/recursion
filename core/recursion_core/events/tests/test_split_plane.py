"""W3.0c local store, authority, durability and non-compensatory floor contracts."""
from __future__ import annotations

import ast
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
import errno
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

from recursion_core.events import plane_a_telemetry as a
from recursion_core.events import plane_b_ledger as b
from recursion_core.events import split_plane as sp
from recursion_core.plugin_security import signing


class Keys:
    def get_key(self):
        return bytes(range(32))


class EncryptedTestDriver:
    """Run real SQL against a private file while exposing only a cipher header."""

    def __init__(self):
        self.sqlite_version = sqlite3.sqlite_version
        self.calls, self.connections, self.sql = [], [], []
        self.backings, self.probe = {}, None

    def backing(self, target):
        if target.startswith("file://"):
            return self.backings[target].as_uri() + "?mode=ro"
        path = Path(target)
        placeholder = b"CSLENC01" + bytes(8)
        if not path.stat().st_size:
            path.write_bytes(placeholder)
        elif path.read_bytes() != placeholder:
            raise AssertionError("unexpected test header")
        return self.backings.setdefault(path.as_uri() + "?mode=ro", path.with_suffix(".private"))

    def connect(self, target, **kwargs):
        self.calls.append((target, kwargs))
        commands = self.sql

        class Connection(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql == "PRAGMA cipher_version":
                    return super().execute("SELECT '4.6.1-test'")
                commands.append(sql)
                return super().execute(sql, *args)

        if target == ":memory:":
            self.probe = sqlite3.connect(target, factory=Connection)
            return self.probe
        conn = sqlite3.connect(self.backing(target), factory=Connection, **kwargs)
        self.connections.append(conn)
        return conn


class SplitPlaneTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.trust = self.root / "trusted_root.json"
        self.db = self.root / "local #100%.sqlite3"
        self.driver = EncryptedTestDriver()

    def telemetry(self, **options):
        return self.enterContext(a.open_plane_a(self.db, key_provider=Keys(), driver=self.driver, **options))

    def ledger(self, folder="audit", *, latch=None):
        try:
            signing.signing_backend()
        except signing.Refused as err:
            self.skipTest(str(err))
        self.signers, self.registry = [], {}
        for name in ("agent:a", "host:1"):
            key, public = b.generate_ed25519_keypair()
            self.registry[name] = public
            self.signers.append((name, key))
        self.envelope = b.sign_dsse_envelope(b.IN_TOTO_PAYLOAD_TYPE, b'{"subject":[]}', self.signers)
        self.trust.write_bytes(b._encode({"keys": self.registry}))
        return self.enterContext(b.PlaneBLedger(self.root / folder, self.registry, latch=latch))

    def test_affect_label_injection_refused(self):
        """AT-W30C-01. Both backends check field names before values or shape."""
        store = self.telemetry()
        labels = ("text prose msg message comment note body content prompt reply summary affect emotion mood "
                  "sentiment feeling stress frustrated anger valence arousal face voice").split()
        for target in (store, a.NullTelemetry()):
            for label in labels:
                with self.subTest(label=label), self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_PROHIBITED_FIELD):
                    target.record(**{"x_" + label.upper(): "bad"})
            for val in ("1", b"1", bytearray(1), [], {}, (), set(), object(), None,
                        float("nan"), float("inf"), float("-inf")):
                with self.subTest(val=val), self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_CONTENT):
                    target.record(ts_ms=1, kind=val)
            for table, row in (("unknown", {}), ("pa_event", {"id": 1}), ("pa_meta", {"k": 1, "v": 2, "x": 1})):
                with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SCHEMA):
                    target.record(table, **row)
            target.record(ts_ms=1.0, kind=True, agent_slot=None, dwell_ms=None, latency_us=None)
        conn = self.driver.connections[0]
        for declaration, code in (("affect INTEGER", a.E_PLANE_A_PROHIBITED_FIELD),
                                  ("x REAL", a.E_PLANE_A_SCHEMA)):
            conn.execute(f"ALTER TABLE pa_event ADD COLUMN {declaration}")
            with self.assertRaisesRegex(a.PlaneAError, code):
                store.record(ts_ms=1, kind=1)
            conn.execute(f"ALTER TABLE pa_event DROP COLUMN {declaration.split()[0]}")
        for declared in ("TEXT", "BLOB", "ANY"):
            conn.execute("DROP TABLE pa_meta")
            conn.execute(f"CREATE TABLE pa_meta(k INTEGER PRIMARY KEY, v {declared} NOT NULL) STRICT")
            with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SCHEMA):
                store.verify_schema()
        conn.execute("DROP TABLE pa_meta")
        store.close()
        with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SCHEMA):
            self.telemetry()

    def test_plane_a_disabled_without_encryption(self):
        for options in ({"driver": self.driver}, {"key_provider": Keys()}):
            diagnostics = []
            with mock.patch.object(a.importlib, "import_module", side_effect=ImportError):
                store = a.open_plane_a(self.db, max_ring=3, on_diagnostic=diagnostics.append, **options)
            self.assertIsInstance(store, a.NullTelemetry)
            for i in range(100):
                store.record(ts_ms=i, kind=1)
            self.assertEqual(len(store._ring), 3)
            self.assertEqual(diagnostics, [a.E_PLANE_A_NO_ENCRYPTION])
            self.assertEqual(store.diagnostics, diagnostics)
        for key in (None, "1" * 32, b"x" * 31, b"x" * 33):
            with mock.patch.object(Keys, "get_key", return_value=key):
                with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_KEY):
                    self.telemetry()
        self.assertFalse(self.driver.calls)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_plain_driver_refused_before_creation(self):
        db = self.root / "not-created" / "telemetry.db"
        with self.assertRaisesRegex(a.PlaneAError, "driver lacks SQLCipher encryption") as caught:
            a.PlaneATelemetry(db, key_provider=Keys(), driver=sqlite3)
        self.assertEqual(caught.exception.code, a.E_PLANE_A_NO_ENCRYPTION)
        diagnostics = []
        with a.open_plane_a(db, key_provider=Keys(), driver=sqlite3, on_diagnostic=diagnostics.append) as store:
            self.assertIsInstance(store, a.NullTelemetry)
            store.record(kind=1, ts_ms=1)
        self.assertEqual(diagnostics, [a.E_PLANE_A_NO_ENCRYPTION])
        self.assertFalse(db.parent.exists())

    def test_cipher_probe_requires_one_nonempty_version_and_always_closes(self):
        for response in ([], [(None,)], [("",)], [(" ",)], [(4,)], [(b"4",)], [("4", "5")],
                         [("4",), ("5",)], sqlite3.OperationalError("unsupported")):
            with self.subTest(response=response):
                probe = mock.Mock()
                probe.execute.return_value.fetchall.side_effect = [response]
                with mock.patch.object(self.driver, "connect", return_value=probe) as connect:
                    self.assertIsInstance(self.telemetry(), a.NullTelemetry)
                connect.assert_called_once_with(":memory:")
                probe.execute.assert_called_once_with("PRAGMA cipher_version")
                probe.close.assert_called_once_with()
                self.assertFalse(self.db.exists())

    def test_spoofed_cipher_leaves_no_plaintext_and_preserves_existing_files(self):
        self.driver.backing = lambda target: target
        with self.assertRaisesRegex(a.PlaneAError, "plaintext SQLite header refused") as caught:
            a.PlaneATelemetry(self.db, key_provider=Keys(), driver=self.driver)
        self.assertEqual(caught.exception.code, a.E_PLANE_A_NO_ENCRYPTION)
        self.assertIsInstance(self.telemetry(), a.NullTelemetry)
        self.assertEqual(list(self.root.iterdir()), [])
        with self.assertRaises(sqlite3.ProgrammingError):
            self.driver.connections[0].execute("SELECT 1")
        self.db.touch()
        self.assertIsInstance(self.telemetry(), a.NullTelemetry)
        self.assertTrue(self.db.exists())
        other = self.root / "unrelated.db"
        conn = sqlite3.connect(other)
        conn.execute("CREATE TABLE unrelated(data TEXT)")
        conn.close()
        original = other.read_bytes()
        sidecar = Path(str(other) + "-wal")
        sidecar.write_bytes(b"unrelated")
        self.assertIsInstance(a.open_plane_a(other, key_provider=Keys(), driver=self.driver), a.NullTelemetry)
        self.assertEqual(other.read_bytes(), original)
        self.assertEqual(sidecar.read_bytes(), b"unrelated")

    def test_schema_detects_recreated_tables(self):
        store = self.telemetry()
        conn = self.driver.connections[0]
        for table, before, after in (
            ("pa_meta", " CHECK (k BETWEEN 1 AND 16)", ""),
            ("pa_meta", "v INTEGER", "v REAL"),
            ("pa_meta", "v INTEGER NOT NULL", "v INTEGER"),
            ("pa_event", "dwell_ms INTEGER", "dwell_ms INTEGER NOT NULL"),
            ("pa_event", "kind BETWEEN 1 AND 64", "kind BETWEEN 1 AND 65"),
            ("pa_event", " STRICT", ""),
            ("pa_canary", ", WITHOUT ROWID", ""),
            ("pa_alarm_counter", "(bucket_start_ms, alarm_class)", "(alarm_class, bucket_start_ms)"),
        ):
            with self.subTest(table=table, change=before):
                sql, = conn.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()
                self.assertIn(before, sql)
                conn.execute("BEGIN")
                conn.execute(f"DROP TABLE {table}")
                conn.execute(sql.replace(before, after))
                with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SCHEMA):
                    store.verify_schema()
                conn.rollback()
        conn.execute("DROP TABLE pa_meta")
        conn.execute("create table pa_meta(k integer primary key check(k between 1 and 16),v integer not null) strict")
        store.verify_schema()

    def test_plane_a_encrypted_pragmas_and_ro_reader(self):
        times = iter([0.0, 59.99, 60.0, 60.1, 60.151, 61.0, 61.001])
        store = self.telemetry(clock=lambda: next(times))
        self.assertEqual(self.driver.calls[0], (":memory:", {}))
        with self.assertRaises(sqlite3.ProgrammingError):
            self.driver.probe.execute("SELECT 1")
        self.assertEqual(self.db.read_bytes(), b"CSLENC01" + bytes(8))
        unlock = ['PRAGMA key = "x\'' + Keys().get_key().hex() + '\'"', "PRAGMA cipher_page_size = 4096"]
        self.assertEqual(self.driver.sql[:7], unlock + [
            "PRAGMA page_size = 4096", "PRAGMA journal_mode = WAL", "PRAGMA synchronous = NORMAL",
            "PRAGMA wal_autocheckpoint = 1000", "PRAGMA foreign_keys = ON"])
        store.record(ts_ms=8, kind=2)
        checkpoint = "PRAGMA wal_checkpoint(PASSIVE)"
        self.assertNotIn(checkpoint, self.driver.sql)
        store.record(ts_ms=9, kind=2)
        self.assertEqual(self.driver.sql.count(checkpoint), 1)
        start = len(self.driver.sql)
        self.assertEqual(store.read_query("SELECT ts_ms FROM pa_event WHERE ts_ms > ?", (8,)), [(9,)])
        self.assertEqual(self.driver.sql[start:start + 5], unlock + [
            "PRAGMA query_only = 1", "PRAGMA wal_autocheckpoint = 0", "PRAGMA query_only"])
        target, kwargs = self.driver.calls[-1]
        self.assertTrue(target.startswith("file:///") and target.endswith("?mode=ro"))
        self.assertIn("%20%23100%25", target)
        self.assertTrue(kwargs["uri"])
        self.assertEqual(store.reader_held_count, 1)
        self.assertEqual(store.diagnostics, [a.E_PLANE_A_READER_HELD])
        with self.assertRaises(sqlite3.OperationalError):
            store.read_query("DELETE FROM pa_event")
        self.assertEqual(len(self.driver.connections), 3)
        for reader in self.driver.connections[1:]:
            with self.assertRaises(sqlite3.ProgrammingError):
                reader.execute("SELECT 1")
        store.close()
        with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_CLOSED):
            store.record(kind=1, ts_ms=1)

    def test_readers_cannot_attach_and_writes_replace_only_counters(self):
        store = self.telemetry()
        other = self.root / "second.db"
        with self.assertRaises(sqlite3.DatabaseError):
            store.read_query("ATTACH DATABASE ? AS extra", (str(other),))
        self.assertFalse(other.exists())
        store.record("pa_alarm_counter", bucket_start_ms=1, alarm_class=1, alarms=1,
                     escalations=0, agents_active=1)
        for k in (1, 2):
            store.record("pa_meta", k=1, v=k)
            store.record("pa_canary", bucket_start_ms=1, reviewed=100, injected=2, detected=k)
        self.assertEqual(store.read_query("SELECT v FROM pa_meta"), [(2,)])
        self.assertEqual(store.read_query("SELECT detected FROM pa_canary"), [(2,)])
        with self.assertRaises(sqlite3.IntegrityError):
            store.record("pa_canary", bucket_start_ms=1, reviewed=100, injected=2, detected=3)
        self.driver.connections[0].execute("CREATE TABLE surprise(x INTEGER) STRICT")
        with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SCHEMA):
            store.record(ts_ms=1, kind=1)

    def test_plane_a_sqlite_wal_affected_refused(self):
        for version in ("3.45.1", "3.52.0"):
            with mock.patch.object(self.driver, "sqlite_version", version):
                with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SQLITE_WAL_AFFECTED):
                    self.telemetry()
            self.assertFalse(self.driver.calls)
            self.assertEqual(list(self.root.iterdir()), [])
        store = self.telemetry()
        self.driver.sqlite_version = "3.45.1"
        with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_SQLITE_WAL_AFFECTED):
            store.read_query("SELECT 1")
        self.assertEqual(len(self.driver.calls), 2)

    def test_plane_a_zero_egress_ast_allowlist(self):
        allowed = set("__future__ contextlib dataclasses enum importlib os pathlib re sqlite3 threading time typing".split())
        tree = ast.parse(Path(a.__file__).read_bytes())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertLessEqual({alias.name for alias in node.names}, allowed)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                if node.module == "recursion_core.events.db":
                    self.assertEqual([alias.name for alias in node.names], ["sqlite_wal_affected"])
                else:
                    self.assertIn(node.module, allowed)
            elif isinstance(node, ast.Call) and ast.unparse(node.func) == "importlib.import_module":
                self.assertEqual(ast.literal_eval(node.args[0]), "sqlcipher3")

    def test_plane_a_cannot_write_ledger(self):
        """AT-W30C-02."""
        store, ledger = self.telemetry(), self.ledger()
        split = sp.SplitPlane(store, ledger)
        handle = split.plane_a_handle()
        handle.record(ts_ms=0, kind=1)
        for call in (handle.append_entry, handle.write_ledger):
            with self.assertRaisesRegex(sp.SplitPlaneError, sp.E_PLANE_CROSSING):
                call(self.envelope)
        for caller in (handle, store, a.NullTelemetry(), "plane_a"):
            with self.assertRaisesRegex(sp.SplitPlaneError, sp.E_PLANE_CROSSING):
                split.append_ledger(self.envelope, caller=caller)
            with self.assertRaisesRegex(sp.SplitPlaneError, sp.E_PLANE_CROSSING):
                split.close_ledger_seal(self.signers, caller=caller)
        with self.assertRaisesRegex(a.PlaneAError, a.E_PLANE_A_PROHIBITED_FIELD):
            split.record_telemetry(emotion=1)
        self.assertFalse(ledger.log_path.exists())
        self.assertEqual(split.append_ledger(self.envelope).seq, 1)
        self.assertEqual(split.close_ledger_seal(self.signers).line_count, 1)

    def test_dwpd_storm_sheds_plane_a(self):
        """AT-W30C-08. Reject the exact ceiling. Expire writes at the rolling boundary."""
        ledger, now = self.ledger(), 0
        config = dict(drive_capacity_bytes=40000, estimated_page_bytes=100,
                      write_amplification=2, clock=lambda: now)
        for store in (a.NullTelemetry(**config), self.telemetry(**config)):
            split = sp.SplitPlane(store, ledger)
            self.assertTrue(split.record_telemetry(ts_ms=1, kind=1))
            for i in range(10):
                self.assertFalse(split.record_telemetry(ts_ms=i, kind=1))
                split.append_ledger(self.envelope)
            self.assertEqual(store.shed_count, 10)
            self.assertEqual(split.plane_a_shed_count, 10)
            self.assertEqual(split.last_plane_a_diagnostic, a.E_DWPD_CEILING)
            now += 86400
            self.assertTrue(split.record_telemetry(ts_ms=2, kind=1))
        self.assertEqual(ledger.verify_ledger().entry_count, 20)

    def test_plane_b_sqlite_wal_affected_refused(self):
        for version in ("3.45.1", "3.52.0"):
            with mock.patch.object(sqlite3, "sqlite_version", version), mock.patch.object(sqlite3, "connect") as connect:
                with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_SQLITE_WAL_AFFECTED):
                    b.PlaneBLedger(self.root / "missing", {})
                connect.assert_not_called()
            self.assertEqual(list(self.root.iterdir()), [])

    def test_plane_b_immutability_triggers(self):
        ledger = self.ledger()
        with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_SEQ):
            ledger.close_batch_seal(self.signers)
        ledger.append_entry(self.envelope)
        ledger.close_batch_seal(self.signers)
        for table, field in (("pb_entry", "seq"), ("pb_seal", "seal_seq")):
            for sql in (f"UPDATE {table} SET {field}={field}", f"DELETE FROM {table}"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, b.E_PLANE_B_IMMUTABLE), ledger._conn:
                    ledger._conn.execute(sql)

    def test_plane_b_ite5_threshold(self):
        ledger = self.ledger()
        self.assertEqual(b.dsse_pae(b"T", b"abc"), b"DSSEv1 1 T 3 abc")
        first, second = self.envelope["signatures"]
        for sigs in ([], [first], [first, second, first], [first, first],
                     [first, dict(second, keyid="human:h")], [first, dict(second, sig="00" * 64)]):
            with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_THRESHOLD):
                ledger.append_entry(dict(self.envelope, signatures=sigs))
        for change in (dict(payloadType="other"), dict(payload="%"), dict(signatures=None)):
            with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_THRESHOLD):
                ledger.append_entry(dict(self.envelope, **change))
        large = b.sign_dsse_envelope(b.IN_TOTO_PAYLOAD_TYPE, b"x" * 200000, self.signers)
        with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_OVERSIZE):
            ledger.append_entry(large)
        self.assertFalse(ledger.log_path.exists())
        self.assertEqual(b.verify_dsse_threshold(self.envelope, self.registry)[:2], ("agent:a", "host:1"))
        self.assertEqual(ledger.append_entry(self.envelope, created_ms=0).created_ms, 0)

    def sealed(self):
        ledger = self.ledger()
        for i in range(3):
            ledger.append_entry(self.envelope, created_ms=i)
        raw = ledger.log_path.read_bytes()
        seal = ledger.close_batch_seal(self.signers)
        self.assertEqual(seal.lines_sha256, hashlib.sha256(raw).digest())
        self.assertEqual(ledger.verify_ledger().seal_count, 1)
        return ledger, ledger.log_path.read_bytes().splitlines(keepends=True)

    def assert_replay_rejected(self, ledger, data, reason):
        ledger.log_path.write_bytes(data)
        with self.assertRaisesRegex(b.PlaneBError, reason) as caught:
            ledger.verify_ledger()
        self.assertFalse(ledger._conn.in_transaction)
        return caught.exception.code

    def test_intoto_line_deletion_caught(self):
        """AT-W30C-03. Verify the signed range against the bytes including LF."""
        ledger, lines = self.sealed()
        parent = b"".join(lines)
        for tampered in (lines[1:], lines[:1] + lines[2:], lines[:2] + lines[3:],
                         [parent.replace(b'"created_ms":1', b'"created_ms":9')],
                         [parent.replace(b'"first_seq":1', b'"first_seq":2')]):
            code = self.assert_replay_rejected(ledger, b"".join(tampered), b.E_LEDGER_SEAL_BROKEN)
            self.assertEqual(code, b.E_PLANE_B_TRUNCATED)
        with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_TRUNCATED):
            b.verify_prefix_continuity(parent, b"".join(lines[:-1]))
        b.verify_prefix_continuity(parent, parent + b"extra\n")

    def test_ledger_replay_verifies_signatures_and_unsigned_chain(self):
        ledger = self.ledger()
        ledger.append_entry(self.envelope)
        raw, corrupt = ledger.log_path.read_bytes(), base64.b64encode(bytes(64))
        sig = self.envelope["signatures"][0]["sig"].encode("ascii")
        self.assert_replay_rejected(ledger, raw.replace(sig, corrupt), b.E_PLANE_B_THRESHOLD)
        self.assert_replay_rejected(ledger, raw.replace(b"0" * 64, b"1" * 64), b.E_PLANE_B_TRUNCATED)
        ledger.log_path.write_bytes(raw)
        seal = ledger.close_batch_seal(self.signers)
        signed = ledger.log_path.read_bytes()
        self.assert_replay_rejected(ledger, signed.replace(sig, corrupt), b.E_LEDGER_SEAL_BROKEN)
        seal_sig = seal.bundle_v03["dsseEnvelope"]["signatures"][0]["sig"].encode("ascii")
        self.assert_replay_rejected(ledger, signed.replace(seal_sig, corrupt), b.E_PLANE_B_THRESHOLD)

    def test_intoto_reorder_duplicate(self):
        """AT-W30C-04."""
        ledger, lines = self.sealed()
        for tampered in ([lines[1], lines[0], *lines[2:]], [lines[0], *lines]):
            self.assert_replay_rejected(ledger, b"".join(tampered), b.E_PLANE_B_SEQ)

    def test_plane_b_taint_conformance_vectors(self):
        win = OSError(errno.EINVAL, "device")
        win.winerror = 1117
        for error in (OSError(errno.EIO, "io"), OSError(errno.ENOSPC, "space"), OSError(errno.EDQUOT, "quota"), win):
            latch = b.TaintLatch()
            self.assertIs(latch.state, b.DioState.CLEAN)
            with mock.patch.object(os, "fsync", side_effect=error) as sync:
                for _ in range(3):
                    with self.assertRaisesRegex(b.PlaneBError, b.E_DIO_TAINTED_EIO):
                        b.fsync_or_taint(1, latch=latch)
                    self.assertIs(latch.state, b.DioState.TAINTED_EIO)
                sync.assert_called_once_with(1)
            self.assertEqual(list(self.root.iterdir()), [])
        ledger = self.ledger()
        with mock.patch.object(os, "fsync", side_effect=win) as sync:
            for _ in range(2):
                with self.assertRaisesRegex(b.PlaneBError, b.E_DIO_TAINTED_EIO):
                    ledger.append_entry(self.envelope)
            with self.assertRaisesRegex(b.PlaneBError, b.E_DIO_TAINTED_EIO):
                ledger.close_batch_seal(self.signers)
            self.assertEqual(sync.call_count, 1)

    def ledger_pair(self, folder):
        latch = b.TaintLatch()
        ledger = self.ledger(folder, latch=latch)
        peer = self.enterContext(b.PlaneBLedger(self.root / (folder + "-peer"), self.registry, latch=latch))
        return ledger, peer, latch

    def assert_peer_blocked(self, peer, latch):
        self.assertIs(latch.state, b.DioState.TAINTED_EIO)
        with mock.patch.object(os, "fsync") as sync, self.assertRaises(b.PlaneBError) as caught:
            peer.append_entry(self.envelope)
        self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
        sync.assert_not_called()
        self.assertFalse(peer.log_path.exists())

    def assert_write_taints(self, ledger, kind, code, envelope=None):
        with self.assertRaises(b.PlaneBError) as caught:
            if kind == "seal":
                ledger.close_batch_seal(self.signers)
            else:
                ledger.append_entry(self.envelope if envelope is None else envelope)
        self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
        self.assertEqual(caught.exception.__cause__.sqlite_errorcode, code)

    def test_sqlite_full_taints_shared_latch(self):
        for kind in ("entry", "seal"):
            with self.subTest(kind=kind):
                ledger, peer, latch = self.ledger_pair(kind)
                ledger.append_entry(self.envelope)
                conn, large = ledger._conn, None
                if kind == "seal":
                    # One seal fits on the 4096-byte root page, two require a split.
                    ledger.close_batch_seal(self.signers)
                    ledger.append_entry(self.envelope)
                else:
                    large = b.sign_dsse_envelope(b.IN_TOTO_PAYLOAD_TYPE, b"x" * 8192, self.signers)
                pages, = conn.execute("PRAGMA page_count").fetchone()
                self.assertEqual(conn.execute(f"PRAGMA max_page_count={pages}").fetchone(), (pages,))
                size = ledger.log_path.stat().st_size
                self.assert_write_taints(ledger, kind, sqlite3.SQLITE_FULL, large)
                self.assertGreater(ledger.log_path.stat().st_size, size)
                self.assertEqual(conn.execute(f"SELECT count(*) FROM pb_{kind}").fetchone(), (1,))
                self.assert_peer_blocked(peer, latch)

    def test_sqlite_storage_errors_during_initialization(self):
        for phase, code, message in (
            ("schema", 10, "io"), ("BEGIN IMMEDIATE", 1034, "sync"), ("CREATE TRIGGER", 13, "full"),
            ("schema", 22, "nolfs"), ("schema", None, "database or disk is full"),
            ("schema", None, "Disk I/O error"),
        ):
            with self.subTest(phase=phase, code=code, message=message):
                latch, err = b.TaintLatch(), sqlite3.OperationalError(message)
                if code is not None:
                    err.sqlite_errorcode = code

                def execute(sql):
                    if sql.startswith(phase):
                        raise err

                with mock.patch.object(sqlite3, "connect") as connect:
                    conn = connect.return_value
                    conn.__enter__.return_value = conn
                    conn.close.side_effect = lambda: self.assertIs(latch.state, b.DioState.TAINTED_EIO)
                    if phase == "schema":
                        conn.executescript.side_effect = err
                    conn.execute.side_effect = execute
                    with self.assertRaises(b.PlaneBError) as caught:
                        b.PlaneBLedger(self.root / "init", {}, latch=latch)
                    self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
                    self.assertIs(caught.exception.__cause__, err)
                    self.assertIs(latch.state, b.DioState.TAINTED_EIO)
                    conn.close.assert_called_once_with()

    def test_sqlite_commit_failure_taints_shared_latch(self):
        class CommitFailure(sqlite3.Connection):
            fail_commit = False

            def __exit__(self, *exc):
                if self.fail_commit and exc[0] is None:
                    self.rollback()
                    err = sqlite3.OperationalError("sync")
                    err.sqlite_errorcode = sqlite3.SQLITE_IOERR_FSYNC
                    raise err
                return super().__exit__(*exc)

        connect = partial(sqlite3.connect, factory=CommitFailure)
        for kind in ("entry", "seal"):
            with self.subTest(kind=kind):
                with mock.patch.object(sqlite3, "connect", connect):
                    ledger, peer, latch = self.ledger_pair(kind)
                if kind == "seal":
                    ledger.append_entry(self.envelope)
                conn, before = ledger._conn, ledger._conn.total_changes
                conn.fail_commit = True
                self.assert_write_taints(ledger, kind, 1034)
                self.assertEqual(conn.total_changes, before + 1)
                self.assertEqual(conn.execute(f"SELECT count(*) FROM pb_{kind}").fetchone(), (0,))
                self.assert_peer_blocked(peer, latch)

    def test_sqlite_integrity_error_preserves_clean_latch(self):
        latch = b.TaintLatch()
        ledger = self.ledger(latch=latch)
        ledger._conn.execute("CREATE TRIGGER reject BEFORE INSERT ON pb_entry "
                             "BEGIN SELECT RAISE(ABORT, 'E_PLANE_B_IMMUTABLE'); END")
        with self.assertRaisesRegex(sqlite3.IntegrityError, b.E_PLANE_B_IMMUTABLE):
            ledger.append_entry(self.envelope)
        self.assertIs(latch.state, b.DioState.CLEAN)

    def test_unsigned_fields_rejected_on_append_and_replay(self):
        ledger, unsigned = self.ledger(), "UNSIGNED free text: user is frustrated"
        first, second = self.envelope["signatures"]
        changes = [(dict(self.envelope, note=unsigned), "unexpected envelope keys")]
        for sig in (dict(first, note=unsigned), {"sig": first["sig"]}, dict(first, keyid=1), dict(first, sig=[])):
            changes.append((dict(self.envelope, signatures=[sig, second]), "unexpected signature keys"))
        for bad, reason in changes:
            with self.assertRaisesRegex(b.PlaneBError, reason) as caught:
                ledger.append_entry(bad)
            self.assertEqual(caught.exception.code, b.E_PLANE_B_THRESHOLD)
        self.assertFalse(ledger.log_path.exists())
        ledger.append_entry(self.envelope)
        ledger.close_batch_seal(self.signers)
        entry, seal = ledger.log_path.read_bytes().splitlines(keepends=True)
        for bad, reason in changes:
            row = dict(json.loads(entry), dsse=bad)
            self.assert_replay_rejected(ledger, b._encode(row) + b"\n" + seal, reason)

    def test_closed_rows_and_key_hint_checked_on_replay(self):
        ledger, lines = self.sealed()
        for index, key in ((0, "entry"), (-1, "seal"), (-1, "bundle"), (-1, "hint")):
            row = json.loads(lines[index])
            if key == "hint":
                row["bundle_v03"]["verificationMaterial"]["publicKey"]["hint"] = "wrong"
            else:
                target = row["bundle_v03"] if key == "bundle" else row
                target["note"] = "unexpected"
            changed = lines.copy()
            changed[index] = b._encode(row) + b"\n"
            reason = b.E_LEDGER_SEAL_BROKEN if key == "hint" else f"unexpected {key} keys"
            with self.subTest(key=key):
                self.assert_replay_rejected(ledger, b"".join(changed), reason)

    def test_log_creation_sync_and_permissions(self):
        ledger = self.ledger()
        with mock.patch.object(b, "fsync_or_taint", wraps=b.fsync_or_taint) as sync:
            ledger.append_entry(self.envelope)
            ledger.append_entry(self.envelope)
        self.assertEqual(sync.call_count, 3 if os.name != "nt" and hasattr(os, "O_DIRECTORY") else 2)
        if os.name != "nt":
            for path in (ledger.index_path, ledger.log_path):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_offline_pins_and_verifier_required_for_every_seal(self):
        with mock.patch.object(sys, "path", [str(Path(__file__).resolve().parents[4]), *sys.path]):
            from eval.scorecard.sequential_savi import evaluate_p1

        ledger, verify = self.ledger(), mock.Mock(return_value=True)

        def verdict():
            return ledger.verify_ledger(trusted_root_path=self.trust).sigstore_verdict

        class Verifier:
            def __init__(self, *, trusted_root):
                self.path = trusted_root

            def verify_bundle_offline(self, bundle):
                return verify(bundle, self.path)

        providers = (SimpleNamespace(verify_bundle_offline=verify),
                     SimpleNamespace(verify=SimpleNamespace(Verifier=Verifier)))
        bundles = []
        for _ in range(2):
            ledger.append_entry(self.envelope)
            for provider in providers:
                with mock.patch.dict(sys.modules, sigstore=provider):
                    self.assertEqual(verdict(), "UNVERIFIED")
            bundles.append(ledger.close_batch_seal(self.signers).bundle_v03)
        verify.assert_not_called()

        class ProductionOnly:
            production = mock.Mock()

        unbound = SimpleNamespace(verify=SimpleNamespace(Verifier=ProductionOnly))
        empty_package = ModuleType("sigstore")
        empty_package.__path__ = []
        for provider in (None, ModuleType("sigstore"), SimpleNamespace(), unbound, empty_package):
            with self.subTest(provider=provider), mock.patch.dict(sys.modules, sigstore=provider):
                self.assertEqual(verdict(), "UNVERIFIED")
                self.assertIsNone(b._offline_checker(provider, self.trust, self.registry))
        # A DSSE method alone must never select the provider's default roots.
        with mock.patch.object(ProductionOnly, "verify_dsse", create=True), mock.patch.dict(
                sys.modules, {"sigstore": unbound, "sigstore.models": SimpleNamespace()}):
            self.assertEqual(verdict(), "UNVERIFIED")
        ProductionOnly.production.assert_not_called()

        pins = {name: signing.key_id(key) for name, key in self.registry.items()}
        expected = [mock.call(bundle, self.trust) for bundle in bundles]
        for provider in providers:
            with self.subTest(provider=provider), mock.patch.dict(sys.modules, sigstore=provider):
                for keys in (self.registry, pins):
                    self.trust.write_bytes(b._encode({"keys": keys}))
                    verify.reset_mock(side_effect=True)
                    result = verdict()
                    self.assertEqual(result, "VERIFIED")
                    self.assertTrue(evaluate_p1(1000, 0.5, False, result).passed)
                    self.assertEqual(verify.call_args_list, expected)
                for failure in (False, RuntimeError("verification failed")):
                    verify.reset_mock()
                    verify.side_effect = [True, failure]
                    self.assertEqual(verdict(), "UNVERIFIED")
                    self.assertEqual(verify.call_args_list, expected)
                verify.reset_mock(side_effect=True)
                signature = bundles[1]["dsseEnvelope"]["signatures"][0]
                with mock.patch.dict(signature, sig=base64.b64encode(bytes(64)).decode("ascii")):
                    self.assertEqual(b._offline_verdict(bundles, self.trust, self.registry), "UNVERIFIED")
                self.assertEqual(verify.call_args_list, expected[:1])

    def test_plane_b_offline_sigstore_unverified(self):
        ledger, lines = self.sealed()
        bundle = json.loads(lines[-1])["bundle_v03"]
        self.assertEqual(bundle["mediaType"], b.SIGSTORE_BUNDLE_MEDIA_TYPE)
        hint = "+".join(signing.key_id(self.registry[name]) for name, _ in self.signers)
        self.assertEqual(bundle["verificationMaterial"], {"publicKey": {"hint": hint}, "tlogEntries": [],
                                                           "timestampVerificationData": {"rfc3161Timestamps": []}})
        _, _, body = b.verify_dsse_threshold(bundle["dsseEnvelope"], self.registry)
        self.assertEqual(json.loads(body)["predicateType"], b.SCAI_PREDICATE_TYPE)
        with mock.patch.dict(sys.modules, sigstore=None):
            self.assertEqual(ledger.verify_ledger(trusted_root_path=self.trust).sigstore_verdict, "UNVERIFIED")
        with mock.patch.dict(sys.modules, sigstore=SimpleNamespace(verify_bundle_offline=lambda *_: True)):
            for path in (None, self.root / "missing", self.root):
                self.assertEqual(ledger.verify_ledger(trusted_root_path=path).sigstore_verdict, "UNVERIFIED")
            wrong = {**self.registry, "host:1": b.generate_ed25519_keypair()[1]}
            for data in (b"{", b"[]", b"{}", b._encode({"keys": wrong}), b._encode({"keys": {}}),
                         b'{"keys":{}, "keys":' + b._encode(self.registry) + b"}"):
                self.trust.write_bytes(data)
                self.assertEqual(ledger.verify_ledger(trusted_root_path=self.trust).sigstore_verdict, "UNVERIFIED")

    def test_plane_b_writers_reconcile_only_indexed_growth(self):
        ledger_a = self.ledger()
        ledger_b = self.enterContext(b.PlaneBLedger(ledger_a.log_path.parent, self.registry))
        ledger_a.append_entry(self.envelope)
        ledger_b.append_entry(self.envelope)
        self.assertEqual(ledger_a.close_batch_seal(self.signers).line_count, 2)
        third = ledger_b.append_entry(self.envelope)
        self.assertEqual(ledger_b.close_batch_seal(self.signers).first_seq, 3)
        expected = b.LedgerVerificationReport(3, 2, "UNVERIFIED")
        self.assertEqual((ledger_a.verify_ledger(), ledger_b.verify_ledger()), (expected, expected))
        raw, changes = ledger_b.log_path.read_bytes(), ledger_b._conn.total_changes
        rogue = dict(json.loads(raw.splitlines()[-2]), seq=4, prev_sha256=third.entry_sha256.hex())
        for tampered in (raw[:-1], raw + raw, raw + b._encode(rogue) + b"\n"):
            ledger_b.log_path.write_bytes(tampered)
            for write, arg in ((ledger_b.append_entry, self.envelope), (ledger_b.close_batch_seal, self.signers)):
                with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_TRUNCATED):
                    write(arg)
                self.assertEqual((ledger_b._size, ledger_b._conn.total_changes), (len(raw), changes))
                self.assertEqual(ledger_b.log_path.read_bytes(), tampered)

    def test_plane_b_verify_during_append_and_seal(self):
        writer, rounds = self.ledger(), 16
        reader = self.enterContext(b.PlaneBLedger(writer.log_path.parent, self.registry))
        with ThreadPoolExecutor(max_workers=1) as pool:
            for i in range(rounds):
                pending = pool.submit(reader.verify_ledger)
                writer.append_entry(self.envelope)
                writer.close_batch_seal(self.signers)
                report = pending.result()
                # Each round can see the previous seal, the new entry, or the new seal.
                self.assertTrue(i <= report.seal_count <= report.entry_count <= i + 1, report)
        expected = b.LedgerVerificationReport(rounds, rounds, "UNVERIFIED")
        writer._latch.taint(OSError(errno.EIO, "io"))
        self.assertEqual((writer.verify_ledger(), reader.verify_ledger()), (expected, expected))
        self.assert_replay_rejected(reader, reader.log_path.read_bytes() * 2, b.E_PLANE_B_TRUNCATED)
        self.assert_replay_rejected(reader, b"", b.E_PLANE_B_TRUNCATED)
        with self.assertRaisesRegex(b.PlaneBError, b.E_PLANE_B_TRUNCATED):
            reader.append_entry(self.envelope)

    def test_concurrent_append_and_reopen(self):
        ledger, lines = self.sealed()
        store = self.telemetry()
        def write(i):
            store.record(ts_ms=i, kind=1)
            return ledger.append_entry(self.envelope).seq
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sorted(pool.map(write, range(12))), list(range(4, 16)))
        self.assertEqual(store.read_query("SELECT COUNT(*) FROM pa_event"), [(12,)])
        self.assertEqual(ledger.close_batch_seal(self.signers).first_seq, 4)
        b.verify_prefix_continuity(b"".join(lines), ledger.log_path.read_bytes())
        ledger.close()
        with b.PlaneBLedger(self.root / "audit", self.registry) as opened:
            self.assertEqual(opened.verify_ledger().seal_count, 2)

    def test_jhm3_non_compensatory_floors(self):
        limits = sp.Jhm3Thresholds(0.9, 0.1, 0.8, 3600)
        good = sp.Jhm3Metrics(10, 9, 100, 10, 1000, 30, 30, 6.0, (0.12,) * 50, 50)
        self.assertTrue(sp.evaluate_jhm3(good, limits).passed)
        for i, bad in enumerate((replace(good, rework_lines=11), replace(good, detected=1),
                                 replace(good, agent_escalations_per_hr=(0.12001,) + (0.0,) * 49))):
            result = sp.evaluate_jhm3(bad, limits)
            self.assertEqual((result.f1, result.f2, result.f3), tuple(j != i for j in range(3)))
            self.assertFalse(result.passed)
        for config in (sp.Jhm3Thresholds(), replace(limits, s_min=float("nan")),
                       replace(limits, survival_horizon_s=float("inf"))):
            self.assertIn(sp.E_JHM3_UNCONFIGURED, sp.evaluate_jhm3(good, config).reasons)
        for reviewed in (0, 749, 1501):
            result = sp.evaluate_jhm3(replace(good, reviewed=reviewed), limits)
            self.assertIn(sp.E_JHM3_CANARY_RATE, result.reasons)
        for reviewed in (750, 1500):
            self.assertTrue(sp.evaluate_jhm3(replace(good, reviewed=reviewed), limits).passed)
        self.assertEqual([f.name for f in fields(sp.Jhm3Result)], ["f1", "f2", "f3", "passed", "reasons"])
        tree = ast.parse(Path(sp.__file__).read_bytes())
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) or (isinstance(node, ast.Call) and ast.unparse(node.func) in ("sum", "math.fsum")):
                self.assertFalse({"f1", "f2", "f3"} & {n.id for n in ast.walk(node) if isinstance(n, ast.Name)})

    def test_jhm3_rejects_inconsistent_counts_and_rates(self):
        limits = sp.Jhm3Thresholds(0.9, 0.1, 0.0, 3600)
        good = sp.Jhm3Metrics(1, 1, 10, 1, 50, 1, 1, 6.0, (0.12,) * 50, 50)
        self.assertTrue(sp.evaluate_jhm3(good, limits).passed)
        self.assertFalse(sp.evaluate_jhm3(replace(good, agent_escalations_per_hr=(), agents_active=50), limits).f3)
        for field in ("merged_changes", "surviving_changes", "changed_lines", "rework_lines",
                      "reviewed", "injected", "detected", "agents_active"):
            with self.subTest(field=field):
                self.assertFalse(sp.evaluate_jhm3(replace(good, **{field: True}), limits).passed)
        one = replace(good, agent_escalations_per_hr=(0.0,), agents_active=1)
        for n in (True, False, 1.0, 0, -1):
            self.assertFalse(sp.evaluate_jhm3(replace(one, agents_active=n), limits).f3)
        for rate in (-0.01, float("nan"), float("inf"), 6.01, True, "0"):
            for bad in (replace(one, operator_alarms_per_hr=rate), replace(one, agent_escalations_per_hr=(rate,))):
                self.assertFalse(sp.evaluate_jhm3(bad, limits).f3)
        for n in (1, 2, 3, None):
            bad = replace(one, agents_active=n, agent_escalations_per_hr=(5.0, 0.5, 0.5))
            self.assertFalse(sp.evaluate_jhm3(bad, limits).f3)

    def test_canary_mixture_and_ordered_bound(self):
        bound = sp.anytime_bernoulli_lcb(20, 20)
        # For all detections the mixture reduces to a geometric sum.
        self.assertAlmostEqual(sum(bound ** -i for i in range(21)) / 21, 20, places=11)
        self.assertEqual(sp.anytime_bernoulli_lcb(0, 0), 0)
        early = sp.anytime_bernoulli_lcb(20, 40, outcomes=[1] * 20 + [0] * 20)
        late = sp.anytime_bernoulli_lcb(20, 40, outcomes=[0] * 20 + [1] * 20)
        self.assertGreater(early, late)
        with self.assertRaises(ValueError):
            sp.anytime_bernoulli_lcb(2, 2, outcomes=[1, 0])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
