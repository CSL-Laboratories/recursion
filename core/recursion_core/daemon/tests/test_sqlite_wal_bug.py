"""Every store refuses an SQLite with the WAL-reset bug before it makes or opens a file, and no setting accepts
the risk in this build (refuse only, D49 step 1). The version is STUBBED as sqlite3.sqlite_version, never the
machine's own; every file is made in the test's own temporary folder.
Run by itself: python3 core/recursion_core/daemon/tests/test_sqlite_wal_bug.py
"""
from __future__ import annotations

import ast
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import settings
from recursion_core.control import accept_risk
from recursion_core.events import db as D
from recursion_core.plugin_security import breaker, manifest, stores
from recursion_core.plugin_security.errors import Refused

AFFECTED, REPAIRED = "3.45.1", "3.53.1"
CORE = Path(D.__file__).resolve().parents[1]
# Every sqlite3.connect of the store modules, by (file, function), and the function that must call the guard
# first. A new connect makes this test red until it is guarded and named here.
GUARDED = {
    ("events/db.py", "EventStore._open"): ("events/db.py", "EventStore.__init__", "_refuse_sqlite_wal_bug"),
    ("events/db.py", "EventStore._reader_connect"):
        ("events/db.py", "EventStore._reader_connect", "_refuse_sqlite_wal_bug"),
    ("events/db.py", "FakeStore._reader"): None,   # FakeStore: a temporary file for tests, durability off
    ("plugin_security/authority.py", "create_ledger"): ("plugin_security/authority.py", "create_ledger", None),
    ("plugin_security/breaker.py", "create_breaker_store"): ("plugin_security/breaker.py", "create_breaker_store", None),
    ("plugin_security/manifest.py", "create_revocation_store"):
        ("plugin_security/manifest.py", "create_revocation_store", None),
    ("plugin_security/manifest.py", "TrustStore._read_store_readonly"):
        ("plugin_security/manifest.py", "TrustStore._read_store_readonly", None),
    ("plugin_security/stores.py", "open_store"): ("plugin_security/stores.py", "open_store", None),
}


def stub(version: str):
    return mock.patch.object(sqlite3, "sqlite_version", version)


def functions(rel: str) -> dict:
    """qualified name -> FunctionDef, for one file of the core."""
    out = {}

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + child.name
                if not isinstance(child, ast.ClassDef):
                    out[name] = child
                walk(child, name + ".")
    walk(ast.parse((CORE / rel).read_text(encoding="utf-8")), "")
    return out


def first_line(function, test) -> int | None:
    lines = [n.lineno for n in ast.walk(function) if test(n)]
    return min(lines) if lines else None


class TheOneRule(unittest.TestCase):
    def test_each_version_is_refused_or_opens_as_the_table_says(self) -> None:
        for version, affected in (("3.6.23", False), ("3.7.0", True), ("3.45.1", True), ("3.50.6", True),
                                  ("3.50.7", False), ("3.51.2", True), ("3.51.3", False), ("3.52.0", True),
                                  ("3.53.0", False), ("not a version", True)):
            with self.subTest(version=version):
                self.assertIs(affected, D.sqlite_wal_affected(version))

    def test_the_refusal_names_the_version_and_what_will_do_and_no_setting(self) -> None:
        with stub(AFFECTED):
            message = D.sqlite_wal_refusal()
        self.assertIn("SQLite 3.45.1", message)
        self.assertIn(D.sqlite_wal_will_do(), message)
        for absent in ("stores.sqlite_wal_bug", "sqlite_wal_bug=", "[stores]"):
            self.assertNotIn(absent, message)
        with stub(REPAIRED):
            self.assertIsNone(D.sqlite_wal_refusal())


class NoRowOutsideTheFamily(unittest.TestCase):
    def test_no_stores_row_and_no_side_door(self) -> None:
        self.assertNotIn("stores.sqlite_wal_bug", settings.DECLARED)
        self.assertEqual([], accept_risk.bypass_faults(settings.SETTINGS))


class EveryOpenIsGuarded(unittest.TestCase):
    def test_every_connect_of_the_store_modules_is_named_and_guarded_before_it(self) -> None:
        found = set()
        for rel in sorted({rel for rel, _ in GUARDED} | {"approvals/queue.py"}):
            for name, function in functions(rel).items():
                own = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                       and ast.unparse(n.func) == "sqlite3.connect"
                       and not any(n in ast.walk(inner) for inner in function.body
                                   if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)))]
                if own:
                    found.add((rel, name))
        self.assertEqual(set(GUARDED), found)
        for (rel, name), guard in GUARDED.items():
            if guard is None:
                continue
            grel, gname, gcall = guard
            function = functions(grel)[gname]
            call = gcall or "refuse_sqlite_wal_bug"
            guarded = first_line(function, lambda n: isinstance(n, ast.Call) and ast.unparse(n.func) == call)
            opened = first_line(function, lambda n: isinstance(n, ast.Call) and ast.unparse(n.func) in (
                "sqlite3.connect", "os.open", "self._setup", "tempfile.TemporaryDirectory"))
            with self.subTest(place=f"{grel} {gname}"):
                self.assertIsNotNone(guarded)
                if opened is not None:
                    self.assertLess(guarded, opened)

    def test_create_guards_before_its_factory(self) -> None:
        function = functions("plugin_security/stores.py")["_create"]
        guarded = first_line(function, lambda n: isinstance(n, ast.Call) and ast.unparse(n.func) == "refuse_sqlite_wal_bug")
        factory = first_line(function, lambda n: isinstance(n, ast.Call) and ast.unparse(n.func) == "factory")
        self.assertLess(guarded, factory)

    def test_the_table_ships_beside_its_reader(self) -> None:
        self.assertTrue(Path(D.SQLITE_WAL_TABLE_FILE).is_file())
        self.assertEqual(Path(D.__file__).resolve().parent, Path(D.SQLITE_WAL_TABLE_FILE).resolve().parent)


class EachStoreRefusesAndMakesNothing(unittest.TestCase):
    def setUp(self) -> None:
        handle = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(handle.cleanup)
        self.folder = os.path.realpath(handle.name)

    def refused(self, call) -> Refused:
        with stub(AFFECTED), self.assertRaises(Refused) as caught:
            call()
        self.assertEqual(D.SQLITE_WAL_BUG, caught.exception.code)
        return caught.exception

    def test_the_installer_steps_refuse_before_any_file_is_made(self) -> None:
        for name, make in (("breaker.db", breaker.create_breaker_store),
                           ("revoked.db", manifest.create_revocation_store),
                           ("breaker2.db", stores.create_breaker_store),
                           ("revoked2.db", stores.create_revocation_store),
                           ("ledger.db", lambda path: stores.create_ledger(path, "not a key"))):
            path = os.path.join(self.folder, name)
            with self.subTest(store=name):
                self.refused(lambda: make(path))
                self.assertEqual([], os.listdir(self.folder))

    def test_an_existing_store_is_refused_on_open(self) -> None:
        path = os.path.join(self.folder, "breaker.db")
        rev = os.path.join(self.folder, "revoked.db")
        with stub(REPAIRED):
            breaker.create_breaker_store(path)
            manifest.create_revocation_store(rev)
        before = sorted(os.listdir(self.folder))
        self.refused(lambda: stores.open_store(path, stores.BREAKER_MAGIC))
        self.refused(lambda: breaker.ConnectionBreaker(path))
        self.refused(lambda: manifest.TrustStore({}, revocation_store=rev))
        self.refused(lambda: manifest.TrustStore({}, revocation_store=rev, read_only=True))
        self.assertEqual(before, sorted(os.listdir(self.folder)))

    @unittest.skipIf(D.fcntl is None, "EventStore refuses unsupported_platform first where there is no fcntl")
    def test_the_event_store_refuses_before_its_lock_and_database_files(self) -> None:
        path = os.path.join(self.folder, "events.sqlite3")
        with stub(AFFECTED), self.assertRaises(D.StoreError) as caught:
            D.EventStore(path)
        self.assertEqual(D.SQLITE_WAL_BUG, str(caught.exception))
        self.assertIn("SQLite 3.45.1", caught.exception.detail)
        self.assertEqual([], os.listdir(self.folder))

    def test_the_fake_store_for_tests_opens_on_any_sqlite(self) -> None:
        with stub(AFFECTED):
            store = D.FakeStore()
        store.close()

    def test_the_fake_store_for_tests_reads_on_affected_sqlite(self) -> None:
        with stub(AFFECTED):
            store = D.FakeStore()
            try:
                self.assertEqual([], store.read("SELECT * FROM event_log"))
            finally:
                store.close()

    @unittest.skipIf(D.fcntl is None, "EventStore refuses unsupported_platform first where there is no fcntl")
    def test_the_event_store_reader_refuses_affected_sqlite(self) -> None:
        path = os.path.join(self.folder, "events.sqlite3")
        with stub(REPAIRED):
            store = D.EventStore(path)
        try:
            with stub(AFFECTED), self.assertRaises(D.StoreError) as caught:
                store.read("SELECT * FROM event_log")
            self.assertEqual(D.SQLITE_WAL_BUG, str(caught.exception))
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
