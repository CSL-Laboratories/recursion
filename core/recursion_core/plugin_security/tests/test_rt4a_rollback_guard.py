"""F-05: a failed COMMIT raises its own error; ROLLBACK runs only inside a transaction and never masks it.

A proxy connection runs a real ROLLBACK and then raises on COMMIT, as SQLite does when it rolls a transaction
back on its own (a disk I/O error, a full disk).
"""
import os
import sqlite3
import unittest

from recursion_core.plugin_security import Authority, ConnectionBreaker, create_breaker_store, create_ledger
from recursion_core.plugin_security.tests.support import Clock, Key, needs_crypto, profile, scope_of, temp_dir
from recursion_core.plugin_security.tests.test_authority import _charge


class _ImplicitRollbackOnCommit:
    def __init__(self, db):
        self._db = db

    def __getattr__(self, name):
        return getattr(self._db, name)

    def execute(self, sql, *args):
        if sql == "COMMIT":
            self._db.execute("ROLLBACK")
            raise sqlite3.OperationalError("disk I/O error")
        return self._db.execute(sql, *args)


class RollbackGuardTests(unittest.TestCase):
    def test_breaker_bind_run_raises_the_commit_error(self):
        path = os.path.join(temp_dir(self), "breaker.db")
        create_breaker_store(path)
        breaker = ConnectionBreaker(path)
        self.addCleanup(breaker.close)
        real = breaker._db
        breaker._db = _ImplicitRollbackOnCommit(real)
        self.addCleanup(setattr, breaker, "_db", real)
        with self.assertRaises(sqlite3.OperationalError) as caught:
            breaker.bind_run("run-1", "conn-a", "demo.plugin", "fake-provider", "fake-model-1")
        self.assertEqual(str(caught.exception), "disk I/O error")
        self.assertFalse(real.in_transaction)

    @needs_crypto
    def test_authority_charge_raises_the_commit_error(self):
        installer = Key()
        path = os.path.join(temp_dir(self), "ledger.db")
        create_ledger(path, installer.public)
        auth = Authority(installer.public, path, Clock())
        self.addCleanup(auth.close)
        real = auth._db
        auth._db = _ImplicitRollbackOnCommit(real)
        self.addCleanup(setattr, auth, "_db", real)
        with self.assertRaises(sqlite3.OperationalError) as caught:
            _charge(auth, profile(installer), 1_000, "k1", scope=scope_of())
        self.assertEqual(str(caught.exception), "disk I/O error")
        self.assertFalse(real.in_transaction)



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
