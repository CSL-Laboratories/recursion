"""F-01: ``Authority`` and ``TrustStore`` open their stores through ``stores.open_store`` / ``check_store``.

A linked or group-writable ledger, a linked side file, and a linked revocation store are refused ``*_untrusted``
before SQLite opens them; a ledger removed after the checks is never created by the open (``mode=rw``). No
signature is made or checked: a fixed public value stands in for the anchor, so ``cryptography`` is not needed.
"""
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from recursion_core.plugin_security import Authority, Refused, TrustStore, create_ledger, create_revocation_store
from recursion_core.plugin_security import authority as authority_module
from recursion_core.plugin_security import stores

ANCHOR = "11" * 32  # a public value in the anchor's format; nothing signs with it or verifies against it


@unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "requires Unix file modes and a non-root uid")
class StoreOpenThroughStoresTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="rt4a-stores-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        os.chmod(self.dir, 0o700)

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(Refused) as caught:
            opened = fn(*args, **kwargs)
            opened.close()
        self.assertEqual(caught.exception.code, code)

    def ledger(self):
        path = self.dir / "ledger.sqlite3"
        create_ledger(str(path), ANCHOR)
        return path

    def revocation(self):
        path = self.dir / "revoked.sqlite3"
        create_revocation_store(str(path))
        return path

    def test_a_symlinked_ledger_is_refused_untrusted(self):
        real = self.ledger()
        moved = self.dir / "elsewhere.sqlite3"
        os.rename(real, moved)
        os.symlink(moved, real)
        self.refused("ledger_untrusted", Authority, ANCHOR, str(real), lambda: 0)

    def test_a_group_writable_ledger_is_refused_untrusted(self):
        path = self.ledger()
        os.chmod(path, 0o620)
        self.refused("ledger_untrusted", Authority, ANCHOR, str(path), lambda: 0)

    def test_a_linked_wal_beside_the_ledger_is_refused(self):
        path = self.ledger()
        victim = self.dir / "victim"
        victim.write_bytes(b"")
        os.symlink(victim, str(path) + "-wal")
        self.refused("ledger_untrusted", Authority, ANCHOR, str(path), lambda: 0)

    def test_a_ledger_removed_after_the_check_is_never_recreated(self):
        path = self.ledger()
        real_check, real_isfile = stores.check_store, os.path.isfile

        def check_then_unlink(where, magic):
            real_check(where, magic)
            os.unlink(where)

        def isfile_then_unlink(where):  # the check the old open made before it connected
            found = real_isfile(where)
            if found and os.fspath(where) == str(path):
                os.unlink(where)
            return found

        with mock.patch.object(stores, "check_store", check_then_unlink), \
                mock.patch.object(authority_module.os.path, "isfile", isfile_then_unlink):
            self.refused("ledger_missing", Authority, ANCHOR, str(path), lambda: 0)
        self.assertFalse(os.path.lexists(path))

    def test_a_symlinked_revocation_store_is_refused_untrusted(self):
        real = self.revocation()
        moved = self.dir / "elsewhere.sqlite3"
        os.rename(real, moved)
        os.symlink(moved, real)
        self.refused("revocation_store_untrusted", TrustStore, {}, revocation_store=str(real))

    def test_a_group_writable_revocation_store_is_refused_in_the_read_only_open(self):
        # The doctor's read keeps its one code for a store it may not read (setup/tests/test_plugin_doctor.py).
        path = self.revocation()
        os.chmod(path, 0o620)
        self.refused("revocation_store_invalid", TrustStore, {}, revocation_store=str(path), read_only=True)

    def test_a_symlinked_revocation_store_is_refused_in_the_read_only_open(self):  # as before: a pin
        real = self.revocation()
        moved = self.dir / "elsewhere.sqlite3"
        os.rename(real, moved)
        os.symlink(moved, real)
        self.refused("revocation_store_invalid", TrustStore, {}, revocation_store=str(real), read_only=True)

    def test_a_good_ledger_and_store_still_open(self):  # control
        Authority(ANCHOR, str(self.ledger()), lambda: 0).close()
        TrustStore({}, revocation_store=str(self.revocation())).close()



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
