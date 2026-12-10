"""F1: a missing revocation store is not made empty where a store existed, a first store is made atomically, and an
installed profile refuses to start without its revocation store.

Red on master 186361bb (each of the three); green after PR-RT1. Linux-only, as the plugin host and the installer are.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.plugin_security import stores
from recursion_core.plugin_security.tests.support import FakeGilProbe

LINUX = sys.platform.startswith('linux')
TEST_ANCHOR = '11' * 32


@unittest.skipUnless(LINUX, 'Linux-only: the plugin host checks file ownership by uid')
class RevocationStoreFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-revocation-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.config, self.state = self.tmp / 'config' / 'recursion', self.tmp / 'state'
        self.store = self.state / 'plugin-security' / 'revoked.sqlite3'
        fx.write_install(self.config, grants=[fx.grant_for(fx.OPERATOR_SOURCE)])
        fx.write_plugin(self.config / 'plugins' / 'fixture')

    def make_host(self):
        return plugins.PluginHost(self.config, self.state, gil_probe=FakeGilProbe(),
                                  verification_available=lambda: True)

    def host(self):
        host = self.make_host()
        self.addCleanup(host.close)
        return host

    def test_a_store_that_left_its_wal_is_refused_and_not_made_again(self):
        first = self.make_host()  # the first start makes the store
        first.close()
        self.assertTrue(self.store.is_file())
        wal = Path(str(self.store) + '-wal')
        wal.write_bytes(b'')  # what a store that went missing leaves beside its path
        os.chmod(wal, 0o600)
        self.store.unlink()
        with self.assertLogs('recursion_core.daemon.plugins', 'ERROR') as logs:
            host = self.host()
        self.assertEqual([record['code'] for record in host.records], ['revocation_store_missing'])
        self.assertFalse(os.path.lexists(self.store))
        self.assertTrue(any('recursiond install creates it' in line for line in logs.output))

    def test_a_first_store_is_made_atomically_and_said(self):
        with mock.patch.object(stores, 'create_revocation_store', wraps=stores.create_revocation_store) as made, \
                self.assertLogs('recursion_core.daemon.plugins', 'WARNING') as logs:
            host = self.host()
        made.assert_called_once_with(str(self.store))
        self.assertEqual([(r['state'], r['plugin_id']) for r in host.records], [('loaded', 'fixture.operator')])
        stores.open_store(str(self.store), stores.REVOCATION_MAGIC).close()
        self.assertEqual([name for name in os.listdir(self.store.parent) if name.endswith('.tmp')], [])
        self.assertTrue(any('created empty' in line for line in logs.output))

    def test_an_installed_profile_without_its_revocation_store_refuses_to_start(self):
        from recursion_core.daemon_install import Roots, install
        from recursion_core.daemon_install.tests.test_daemon_install import EXEC, POSIX_PATHS
        if not POSIX_PATHS:
            self.skipTest('the installer needs POSIX paths')
        home = self.tmp / 'home'
        home.mkdir(mode=0o700)
        install(Roots(home=str(home)), EXEC)
        state = home / '.local' / 'state' / 'recursion'
        stores.create_ledger(str(state / 'plugin-security' / 'ledger.sqlite3'), TEST_ANCHOR)
        environ = {'HOME': str(home)}
        self.assertIsNone(adapter._installed_profile_store_refusal(str(state), environ))
        revoked = state / 'plugin-security' / 'revoked.sqlite3'
        revoked.unlink()
        refusal = adapter._installed_profile_store_refusal(str(state), environ)
        self.assertIsNotNone(refusal)
        self.assertIn(f'the revocation store is missing ({revoked})', refusal)
        self.assertIn('`recursiond install` creates the revocation store', refusal)
        self.assertNotIn('\n', refusal)
        self.assertFalse(os.path.lexists(revoked))


if __name__ == '__main__':
    unittest.main()
