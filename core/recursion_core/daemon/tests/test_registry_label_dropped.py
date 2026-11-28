"""A registry label that is not an accepted spelling costs its own entry, never a plugin.

``registry_labels`` in ``install.json`` maps the SHA-256 of a manifest's bytes to ``verified`` or
``non_verified``. The label decides nothing (daemon/plugins.py, the module text), so a part of the map that
is not a digest mapped to an accepted spelling is dropped for that part alone: the manifest it names is
shown unlisted, as with no entry, every plugin loads as it would without it, and the words name the key it
stood under, the value found (shown as ``settings._shown`` shows a value, so a long or odd value stays one
bounded line) and the accepted spellings. A map that is not an object is dropped whole with the same words.
The parts of install.json that do decide what loads (trusted keys, grants, reserved effects, the anchor)
keep every refusal they had. Temporary folders and stand-in plugins only; nothing here uses the network.
"""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from recursion_core import settings
from recursion_core.daemon import plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.plugin_security.tests.support import FakeGilProbe, needs_crypto

LINUX = os.name == 'posix' and os.uname().sysname == 'Linux'
LINUX_ONLY = ('Linux-only: the plugin host checks file ownership by uid; on Windows PluginHost refuses '
              'PlatformUnsupported, covered by daemon/tests/test_windows_refusal.py')
PERMS = ('read', 'panel', 'order')
ACCEPTED = "'verified' or 'non_verified'"
KEPT = 'cd' * 32
# The bound of a shown value is settings._shown's own; a shown text is its repr cut to that bound.
LONG = 'x' * 2000


def _digest(manifest):
    return hashlib.sha256(manifest).hexdigest()


class _Folder(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-label-drop-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.config = self.tmp / 'config' / 'recursion'
        self.plugins = self.config / 'plugins'
        self.state = self.tmp / 'state'

    def read(self, labels, **extra):
        fx.write_install(self.config, registry_labels=labels, **extra)
        return plugins.read_install(self.plugins)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class DroppedPartTests(_Folder):
    """t2 and point (3): what install.json holds under registry_labels never refuses it."""

    def test_a_label_value_of_another_type_or_length_is_dropped_with_bounded_words(self):
        digest = 'ab' * 32
        for value in (7, True, ['verified'], LONG, 'non-verified', {'verified': True}):
            with self.subTest(value=value if value is not LONG else 'a 2,000-character text'):
                install = self.read({digest: value, KEPT: 'verified'})
                self.assertEqual(install['registry_labels'], {KEPT: 'verified'})
                [words] = install['registry_labels_dropped']
                shown = settings._shown(value)
                self.assertLessEqual(len(shown), 80)
                self.assertIn('key %r, value %s;' % (digest, shown), words)
                self.assertIn('the value is not an accepted spelling (%s)' % ACCEPTED, words)
                self.assertIn('the manifest it names is shown unlisted', words)
                self.assertIn('write %s under the SHA-256 of that manifest.json' % ACCEPTED, words)
                self.assertNotIn(LONG[:100], words)
                self.assertNotIn('\n', words)

    def test_a_key_that_is_not_a_digest_is_dropped_for_that_entry_alone(self):
        for key in ('AB' * 32, 'abc', 'ab' * 32 + '0', 'zz' * 32, '', 'y' * 2000):
            with self.subTest(key=key[:20]):
                install = self.read({key: 'verified', KEPT: 'non_verified'})
                self.assertEqual(install['registry_labels'], {KEPT: 'non_verified'})
                [words] = install['registry_labels_dropped']
                self.assertIn('key %s, value %s;' % (settings._shown(key), "'verified'"), words)
                self.assertIn('the key is not the SHA-256 of a manifest', words)
                self.assertNotIn('y' * 100, words)
        both = self.read({'abc': 'official'})
        [words] = both['registry_labels_dropped']
        self.assertIn("key 'abc', value 'official'; the key is not the SHA-256 of a manifest (64 lower-case hex) "
                      'and the value is not an accepted spelling', words)

    def test_each_bad_entry_gets_its_own_words(self):
        install = self.read({'ab' * 32: 'official', 'ef' * 32: 'VERIFIED', KEPT: 'verified'})
        self.assertEqual(install['registry_labels'], {KEPT: 'verified'})
        self.assertEqual(len(install['registry_labels_dropped']), 2)
        self.assertIn("value 'official';", install['registry_labels_dropped'][0])
        self.assertIn("value 'VERIFIED';", install['registry_labels_dropped'][1])

    def test_a_map_that_is_not_an_object_is_dropped_whole_and_the_grants_are_still_read(self):
        grant = fx.grant_for(fx.OPERATOR_SOURCE, plugin_id='label.any', permissions=PERMS)
        for shape in (['verified'], 'verified', True, None, 5, LONG):
            with self.subTest(shape=shape if shape is not LONG else 'a 2,000-character text'):
                install = self.read(shape, grants=[grant])
                self.assertEqual(install['registry_labels'], {})
                self.assertEqual(set(install['grants']), {'label.any'})
                [words] = install['registry_labels_dropped']
                self.assertIn('registry_labels was dropped whole: found %s,' % settings._shown(shape), words)
                self.assertIn('every manifest is shown unlisted', words)
                self.assertIn(ACCEPTED, words)
                self.assertNotIn(LONG[:100], words)

    def test_a_good_map_drops_nothing(self):
        # Both accepted spellings, an empty map and no map are read as before, and nothing is dropped.
        for labels in ({'ab' * 32: 'verified', KEPT: 'non_verified'}, {}):
            with self.subTest(labels=labels):
                install = self.read(labels)
                self.assertEqual(install['registry_labels'], labels)
                self.assertEqual(install['registry_labels_dropped'], ())
        fx.write_install(self.config)
        self.assertEqual(plugins.read_install(self.plugins)['registry_labels_dropped'], ())

    def test_a_bad_label_leaves_every_refusal_that_decides_what_loads(self):
        # Point (5): grants, trusted keys, reserved effects and the anchor still refuse as they did.
        bad_label = {'ab' * 32: 'official'}
        for extra, detail in (({'grants': [5]}, 'grant fields'), ({'trusted': {'k': 5}}, 'trusted_keys'),
                              ({'reserved': []}, 'reserved'), ({'authority_anchor': 5}, 'authority_anchor')):
            with self.subTest(detail=detail):
                with self.assertRaises(plugins.PluginRefused) as ctx:
                    self.read(bad_label, **extra)
                self.assertEqual((ctx.exception.code, ctx.exception.detail), ('plugin_install_config_invalid', detail))


class _Host(_Folder):
    def host(self):
        host = plugins.PluginHost(self.config, self.state, gil_probe=FakeGilProbe())
        self.addCleanup(host.close)
        return host

    def install(self):
        manifests = {pid: fx.write_plugin(self.plugins / pid, fx.OPERATOR_SOURCE, plugin_id=pid, permissions=PERMS)
                     for pid in ('label.misspelt', 'label.good')}
        grants = [fx.grant_for(fx.OPERATOR_SOURCE, plugin_id=pid, permissions=PERMS) for pid in manifests]
        self.misspelt = _digest(manifests['label.misspelt'])
        labels = {self.misspelt: 'non-verified', _digest(manifests['label.good']): 'non_verified'}
        fx.write_install(self.config, grants=grants, registry_labels=labels)


@unittest.skipUnless(LINUX, LINUX_ONLY)
@needs_crypto
class OneMisspeltLabelTests(_Host):
    """t1: one label written 'non-verified' for one of two granted plugins: both load, that one unlisted."""

    def test_one_misspelt_label_costs_no_plugin(self):
        self.install()
        host = self.host()
        rows = {row['plugin_id']: row for row in host.records}
        self.assertEqual(set(rows), {'label.misspelt', 'label.good'})
        for pid, label in (('label.misspelt', 'unlisted'), ('label.good', 'non_verified')):
            row = rows[pid]
            self.assertEqual((row['state'], row['code'], row['trust'], row['registry_label'], row['permissions']),
                             ('loaded', None, 'unsigned', label, ['read', 'panel']))
        shown = {row['id']: row['blocker'] for row in host.route_records()}
        self.assertIn('; registry label: unlisted; a label, not a gate', shown['plugin:label.misspelt'])
        self.assertIn('; registry label: non-verified; a label, not a gate', shown['plugin:label.good'])
        self.assertIsNotNone(host.loader)


if __name__ == '__main__':
    unittest.main()
