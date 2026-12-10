"""The walk that checks a signed package holds a bounded number of open folders, and a valid package of any shape
is never refused as if a file were missing.

Signatures as in ``test_package_row_words``: real Ed25519 with ``cryptography``, elsewhere its pure Python Ed25519.
A limit of open files is set only inside a child interpreter that this module starts, never for the test run.
"""
import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

import recursion_core
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon.tests.test_package_row_words import RowWordsCase, sha
from recursion_core.daemon.tests.test_plugins import LINUX, LINUX_ONLY
from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore
from recursion_core.plugin_security import loader as loader_module
from recursion_core.plugin_security.tests.support import FakeGilProbe
from recursion_core.plugin_security.tests.test_manifest_v1 import v1

CORE = str(Path(recursion_core.__file__).resolve().parents[1])
FREE_THREADED = ['-X', 'gil=0'] if getattr(sys, '_is_gil_enabled', lambda: True)() is False else []

# Builds a signed package of <files> listed files, each <depth> folders down, sets the limit of open files of this
# child to <limit>, loads the package through the loader and prints what happened and the most descriptors held.
CHILD = '''
import json, os, resource, sys
from pathlib import Path
from unittest import mock
from recursion_core.daemon.tests import test_package_row_words as words
from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore
from recursion_core.plugin_security.tests.support import FakeGilProbe
from recursion_core.plugin_security.tests.test_manifest_v1 import v1
package, files, depth, limit = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
if words.REAL_BACKEND:
    from recursion_core.plugin_security.tests.support import Key
    key = Key()
else:
    key = words.StandInKey()
    mock.patch("recursion_core.plugin_security.manifest.verify", words.stand_in_verify).start()
entry = b"VALUE = 1\\n"
listed = {"plugin.py": words.sha(entry)}
package.mkdir(mode=0o700)
(package / "plugin.py").write_bytes(entry)
for n in range(files):
    folder = package.joinpath("d%d" % n, *["s%d" % k for k in range(depth - 1)])
    folder.mkdir(parents=True, mode=0o700)
    data = b"file %d\\n" % n
    (folder / "f.txt").write_bytes(data)
    listed[folder.relative_to(package).as_posix() + "/f.txt"] = words.sha(data)
for path in package.rglob("*"):
    os.chmod(path, 0o700 if path.is_dir() else 0o600)
raw = v1(key.public, source=entry, plugin_id="many.folders", permissions=(), files=listed)
signature = key.sign(raw)
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
peak, real_open = [0], os.open
def counting_open(*args, **kwargs):
    fd = real_open(*args, **kwargs)
    peak[0] = max(peak[0], len(os.listdir("/proc/self/fd")))
    return fd
loader = PluginLoader(TrustStore({"dev": key.public}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe())
with mock.patch.object(os, "open", counting_open):
    try:
        loaded = loader.load(raw, signature, entry, package_dir=package)
        out = ["loaded", loaded.trust, loaded.package_verified]
    except Refused as exc:
        out = ["refused", exc.code, exc.detail]
print(json.dumps(out + [len(listed), peak[0]]))
'''


class ManyFolderTests(RowWordsCase):
    def child(self, files, depth, limit):
        package = self.tmp / ('many-%d-%d' % (files, depth))
        child = subprocess.run([sys.executable, *FREE_THREADED, '-B', '-c', CHILD, str(package), str(files),
                                str(depth), str(limit)],
                               env=dict(os.environ, PYTHONPATH=CORE), capture_output=True, text=True, timeout=300)
        self.assertEqual(child.returncode, 0, child.stderr[-2000:])
        shutil.rmtree(package, ignore_errors=True)
        return json.loads(child.stdout.splitlines()[-1])

    def test_two_thousand_folders_verify_and_load_under_a_limit_of_256_open_files(self):
        state, trust, verified, listed, peak = self.child(200, 10, 256)
        self.assertEqual((state, trust, verified, listed), ('loaded', 'signed', True, 201))
        # The same package shape with a tenth of the folders holds as many descriptors at most: it does not grow.
        small = self.child(20, 10, 256)
        self.assertEqual(small[:4], ['loaded', 'signed', True, 21])
        self.assertEqual(peak, small[4])

    def packages(self):
        names = {}
        for name, plugin_id in (('a-first', 'many.first'), ('b-broken', 'many.broken'), ('c-last', 'many.last')):
            folder = self.plugins / name
            entry = b'VALUE = 1\n'
            data = b'listed data\n'
            sub = 'lib_' + name.replace('-', '_')
            # Two listed folders: the walk reads the first, then the second, and lists both after that.
            raw = v1(self.key.public, source=entry, plugin_id=plugin_id, permissions=(),
                     files={'plugin.py': sha(entry), sub + '/data.txt': sha(data), sub + '_2/data.txt': sha(data)})
            fx.write_plugin(folder, entry, manifest=raw, signature=self.key.sign(raw))
            for each in (sub, sub + '_2'):
                (folder / each).mkdir(mode=0o700)
                (folder / each / 'data.txt').write_bytes(data)
                os.chmod(folder / each / 'data.txt', 0o600)
            names[plugin_id] = (folder, sub, raw, entry)
        return names

    def test_running_out_of_open_files_is_its_own_refusal_and_the_daemon_goes_on(self):
        self.packages()
        real_open = os.open

        def open_(path, *args, **kwargs):
            if path == 'lib_b_broken':  # every open of the broken plugin's listed folder: no file is left
                raise OSError(errno.EMFILE, 'Too many open files (stand-in)')
            return real_open(path, *args, **kwargs)
        with mock.patch.object(loader_module.os, 'open', open_):
            with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
                host = self.host()
        detail = loader_module.PACKAGE_OPEN_FILES_EXHAUSTED_TEXT % 'EMFILE'
        self.assertEqual([(r['plugin_id'], r['state'], r['code'], r['detail']) for r in host.records],
                         [('many.first', 'loaded', None, ''),
                          ('many.broken', 'refused', 'package_open_files_exhausted', detail),
                          ('many.last', 'loaded', None, '')])
        self.assertIn('ulimit -n', detail)

    def test_a_folder_replaced_between_two_visits_is_refused(self):
        folder, sub, raw, entry = self.packages()['many.first']
        real_names = loader_module._FolderTree.names
        swapped = []

        def names(tree, rel):
            # After every listed file was read (the first folder was let go when the walk went on to the second),
            # before the folders are listed: the first folder is moved away and a copy with other bytes put there.
            if rel == '' and not swapped:
                shutil.move(str(folder / sub), str(self.tmp / 'moved-away'))
                shutil.copytree(str(self.tmp / 'moved-away'), str(folder / sub))
                (folder / sub / 'data.txt').write_bytes(b'other data\n')
                os.chmod(folder / sub / 'data.txt', 0o600)
                os.chmod(folder / sub, 0o700)
                swapped.append(rel)
            return real_names(tree, rel)
        loader = PluginLoader(TrustStore({'dev': self.key.public}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe())
        with mock.patch.object(loader_module._FolderTree, 'names', names):
            with self.assertRaises(Refused) as ctx:
                loader.load(raw, (folder / 'manifest.sig').read_text().strip(), entry, package_dir=folder)
        self.assertEqual(swapped, [''])
        self.assertEqual((ctx.exception.code, ctx.exception.detail),
                         ('package_folder_changed', loader_module.PACKAGE_FOLDER_CHANGED_TEXT % (sub + '/')))


ManyFolderTests = unittest.skipUnless(LINUX and loader_module._LIST_BY_FD, LINUX_ONLY)(ManyFolderTests)

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
