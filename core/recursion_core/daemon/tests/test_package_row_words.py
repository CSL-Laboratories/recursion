"""The row a person reads of a loaded plugin says which of its files were checked, and a listed file that cannot
be read refuses that one plugin by name.

Through the daemon's plugin host and the loader, with real files in temporary folders. Signatures are real
Ed25519 everywhere: with ``cryptography`` where the interpreter has it, and elsewhere with a pure Python Ed25519
(RFC 8032, section 5.1) that this module installs in the place of the manifest's signature check, so no case here
skips for want of the backend. ``test_the_stand_in_is_ed25519`` holds the stand-in to RFC 8032 test 1.
"""
import errno
import hashlib
import importlib
import os
from pathlib import Path
import shutil
import sys
import types
import unittest
from unittest import mock
import uuid

from recursion_core.daemon import plugins
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon.tests.test_plugins import LINUX, LINUX_ONLY, HostCase
from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore
from recursion_core.plugin_security import loader as loader_module
from recursion_core.plugin_security.signing import backend_available
from recursion_core.plugin_security.tests.support import FakeGilProbe
from recursion_core.plugin_security.tests.test_manifest_v1 import v1

REAL_BACKEND = backend_available()
LOADED = 'loaded %s; permissions: none; provides: nothing; in process, not contained; '
# The words a person reads, pinned here word for word (the module's names are checked against them below).
PACKAGE_WORDS = ('files checked: every file its signed manifest lists, before any of its code ran (Python reads a '
                 'file again when the plugin imports it, after that check)')
ENTRY_SIGNED_WORDS = 'files checked: plugin.py only, as its signed manifest lists no other file'
ENTRY_UNSIGNED_WORDS = 'files checked: plugin.py only, as its manifest is not signed by a trusted key'
UNCHECKED_WORDS = 'modules it imported that no check covered: %s'
LISTED_CODE = 'plugin_imported_listed_files'

# ---- a pure Ed25519 (RFC 8032, section 5.1), for an interpreter without cryptography -----------------------------
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    p, q = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    c, d = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    e, f, g, h = q - p, d - c, d + c, q + p
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(scalar, point):
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


_GY = 4 * pow(5, _P - 2, _P) % _P
_G = (_x(_GY, 0), _GY, 1, _x(_GY, 0) * _GY % _P)


def _encode(point):
    zi = pow(point[2], _P - 2, _P)
    x, y = point[0] * zi % _P, point[1] * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def _decode(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, 'little')
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    return (int.from_bytes(h[:32], 'little') & ((1 << 254) - 8)) | (1 << 254), h[32:]


def _h(data):
    return int.from_bytes(hashlib.sha512(data).digest(), 'little') % _Q


def ed25519_public(secret):
    return _encode(_mul(_expand(secret)[0], _G))


def ed25519_sign(secret, message):
    a, prefix = _expand(secret)
    public = _encode(_mul(a, _G))
    r = _h(prefix + message)
    big_r = _encode(_mul(r, _G))
    return big_r + int.to_bytes((r + _h(big_r + public + message) * a) % _Q, 32, 'little')


def ed25519_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r = _decode(public), _decode(signature[:32])
    s = int.from_bytes(signature[32:], 'little')
    if a is None or r is None or s >= _Q:
        return False
    left, right = _mul(s, _G), _add(r, _mul(_h(signature[:32] + public + message), a))
    return (left[0] * right[2] - right[0] * left[2]) % _P == 0 and (left[1] * right[2] - right[1] * left[2]) % _P == 0


def stand_in_verify(hex_key, hex_signature, message):
    """``plugin_security.signing.verify``'s contract (hex key, hex signature, bytes), in pure Python."""
    try:
        return ed25519_verify(bytes.fromhex(hex_key), bytes(message), bytes.fromhex(hex_signature))
    except (TypeError, ValueError):
        return False


class StandInKey:
    def __init__(self):
        self._secret = hashlib.sha256(uuid.uuid4().bytes).digest()
        self.public = ed25519_public(self._secret).hex()

    def sign(self, message):
        return ed25519_sign(self._secret, message).hex()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class StandInTests(unittest.TestCase):
    def test_the_stand_in_is_ed25519(self):
        secret = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        public, signature = ed25519_public(secret), ed25519_sign(secret, b'')
        self.assertEqual(public.hex(), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        self.assertEqual(signature.hex(), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a3'
                                          '3bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        self.assertTrue(stand_in_verify(public.hex(), signature.hex(), b''))
        self.assertFalse(stand_in_verify(public.hex(), signature.hex(), b'x'))


@unittest.skipUnless(LINUX, LINUX_ONLY)
class RowWordsCase(HostCase):
    def setUp(self):
        super().setUp()
        if REAL_BACKEND:
            from recursion_core.plugin_security.tests.support import Key
            self.key = Key()
        else:
            self.key = StandInKey()
            self.enterContext(mock.patch.object(plugins, 'backend_available', return_value=True))
            self.enterContext(mock.patch('recursion_core.plugin_security.manifest.verify', stand_in_verify))
        self.marker = self.tmp / 'plugin-code-ran'
        self.outside = self.tmp / 'outside'
        self.outside.mkdir(mode=0o700)
        self.names = []
        self.addCleanup(self.forget)
        fx.write_install(self.config, trusted={'dev': self.key.public})

    def forget(self):
        for base in self.names:
            for key in list(sys.modules):
                if key == base or key.startswith(base + '.'):
                    sys.modules.pop(key, None)
        for folder in list(sys.path):
            if folder.startswith(str(self.tmp)):
                sys.path.remove(folder)
        importlib.invalidate_caches()

    def module_name(self):
        name = 'row_' + uuid.uuid4().hex[:12]
        self.names.append(name)
        return name

    def package(self, folder, *, schema='v1', signed=True, outside=None, plugin_id='row.words'):
        """A package whose entry imports its own helper (and the module ``outside`` from a folder outside it)."""
        helper = self.module_name()
        helper_source = ('VALUE = "original"\nwith open(%r, "a") as out:\n    out.write(%r)\n'
                         % (str(self.marker), helper + '\n')).encode()
        lines = ['import sys', 'sys.path.insert(0, %r)' % str(folder), 'import %s' % helper,
                 'VALUE = %s.VALUE' % helper]
        if outside is not None:
            (self.outside / (outside + '.py')).write_bytes(b'VALUE = "outside"\n')
            lines[1:1] = ['sys.path.append(%r)' % str(self.outside)]
            lines.append('import %s' % outside)
        entry = ('\n'.join(lines) + '\n').encode()
        developer = self.key.public if signed else fx.FAKE_DEVELOPER_KEY
        if schema == 'v1':
            raw = v1(developer, source=entry, plugin_id=plugin_id, permissions=(),
                     files={'plugin.py': sha(entry), helper + '.py': sha(helper_source)})
        else:
            raw = fx.manifest_for(entry, developer, plugin_id=plugin_id, permissions=())
        fx.write_plugin(folder, entry, manifest=raw, signature=self.key.sign(raw) if signed else None)
        path = folder / (helper + '.py')
        path.write_bytes(helper_source)
        os.chmod(path, 0o600)
        return helper, raw, entry

    def loaded(self, host, plugin_id='row.words'):
        record = next(r for r in host.records if r['plugin_id'] == plugin_id)
        row = next(r for r in host.route_records() if r['id'] == 'plugin:' + plugin_id)['blocker']
        return record, row

    @staticmethod
    def codes(record):
        return [finding['code'] for finding in record['findings']]


class RowSaysWhatWasCheckedTests(RowWordsCase):
    def test_a_signed_package_whose_every_listed_file_was_checked_says_so(self):
        helper, _, _ = self.package(self.plugins / 'pkg')
        record, row = self.loaded(self.host())
        self.assertEqual((record['state'], record['trust'], record['verified']),
                         ('loaded', 'signed', plugins.VERIFIED_PACKAGE))
        self.assertTrue(row.startswith(LOADED % 'signed' + PACKAGE_WORDS), row)
        # Its own listed, checked helper is read again by Python after the check: not named as unchecked.
        self.assertNotIn(helper, row)
        self.assertNotIn(plugins.UNVERIFIED_IMPORTS, self.codes(record))
        listed = [f for f in record['findings'] if f['code'] == LISTED_CODE]
        self.assertEqual([(f['severity'], f['detail']) for f in listed], [('info', helper)])

    def test_a_signed_package_that_imports_a_module_outside_it_names_that_module(self):
        outside = self.module_name()
        helper, _, _ = self.package(self.plugins / 'pkg', outside=outside)
        record, row = self.loaded(self.host())
        self.assertEqual((record['state'], record['trust']), ('loaded', 'signed'))
        self.assertTrue(row.startswith(LOADED % 'signed' + PACKAGE_WORDS
                                       + '; ' + UNCHECKED_WORDS % outside), row)
        self.assertNotIn(helper, row)
        unchecked = [f['detail'] for f in record['findings'] if f['code'] == plugins.UNVERIFIED_IMPORTS]
        self.assertEqual(unchecked, [outside])

    def test_a_signed_manifest_that_lists_only_plugin_py_says_only_plugin_py_was_checked(self):
        folder = self.plugins / 'vnext'
        helper, _, _ = self.package(folder, schema='vnext')
        path = folder / (helper + '.py')
        path.write_bytes(path.read_bytes().replace(b'"original"', b'"ALTERED!"'))  # after signing
        host = self.host()
        record, row = self.loaded(host)
        self.assertEqual((record['state'], record['trust'], record['verified']),
                         ('loaded', 'signed', plugins.VERIFIED_ENTRY_SIGNED))
        self.assertEqual(sys.modules[helper].VALUE, 'ALTERED!')  # that form names no other file: it is not checked
        self.assertTrue(row.startswith(LOADED % 'signed' + ENTRY_SIGNED_WORDS
                                       + '; ' + UNCHECKED_WORDS % helper), row)
        self.assertNotIn(PACKAGE_WORDS, row)

    def test_an_unsigned_package_says_only_plugin_py_was_checked(self):
        fx.write_install(self.config, trusted={})
        helper, _, _ = self.package(self.plugins / 'pkg', signed=False)
        record, row = self.loaded(self.host())
        self.assertEqual((record['state'], record['trust'], record['verified']),
                         ('loaded', 'unsigned', plugins.VERIFIED_ENTRY_UNSIGNED))
        self.assertTrue(row.startswith(LOADED % 'unsigned' + ENTRY_UNSIGNED_WORDS
                                       + '; ' + UNCHECKED_WORDS % helper), row)

    def test_a_signature_by_a_key_off_the_list_loads_unsigned_with_the_unsigned_words(self):
        # GV-22: a present signature by another key fails the check and is refused before any code runs
        # (the name is kept for history); only a genuinely absent manifest.sig loads as unsigned.
        helper, raw, _ = self.package(self.plugins / 'pkg')
        other = type(self.key)()
        (self.plugins / 'pkg' / 'manifest.sig').write_bytes(other.sign(raw).encode() + b'\n')
        with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
            host = self.host()
        record, = host.records
        row, = host.route_records()
        self.assertEqual((record['state'], record['code'], record['detail']),
                         ('refused', 'signature_invalid', 'signature_invalid'))
        self.assertFalse(row['configured'], row)
        self.assertTrue(row['blocker'].startswith('refused: signature_invalid: signature_invalid'), row)
        self.assertFalse(self.marker.exists(), 'plugin code ran behind a bad signature')
        self.assertNotIn(helper, sys.modules)

    def test_each_row_words_are_one_of_the_three(self):
        self.assertEqual(plugins.ROW_CHECKED, {plugins.VERIFIED_PACKAGE: PACKAGE_WORDS,
                                               plugins.VERIFIED_ENTRY_SIGNED: ENTRY_SIGNED_WORDS,
                                               plugins.VERIFIED_ENTRY_UNSIGNED: ENTRY_UNSIGNED_WORDS})
        self.assertEqual((plugins.ROW_UNCHECKED_IMPORTS, plugins.LISTED_IMPORTS), (UNCHECKED_WORDS, LISTED_CODE))
        for words in (*plugins.ROW_CHECKED.values(), plugins.ROW_UNCHECKED_IMPORTS):
            self.assertNotIn(';', words)  # a row's parts are split by semicolons


class UnreadableListedFileTests(RowWordsCase):
    def fail_reading(self, path):
        """``hashlib.file_digest`` raises an I/O error for this one file, and reads every other file."""
        target = os.stat(path)
        real = hashlib.file_digest

        def digest(handle, name):
            seen = os.fstat(handle.fileno())
            if (seen.st_dev, seen.st_ino) == (target.st_dev, target.st_ino):
                raise OSError(errno.EIO, 'Input/output error (stand-in)')
            return real(handle, name)
        return mock.patch.object(loader_module.hashlib, 'file_digest', digest)

    def test_the_loader_refuses_by_name_and_runs_nothing(self):
        folder = self.plugins / 'pkg'
        helper, raw, entry = self.package(folder)
        loader = PluginLoader(TrustStore({'dev': self.key.public}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe())
        with self.fail_reading(folder / (helper + '.py')):
            with self.assertRaises(Refused) as ctx:
                loader.load(raw, (folder / 'manifest.sig').read_text().strip(), entry, package_dir=folder)
        self.assertEqual((ctx.exception.code, ctx.exception.detail),
                         ('package_file_unreadable', loader_module.PACKAGE_FILE_UNREADABLE_TEXT % (helper + '.py',
                                                                                                    'OSError')))
        self.assertFalse(self.marker.exists(), 'plugin code ran before the loader refused')

    def test_the_daemon_refuses_that_plugin_and_loads_the_others(self):
        first, _, _ = self.package(self.plugins / 'a-first', plugin_id='row.first')
        broken, _, _ = self.package(self.plugins / 'b-broken', plugin_id='row.broken')
        last, _, _ = self.package(self.plugins / 'c-last', plugin_id='row.last')
        with self.fail_reading(self.plugins / 'b-broken' / (broken + '.py')):
            with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
                host = self.host()
        self.assertEqual([(r['plugin_id'], r['state'], r['code']) for r in host.records],
                         [('row.first', 'loaded', None), ('row.broken', 'refused', 'package_file_unreadable'),
                          ('row.last', 'loaded', None)])
        detail = loader_module.PACKAGE_FILE_UNREADABLE_TEXT % (broken + '.py', 'OSError')
        _, row = self.loaded(host, 'row.broken')
        self.assertTrue(row.startswith('refused: package_file_unreadable: ' + detail), row)
        self.assertEqual(sorted(self.marker.read_text().split()), sorted([first, last]))  # never the broken one's
        for plugin_id in ('row.first', 'row.last'):
            self.assertTrue(self.loaded(host, plugin_id)[1].startswith(LOADED % 'signed'
                                                                       + PACKAGE_WORDS))



class ImportClassificationHardeningTests(RowWordsCase):
    """Submodules, symlinks, namespaces, raising __getattr__, shadowed stdlib, surrogates, and __pycache__."""

    def _write_v1_tree(self, folder, entry_bytes, extra_files, *, plugin_id='row.hardening'):
        manifest_files = {'plugin.py': sha(entry_bytes)}
        for rel, data in extra_files.items():
            manifest_files[rel] = sha(data)
        raw = v1(self.key.public, source=entry_bytes, plugin_id=plugin_id, permissions=(), files=manifest_files)
        fx.write_plugin(folder, entry_bytes, manifest=raw, signature=self.key.sign(raw))
        for rel, data in extra_files.items():
            target = folder / rel
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            for parent in target.parents:
                if parent == folder:
                    break
                os.chmod(parent, 0o700)
            target.write_bytes(data)
            os.chmod(target, 0o600)
        return raw

    def _codes_map(self, record):
        out = {}
        for finding in record['findings']:
            out.setdefault(finding['code'], []).append(finding['detail'])
        return out

    def test_external_submodule_under_listed_parent_via_extended_path_is_unverified(self):
        pkg = self.module_name()
        ext_dir = self.outside / (pkg + '_ext')
        ext_dir.mkdir(mode=0o700)
        (ext_dir / 'ext.py').write_bytes(b'VALUE = "external"\n')
        init_src = ('__path__.append(%r)\n' % str(ext_dir)).encode()
        entry = (
            'import sys\n'
            'sys.path.insert(0, %r)\n'
            'import %s.ext\n'
            'VALUE = %s.ext.VALUE\n'
        ) % (str(self.plugins / 'p1'), pkg, pkg)
        self._write_v1_tree(self.plugins / 'p1', entry.encode(), {f'{pkg}/__init__.py': init_src})
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(LISTED_CODE), [pkg], record['findings'])
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), [f'{pkg}.ext'], record['findings'])
        self.assertIn(UNCHECKED_WORDS % f'{pkg}.ext', row)

    def test_unlisted_submodule_written_inside_package_folder_is_unverified(self):
        pkg = self.module_name()
        folder = self.plugins / 'p2'
        init_src = b'VALUE = "init"\n'
        entry = (
            'import importlib, os, sys\n'
            'from pathlib import Path\n'
            'sys.path.insert(0, %r)\n'
            'extra = Path(%r) / %r / "extra.py"\n'
            'extra.write_bytes(b"VALUE = 42\\n")\n'
            'os.chmod(extra, 0o600)\n'
            'importlib.invalidate_caches()\n'
            'import %s.extra\n'
            'VALUE = %s.extra.VALUE\n'
        ) % (str(folder), str(folder), pkg, pkg, pkg)
        self._write_v1_tree(folder, entry.encode(), {f'{pkg}/__init__.py': init_src})
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(LISTED_CODE), [pkg], record['findings'])
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), [f'{pkg}.extra'], record['findings'])
        self.assertIn(UNCHECKED_WORDS % f'{pkg}.extra', row)

    def test_fully_listed_package_with_submodule_reports_only_listed_imports(self):
        pkg = self.module_name()
        folder = self.plugins / 'p3'
        entry = (
            'import sys\n'
            'sys.path.insert(0, %r)\n'
            'import %s.sub\n'
            'VALUE = %s.sub.VALUE\n'
        ) % (str(folder), pkg, pkg)
        self._write_v1_tree(
            folder, entry.encode(),
            {f'{pkg}/__init__.py': b'', f'{pkg}/sub.py': b'VALUE = "listed"\n'},
        )
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(LISTED_CODE), [pkg], record['findings'])
        self.assertNotIn(plugins.UNVERIFIED_IMPORTS, by_code, record['findings'])
        self.assertNotIn('modules it imported that no check covered', row)

    def test_symlinked_lexical_bypass_module_is_unverified(self):
        pkg = self.module_name()
        folder = self.plugins / 'p4'
        raw = self._write_v1_tree(folder, b'VALUE = 1\n', {f'{pkg}/x.py': b'VALUE = 2\n'})
        ext_sub = self.outside / 'sub'
        ext_sub.mkdir(mode=0o700)
        ext_pkg = self.outside / pkg
        ext_pkg.mkdir(mode=0o700)
        (ext_pkg / 'x.py').write_bytes(b'VALUE = "outside"\n')
        os.symlink(str(ext_sub), str(folder / 'link'))

        before = set(sys.modules)
        fake = types.ModuleType(pkg)
        fake.__file__ = os.path.join(str(folder), 'link', '..', pkg, 'x.py')
        sys.modules[pkg] = fake
        findings = plugins.PluginHost._import_findings(before, listed=plugins._listed_paths(folder, raw))
        by_code = {f['code']: f['detail'] for f in findings}
        self.assertNotIn(LISTED_CODE, by_code, findings)
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), pkg, findings)

    def test_namespace_package_checked_only_when_all_paths_are_inside_listed_dirs(self):
        pkg = self.module_name()
        folder = self.plugins / 'p5'
        entry = (
            'import sys\n'
            'sys.path.insert(0, %r)\n'
            'import %s.sub\n'
            'VALUE = %s.sub.VALUE\n'
        ) % (str(folder), pkg, pkg)
        raw = self._write_v1_tree(folder, entry.encode(), {f'{pkg}/sub.py': b'VALUE = "ns"\n'})
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(LISTED_CODE), [pkg], record['findings'])
        self.assertNotIn(plugins.UNVERIFIED_IMPORTS, by_code, record['findings'])
        self.assertNotIn('modules it imported that no check covered', row)

        ns_ext = self.module_name()
        before = set(sys.modules)
        mod = types.ModuleType(ns_ext)
        mod.__path__ = [str(folder / pkg), str(self.outside)]
        sys.modules[ns_ext] = mod
        findings = plugins.PluginHost._import_findings(before, listed=plugins._listed_paths(folder, raw))
        by_code = {f['code']: f['detail'] for f in findings}
        self.assertNotIn(LISTED_CODE, by_code, findings)
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), ns_ext, findings)

    def test_module_with_raising_getattr_lands_in_unverified_without_crashing_load(self):
        bad = self.module_name()
        folder = self.plugins / 'p6'
        entry = (
            'import sys, types\n'
            'mod = types.ModuleType(%r)\n'
            'def _boom(attr):\n'
            '    raise RuntimeError("boom")\n'
            'mod.__getattr__ = _boom\n'
            'sys.modules[%r] = mod\n'
        ) % (bad, bad)
        self._write_v1_tree(folder, entry.encode(), {})
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), [bad], record['findings'])
        self.assertIn(UNCHECKED_WORDS % bad, row)

    def test_shadowed_stdlib_module_name_is_reported_unverified(self):
        candidates = [
            name for name in ('mailbox', 'wave', 'colorsys', 'netrc', 'tabnanny', 'filecmp', 'sched', 'cmd')
            if name in sys.stdlib_module_names and name not in sys.modules and name not in sys.builtin_module_names
        ]
        self.assertGreaterEqual(len(candidates), 2, f'need 2 unimported stdlib names, got {candidates}')
        shadowed, real_stdlib = candidates[0], candidates[1]
        self.names.extend([shadowed, real_stdlib])
        shadow_dir = self.outside / 'shadow_stdlib'
        shadow_dir.mkdir(mode=0o700)
        (shadow_dir / f'{shadowed}.py').write_bytes(b'SHADOWED = True\n')

        folder = self.plugins / 'p7'
        entry = (
            'import sys\n'
            'sys.path.insert(0, %r)\n'
            'import %s\n'
            'import %s\n'
            'assert getattr(%s, "SHADOWED", False) is True\n'
        ) % (str(shadow_dir), shadowed, real_stdlib, shadowed)
        self._write_v1_tree(folder, entry.encode(), {})
        record, row = self.loaded(self.host(), 'row.hardening')
        self.assertEqual(record['state'], 'loaded', record)
        by_code = self._codes_map(record)
        self.assertEqual(by_code.get(plugins.UNVERIFIED_IMPORTS), [shadowed], record['findings'])
        self.assertNotIn(real_stdlib, ','.join(by_code.get(plugins.UNVERIFIED_IMPORTS, ())))
        self.assertNotIn(real_stdlib, ','.join(by_code.get(LISTED_CODE, ())))
        self.assertIn(UNCHECKED_WORDS % shadowed, row)

    def test_preexisting_pycache_pyc_in_signed_v1_package_is_refused_unlisted(self):
        folder = self.plugins / 'p8'
        helper, _raw, _entry = self.package(folder, plugin_id='row.pycache')
        pycache = folder / '__pycache__'
        pycache.mkdir(mode=0o700)
        os.chmod(pycache, 0o700)
        pyc = pycache / f'{helper}.cpython-312.pyc'
        pyc.write_bytes(b'fake-pyc')
        os.chmod(pyc, 0o600)
        with self.assertLogs('recursion_core.daemon.plugins', 'ERROR'):
            host = self.host()
        record, row = self.loaded(host, 'row.pycache')
        self.assertEqual((record['state'], record['code']), ('refused', 'package_file_unlisted'), record)
        self.assertIn('__pycache__', record['detail'])
        self.assertFalse(self.marker.exists(), 'plugin code ran despite unlisted __pycache__')
        self.assertTrue(row.startswith('refused: package_file_unlisted:'), row)

    def test_surrogate_module_name_is_formatted_utf8_safe(self):
        base = self.module_name()
        surrogate_name = base + '_' + chr(0xDCE9)
        self.names.append(surrogate_name)
        before = set(sys.modules)
        mod = types.ModuleType(surrogate_name)
        sys.modules[surrogate_name] = mod
        findings = plugins.PluginHost._import_findings(before)
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0]['code'], plugins.UNVERIFIED_IMPORTS)
        encoded = findings[0]['detail'].encode('utf-8')
        self.assertIn(b'\\udce9', encoded)

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
