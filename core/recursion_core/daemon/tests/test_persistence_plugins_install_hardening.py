"""Installer SQLite validation, rollback reporting, and plugin descriptor/constructor cleanup."""

from __future__ import annotations

import errno
import importlib
import os
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import plugins
from recursion_core.plugin_security import authority, breaker, manifest, registry, stores
from recursion_core.plugin_security.tests.test_plugin_cli_install import ProfileCase
from recursion_core.plugin_security.tests.test_registry import _FixtureTree

install = importlib.import_module("recursion_core.daemon_install.install")


class TempCase(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "store.db"


class PluginTests(TempCase):
    def test_owned_read_errors_are_typed_and_release_the_original_descriptor(self):
        self.path.write_bytes(b"data")
        for stage in ("lstat", "fstat", "fdopen", "read"):
            with self.subTest(stage=stage), mock.patch.object(plugins, "os", wraps=os) as ops, \
                    mock.patch.object(plugins, "_check_owned"):
                # Supply the POSIX descriptor operations on every test host.
                ops.name = "posix"
                ops.O_RDONLY = ops.O_NOFOLLOW = ops.O_NONBLOCK = ops.O_DIRECTORY = ops.O_CLOEXEC = 0
                ops.lstat.return_value = ops.fstat.return_value = self.path.stat()
                ops.open.return_value = 91
                ops.close.return_value = None
                ops.dup.side_effect = AssertionError("unexpected duplicate descriptor")
                error = OSError(errno.EIO, stage)
                if stage == "read":
                    ops.fdopen.return_value = mock.MagicMock()
                    ops.fdopen.return_value.__enter__.return_value.read.side_effect = error
                else:
                    getattr(ops, stage).side_effect = error
                with self.assertRaises(plugins.PluginRefused) as caught:
                    plugins._read_owned(self.path, 32, within=SimpleNamespace(fd=90))
                self.assertEqual(caught.exception.code, "plugin_file_unreadable")
                if stage == "lstat":
                    ops.close.assert_not_called()
                else:
                    ops.close.assert_called_once_with(91)
                if stage in ("fdopen", "read"):
                    ops.fdopen.assert_called_once_with(91, "rb", closefd=False)

    def test_constructor_failure_closes_resources_before_host_collection(self):
        directory, trust, authority_handle = mock.Mock(), mock.Mock(), mock.Mock()
        hosts = []

        def sources(host, dirs):
            hosts.append(host)
            host._opened["here"] = directory
            return [object()]

        def compose(host, config, connection_breaker):
            host.authority = authority_handle

        config = dict(registry_labels={}, trusted_keys={}, grants={}, reserved=[])
        with mock.patch.multiple(plugins, require_launcher_platform=mock.Mock(), backend_available=lambda: True,
                                 read_install=mock.Mock(return_value=config), TrustStore=mock.Mock(return_value=trust),
                                 PluginLoader=mock.Mock()), \
                mock.patch.multiple(plugins.PluginHost, _sources=sources, _revocation_store=lambda host: None,
                                    _compose_core=compose, _load=mock.Mock(side_effect=RuntimeError("load"))):
            with self.assertRaisesRegex(RuntimeError, "load"):
                plugins.PluginHost(self.folder, self.folder)
        for handle in (directory, trust, authority_handle):
            handle.close.assert_called_once_with()
        hosts[0]._opened.clear()

    def test_constructor_preserves_original_failure_when_close_raises(self):
        failure = RuntimeError("loader failed")
        config = dict(registry_labels={}, trusted_keys={}, grants={}, reserved=[])
        close = mock.Mock(side_effect=OSError("close failed"))
        with mock.patch.multiple(plugins, require_launcher_platform=mock.Mock(), backend_available=lambda: True,
                                 read_install=mock.Mock(return_value=config), TrustStore=mock.Mock(),
                                 PluginLoader=mock.Mock(side_effect=failure)), \
                mock.patch.multiple(plugins.PluginHost, _sources=mock.Mock(return_value=[object()]),
                                    _revocation_store=lambda host: None, close=close), \
                self.assertLogs(plugins.log, "ERROR") as logs, self.assertRaises(RuntimeError) as raised:
            plugins.PluginHost(self.folder, self.folder)
        self.assertIs(raised.exception, failure)
        close.assert_called_once_with()
        self.assertIn("plugin host cleanup failed", logs.output[0])


class RegistryTests(ProfileCase):
    def test_release_listing_distinguishes_missing_files_and_links(self):
        self.write_registry()
        tree = _FixtureTree(self.registry)
        entry = self.registry / "registry" / "fixture.unsigned"
        release = entry / "1.0.0"
        release.rename(self.tmp / "saved")
        for kind, code in ((None, "release_directory_missing"), ("file", "entry_unexpected_file"),
                           ("link", "registry_symlink")):
            with self.subTest(kind=kind):
                listing = tree.children(entry)
                if kind:
                    listing.append((release.name, str(release), kind))
                report = registry.Report(tree.path)
                with mock.patch.object(tree, "children", return_value=listing):
                    registry._check_entry(report, tree, str(entry), False)
                self.assertEqual(report.codes(), [code])
                self.assertEqual(report.errors[0].path, "registry/fixture.unsigned/1.0.0")
                self.assertEqual(report.checked, [])


class InstallerTests(TempCase):
    def setUp(self):
        super().setUp()
        self.run = install._Run((), self.enterContext(ExitStack()))

    def verify(self, magic):
        # Exercise the probes on a connection which cannot migrate or repair the database.
        db = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
        with mock.patch.object(stores, "open_store", return_value=db):
            try:
                return install._open_store(str(self.path), magic)
            finally:
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute("SELECT 1")

    def test_current_and_legacy_stores_are_checked_without_migration(self):
        for magic, create, legacy in (
            (stores.BREAKER_MAGIC, breaker.create_breaker_store, None),
            (stores.REVOCATION_MAGIC, manifest.create_revocation_store, "ALTER TABLE revoked DROP COLUMN generation"),
            (stores.LEDGER_MAGIC, lambda path: authority.create_ledger(path, "12" * 32),
             "DROP INDEX charges_by_profile"),
        ):
            with self.subTest(magic=magic):
                self.path = self.folder / (stores.KINDS[magic] + ".db")
                create(str(self.path))
                self.verify(magic)
                if legacy:
                    with closing(sqlite3.connect(self.path)) as db:
                        db.execute(legacy)
                    original = self.path.read_bytes()
                    self.verify(magic)
                    self.assertEqual(self.path.read_bytes(), original)

    def test_valid_magic_with_malformed_application_table_is_rejected(self):
        for magic, create, table in (
            (stores.BREAKER_MAGIC, breaker.create_breaker_store, "tripped"),
            (stores.REVOCATION_MAGIC, manifest.create_revocation_store, "revoked"),
            (stores.LEDGER_MAGIC, lambda path: authority.create_ledger(path, "12" * 32), "charges"),
        ):
            with self.subTest(table=table):
                self.path = self.folder / (table + ".db")
                create(str(self.path))
                with closing(sqlite3.connect(self.path)) as db:
                    db.executescript(f"DROP TABLE {table}; CREATE TABLE {table}(wrong TEXT);")
                with self.assertRaises(install.InstallRefused) as refused:
                    self.verify(magic)
                self.assertEqual(refused.exception.kind, stores.KINDS[magic] + "_invalid")

    def test_corrupt_application_root_page_with_readable_magic_is_refused(self):
        breaker.create_breaker_store(str(self.path))
        with closing(sqlite3.connect(self.path)) as db:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            page = db.execute("SELECT rootpage FROM sqlite_schema WHERE name='faulted'").fetchone()[0]
        with self.path.open("r+b") as stream:
            stream.seek((page - 1) * page_size)
            stream.write(b"\x00")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT v FROM meta WHERE k='magic'").fetchone()[0], stores.BREAKER_MAGIC)
            with self.assertRaises(sqlite3.DatabaseError) as corrupt:
                db.execute("SELECT * FROM faulted NOT INDEXED LIMIT 1").fetchone()
            self.assertEqual(corrupt.exception.sqlite_errorcode & 255, sqlite3.SQLITE_CORRUPT)
        with self.assertRaises(install.InstallRefused) as refused:
            self.verify(stores.BREAKER_MAGIC)
        self.assertEqual(refused.exception.kind, "breaker_store_invalid")

    def test_corrupt_last_leaf_and_middle_page_are_independently_refused(self):
        breaker.create_breaker_store(str(self.path))
        with closing(sqlite3.connect(self.path)) as db:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            db.executemany("INSERT INTO runs VALUES (?, ?, ?, ?, ?)",
                           ((f"run-{i:04}", "connection", "plugin", "provider", "m" * 120) for i in range(2000)))
            db.commit()
        original = self.path.read_bytes()
        pages = len(original) // page_size
        self.assertGreater(pages, 10)
        self.assertIn(original[-page_size], (0x0A, 0x0D))  # Index or table leaf.
        install._open_store(str(self.path), stores.BREAKER_MAGIC)
        for page, damage in ((pages, b"\xa5" * page_size), (pages // 2, b"\x00")):
            with self.subTest(page=page):
                offset = (page - 1) * page_size
                self.path.write_bytes(original[:offset] + damage + original[offset + len(damage):])
                with closing(stores.open_store(str(self.path), stores.BREAKER_MAGIC)) as db:
                    self.assertIsNotNone(db.execute("SELECT * FROM runs NOT INDEXED LIMIT 1").fetchone())
                with self.assertRaises(install.InstallRefused) as refused:
                    install._open_store(str(self.path), stores.BREAKER_MAGIC)
                self.assertEqual(refused.exception.kind, "breaker_store_invalid")

    def test_fstat_failure_removes_exclusive_temp_and_closes_descriptor(self):
        refused = self._store_fstat_failure(OSError(errno.EIO, "fstat"), install.InstallRefused)
        self.assertEqual(refused.kind, "store_not_created")

    def test_fstat_interrupt_leaves_descriptor_owned_by_exit_stack(self):
        interrupt = KeyboardInterrupt()
        self.assertIs(self._store_fstat_failure(interrupt, KeyboardInterrupt), interrupt)

    def _store_fstat_failure(self, error, expected):
        def open_temp(name, flags, mode, **kwargs):
            # Allow POSIX-style unlink while the descriptor is still held on Windows.
            return os.open(self.folder / name, flags | getattr(os, "O_TEMPORARY", 0), mode)

        with mock.patch.object(install, "os", wraps=os) as ops, mock.patch.object(self.run, "folder", return_value=9), \
                mock.patch.object(self.run, "there", return_value=False), mock.patch.object(install, "_built",
                                                                                          return_value=b"db"):
            ops.O_WRONLY, ops.O_CREAT, ops.O_EXCL = os.O_WRONLY, os.O_CREAT, os.O_EXCL
            ops.O_NOFOLLOW = ops.O_CLOEXEC = 0
            ops.path = os.path
            ops.stat.side_effect = FileNotFoundError
            ops.open.side_effect = open_temp
            ops.fstat.side_effect = error
            ops.unlink.side_effect = lambda name, **kw: (self.folder / name).unlink()
            with self.assertRaises(expected) as raised:
                self.run.store(str(self.path), stores.BREAKER_MAGIC, breaker.create_breaker_store)
            out = ops.fstat.call_args.args[0]
            ops.unlink.assert_called_once_with(ops.open.call_args.args[0], dir_fd=9)
            ops.close.assert_not_called()
            os.fstat(out)
            self.run.held.close()
            ops.close.assert_called_once_with(out)
            with self.assertRaises(OSError):
                os.fstat(out)
        self.assertEqual(list(self.folder.iterdir()), [])
        return raised.exception

    def test_failed_rollback_restoration_names_the_displaced_replacement(self):
        self.path.write_bytes(b"replacement")
        self.run.made.append(("file", 9, self.path.name, (-1, -1), str(self.path)))

        def rename(src, dst, **kwargs):
            if src.endswith(".gone"):
                raise PermissionError("cannot restore")
            os.rename(self.folder / src, self.folder / dst)

        with mock.patch.object(install, "os", wraps=os) as ops:
            ops.path = os.path
            ops.rename.side_effect = rename
            ops.stat.side_effect = lambda name, **kw: (self.folder / name).stat()
            ops.link.side_effect = OSError(errno.EIO, "link")
            error = self.run.undone(install.InstallRefused("store_not_created", "original failure"))
        retained, = self.folder.glob("*.gone")
        self.assertEqual(retained.read_bytes(), b"replacement")
        self.assertEqual(error.kind, "store_not_created")
        self.assertIn("original failure", error.detail)
        self.assertIn("could not restore", error.detail.lower())
        self.assertIn(retained.name, error.detail)
        self.assertNotIn("remove it", error.detail.lower())


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
