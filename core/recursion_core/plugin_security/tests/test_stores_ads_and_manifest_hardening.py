"""Security hardening tests for plugin-security stores, manifest, and handover boundaries."""

from __future__ import annotations

import ntpath
import os
import posixpath
import stat
import subprocess
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.plugin_security import handover, manifest, stores
from recursion_core.plugin_security.errors import Refused


class _FakeStat:
    def __init__(self, st_mode: int, st_uid: int = 0, st_file_attributes: int | None = None) -> None:
        self.st_mode = st_mode
        self.st_uid = st_uid
        if st_file_attributes is not None:
            self.st_file_attributes = st_file_attributes


class StoreWindowsAdsAndPathTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt" and os.sep == "\\", "live Windows NTFS ADS and junction proof")
    def test_live_ntfs_ads_and_junction_are_refused_by_check_open_and_create(self) -> None:
        with tempfile.TemporaryDirectory(prefix="stores-ads-") as tmp:
            folder = Path(tmp) / "store-dir"
            folder.mkdir()

            # Positive control: a clean regular store on NTFS still passes check_store and open_store.
            clean = folder / "clean.sqlite3"
            stores.create_revocation_store(str(clean))
            stores.check_store(str(clean), stores.REVOCATION_MAGIC)
            db = stores.open_store(str(clean), stores.REVOCATION_MAGIC)
            try:
                row = db.execute("SELECT v FROM meta WHERE k='magic'").fetchone()
                self.assertEqual(row, (stores.REVOCATION_MAGIC,))
            finally:
                db.close()

            # Live NTFS Alternate Data Stream containing a valid SQLite revocation store.
            decoy = folder / "revoked.sqlite3"
            decoy.write_bytes(b"decoy-main-stream")
            ads_path = str(decoy) + ":altdb"
            manifest.create_revocation_store(ads_path)
            self.assertTrue(os.path.isfile(ads_path), "expected NTFS ADS stream to exist on disk")

            for fn in (
                lambda p: stores.check_store(p, stores.REVOCATION_MAGIC),
                lambda p: stores.open_store(p, stores.REVOCATION_MAGIC),
                lambda p: stores.create_revocation_store(p),
            ):
                with self.assertRaises(Refused) as ctx:
                    fn(ads_path)
                self.assertEqual(ctx.exception.code, "revocation_store_untrusted")

            with self.assertRaises(Refused) as data_ctx:
                stores.check_store(str(clean) + "::$DATA", stores.REVOCATION_MAGIC)
            self.assertEqual(data_ctx.exception.code, "revocation_store_untrusted")

            # Live NTFS junction pointing to folder must be refused on check_store and open_store.
            junction = Path(tmp) / "store-junction"
            subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(folder)],
                           check=True, capture_output=True)
            try:
                via_junction = str(junction / "clean.sqlite3")
                for fn in (stores.check_store, stores.open_store):
                    with self.assertRaises(Refused) as jctx:
                        fn(via_junction, stores.REVOCATION_MAGIC)
                    self.assertEqual(jctx.exception.code, "revocation_store_untrusted")
            finally:
                if junction.exists():
                    os.rmdir(junction)

    def test_windows_path_validation_refuses_ads_devices_unc_controls_dotdot_and_trailing_chars(self) -> None:
        bad_paths = (
            r"C:\stores\revoked.sqlite3:altdb",
            r"C:\stores\revoked.sqlite3::$DATA",
            r"C:\stores:stream\revoked.sqlite3",
            r"C:\stores\CON",
            r"C:\stores\PRN.sqlite3",
            r"C:\stores\AUX.db",
            r"C:\stores\NUL.sqlite3",
            r"C:\stores\COM1.sqlite3",
            r"C:\stores\COM1 .sqlite3",
            r"C:\stores\LPT9.sqlite3",
            r"C:\stores\CONIN$.sqlite3",
            r"C:\stores\CONOUT$",
            r"C:\stores\nul\revoked.sqlite3",
            r"C:\stores\revoked.sqlite3.",
            r"C:\stores\revoked.sqlite3 ",
            r"C:\stores.\revoked.sqlite3",
            r"C:\stores \revoked.sqlite3",
            "C:\\stores\\bad\x00.sqlite3",
            "C:\\stores\\bad\n.sqlite3",
            "C:\\stores\\bad\r.sqlite3",
            "C:\\stores\\bad\x7f.sqlite3",
            r"C:\stores\..\revoked.sqlite3",
            r"C:\stores\bad?name.sqlite3",
            r"C:\stores\bad*name.sqlite3",
            r"C:\stores\bad<name>.sqlite3",
            r"\\server\share\revoked.sqlite3",
            "//server/share/revoked.sqlite3",
            r"\\?\C:\stores\revoked.sqlite3",
            r"\\.\C:\stores\revoked.sqlite3",
            r"\\?\UNC\server\share\revoked.sqlite3",
            "\\/server/share/revoked.sqlite3",
            "/\\server\\share\\revoked.sqlite3",
            r"C:\\",
        )
        with mock.patch.object(stores.os, "name", "nt"), \
                mock.patch.object(stores.os.path, "isabs", return_value=True):
            for bad in bad_paths:
                with self.subTest(path=bad):
                    with self.assertRaises(Refused) as ctx:
                        stores.check_store(bad, stores.REVOCATION_MAGIC)
                    self.assertEqual(ctx.exception.code, "revocation_store_untrusted")
                    with self.assertRaises(Refused) as octx:
                        stores.open_store(bad, stores.REVOCATION_MAGIC)
                    self.assertEqual(octx.exception.code, "revocation_store_untrusted")

    def test_nt_ancestor_walk_refuses_symlink_or_reparse_point_with_windows_attributes(self) -> None:
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        for label, bad_stat in (
            ("reparse_dir", _FakeStat(stat.S_IFDIR | 0o700, st_file_attributes=reparse_flag)),
            ("symlink_attr0", _FakeStat(stat.S_IFLNK | 0o777, st_file_attributes=0)),
        ):
            with self.subTest(case=label):
                seen_nt: list[str] = []

                def fake_lstat(path: str):
                    seen_nt.append(path)
                    if path.endswith("ancestor"):
                        return bad_stat
                    if path.endswith(".sqlite3"):
                        return _FakeStat(stat.S_IFREG | 0o600, st_file_attributes=0)
                    return _FakeStat(stat.S_IFDIR | 0o700, st_file_attributes=0)

                with mock.patch.object(stores.os, "name", "nt"), \
                        mock.patch.object(stores.os.path, "isabs", side_effect=ntpath.isabs), \
                        mock.patch.object(stores.os.path, "dirname", side_effect=ntpath.dirname), \
                        mock.patch.object(stores.os, "lstat", side_effect=fake_lstat):
                    with self.assertRaises(Refused) as ctx:
                        stores.check_store(r"C:\root\ancestor\leaf\revoked.sqlite3", stores.REVOCATION_MAGIC)
                    self.assertEqual(ctx.exception.code, "revocation_store_untrusted")
                    self.assertIn("reparse point", ctx.exception.detail)
                    self.assertEqual(ctx.exception.detail, r"C:\root\ancestor is a reparse point")
                    self.assertEqual(seen_nt, [r"C:\root\ancestor"])

    def test_simulated_nt_on_posix_still_allows_clean_posix_path_and_refuses_ads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="stores-sim-") as tmp:
            clean = os.path.join(tmp, "revoked.sqlite3")
            with open(clean, "wb") as handle:
                handle.write(b"placeholder")
            with mock.patch.object(stores.os, "name", "nt"), \
                    mock.patch.object(stores.os, "sep", "/"), \
                    mock.patch.object(stores.os.path, "isabs", return_value=True):
                with self.assertRaises(Refused) as ctx:
                    stores.check_store("/tmp/dir/revoked.sqlite3:altdb", stores.REVOCATION_MAGIC)
                self.assertEqual(ctx.exception.code, "revocation_store_untrusted")
                # Clean POSIX path under simulated-nt passes _validate_nt_path.
                stores._validate_nt_path("/tmp/dir/revoked.sqlite3", "revocation_store")
                # Backslash drive-relative path stays refused even under simulated-nt.
                with self.assertRaises(Refused) as rel_ctx:
                    stores._validate_nt_path(r"\tmp\dir\revoked.sqlite3", "revocation_store")
                self.assertEqual(rel_ctx.exception.code, "revocation_store_untrusted")

    def test_mock_wrapped_os_on_posix_allows_clean_posix_path_and_preserves_windows_refusals(self) -> None:
        windows = mock.Mock(wraps=os)
        windows.name = "nt"
        self.assertNotIsInstance(windows.sep, str)
        posix_sys = types.SimpleNamespace()
        win32_sys = types.SimpleNamespace(getwindowsversion=lambda: None)

        with mock.patch.object(stores, "os", windows), \
                mock.patch.object(stores, "sys", posix_sys):
            stores._validate_nt_path("/tmp/dir/revoked.sqlite3", "revocation_store")
            for bad in (
                "/tmp/dir/revoked.sqlite3:altdb",
                "//server/share/revoked.sqlite3",
                r"\\server\share\revoked.sqlite3",
                r"\\.\C:\revoked.sqlite3",
                r"\tmp\dir\revoked.sqlite3",
                "/tmp/dir/../revoked.sqlite3",
                "/tmp/dir/CON.sqlite3",
                "/tmp/dir/revoked.sqlite3.",
                "/tmp/dir/revoked.sqlite3 ",
            ):
                with self.subTest(posix_mock_bad=bad):
                    with self.assertRaises(Refused) as ctx:
                        stores._validate_nt_path(bad, "revocation_store")
                    self.assertEqual(ctx.exception.code, "revocation_store_untrusted")

        # Native Windows must refuse drive-relative '/' and '\' paths even when stores.os is Mock-wrapped.
        with mock.patch.object(stores, "os", windows), \
                mock.patch.object(stores, "sys", win32_sys):
            stores._validate_nt_path(r"C:\tmp\dir\revoked.sqlite3", "revocation_store")
            for bad in ("/tmp/dir/revoked.sqlite3", r"\tmp\dir\revoked.sqlite3"):
                with self.subTest(win32_mock_bad=bad):
                    with self.assertRaises(Refused) as ctx:
                        stores._validate_nt_path(bad, "revocation_store")
                    self.assertEqual(ctx.exception.code, "revocation_store_untrusted")

        # Explicit Windows separator rejects both '/' and '\' drive-relative paths on every host.
        with mock.patch.object(stores.os, "name", "nt"), \
                mock.patch.object(stores.os, "sep", "\\"):
            stores._validate_nt_path(r"C:\tmp\dir\revoked.sqlite3", "revocation_store")
            for bad in ("/tmp/dir/revoked.sqlite3", r"\tmp\dir\revoked.sqlite3"):
                with self.subTest(win32_sep_bad=bad):
                    with self.assertRaises(Refused) as ctx:
                        stores._validate_nt_path(bad, "revocation_store")
                    self.assertEqual(ctx.exception.code, "revocation_store_untrusted")


class StorePosixWalkNormalizationTests(unittest.TestCase):
    def test_check_ancestors_collapses_dot_and_dotdot_canonically(self) -> None:
        uid = 1000
        seen: list[str] = []
        tree = {
            "/": _FakeStat(stat.S_IFDIR | 0o755, st_uid=0),
            "/home": _FakeStat(stat.S_IFDIR | 0o755, st_uid=0),
            "/home/me": _FakeStat(stat.S_IFDIR | 0o700, st_uid=uid),
            "/home/me/sub": _FakeStat(stat.S_IFDIR | 0o700, st_uid=uid),
        }

        def fake_lstat(path: str):
            seen.append(path)
            norm = posixpath.normpath(path)
            if norm not in tree:
                raise FileNotFoundError(path)
            return tree[norm]

        with mock.patch.object(stores.os, "name", "posix"), \
                mock.patch.object(stores.os, "geteuid", return_value=uid, create=True), \
                mock.patch.object(stores.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(stores.os.path, "dirname", side_effect=posixpath.dirname), \
                mock.patch.object(stores.os.path, "join", side_effect=posixpath.join):
            stores._check_ancestors("/home/me/sub/.././sub/store-dir", "breaker_store")

        self.assertEqual(seen, ["/", "/home", "/home/me", "/home/me/sub", "/home/me/sub/..", "/home/me/.", "/home/me/sub"])

        # An untrusted parent reached only through '..' reports its collapsed canonical path.
        dotdot_seen: list[str] = []

        def fake_dotdot_lstat(path: str):
            dotdot_seen.append(path)
            if path == "/home/me/sub/..":
                return _FakeStat(stat.S_IFDIR | 0o777, st_uid=uid)
            norm = posixpath.normpath(path)
            if norm not in tree:
                raise FileNotFoundError(path)
            return tree[norm]

        with mock.patch.object(stores.os, "name", "posix"), \
                mock.patch.object(stores.os, "geteuid", return_value=uid, create=True), \
                mock.patch.object(stores.os, "lstat", side_effect=fake_dotdot_lstat), \
                mock.patch.object(stores.os.path, "dirname", side_effect=posixpath.dirname), \
                mock.patch.object(stores.os.path, "join", side_effect=posixpath.join):
            with self.assertRaises(Refused) as ctx:
                stores._check_ancestors("/home/me/sub/../store-dir", "breaker_store")
        self.assertEqual(dotdot_seen, ["/", "/home", "/home/me", "/home/me/sub", "/home/me/sub/.."])
        self.assertEqual(ctx.exception.code, "breaker_store_untrusted")
        self.assertEqual(ctx.exception.detail, "/home/me is writable by group or world and not sticky")


class ManifestHardeningTests(unittest.TestCase):
    def test_host_reserved_normalizes_case_and_trailing_dots(self) -> None:
        reserved = manifest.ReservedEffects(hosts=frozenset({"api.example.com"}))
        for dest in (
            "api.example.com",
            "api.example.com:443",
            "API.EXAMPLE.COM:443",
            "api.example.com.:443",
            "API.EXAMPLE.COM.",
            "Sub.API.EXAMPLE.COM.:8443",
            "api.example.com...:443",
        ):
            with self.subTest(dest=dest):
                self.assertTrue(reserved.host_reserved(dest))
        for other in ("otherexample.com:443", "api.example.com.evil.org:443", "OTHER.EXAMPLE.ORG."):
            with self.subTest(other=other):
                self.assertFalse(reserved.host_reserved(other))

    def test_trust_store_readonly_helpers_refuse_windows_reparse_point_files(self) -> None:
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        reparse_file = _FakeStat(stat.S_IFREG | 0o600, st_file_attributes=reparse_flag)
        regular_file = _FakeStat(stat.S_IFREG | 0o600, st_file_attributes=0)

        with mock.patch.object(manifest.os, "lstat", return_value=reparse_file):
            with self.assertRaises(Refused) as ctx1:
                manifest.TrustStore._check_optional_regular_file(r"C:\stores\revoked.sqlite3-shm")
            self.assertEqual(ctx1.exception.code, "revocation_store_invalid")

        with mock.patch.object(manifest.os, "name", "nt"), \
                mock.patch.object(manifest.os, "lstat", return_value=reparse_file):
            with self.assertRaises(Refused) as ctx2:
                manifest.TrustStore._read_regular_file(r"C:\stores\revoked.sqlite3", None, missing_ok=False)
            self.assertEqual(ctx2.exception.code, "revocation_store_invalid")

        # Positive control: regular non-reparse file passes _check_optional_regular_file.
        with mock.patch.object(manifest.os, "lstat", return_value=regular_file):
            manifest.TrustStore._check_optional_regular_file(r"C:\stores\revoked.sqlite3-shm")


class HandoverHardeningTests(unittest.TestCase):
    def test_host_locks_are_pruned_after_cut_host_and_last_cut(self) -> None:
        table = handover.HandoverTable()
        for idx in range(25):
            self.assertEqual(table.cut_host(f"ephemeral-{idx}"), 0)
        self.assertEqual(table._host_locks, {})
        self.assertEqual(table._host_lock_waiters, {})
        self.assertEqual(table._hosts, {})

        table._hosts["host-a"] = {1: 10, 2: 11}
        with mock.patch.object(handover, "_cut_fd"):
            self.assertTrue(table.cut("host-a", 1))
            self.assertIn("host-a", table._hosts)
            self.assertIn("host-a", table._host_locks)
            self.assertTrue(table.cut("host-a", 2))
        self.assertNotIn("host-a", table._hosts)
        self.assertNotIn("host-a", table._host_locks)
        self.assertNotIn("host-a", table._host_lock_waiters)

    def test_host_lock_pruning_keeps_mutual_exclusion_under_concurrent_threads(self) -> None:
        table = handover.HandoverTable()
        threads = 8
        rounds = 25
        barrier = threading.Barrier(threads)
        state = {"active": 0, "max_active": 0}
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                barrier.wait(timeout=5)
                for _ in range(rounds):
                    with table._host_lock("shared-host"):
                        state["active"] += 1
                        if state["active"] > state["max_active"]:
                            state["max_active"] = state["active"]
                        state["active"] -= 1
            except BaseException as exc:
                errors.append(exc)

        pool = [threading.Thread(target=worker) for _ in range(threads)]
        for thread in pool:
            thread.start()
        for thread in pool:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(state["max_active"], 1)
        self.assertEqual(table._host_locks, {})
        self.assertEqual(table._host_lock_waiters, {})

    def test_wait_writable_rounds_sub_millisecond_timeouts_up_to_avoid_spin(self) -> None:
        recorded: list[int] = []

        class _FakePoller:
            def register(self, fd: int, mask: int) -> None:
                pass

            def poll(self, timeout_ms: int) -> list:
                recorded.append(timeout_ms)
                return []

        sock = types.SimpleNamespace(fileno=lambda: 7)
        with mock.patch.object(handover.select, "poll", return_value=_FakePoller(), create=True), \
                mock.patch.object(handover.select, "POLLOUT", 4, create=True):
            for timeout_s in (0.0005, 0.00001, 0.0, -0.1, 0.02, 0.0155):
                handover._wait_writable(sock, timeout_s)
        self.assertEqual(recorded, [1, 1, 0, 0, 20, 16])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
