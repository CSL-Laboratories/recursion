"""A warm workspace must represent the source tree at checkout."""
import ctypes
import errno
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.vfs import _cow_pool, cow_darwin, cow_win32
from recursion_core.vfs import cow_substrate as cow
from recursion_core.vfs.cow_darwin import DarwinTemplatePoolBackend
from recursion_core.vfs.cow_win32 import WinDevDriveRefsPoolBackend

TIMEOUT_S = 30.0
_HAS_WIN32 = os.name == "nt" and hasattr(ctypes, "WinDLL")


def _copy_tree_with_links(src, dst):
    if os.name != "nt" or _HAS_WIN32:
        return shutil.copytree(src, dst, symlinks=True)

    # POSIX stat results lack the reparse tag copytree expects under simulated Windows.
    os.mkdir(dst)
    with os.scandir(src) as entries:
        for entry in entries:
            target = os.path.join(dst, entry.name)
            if entry.is_symlink():
                os.symlink(os.readlink(entry.path), target)
            elif entry.is_dir(follow_symlinks=False):
                _copy_tree_with_links(entry.path, target)
            else:
                shutil.copy2(entry.path, target)
    return dst


class WarmPoolTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.src = Path(temp.name) / "src"
        self.work = Path(temp.name) / "pool"
        self.src.mkdir()
        self.work.mkdir()
        self.file = self.src / "file"
        self.file.write_bytes(b"v1data")

    def refs(self, duplicate=shutil.copyfile, **kwargs):
        pool = WinDevDriveRefsPoolBackend(
            self.work, volume_inspector=lambda _: ("ReFS", 1), duplicate_fn=duplicate, **kwargs,
        )
        self.addCleanup(pool.close)
        return pool

    def darwin(self, clone=shutil.copytree, **kwargs):
        self.enterContext(mock.patch.object(sys, "platform", "darwin"))
        pool = DarwinTemplatePoolBackend(
            temp_root=self.work, fs_detector=lambda _: "apfs", clone_fn=clone, **kwargs,
        )
        self.addCleanup(pool.close)
        return pool

    def edit(self):
        before = self.file.stat()
        self.file.write_bytes(b"v2data")
        os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = self.file.stat()
        self.assertEqual((after.st_size, after.st_mtime_ns), (before.st_size, before.st_mtime_ns))

    def refused(self, code, fn, *args):
        with self.assertRaises(cow.CowRefused) as raised:
            fn(*args)
        self.assertEqual(raised.exception.code, code)

    def test_refs_warm_pool_invalidates_on_same_size_content_change(self):
        pool = self.refs()
        for count in (5001, 5000, 5001):
            pool.warm(self.src, count)
        self.assertEqual(pool.probe(self.src).warm_slots, 3)
        self.assertEqual(len(list(self.work.iterdir())), 3)
        self.edit()
        self.assertEqual(pool.probe(self.src).warm_slots, 0)

        release = pool.release

        def unlocked(handle):
            self.assertFalse(pool._lock.locked())
            release(handle)

        with mock.patch.object(pool, "release", unlocked):
            self.refused("E_COW_COLD_REFS", pool.provision, self.src, 5001)
        self.assertEqual(list(self.work.iterdir()), [])
        fresh = pool.provision(self.src, 5000)
        self.addCleanup(fresh.release)
        self.assertEqual((fresh.workspace / "file").read_bytes(), b"v2data")

    def test_darwin_template_pool_invalidates_on_content_and_tree_change(self):
        extra = self.src / "extra"
        changes = (
            ("same size", self.edit), ("add", extra.touch), ("remove", extra.unlink),
            ("rename", lambda: self.file.rename(self.src / "renamed")),
            ("empty directory", (self.src / "empty").mkdir),
        )
        for label, change in changes:
            with self.subTest(change=label):
                pool = self.darwin()
                pool.warm(self.src, 5000)
                self.assertEqual(pool.probe(self.src).warm_slots, 1)
                change()
                self.assertEqual(pool.probe(self.src).warm_slots, 0)
                self.assertEqual(pool.probe().warm_slots, 1)
                self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 5000)
                self.assertEqual(list(self.work.iterdir()), [])

    def test_warm_discards_mid_clone_edits(self):
        def changing_copy(src, dst):
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copyfile(src, dst)
            self.edit()

        for factory in (self.refs, self.darwin):
            with self.subTest(backend=factory.__name__):
                self.file.write_bytes(b"v1data")
                pool = factory(changing_copy)
                self.refused("E_COW_TIER_UNAVAILABLE", pool.warm, self.src, 5001)
                self.assertEqual(list(self.work.iterdir()), [])
                self.assertEqual(pool.probe(self.src).warm_slots, 0)

    def aba_copy(self, src, dst, *args):
        before = self.file.stat()
        self.file.write_bytes(b"EVIL!!")
        try:
            (shutil.copytree if src.is_dir() else shutil.copyfile)(src, dst)
        finally:
            self.file.write_bytes(b"v1data")
            os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))

    def test_aba_clone_mismatch_with_frozen_metadata(self):
        with mock.patch.object(_cow_pool, "_metadata", return_value=(0,) * 5), \
                mock.patch.object(_cow_pool, "_change_time", return_value=0), \
                mock.patch.object(cow_darwin, "_clone", self.aba_copy), \
                mock.patch.object(cow_win32, "_duplicate", self.aba_copy):
            original = cow.source_tree_fingerprint(self.src)
            for pool in (self.darwin(self.aba_copy, verify_clone=True),
                         self.refs(self.aba_copy, verify_clone=True),
                         DarwinTemplatePoolBackend(temp_root=self.work, fs_detector=lambda _: "apfs"),
                         WinDevDriveRefsPoolBackend(self.work, volume_inspector=lambda _: ("ReFS", 1))):
                self.addCleanup(pool.close)
                with self.subTest(tier=pool.tier):
                    self.assertTrue(pool._verify_clone)
                    with self.assertRaises(cow.CowRefused) as raised:
                        pool.warm(self.src, 5001)
                    self.assertEqual(raised.exception.code, "E_COW_TIER_UNAVAILABLE")
                    self.assertEqual(raised.exception.detail, "clone mismatch")
                    self.assertEqual(cow.source_tree_fingerprint(self.src), original)
                    self.assertEqual(pool._warm_count(None), 0)
                    self.assertEqual(list(self.work.iterdir()), [])

    def test_aba_change_time_invalidates_even_without_clone_verification(self):
        def aba_clone(src, dst):
            # Separate the writes from creation even on a coarse system clock.
            time.sleep(0.03)
            self.aba_copy(src, dst)

        pool = self.darwin(aba_clone)
        self.assertFalse(pool._verify_clone)
        with self.assertRaises(cow.CowRefused) as raised:
            pool.warm(self.src, 5000)
        self.assertEqual(raised.exception.code, "E_COW_TIER_UNAVAILABLE")
        self.assertEqual(raised.exception.detail, "source changed during clone")
        self.assertEqual(pool.probe().warm_slots, 0)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_verified_clone_reads_source_once_before_make(self):
        digest = hashlib.file_digest
        for factory, copy in ((self.darwin, shutil.copytree), (self.refs, shutil.copyfile)):
            with self.subTest(tier=factory.__name__), mock.patch.object(hashlib, "file_digest", wraps=digest) as reads:
                def clone(src, dst):
                    self.assertEqual(reads.call_count, 1)
                    copy(src, dst)

                pool = factory(clone, verify_clone=True)
                pool.warm(self.src, 5001)
                # One source scan before cloning, one clone scan, one source recheck.
                self.assertEqual(reads.call_count, 3)
                pool.provision(self.src, 5001).release()

    def test_verified_cold_refs_mismatch(self):
        pool = self.refs(lambda src, dst: dst.touch(), verify_clone=True)
        with self.assertRaises(cow.CowRefused) as raised:
            pool.provision(self.src, 1)
        self.assertEqual(raised.exception.detail, "clone mismatch")
        self.assertEqual(list(self.work.iterdir()), [])

    def test_readonly_invalidates_warm_slots(self):
        self.addCleanup(os.chmod, self.file, stat.S_IREAD | stat.S_IWRITE)
        pools = (self.refs(), self.darwin())
        for pool in pools:
            pool.warm(self.src, 5001)
        os.chmod(self.file, stat.S_IREAD)
        for pool in pools:
            self.assertEqual(pool.probe(self.src).warm_slots, 0)
        self.refused("E_COW_COLD_REFS", pools[0].provision, self.src, 5001)
        self.refused("E_COW_TIER_UNAVAILABLE", pools[1].provision, self.src, 5001)
        self.assertEqual(list(self.work.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires POSIX permissions")
    def test_mode_key_and_backend_specific_clone_modes(self):
        self.addCleanup(os.chmod, self.file, stat.S_IREAD | stat.S_IWRITE)
        pool = self.darwin()
        os.chmod(self.file, 0o644)
        pool.warm(self.src, 5001)
        os.chmod(self.file, 0o755)
        self.assertEqual(pool.probe(self.src).warm_slots, 0)
        self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 5001)

        def file_copy(src, dst):
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)

        def tree_copy(src, dst):
            shutil.copytree(src, dst, copy_function=file_copy)

        apfs = self.darwin(tree_copy, verify_clone=True)
        self.refused("E_COW_TIER_UNAVAILABLE", apfs.warm, self.src, 5001)
        refs = self.refs(file_copy, verify_clone=True)
        refs.warm(self.src, 5001)
        refs.provision(self.src, 5001).release()

    @unittest.skipUnless(_HAS_WIN32, "requires Windows attributes")
    def test_windows_hidden_attribute_changes_key_with_fixed_change_time(self):
        self.file.rename(self.src / "tool.exe")
        self.file = self.src / "tool.exe"
        attrs = self.file.lstat().st_file_attributes
        set_attrs = ctypes.WinDLL("kernel32").SetFileAttributesW
        self.addCleanup(set_attrs, str(self.file), attrs)
        with mock.patch.object(_cow_pool, "_change_time", return_value=0):
            before = cow.source_tree_fingerprint(self.src)
            self.assertTrue(set_attrs(str(self.file), attrs ^ stat.FILE_ATTRIBUTE_HIDDEN))
            self.assertNotEqual(before, cow.source_tree_fingerprint(self.src))

    def test_close_during_clone_is_terminal(self):
        for factory in (self.refs, self.darwin):
            with self.subTest(backend=factory.__name__), ThreadPoolExecutor(1) as workers:
                started, proceed = threading.Event(), threading.Event()

                def clone(src, dst):
                    started.set()
                    self.assertTrue(proceed.wait(TIMEOUT_S))
                    (shutil.copytree if src.is_dir() else shutil.copyfile)(src, dst)

                pool = factory(clone)
                future = workers.submit(pool.warm, self.src, 5001)
                try:
                    self.assertTrue(started.wait(TIMEOUT_S))
                    pool.close()
                finally:
                    proceed.set()
                self.refused("E_COW_TIER_UNAVAILABLE", future.result, TIMEOUT_S)
                self.assertFalse(pool.probe(self.src).available)
                with mock.patch.object(pool, "_make") as make:
                    self.refused("E_COW_TIER_UNAVAILABLE", pool.warm, self.src, 5001)
                    self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 5000)
                    make.assert_not_called()
                pool.close()
                self.assertEqual(list(self.work.iterdir()), [])

    def test_checkout_rechecks_if_warm_completes_during_fingerprint(self):
        pool = self.refs()
        pool.warm(self.src, 5001)
        fingerprint = _cow_pool._tree_digests
        ready, proceed = threading.Event(), threading.Event()

        def delayed(src, **kwargs):
            result = fingerprint(src, **kwargs)
            if not ready.is_set():
                ready.set()
                self.assertTrue(proceed.wait(TIMEOUT_S))
            return result

        with mock.patch.object(_cow_pool, "_tree_digests", delayed), ThreadPoolExecutor(1) as workers:
            future = workers.submit(pool.provision, self.src, 5001)
            try:
                self.assertTrue(ready.wait(TIMEOUT_S))
                self.edit()
                pool.warm(self.src, 5001)
            finally:
                proceed.set()
            slot = future.result(TIMEOUT_S)
        self.addCleanup(slot.release)
        self.assertEqual((slot.workspace / "file").read_bytes(), b"v2data")
        self.assertEqual(list(self.work.iterdir()), [slot.workspace])

    def test_recheck_after_stale_cleanup(self):
        pool = self.refs()
        pool.warm(self.src, 5001)
        self.edit()
        pool.warm(self.src, 5001)
        release = pool.release

        def change(slot):
            release(slot)
            self.file.write_bytes(b"v3data")

        with mock.patch.object(pool, "release", change):
            self.refused("E_COW_COLD_REFS", pool.provision, self.src, 5001)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_release_error_attempts_every_slot_and_preserves_fresh_queue(self):
        for closing in (False, True):
            with self.subTest(closing=closing):
                pool = self.refs()
                for count in (5000, 5001, 5001):
                    pool.warm(self.src, count)
                if not closing:
                    self.edit()
                    pool.warm(self.src, 5001)
                release = pool.release
                released = set()

                def failing(slot):
                    release(slot)
                    released.add(slot.workspace)
                    if len(released) == 1:
                        raise OSError("cleanup fault")

                with mock.patch.object(pool, "release", failing), self.assertRaisesRegex(OSError, "cleanup fault"):
                    if closing:
                        pool.close()
                    else:
                        pool.provision(self.src, 5001)
                self.assertEqual(len(released), 3)
                if not closing:
                    self.assertEqual(pool.probe(self.src).warm_slots, 1)
                    pool.provision(self.src, 5001).release()
                self.assertEqual(list(self.work.iterdir()), [])

    def test_equivalent_source_paths_share_slots(self):
        for factory in (self.refs, self.darwin):
            with self.subTest(backend=factory.__name__):
                pool = factory()
                pool.warm(str(self.src), 5001)
                alias = self.work / ".." / "src"
                self.assertEqual(pool.probe(alias).warm_slots, 1)
                slot = pool.provision(self.src, 5001)
                self.addCleanup(slot.release)
                self.assertEqual(slot.src, self.src)
                self.assertEqual(pool.probe(str(self.src)).warm_slots, 0)

    def test_source_checks(self):
        self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, str(self.src) + "\0")
        for bits in (0x20, 0x2000, 0x200, 0x800):
            info = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_file_attributes=bits)
            cow._check_component(info, 1)
        for pool in (self.refs(), self.darwin()):
            self.assertFalse(pool.probe(self.file).available)
            self.assertFalse(pool.probe(self.src.parent / "missing").available)

    def test_source_tree_fingerprint_confinement(self):
        fingerprint = cow.source_tree_fingerprint
        digest = fingerprint(self.src)
        self.assertRegex(digest, "^sha256:[0-9a-f]{64}$")
        self.assertEqual(digest, fingerprint(self.src))
        self.refused("E_COW_ESCAPE", fingerprint, self.file)
        real = Path.lstat
        dev = self.src.stat().st_dev
        for path, mode, device, attrs, code in (
            (self.src, stat.S_IFLNK, dev, 0, "E_COW_ESCAPE"),
            (self.src, stat.S_IFDIR, dev, 0x400, "E_COW_ESCAPE"),
            (self.file, stat.S_IFLNK, dev, 0, "E_COW_ESCAPE"),
            (self.file, stat.S_IFREG, dev, 0x400, "E_COW_ESCAPE"),
            (self.file, stat.S_IFREG, dev + 1, 0, "E_COW_CROSS_VOLUME"),
        ):
            info = SimpleNamespace(st_mode=mode, st_dev=device, st_file_attributes=attrs)
            with self.subTest(path=path, mode=mode, attrs=attrs), mock.patch.object(
                Path, "lstat", lambda p: info if p == path else real(p),
            ):
                self.refused(code, fingerprint, self.src)
        with mock.patch.object(os, "scandir", side_effect=PermissionError):
            self.refused("E_COW_ESCAPE", fingerprint, self.src)
        if os.name == "posix":
            (self.src / "link").symlink_to(self.work, target_is_directory=True)
            self.refused("E_COW_ESCAPE", fingerprint, self.src)

    def test_cold_clone_validates_source_after_copy(self):
        def changing_copy(src, dst):
            shutil.copyfile(src, dst)
            self.edit()

        pool = self.refs(changing_copy)
        self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 1)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_scan_rejects_changed_metadata_and_closes_descriptors(self):
        digest = hashlib.file_digest
        fds = []

        def change(stream, algorithm):
            fds.append(stream.fileno())
            result = digest(stream, algorithm)
            self.file.write_bytes(b"longer file")
            return result

        with mock.patch.object(hashlib, "file_digest", change):
            self.refused("E_COW_TIER_UNAVAILABLE", cow.source_tree_fingerprint, self.src)
        self.assertEqual(len(fds), 1)
        with self.assertRaises(OSError):
            os.fstat(fds[0])

    def test_scan_rechecks_mode_attributes_and_change_time(self):
        fstat = os.fstat
        for field, bit in (("st_mode", stat.S_IWUSR), ("st_file_attributes", 2), ("st_ctime_ns", 1)):
            seen = set()

            def visit(rel, info, fd):
                if stat.S_ISREG(info.st_mode):
                    seen.add(fd)

            def changed(fd):
                info = fstat(fd)
                if fd not in seen:
                    return info
                altered = SimpleNamespace(**{name: getattr(info, name) for name in dir(info)
                                             if name.startswith("st_")})
                setattr(altered, field, getattr(info, field, 0) ^ bit)
                return altered

            with self.subTest(field=field), mock.patch.object(os, "fstat", changed):
                self.refused("E_COW_TIER_UNAVAILABLE", cow._visit_source, self.src, visit)

    def test_scan_keeps_raw_descriptor_ownership(self):
        fds = []

        def fail(fd, *args, **kwargs):
            fds.append(fd)
            raise OSError("no stream")

        with mock.patch.object(os, "fdopen", fail):
            self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
        self.assertEqual(len(fds), 1)
        with self.assertRaises(OSError):
            os.fstat(fds[0])

    def test_relative_selection_uses_same_pool_key(self):
        from contextlib import chdir

        pool = self.refs()
        with chdir(self.src.parent):
            for warm, requested in (("src", self.src), (self.src, Path("src"))):
                pool.warm(warm, 5001)
                self.assertEqual(pool.probe(requested).warm_slots, 1)
                slot = cow.select(requested, 5001, cow.Isolation.ADVERSARIAL, backends=[pool],
                                  platform_override="win32")
                self.addCleanup(slot.release)
                self.assertEqual(slot.src, requested.absolute())
                self.assertTrue(slot.src.samefile(self.src))
                self.assertEqual(slot.src.resolve(), self.src.resolve())

    def test_parent_alias_shares_slot_but_source_link_is_refused(self):
        alias = self.work / "alias"
        self.make_link(alias, self.src.parent, directory=True)
        pool = self.refs()
        pool.warm(self.src, 5001)
        requested = alias / "src"
        self.assertEqual(pool.probe(requested).warm_slots, 1)
        slot, _ = pool._take_warm(requested, 5001)
        self.assertIsNotNone(slot)
        self.addCleanup(slot.release)
        self.assertEqual(slot.src, requested)
        link = self.work / "link"
        self.make_link(link, self.src, directory=True)
        self.refused("E_COW_ESCAPE", pool._take_warm, link, 5001)

    def test_unavailable_and_cold_probes_skip_tree_scans(self):
        self.enterContext(mock.patch.object(sys, "platform", "darwin"))
        with mock.patch.object(_cow_pool, "_visit_source") as visit:
            pool = DarwinTemplatePoolBackend(fs_detector=lambda _: "hfs")
            with mock.patch.object(pool, "_warm_count") as count:
                report = pool.probe(self.src)
            self.assertFalse(report.available)
            self.assertEqual(report.reason_code, "E_COW_TIER_UNAVAILABLE")
            count.assert_not_called()
            for pool in (self.refs(), self.darwin()):
                self.assertEqual(pool.probe(self.src).warm_slots, 0)
                self.assertEqual(pool.probe(self.file).reason_code, "E_COW_ESCAPE")
            visit.assert_not_called()

    def test_cold_for_other_root_and_total_count_do_no_hashing(self):
        pool = self.darwin()
        pool.warm(self.src, 5001)
        with mock.patch.object(hashlib, "file_digest") as digest:
            self.assertEqual(pool.probe(self.work).warm_slots, 0)
            with mock.patch.object(Path, "lstat", side_effect=AssertionError):
                self.assertEqual(pool._warm_count(None), 1)
            digest.assert_not_called()

    def test_refuse_link_roots_and_non_regular_entries(self):
        real = Path.lstat
        pools = (self.refs(), self.darwin())
        for root, mode, attrs in ((True, stat.S_IFLNK, 0), (True, stat.S_IFDIR, 0x400),
                                  (False, stat.S_IFIFO, 0), (False, stat.S_IFSOCK, 0),
                                  (False, stat.S_IFCHR, 0), (False, stat.S_IFDIR, 0x400)):
            entry = self.src if root else self.file
            if not root:
                for pool in pools:
                    pool.warm(self.src, 5001)
            info = SimpleNamespace(st_mode=mode, st_dev=self.src.stat().st_dev, st_file_attributes=attrs)
            with self.subTest(mode=mode, root=root), mock.patch.object(
                Path, "lstat", lambda p: info if p == entry else real(p),
            ):
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
                for pool in pools:
                    self.refused("E_COW_ESCAPE", pool.warm, self.src, 5001)
                    report = pool.probe(self.src)
                    self.assertFalse(report.available)
                    self.assertEqual(report.reason_code, "E_COW_ESCAPE")

    def make_link(self, link, target, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("symlink privilege unavailable")
            raise

    def test_confined_link_is_data_for_apfs_only(self):
        modules = self.src / "node_modules"
        link = modules / ".bin" / "tool"
        link.parent.mkdir(parents=True)
        (modules / "pkg").mkdir()
        for name in ("tool", "next"):
            (modules / "pkg" / name).write_bytes(b"same")
        self.make_link(link, "../pkg/tool")
        with mock.patch.object(os, "readlink", wraps=os.readlink) as readlink:
            original = cow.source_tree_fingerprint(self.src)
        if os.name == "posix":
            self.assertTrue(any(call.args == ("tool",) and isinstance(call.kwargs.get("dir_fd"), int)
                                for call in readlink.call_args_list))
        self.refused("E_COW_ESCAPE", cow.resolve_confined, self.src, link.relative_to(self.src))
        self.refused("E_COW_ESCAPE", cow.open_confined_fd, self.src, link.relative_to(self.src))
        refs = self.refs()
        for action in (refs.warm, refs.provision):
            with self.assertRaises(cow.CowRefused) as raised:
                action(self.src, 1)
            self.assertEqual(raised.exception.code, "E_COW_TIER_UNAVAILABLE")
            self.assertEqual(raised.exception.detail, "in-tree symlink unsupported on ReFS pool")
        self.assertEqual(list(self.work.iterdir()), [])

        def clone(src, dst):
            _copy_tree_with_links(src, dst)

        def wrong_link(src, dst):
            clone(src, dst)
            copied = dst / link.relative_to(src)
            copied.unlink()
            self.make_link(copied, "../pkg/next")

        corrupt = self.darwin(wrong_link, verify_clone=True)
        self.refused("E_COW_TIER_UNAVAILABLE", corrupt.warm, self.src, 5000)
        self.assertEqual(list(self.work.iterdir()), [])
        pool = self.darwin(clone, verify_clone=True)
        pool.warm(self.src, 5000)
        pool.warm(self.src, 5000)
        slot = cow.select(self.src, 5000, cow.Isolation.NON_ADVERSARIAL,
                          backends=[pool], platform_override="darwin")
        self.addCleanup(slot.release)
        self.assertEqual(os.readlink(slot.workspace / link.relative_to(self.src)), os.readlink(link))
        self.assertEqual(pool.probe(self.src).warm_slots, 1)
        link.unlink()
        self.make_link(link, "../pkg/next")
        self.assertNotEqual(cow.source_tree_fingerprint(self.src), original)
        self.assertEqual(pool.probe(self.src).warm_slots, 0)
        self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 5000)

    def test_link_target_escape_and_chain_escape(self):
        link = self.src / "link"
        for target in ("../outside", self.file.absolute(), r"C:\outside", r"\\host\share\file"):
            with self.subTest(target=target):
                self.make_link(link, target)
                try:
                    self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
                    self.refused("E_COW_ESCAPE", self.refs().warm, self.src, 1)
                finally:
                    link.unlink()
        nested = self.src / "a" / "b"
        nested.mkdir(parents=True)
        self.make_link(nested / "c", "../..", directory=True)
        self.make_link(nested / "link", "c/..", directory=True)
        self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)

    def test_link_components_without_symlink_privileges(self):
        tool, link = Path("node_modules/.bin/tool"), Path("a/b/link")
        targets = {self.src / tool: "../pkg/tool", self.src / "a/b/c": "../..", self.src / "y": "x"}
        root = self.src.lstat()
        symlink = SimpleNamespace(st_dev=root.st_dev, st_mode=stat.S_IFLNK, st_ino=1)

        # A short Windows temp path can disagree with the canonical source root.
        with mock.patch.object(os.path, "realpath", lambda p: self.work if p == self.src / tool else self.src), \
                mock.patch.object(Path, "lstat", side_effect=AssertionError), \
                mock.patch.object(os, "lstat", lambda p: symlink if p in targets else root), \
                mock.patch.object(os, "readlink", targets.__getitem__):
            self.assertEqual(_cow_pool._link_target(self.src, tool, None), b"../pkg/tool")
            for rel, target in ((link, "c/.."), (link, r"c\.."), (Path("x"), "y")):
                targets[self.src / rel] = target
                with self.subTest(target=target):
                    self.refused("E_COW_ESCAPE", _cow_pool._link_target, self.src, rel, None)

    def swap_before_open(self, link, staged):
        source_fd = _cow_pool._source_fd

        def replace_before_open(path, parent_fd, directory):
            if path == link:
                os.replace(staged, link)
            return source_fd(path, parent_fd, directory)

        return mock.patch.object(_cow_pool, "_source_fd", replace_before_open)

    def test_link_read_failure_or_concurrent_replacement(self):
        link = self.src / "link"
        self.make_link(link, "file")
        with mock.patch.object(os, "readlink", side_effect=OSError):
            self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
        read = os.readlink

        def during_read(*args, **kwargs):
            target = read(*args, **kwargs)
            if _HAS_WIN32:
                self.assertRaises(PermissionError, link.unlink)
            elif link.is_symlink():
                link.unlink()
                link.touch()
            return target

        with mock.patch.object(os, "readlink", side_effect=during_read) as attempt:
            if not _HAS_WIN32:
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
                return
            cow.source_tree_fingerprint(self.src)
            attempt.assert_called_once_with(link)

        staged = self.work / "regular"
        staged.touch()
        with self.swap_before_open(link, staged):
            self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)

    @unittest.skipUnless(os.name == "posix", "requires byte-oriented filenames")
    def test_surrogate_name_and_directory_descriptor(self):
        unusual = self.src / os.fsdecode(b"\xff")
        try:
            unusual.mkdir()
        except OSError as exc:
            if exc.errno not in (errno.EILSEQ, errno.EINVAL):
                raise
            unusual = self.src / "sub"
            unusual.mkdir()
        (unusual / "empty").touch()
        real = os.scandir
        with mock.patch.object(os, "scandir", wraps=real) as scan:
            digest = cow.source_tree_fingerprint(self.src)
        self.assertEqual(len(scan.call_args_list), 2)
        self.assertTrue(all(isinstance(call.args[0], int) for call in scan.call_args_list))
        self.assertEqual(digest, cow.source_tree_fingerprint(self.src))

    @unittest.skipUnless(_HAS_WIN32, "requires Windows file handles")
    def test_windows_open_reports_file_and_directory_identity(self):
        for entry in (self.src, self.file):
            info = entry.lstat()
            fd = cow_win32._open_source(entry)
            try:
                opened = os.fstat(fd)
                self.assertEqual(opened.st_file_attributes, info.st_file_attributes)
                self.assertTrue(os.path.samestat(info, opened))
                self.assertFalse(os.get_inheritable(fd))
            finally:
                os.close(fd)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux")
    def test_linux_scan_fallback_and_device_refusal(self):
        digest = cow.source_tree_fingerprint(self.src)
        with mock.patch.object(cow, "_has_openat2_number", return_value=True), \
                mock.patch.object(cow, "_openat2", side_effect=OSError(errno.ENOSYS, "missing")) as opened:
            self.assertEqual(cow.source_tree_fingerprint(self.src), digest)
            opened.assert_called_once()
            opened.side_effect = OSError(errno.EXDEV, "different mount")
            self.refused("E_COW_CROSS_VOLUME", cow.source_tree_fingerprint, self.src)

    def test_duplicate_failure_preserves_tier_error(self):
        pool = self.refs(mock.Mock(side_effect=OSError(errno.ENOSPC, "full")))
        self.refused("E_COW_TIER_UNAVAILABLE", pool.provision, self.src, 1)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_source_refusal_precedes_cold_pool(self):
        pool = self.refs()
        with mock.patch.object(pool, "_warm_count", side_effect=cow.CowRefused("E_COW_ESCAPE")):
            with self.assertRaises(cow.CowRefused) as raised:
                cow.select(self.src, 5001, cow.Isolation.ADVERSARIAL, backends=[pool],
                           platform_override="win32", fs_type_override="ReFS")
            self.assertEqual(raised.exception.code, "E_COW_ESCAPE")

    def assert_scan_changed(self):
        with self.assertRaises(cow.CowRefused) as raised:
            cow.source_tree_fingerprint(self.src)
        self.assertEqual(raised.exception.args, ("E_COW_TIER_UNAVAILABLE", "source changed during scan"))

    def test_link_recheck_checks_type_and_volume_before_identity(self):
        # The real file backs the Windows handle even without symlink privileges.
        root = self.src.lstat()
        metadata = dict(st_size=4, st_mtime_ns=0, st_ctime_ns=0)
        info = SimpleNamespace(st_dev=root.st_dev, st_ino=101, st_mode=stat.S_IFLNK, **metadata)
        for dev, mode, code in (
            (root.st_dev, stat.S_IFLNK, None),
            (root.st_dev + 1, stat.S_IFLNK, "E_COW_CROSS_VOLUME"),
            (root.st_dev, stat.S_IFREG, "E_COW_ESCAPE"),
        ):
            current = SimpleNamespace(st_dev=dev, st_ino=102, st_mode=mode, **metadata)
            with self.subTest(dev=dev, mode=mode), \
                    mock.patch.object(Path, "lstat", side_effect=[root, info, current]), \
                    mock.patch.object(os, "readlink", return_value="file"):
                if code is None:
                    self.assert_scan_changed()
                else:
                    self.refused(code, cow.source_tree_fingerprint, self.src)

    def test_link_atomic_retarget_is_transient_churn_while_escapes_refuse(self):
        other = self.src / "other"
        other.write_bytes(b"v2data")
        link = self.src / "link"
        staged = self.work / "next_link"
        link_target = _cow_pool._link_target

        def replace_after_read(*args, **kwargs):
            target = link_target(*args, **kwargs)
            os.replace(staged, link)
            return target

        def swap():
            if _HAS_WIN32:  # The open handle pins the link against deletion.
                return self.swap_before_open(link, staged)
            return mock.patch.object(_cow_pool, "_link_target", replace_after_read)

        self.make_link(link, "file")
        self.make_link(staged, "other")
        with swap():
            self.assert_scan_changed()
        self.assertEqual(os.readlink(link), "other")

        link.unlink()
        self.make_link(link, "file")
        pool = self.darwin(_copy_tree_with_links)
        pool.warm(self.src, 5000)
        self.assertEqual(pool.probe(self.src).warm_slots, 1)
        self.make_link(staged, "other")
        with swap():
            report = pool.probe(self.src)
        self.assertEqual((report.warm_slots, report.reason_code), (0, None))
        self.assertEqual(os.readlink(link), "other")

        if _HAS_WIN32:
            self.make_link(staged, "../outside")
            with swap():
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
        else:
            staged.write_bytes(b"regular")
            with swap():
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
            link.unlink()
            self.make_link(link, "file")
            self.make_link(staged, "../outside")

            def replace_before_read(*args, **kwargs):
                os.replace(staged, link)
                return link_target(*args, **kwargs)

            with mock.patch.object(_cow_pool, "_link_target", replace_before_read):
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)

    def test_child_lstat_churn(self):
        pool = self.refs()
        pool.warm(self.src, 5001)
        lstat, root, entry = Path.lstat, self.src.lstat(), self.file.lstat()
        gone = OSError()
        gone.errno = errno.ENOENT  # Bypass OSError's automatic FileNotFoundError subclass.
        cases = [(FileNotFoundError(),), (gone,), (entry, FileNotFoundError())]
        if hasattr(errno, "ESTALE"):
            cases.append((OSError(errno.ESTALE, "stale"),))
        for number in (2, 3, 5, 32, 33):
            error = OSError()
            error.winerror = number
            cases.append((error,))
        if os.name == "nt":
            self.enterContext(mock.patch.object(os, "readlink", return_value="target"))
            link = SimpleNamespace(st_dev=entry.st_dev, st_ino=entry.st_ino, st_mode=stat.S_IFLNK)
            pending_link = SimpleNamespace(st_dev=0, st_ino=0, st_mode=stat.S_IFLNK, st_file_attributes=0x400)
            pending = SimpleNamespace(st_dev=0, st_ino=0, st_mode=stat.S_IFREG, st_file_attributes=0x20)
            cases.extend(((pending,), (entry, pending), (link, pending_link)))
            junction = SimpleNamespace(st_dev=0, st_ino=0, st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            for stats in ([junction], [entry, junction], [pending_link], [entry, pending_link], [link, pending]):
                with self.subTest(stats=stats), mock.patch.object(Path, "lstat", side_effect=[root, *stats]):
                    self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
        for stats in cases:
            child = mock.Mock(side_effect=stats * 2)  # Repeat for the warm count scan.
            with self.subTest(stats=stats, winerror=getattr(stats[-1], "winerror", None)), \
                    mock.patch.object(Path, "lstat", lambda p: child() if p == self.file else lstat(p)):
                self.assert_scan_changed()
                self.assertEqual(pool._warm_count(self.src), 0)
        self.assertEqual(pool._warm_count(self.src), 1)

    def test_open_churn_selects_seatbelt_or_reports_cold_refs(self):
        darwin, refs = self.darwin(), self.refs()
        seatbelt = cow_darwin.DarwinSeatbeltNonAdvBackend(
            temp_root=self.work, fs_detector=lambda _: "apfs", clone_fn=shutil.copytree)
        for pool in (darwin, refs):
            pool.warm(self.src, 5001)
        source_fd = _cow_pool._source_fd
        denied = PermissionError(errno.EACCES, "delete pending")
        denied.winerror = 5
        def busy(path, parent_fd, directory):
            if path == self.file:
                raise denied
            return source_fd(path, parent_fd, directory)

        with mock.patch.object(_cow_pool, "_source_fd", busy):
            self.assert_scan_changed()
            for pool in (darwin, refs):
                report = pool.probe(self.src)
                self.assertEqual((report.warm_slots, report.reason_code), (0, None))
            handle = cow.select(self.src, 5001, cow.Isolation.NON_ADVERSARIAL, backends=[darwin, seatbelt],
                                platform_override="darwin", operator_seatbelt=True)
            self.addCleanup(handle.release)
            self.assertEqual(handle.tier, seatbelt.tier)
            self.refused("E_COW_COLD_REFS", self.select_refs, refs)
        with mock.patch.object(os, "scandir", side_effect=denied):
            self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)

    def test_open_replacement_checks_type_before_identity(self):
        source_fd = _cow_pool._source_fd
        def replace(path, parent_fd, directory):
            if path == self.file:
                staged = self.work / "next"
                staged.write_bytes(b"replacement")
                staged.replace(path)
            return source_fd(path, parent_fd, directory)

        pool = self.refs()
        pool.warm(self.src, 5001)
        with mock.patch.object(_cow_pool, "_source_fd", replace):
            self.assert_scan_changed()
            self.assertEqual(pool._warm_count(self.src), 0)
        fstat = os.fstat
        def changed_type(fd):
            info = fstat(fd)
            if stat.S_ISREG(info.st_mode):
                return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino + 1, st_mode=stat.S_IFDIR)
            return info

        with mock.patch.object(os, "fstat", changed_type):
            self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)
        for error in (OSError(errno.ELOOP, "loop"), NotADirectoryError(errno.ENOTDIR, "type"), PermissionError()):
            with mock.patch.object(Path, "lstat", side_effect=[self.src.lstat(), error]):
                self.refused("E_COW_ESCAPE", cow.source_tree_fingerprint, self.src)

    def test_warm_count_revalidates_root_and_open_state_after_churn(self):
        pool = self.refs()
        pool.warm(self.src, 5001)
        root = self.src.lstat()
        changed = cow.CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan")
        with mock.patch.object(_cow_pool, "source_tree_fingerprint", side_effect=changed):
            for current, code in (
                (SimpleNamespace(st_dev=root.st_dev + 1, st_mode=root.st_mode), "E_COW_CROSS_VOLUME"),
                (FileNotFoundError(), "E_COW_ESCAPE"),
                (SimpleNamespace(st_mode=stat.S_IFLNK), "E_COW_ESCAPE"),
            ):
                with self.subTest(current=current), mock.patch.object(Path, "lstat", side_effect=[root, current]):
                    self.refused(code, pool._warm_count, self.src)

        def close(src):
            pool.close()
            raise changed

        with mock.patch.object(_cow_pool, "source_tree_fingerprint", close):
            self.refused("E_COW_TIER_UNAVAILABLE", pool._warm_count, self.src)

    def select_refs(self, pool):
        return cow.select(self.src, 5001, cow.Isolation.ADVERSARIAL, backends=[pool], platform_override="win32")

    def test_live_churn_then_true_escape(self):
        self.file.unlink()
        groups = [self.src / str(i) for i in range(10)]
        for group in groups:
            group.mkdir()
        # Rotate across subtrees so each directory scan can observe concurrent changes.
        files = [group / str(i) for i in range(20) for group in groups]
        for path in files:
            path.write_bytes(b"original")
        pool = self.refs()
        pool.warm(self.src, 5001)
        self.assertEqual(pool.probe(self.src).warm_slots, 1)
        started, stop = threading.Event(), threading.Event()

        def churn():
            staged = self.work / "next"
            completed = 0
            while not stop.is_set():
                path = files[completed % len(files)]
                try:
                    path.unlink(missing_ok=True)
                    path.write_bytes(b"created")
                    path.write_bytes(b"modified")
                    staged.write_bytes(b"replacement")
                    staged.replace(path)
                except PermissionError:
                    if os.name != "nt":
                        raise
                    continue  # The scanner can briefly pin a Windows file against deletion.
                completed += 1
                started.set()
            return completed

        with ThreadPoolExecutor(1) as workers:
            future = workers.submit(churn)
            try:
                self.assertTrue(started.wait(TIMEOUT_S))
                for _ in range(150):
                    report = pool.probe(self.src)
                    self.assertEqual((report.reason_code, report.warm_slots), (None, 0))
                    self.refused("E_COW_COLD_REFS", self.select_refs, pool)
            finally:
                stop.set()
                self.assertGreater(future.result(TIMEOUT_S), 1)

        link = self.src / "escape"
        try:
            link.symlink_to(self.work, target_is_directory=True)
        except OSError as exc:
            if os.name != "nt" or exc.winerror != 1314:
                raise
            import _winapi
            _winapi.CreateJunction(str(self.work), str(link))
        self.assertEqual(pool.probe(self.src).reason_code, "E_COW_ESCAPE")
        self.refused("E_COW_ESCAPE", self.select_refs, pool)
