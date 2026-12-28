"""Hardening tests for local endpoint validation/handle I/O, Win32 slot pool, launcher close, breaker, and end records."""

from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import tempfile
import threading
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core import daemon as daemon_pkg
from recursion_core.control_transport.errors import InsecureSocketPath, RemoteBindRefused
from recursion_core.daemon import (
    _daemon as daemon_mod,
    _local_endpoint as ep_mod,
    _win32_run_slots as slots_mod,
    breaker as breaker_mod,
    launcher as launcher_mod,
)
from recursion_core.plugin_security import ConnectionBreaker as StoredBreaker, Refused, create_breaker_store
from recursion_core.routes import ConnectionBreaker as RouteBreaker, contract as route_contract


class _FakeClock:
    def __init__(self, now: float = 1000.0) -> None: self.now = now
    def __call__(self) -> float: return self.now


class _FakeStoredBreaker:
    """In-memory stand-in matching plugin_security.ConnectionBreaker for unit tests."""

    def __init__(self, *, tripped: bool = False, allow_reset: bool = True) -> None:
        self.tripped_set: set[str] = set()
        self._default_tripped, self.allow_reset, self.calls, self._lease_n = tripped, allow_reset, [], 0

    def tripped(self, connection: str) -> bool:
        self.calls.append(("tripped", (connection,)))
        return self._default_tripped or connection in self.tripped_set

    def report(self, connection: str, event_type: str) -> None:
        self.calls.append(("report", (connection, event_type)))
        if event_type == route_contract.PLAN_LIMIT: self.tripped_set.add(connection)

    def bind_run(self, run_id: str, connection: str, host: str, provider: str, model_version: str) -> None:
        self.calls.append(("bind_run", (run_id, connection, host, provider, model_version)))

    def fault_run(self, run_id: str) -> None: self.calls.append(("fault_run", (run_id,)))

    def begin_probe(self, connection: str) -> str:
        self.calls.append(("begin_probe", (connection,)))
        self._lease_n += 1
        return f"lease-{self._lease_n}"

    def reset_after_probe(self, connection: str, lease: str, probe_ok: bool) -> bool:
        self.calls.append(("reset_after_probe", (connection, lease, probe_ok)))
        if not self.allow_reset: return False
        if probe_ok: self.tripped_set.discard(connection); self._default_tripped = False
        return True

    def close(self) -> None: self.calls.append(("close", ()))


class TestLocalEndpointValidationAndHandleIO(unittest.TestCase):
    def setUp(self) -> None:
        with ep_mod._VALIDATED_PATH_LOCK:
            ep_mod._VALIDATED_PATH_CACHE.clear()

    def test_validate_local_path_refuses_unc_slash_globalroot_device_and_ads(self) -> None:
        always_remote = (
            "\\\\attacker\\share\\control.endpoint.json",
            "\\\\?\\UNC/attacker/share/control.endpoint.json",
            "\\\\?\\unc/attacker/share/control.endpoint.json",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\attacker\\share\\control.endpoint.json",
            "\\\\?\\globalroot/Device/Mup/attacker/share/control.endpoint.json",
            "\\\\.\\pipe\\recursion-control",
            "\\\\?\\Device\\LanmanRedirector\\attacker\\share",
        )
        for bad in always_remote:
            with self.subTest(remote=bad), self.assertRaises(RemoteBindRefused):
                ep_mod.validate_local_path(bad, label="endpoint path")

        win_slash_remote = (
            "//attacker/share/control.endpoint.json", "/\\attacker/share/control.endpoint.json",
            "\\/attacker/share/control.endpoint.json", "//?/UNC/attacker/share/control.endpoint.json",
            "//./pipe/recursion-control",
        )
        with mock.patch.object(ep_mod.os, "name", "nt"):
            for bad in win_slash_remote:
                with self.subTest(win_remote=bad), self.assertRaises(RemoteBindRefused):
                    ep_mod.validate_local_path(bad, label="endpoint path")

        insecure_cases = (
            "C:\\Temp\\rec:evil", "C:\\Temp\\dir:stream\\sub", "\\\\?\\C:\\Temp\\rec:ads",
            "C:\\Temp\\rec\x00tail", "C:\\Temp\\rec\nline", "\\\\?\\C:\\Temp\\..\\escape",
            "C:\\Temp\\CON\\rec", "C:\\Temp\\NUL", "C:\\Temp\\COM0", "C:\\Temp\\LPT0",
            "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\rec",
            "\\\\?\\C:/mixed/slash/path",
        )
        for bad in insecure_cases:
            with self.subTest(insecure=bad), self.assertRaises(InsecureSocketPath):
                ep_mod.validate_local_path(bad, label="endpoint path")

        for bad_name in ("control.endpoint.json:$DATA", "leaf:ads", "NUL", "CON.json", "COM0", "LPT0"):
            with self.subTest(win_leaf=bad_name), self.assertRaises(InsecureSocketPath):
                ep_mod.validate_single_name(bad_name, windows=True)

        # POSIX permits colons, double leading slashes, and Windows device stems in paths and names.
        for good_leaf in ("recursion:1.sock", "aux.sock", "con"):
            with self.subTest(posix_leaf=good_leaf):
                self.assertEqual(ep_mod.validate_single_name(good_leaf, windows=False), good_leaf)

        if os.name != "nt":
            for good_posix in ("/tmp/a:b/state", "/srv/run-2026-12-28T10:00:00/rec", "//tmp/rec"):
                with self.subTest(posix_path=good_posix):
                    self.assertEqual(ep_mod.validate_local_path(good_posix, label="endpoint path"), good_posix)
            for good_leaf in ("recursion:1.sock", "aux.sock", "con"):
                self.assertEqual(ep_mod.validate_single_name(good_leaf), good_leaf)
        else:
            with mock.patch.object(ep_mod.os, "name", "posix"), \
                    mock.patch.object(ep_mod.os.path, "isabs", side_effect=lambda p: p.startswith("/")):
                for good_posix in ("/tmp/a:b/state", "/srv/run-2026-12-28T10:00:00/rec", "//tmp/rec"):
                    self.assertEqual(ep_mod.validate_local_path(good_posix, label="endpoint path"), good_posix)

        class _EvilStr(str):
            def startswith(self, *_a, **_kw): return False
            def replace(self, *_a, **_kw): return "C:\\Temp\\safe"

        with self.assertRaises(RemoteBindRefused):
            ep_mod.validate_local_path(_EvilStr("\\\\attacker\\share\\ep"))
        with self.assertRaises(InsecureSocketPath):
            ep_mod.win32_acquire_endpoint_lock("C:\\Temp\\rec", "bad:lock")

        valid_paths = ("C:\\Temp\\rec", "C:/Temp/rec", "\\\\?\\C:\\Temp\\rec")
        if os.name != "nt":
            valid_paths += ("/tmp/rec",)
        for good in valid_paths:
            with self.subTest(valid=good):
                self.assertEqual(ep_mod.validate_local_path(good, label="endpoint path"), good)

    def test_validate_local_path_cache_thread_safe_under_contention(self) -> None:
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker(tid: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for idx in range(120):
                    good = f"C:\\Temp\\rec-{tid}-{idx}" if os.name == "nt" else f"/tmp/rec-{tid}-{idx}"
                    self.assertEqual(ep_mod.validate_local_path(good), good)
                    with self.assertRaises(RemoteBindRefused): ep_mod.validate_local_path(f"\\\\host-{tid}\\share\\{idx}")
            except BaseException as exc: errors.append(exc)  # noqa: BLE001

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=15.0); self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])

    @unittest.skipUnless(ep_mod.is_native_win32(), "native Windows handle-relative endpoint I/O")
    def test_win32_write_and_unlink_avoid_raw_path_replace_and_unlink(self) -> None:
        tmp = tempfile.mkdtemp(prefix="rec-ep-hio-")
        self.addCleanup(shutil.rmtree, tmp, True)
        rt_dir = os.path.join(tmp, "rt")
        ep_path = os.path.join(rt_dir, ep_mod.ENDPOINT_FILE)

        def make_payload(port: int, tok: str, ns: int) -> bytes:
            doc = {"v": 1, "transport": "loopback_auth", "host": "127.0.0.1",
                   "port": port, "token": tok * 64, "pid": os.getpid(), "started_ns": ns}
            return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")

        payload_a, payload_b = make_payload(41001, "a", 1001), make_payload(41002, "b", 1002)
        with mock.patch.object(ep_mod.os, "replace", side_effect=AssertionError("raw os.replace used")), \
                mock.patch.object(ep_mod.os, "unlink", side_effect=AssertionError("raw os.unlink used")):
            ident_a = ep_mod.win32_write_endpoint(rt_dir, ep_mod.ENDPOINT_FILE, payload_a)
            doc_a, read_a = ep_mod.win32_read_verified_endpoint(ep_path)
            self.assertEqual((doc_a["port"], read_a), (41001, ident_a))

            ident_b = ep_mod.win32_write_endpoint(rt_dir, ep_mod.ENDPOINT_FILE, payload_b)
            doc_b, read_b = ep_mod.win32_read_verified_endpoint(ep_path)
            self.assertEqual((doc_b["port"], read_b), (41002, ident_b))

            self.assertFalse(ep_mod.win32_unlink_owned_file(rt_dir, ep_mod.ENDPOINT_FILE, (0, 0), expected_payload=payload_b))
            self.assertFalse(ep_mod.win32_unlink_owned_file(rt_dir, ep_mod.ENDPOINT_FILE, ident_b, expected_payload=payload_a))
            self.assertTrue(os.path.isfile(ep_path))
            self.assertTrue(ep_mod.win32_unlink_owned_file(rt_dir, ep_mod.ENDPOINT_FILE, ident_b, expected_payload=payload_b))
            self.assertFalse(os.path.exists(ep_path))

            # Unlink with POSIX semantics while a concurrent reader holds FILE_SHARE_ALL allows immediate re-publish.
            ident_c = ep_mod.win32_write_endpoint(rt_dir, ep_mod.ENDPOINT_FILE, payload_a)
            from recursion_core.win32 import _api as wapi
            real_api, dir_h, _sid, _sddl, _nat = ep_mod.win32_open_verified_dir(rt_dir, create=False, repair=False)
            reader_h = None
            try:
                _st, reader_h = wapi._nt_open(
                    dir_h, ep_mod.ENDPOINT_FILE, wapi.GENERIC_READ | wapi.SYNCHRONIZE, wapi.FILE_OPEN,
                    wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
                    share=wapi.FILE_SHARE_ALL,
                )
                self.assertIsNotNone(reader_h)
                self.assertTrue(ep_mod.win32_unlink_owned_file(rt_dir, ep_mod.ENDPOINT_FILE, ident_c, expected_payload=payload_a))
                self.assertFalse(os.path.exists(ep_path))
                ident_d = ep_mod.win32_write_endpoint(rt_dir, ep_mod.ENDPOINT_FILE, payload_b)
                doc_d, read_d = ep_mod.win32_read_verified_endpoint(ep_path)
                self.assertEqual((doc_d["port"], read_d), (41002, ident_d))
                self.assertTrue(ep_mod.win32_unlink_owned_file(rt_dir, ep_mod.ENDPOINT_FILE, ident_d, expected_payload=payload_b))
            finally:
                if reader_h is not None:
                    real_api.release_handle(reader_h)
                real_api.release_handle(dir_h)

        import recursion_core.daemon._win32_result_publish as pub_mod

        with mock.patch.object(pub_mod, "rename_temp_handle_in_place", return_value=False), \
                mock.patch.object(ep_mod.os, "unlink", side_effect=AssertionError("raw os.unlink used")):
            with self.assertRaises(InsecureSocketPath):
                ep_mod.win32_write_endpoint(rt_dir, ep_mod.ENDPOINT_FILE, payload_a)
        self.assertEqual(os.listdir(rt_dir), [])


class TestWin32RunSlotPoolHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="rec-slots-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_mint_cleans_up_dir_and_handle_on_base_exception(self) -> None:
        closed_dirs: list[int] = []
        deleted_tmps: list[int] = []

        def creator(run_id: str):
            d = self.root / run_id
            d.mkdir()
            return d, True, 4201

        pool = slots_mod._Win32RunSlotPool(creator, size=1)
        self.addCleanup(pool.close)
        with mock.patch.object(slots_mod, "_win32_create_slot_tmp", side_effect=KeyboardInterrupt("interrupted")), \
                mock.patch.object(slots_mod, "_win32_close_handle", side_effect=closed_dirs.append), \
                mock.patch.object(slots_mod, "_win32_delete_and_close", side_effect=deleted_tmps.append):
            with self.assertRaises(KeyboardInterrupt):
                pool._mint()
        self.assertEqual((closed_dirs, deleted_tmps, list(self.root.iterdir())), ([4201], [], []))

    def test_mint_and_refill_never_double_close_when_cleanup_raises_base_exception(self) -> None:
        mint_calls: list[tuple[str, int]] = []

        def raising_close(h: int) -> None:
            mint_calls.append(("close", h))
            raise KeyboardInterrupt("close interrupted")

        def creator(run_id: str):
            d = self.root / run_id
            d.mkdir()
            return d, True, 4242

        pool = slots_mod._Win32RunSlotPool(creator, size=1)
        pool._closed = True
        with mock.patch.object(slots_mod, "_win32_close_handle", side_effect=raising_close):
            with self.assertRaises(KeyboardInterrupt):
                pool._mint()
        self.assertEqual(mint_calls, [("close", 4242)])

        refill_calls: list[tuple[str, int]] = []
        d_ref = self.root / "run-refill-exc"
        d_ref.mkdir()
        pool2 = slots_mod._Win32RunSlotPool(lambda _rid: None, size=1)

        def mint_then_close():
            pool2._closed = True
            return ("run-refill-exc", d_ref, 7001, 7002)

        def raising_del(h: int) -> None:
            refill_calls.append(("del", h))
            raise KeyboardInterrupt("del interrupted")

        with mock.patch.object(pool2, "_mint", side_effect=mint_then_close), \
                mock.patch.object(slots_mod, "_win32_delete_and_close", side_effect=raising_del), \
                mock.patch.object(slots_mod, "_win32_close_handle", side_effect=lambda h: refill_calls.append(("close", h))):
            with self.assertRaises(KeyboardInterrupt):
                pool2._refill_loop()
        self.assertEqual(refill_calls, [("del", 7002), ("close", 7001)])

    def test_close_defer_claimed_preserves_active_handles_until_settled(self) -> None:
        closed_dirs: list[int] = []
        deleted_tmps: list[int] = []
        seq = iter(range(100, 200))

        def creator(run_id: str):
            d = self.root / run_id
            d.mkdir()
            return d, True, next(seq)

        pool = slots_mod._Win32RunSlotPool(creator, size=2)
        with mock.patch.object(slots_mod, "_win32_create_slot_tmp", side_effect=lambda _dh: next(seq)), \
                mock.patch.object(slots_mod, "_win32_close_handle", side_effect=closed_dirs.append), \
                mock.patch.object(slots_mod, "_win32_delete_and_close", side_effect=deleted_tmps.append):
            pool._activated = True
            for _ in range(2):
                slot = pool._mint()
                assert slot is not None
                pool._ready.append(slot)
            claimed = pool.acquire()
            assert claimed is not None
            run_id, dir_h, tmp_h = claimed

            pool.close(defer_claimed=True)
            self.assertNotIn(dir_h, closed_dirs)
            self.assertNotIn(tmp_h, deleted_tmps)
            self.assertEqual((len(closed_dirs), len(deleted_tmps)), (1, 1))
            self.assertTrue((self.root / run_id).exists())

            self.assertTrue(pool.discard(run_id))
            self.assertIn(dir_h, closed_dirs)
            self.assertIn(tmp_h, deleted_tmps)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_concurrent_close_waits_for_in_progress_cleanup(self) -> None:
        entered, release, t2_done = threading.Event(), threading.Event(), threading.Event()
        closed_dirs: list[int] = []
        t2_saw: list[int] = []

        def slow_close(h: int) -> None:
            entered.set()
            release.wait(timeout=5.0)
            closed_dirs.append(h)

        def creator(run_id: str):
            d = self.root / run_id
            d.mkdir()
            return d, True, 777

        pool = slots_mod._Win32RunSlotPool(creator, size=1)
        with mock.patch.object(slots_mod, "_win32_create_slot_tmp", return_value=888), \
                mock.patch.object(slots_mod, "_win32_close_handle", side_effect=slow_close), \
                mock.patch.object(slots_mod, "_win32_delete_and_close"):
            slot = pool._mint()
            assert slot is not None
            pool._ready.append(slot)

            t1 = threading.Thread(target=pool.close)
            t1.start()
            self.assertTrue(entered.wait(timeout=3.0))

            def second_close() -> None:
                pool.close(timeout_s=5.0)
                t2_saw.extend(closed_dirs)
                t2_done.set()

            t2 = threading.Thread(target=second_close)
            t2.start()
            self.assertFalse(t2_done.wait(timeout=0.05), "second close() returned while cleanup was still running")
            release.set()
            t1.join(timeout=5.0); t2.join(timeout=5.0)
            self.assertEqual((t1.is_alive(), t2.is_alive(), t2_saw), (False, False, [777]))

    def test_concurrent_take_and_close_exclusive_ownership(self) -> None:
        lock = threading.Lock()
        for trial in range(50):
            closed_dirs: list[int] = []
            deleted_tmps: list[int] = []
            d = self.root / f"run-race-{trial}"
            d.mkdir()
            dir_h, tmp_h = 10000 + trial * 2, 10001 + trial * 2
            pool = slots_mod._Win32RunSlotPool(lambda _rid: None, size=1)
            pool._activated = True
            pool._ready.append((f"run-race-{trial}", d, dir_h, tmp_h))
            claimed = pool.acquire()
            assert claimed is not None
            run_id = claimed[0]
            taken: list[object] = []
            barrier = threading.Barrier(2)

            def do_take() -> None:
                barrier.wait(timeout=5.0)
                got = pool.take(run_id)
                if got is not None:
                    taken.append(got)

            def do_close() -> None:
                barrier.wait(timeout=5.0)
                pool.close()

            with mock.patch.object(slots_mod, "_win32_close_handle",
                                   side_effect=lambda h: (lock.acquire(), closed_dirs.append(h), lock.release())), \
                    mock.patch.object(slots_mod, "_win32_delete_and_close",
                                      side_effect=lambda h: (lock.acquire(), deleted_tmps.append(h), lock.release())):
                t1, t2 = threading.Thread(target=do_take), threading.Thread(target=do_close)
                t1.start(); t2.start(); t1.join(timeout=5.0); t2.join(timeout=5.0)

            if taken:
                self.assertEqual((closed_dirs, deleted_tmps), ([], []))
                shutil.rmtree(d, ignore_errors=True)
            else:
                self.assertEqual((closed_dirs, deleted_tmps), ([dir_h], [tmp_h]))


class TestUnitEngineProcessCloseConcurrency(unittest.TestCase):
    def test_unit_engine_process_close_200_trials_zero_double_os_close(self) -> None:
        rec_lock = threading.Lock()
        for trial in range(200):
            proc = object.__new__(launcher_mod.UnitEngineProcess)
            proc._lock = threading.Lock()
            base = 900000 + trial * 4
            proc._stdin, proc._out, proc._pidfd, proc._err = base, base + 1, base + 2, base + 3
            closed: list[int] = []
            barrier = threading.Barrier(8)

            def fake_close(fd: int) -> None:
                with rec_lock:
                    closed.append(fd)

            def worker() -> None:
                barrier.wait(timeout=5.0)
                proc.close()

            with mock.patch.object(launcher_mod.os, "close", side_effect=fake_close):
                threads = [threading.Thread(target=worker) for _ in range(8)]
                for t in threads: t.start()
                for t in threads: t.join(timeout=5.0); self.assertFalse(t.is_alive())

            self.assertEqual(len(closed), 4, f"trial {trial} duplicate/missing close: {closed}")
            self.assertEqual(sorted(closed), [base, base + 1, base + 2, base + 3])
            self.assertEqual((proc._stdin, proc._out, proc._pidfd, proc._err), (None, None, None, None))

    def test_close_still_releases_other_fds_if_close_stdin_raises(self) -> None:
        proc = object.__new__(launcher_mod.UnitEngineProcess)
        proc._lock, proc._stdin, proc._out, proc._pidfd, proc._err = threading.Lock(), 801, 802, 803, 804
        closed: list[int] = []

        def flaky_close(fd: int) -> None:
            closed.append(fd)
            if fd == 801: raise OSError(errno.EBADF, "bad fd")

        with mock.patch.object(launcher_mod.os, "close", side_effect=flaky_close), self.assertRaises(OSError):
            proc.close()
        self.assertEqual((closed, proc._out, proc._pidfd, proc._err), ([801, 802, 803, 804], None, None, None))


class TestDurableRouteBreakerHardening(unittest.TestCase):
    def test_require_own_file_refuses_group_and_other_mode_bits(self) -> None:
        path = Path("C:\\tmp\\breaker.sqlite3" if os.name == "nt" else "/tmp/breaker.sqlite3")
        for bad_mode in (0o644, 0o640, 0o604, 0o660, 0o666):
            fake_st = types.SimpleNamespace(st_mode=stat.S_IFREG | bad_mode, st_uid=1000)
            with self.subTest(mode=oct(bad_mode)), \
                    mock.patch.object(breaker_mod.os, "lstat", return_value=fake_st), \
                    mock.patch.object(breaker_mod.os, "geteuid", return_value=1000, create=True):
                with self.assertRaises(Refused) as caught:
                    breaker_mod._require_own_file(path, required=True)
                self.assertEqual(caught.exception.code, "breaker_store_untrusted")

        ok_st = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000)
        with mock.patch.object(breaker_mod.os, "lstat", return_value=ok_st), \
                mock.patch.object(breaker_mod.os, "geteuid", return_value=1000, create=True):
            breaker_mod._require_own_file(path, required=True)

    def test_open_breaker_store_cleans_orphaned_wal_and_shm_before_replace(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="rec-brk-wal-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        store_dir = tmp / breaker_mod.STORE_DIR
        store_dir.mkdir(parents=True)
        path = store_dir / breaker_mod.STORE_FILE
        orphan_wal, orphan_shm = Path(f"{path}-wal"), Path(f"{path}-shm")
        orphan_wal.write_bytes(b"stale-wal")
        orphan_shm.write_bytes(b"stale-shm")

        events: list[tuple[str, str]] = []
        real_replace, real_unlink = os.replace, os.unlink

        def tracked_unlink(p) -> None:
            events.append(("unlink", Path(p).name))
            real_unlink(p)

        def tracked_replace(src, dst) -> None:
            events.append(("replace", Path(dst).name))
            self.assertFalse(orphan_wal.exists())
            self.assertFalse(orphan_shm.exists())
            real_replace(src, dst)

        real_lstat = os.lstat

        def fake_lstat(p):
            real_lstat(p)
            return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000)

        fake_store = _FakeStoredBreaker()
        with mock.patch.object(breaker_mod, "require_launcher_platform"), \
                mock.patch.object(breaker_mod, "private_dir"), \
                mock.patch.object(breaker_mod, "create_breaker_store", side_effect=lambda p: Path(p).write_bytes(b"db")), \
                mock.patch.object(breaker_mod, "StoredBreaker", return_value=fake_store), \
                mock.patch.object(breaker_mod.os, "geteuid", return_value=1000, create=True), \
                mock.patch.object(breaker_mod.os, "lstat", side_effect=fake_lstat), \
                mock.patch.object(breaker_mod.os, "unlink", side_effect=tracked_unlink), \
                mock.patch.object(breaker_mod.os, "replace", side_effect=tracked_replace), \
                mock.patch.object(breaker_mod.os, "open", return_value=99), \
                mock.patch.object(breaker_mod.os, "O_DIRECTORY", 0, create=True), \
                mock.patch.object(breaker_mod.os, "fsync"), \
                mock.patch.object(breaker_mod.os, "close"):
            opened, created = breaker_mod.open_breaker_store(tmp, clock=_FakeClock())

        self.assertEqual((opened, created, orphan_wal.exists(), orphan_shm.exists()), (fake_store, True, False, False))
        replace_idx = events.index(("replace", breaker_mod.STORE_FILE))
        self.assertLess(events.index(("unlink", f"{breaker_mod.STORE_FILE}-wal")), replace_idx)
        self.assertLess(events.index(("unlink", f"{breaker_mod.STORE_FILE}-shm")), replace_idx)

    def test_failed_clear_retrip_advances_generation_and_rejects_stale_probe(self) -> None:
        clock = _FakeClock()
        stored = _FakeStoredBreaker(tripped=True, allow_reset=False)
        durable = breaker_mod.DurableRouteBreaker(RouteBreaker(clock), stored)
        conn, model, tenant = "subscription:acct-a", "model-x", "tenant-1"

        with self.assertLogs("recursion_core.daemon.breaker", "WARNING"):
            self.assertFalse(durable.admit(conn, model, tenant, deadline_s=60)["admitted"])
        self.assertEqual(durable._generations[conn], 1)

        clock.now += 301.0
        probe = durable.admit(conn, model, tenant, deadline_s=60)
        self.assertTrue(probe["admitted"])
        with self.assertLogs("recursion_core.daemon.breaker", "ERROR"):
            self.assertEqual(durable.record(conn, model, tenant, {"code": None}, probe["probe"]), "none")
        self.assertEqual(durable._generations[conn], 2)

        stored.calls.clear()
        self.assertFalse(durable._clear_stored_trip(conn, 1, "lease-1"))
        self.assertEqual(stored.calls, [])

    def test_stored_methods_hold_lock_and_abandoned_probes_are_pruned(self) -> None:
        clock = _FakeClock()
        stored = _FakeStoredBreaker(tripped=True, allow_reset=True)
        durable = breaker_mod.DurableRouteBreaker(RouteBreaker(clock), stored)

        def lock_free() -> bool:
            if not durable._lock.acquire(blocking=False):
                return False
            durable._lock.release()
            return True

        with ThreadPoolExecutor(max_workers=1) as pool:
            def wrap_checked(fn):
                def checked(*args, **kwargs):
                    self.assertFalse(pool.submit(lock_free).result(timeout=5.0), fn.__name__)
                    return fn(*args, **kwargs)
                return checked

            for name in ("tripped", "report", "bind_run", "fault_run", "close"):
                setattr(stored, name, wrap_checked(getattr(stored, name)))

            self.assertTrue(durable.tripped("subscription:acct-b"))
            self.assertTrue(durable.representable("subscription:acct-b"))
            self.assertIsNone(durable.bind_run("run-1", "subscription:acct-b", "claude_code", "m"))
            durable.fault_run("run-1")
            durable.close()
            self.assertTrue(pool.submit(lock_free).result(timeout=5.0))

        stored71 = _FakeStoredBreaker(tripped=True)
        durable2 = breaker_mod.DurableRouteBreaker(RouteBreaker(clock), stored71)
        for i in range(71):
            with self.assertLogs("recursion_core.daemon.breaker", "WARNING"):
                durable2.admit(f"subscription:acct-{i}", "m", "t", deadline_s=10.0)
        clock.now += 301.0
        probes: list[tuple[str, str]] = []
        for i in range(71):
            conn = f"subscription:acct-{i}"
            ans = durable2.admit(conn, "m", "t", deadline_s=10.0)
            self.assertTrue(ans["admitted"] and ans["probe"])
            probes.append((conn, ans["probe"]))
        # All 71 live connection probes remain tracked; recording success on the oldest clears its durable trip.
        self.assertEqual(len(durable2._probes), 71)
        victim, victim_probe = probes[0]
        stored71.calls.clear()
        self.assertEqual(durable2.record(victim, "m", "t", {"code": None}, victim_probe), "closed")
        self.assertTrue(any(name == "reset_after_probe" and args[0] == victim and args[2] is True
                            for name, args in stored71.calls))
        # Once the remaining 70 probe leases expire, the next admit prunes them cleanly.
        clock.now += 41.0
        ans_new = durable2.admit("subscription:acct-1", "m", "t", deadline_s=10.0)
        self.assertTrue(ans_new["admitted"] and ans_new["probe"])
        self.assertLessEqual(len(durable2._probes), breaker_mod._MAX_PROBES)
        self.assertEqual(len(durable2._probes), 1)

    def test_connection_probe_retains_durable_lease_across_route_expiry_until_superseded_or_store_expiry(self) -> None:
        clock = _FakeClock()
        tmp = Path(tempfile.mkdtemp(prefix="rec-brk-lease-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        store_file = tmp / "breaker.sqlite3"
        create_breaker_store(str(store_file))
        stored = StoredBreaker(str(store_file), clock=clock, probe_lease_seconds=300.0)
        self.addCleanup(stored.close)

        conn_a, conn_b, conn_c, conn_d = (
            "subscription:acct-a", "subscription:acct-b", "subscription:acct-c", "subscription:acct-d",
        )
        for conn in (conn_a, conn_b, conn_c, conn_d):
            stored.report(conn, "plan_limit")

        durable = breaker_mod.DurableRouteBreaker(RouteBreaker(clock, probe_grace_s=1.0), stored)
        for conn in (conn_a, conn_b, conn_c, conn_d):
            with self.assertLogs("recursion_core.daemon.breaker", "WARNING"):
                self.assertFalse(durable.admit(conn, "m", "t", deadline_s=1.0)["admitted"])

        clock.now += 301.0
        probe_a = durable.admit(conn_a, "m", "t", deadline_s=1.0)
        self.assertTrue(probe_a["admitted"] and probe_a["probe"])
        retained_lease_a = durable._probes[(conn_a, probe_a["probe"])][2]
        self.assertIsNotNone(retained_lease_a)

        # Past the 2s route probe lease, still inside the 300s durable store lease: admitting on conn_b
        # must not prune conn_a's unsuperseded probe or drop its durable lease token.
        clock.now += 5.0
        probe_b1 = durable.admit(conn_b, "m", "t", deadline_s=1.0)
        self.assertTrue(probe_b1["admitted"] and probe_b1["probe"])
        self.assertIn((conn_a, probe_a["probe"]), durable._probes)
        self.assertEqual(durable._probes[(conn_a, probe_a["probe"])][2], retained_lease_a)

        with mock.patch.object(stored, "begin_probe", wraps=stored.begin_probe) as begin_spy:
            self.assertEqual(durable.record(conn_a, "m", "t", {"code": None}, probe_a["probe"]), "closed")
            begin_spy.assert_not_called()
        self.assertEqual(durable.state(conn_a), "closed")
        self.assertFalse(stored.tripped(conn_a))

        # Superseding conn_b's expired route probe before store expiry must prune probe_b1 and retire
        # its store lease so probe_b2 acquires a fresh lease and clears the durable trip on success.
        clock.now += 5.0
        probe_b2 = durable.admit(conn_b, "m", "t", deadline_s=1.0)
        self.assertTrue(probe_b2["admitted"] and probe_b2["probe"])
        self.assertNotIn((conn_b, probe_b1["probe"]), durable._probes)
        self.assertIsNotNone(durable._probes[(conn_b, probe_b2["probe"])][2])
        self.assertEqual(durable.record(conn_b, "m", "t", {"code": None}, probe_b2["probe"]), "closed")
        self.assertEqual(durable.state(conn_b), "closed")
        self.assertFalse(stored.tripped(conn_b))

        # Once past both route and durable store lease expiry, abandoned probes are pruned cleanly.
        probe_c = durable.admit(conn_c, "m", "t", deadline_s=1.0)
        self.assertTrue(probe_c["admitted"] and probe_c["probe"])
        clock.now += 301.0
        probe_d = durable.admit(conn_d, "m", "t", deadline_s=1.0)
        self.assertTrue(probe_d["admitted"] and probe_d["probe"])
        self.assertNotIn((conn_c, probe_c["probe"]), durable._probes)
        self.assertEqual(list(durable._probes), [(conn_d, probe_d["probe"])])


class TestDaemonWriteEndRecordHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rec-endrec-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.run_dir = self.tmp / "runs" / "run-1"
        self.run_dir.mkdir(parents=True)

    def test_write_end_record_uses_geteuid_refuses_group_writable_and_cleans_temp_on_error(self) -> None:
        d = object.__new__(daemon_mod.Daemon)
        d.registry = types.SimpleNamespace(directory=str(self.tmp))
        (self.run_dir / (daemon_pkg.END_RECORD + ".tmp")).mkdir()
        end_file = self.run_dir / daemon_pkg.END_RECORD

        if os.name == "posix":
            os.chmod(self.run_dir, 0o700)
            d._write_end_record("run-1", {"end_cause": "ended"})
            self.assertEqual(json.loads(end_file.read_text()), {"end_cause": "ended"})
            with self.assertLogs("recursion_core.daemon", "ERROR"):
                d._write_end_record("run-1", {"bad": object()})
            self.assertEqual([p.name for p in self.run_dir.iterdir() if p.name.endswith(".tmp") and p.is_file()], [])
            end_file.unlink()
            os.chmod(self.run_dir, 0o770)
            d._write_end_record("run-1", {"end_cause": "ended"})
            self.assertFalse(end_file.exists())
            return

        opened_fd = 555
        real_open, real_fstat, real_replace, real_unlink, real_close = (
            os.open, os.fstat, os.replace, os.unlink, os.close,
        )
        dir_mode = [stat.S_IFDIR | 0o700]

        def fake_open(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is None and Path(path) == self.run_dir:
                return opened_fd
            target = self.run_dir / path if dir_fd == opened_fd else Path(path)
            return real_open(target, flags & ~(getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)), mode)

        def fake_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            return real_replace(self.run_dir / src if src_dir_fd == opened_fd else Path(src),
                                self.run_dir / dst if dst_dir_fd == opened_fd else Path(dst))

        def fake_unlink(p, *, dir_fd=None):
            return real_unlink(self.run_dir / p if dir_fd == opened_fd else Path(p))

        def fake_fstat(fd: int):
            return types.SimpleNamespace(st_mode=dir_mode[0], st_uid=1000) if fd == opened_fd else real_fstat(fd)

        with mock.patch.object(daemon_mod.os, "geteuid", return_value=1000, create=True), \
                mock.patch.object(daemon_mod.os, "getuid", side_effect=AssertionError("must use geteuid"), create=True), \
                mock.patch.object(daemon_mod.os, "O_DIRECTORY", 0x10000, create=True), \
                mock.patch.object(daemon_mod.os, "O_NOFOLLOW", 0x20000, create=True), \
                mock.patch.object(daemon_mod.os, "O_CLOEXEC", 0x40000, create=True), \
                mock.patch.object(daemon_mod.os, "open", side_effect=fake_open), \
                mock.patch.object(daemon_mod.os, "fstat", side_effect=fake_fstat), \
                mock.patch.object(daemon_mod.os, "replace", side_effect=fake_replace), \
                mock.patch.object(daemon_mod.os, "unlink", side_effect=fake_unlink), \
                mock.patch.object(daemon_mod.os, "close", side_effect=lambda fd: None if fd == opened_fd else real_close(fd)), \
                mock.patch.object(daemon_mod.os, "fsync"):
            d._write_end_record("run-1", {"end_cause": "ended"})
            self.assertEqual(json.loads(end_file.read_text()), {"end_cause": "ended"})
            with self.assertLogs("recursion_core.daemon", "ERROR"):
                d._write_end_record("run-1", {"bad": object()})
            self.assertEqual([p.name for p in self.run_dir.iterdir() if p.name.endswith(".tmp") and p.is_file()], [])
            end_file.unlink()
            dir_mode[0] = stat.S_IFDIR | 0o770
            d._write_end_record("run-1", {"end_cause": "ended"})
            self.assertFalse(end_file.exists())


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
