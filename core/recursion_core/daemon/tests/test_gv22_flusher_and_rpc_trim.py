"""Stage-2 GV-22 (B/C/F/G): paced slot replenishment, bounded stdout flush, frozen SQLite rows, RPC trims."""

from __future__ import annotations

import contextlib, ipaddress, itertools, json, os, select, shutil, socket, sqlite3, sys, tempfile, threading, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.control import methods
from recursion_core.control_transport import framing as fr
from recursion_core.control_transport.errors import FrameError
from recursion_core.daemon import _crossos_store as cs, _ephem_sqlite_flusher as ef, _flight_bridge as fb
from recursion_core.daemon import _in_process_launcher as ipl, _inproc_fastpath as fp, _local_transport as lt
from recursion_core.daemon import _local_transport_helpers as lth, _win32_run_slots as slots
from recursion_core.daemon._crossos_daemon import CrossOSDaemonRegistry
from recursion_core.daemon._crossos_registry import CrossOSExitReconciler, DurableLocalRunRegistry
from recursion_core.daemon._local_transport import _LoopbackAuthServer
from recursion_core.events import db as events_db
from recursion_core.routes.engines import local_uds

def _wait_for(pred, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred(): return True
        time.sleep(0.005)
    return bool(pred())

def _slow_write(entered=None, delay=0.16):
    def slow(key, _payload, _opener=None):
        if entered is not None: entered.set()
        time.sleep(delay); return True
    return slow

@contextlib.contextmanager
def _stalled_tmp(stalled, closed, deleted, wait_s=0.02, submit=None):
    """A native-Win32 writer whose result.json.tmp create is ``stalled``; handle releases are recorded."""
    with contextlib.ExitStack() as stack:
        for name, val in (("is_native_win32", lambda: True), ("_win32_create_result_tmp", stalled),
                          ("_win32_close_handle", closed.append), ("_win32_delete_and_close", deleted.append)):
            stack.enter_context(mock.patch.object(ipl, name, val))
        if submit is not None: stack.enter_context(mock.patch.object(ipl, "_submit_dir_prep", submit))
        stack.enter_context(mock.patch.object(ipl._BoundedOutputWriter, "_TMP_WAIT_S", wait_s))
        yield ipl._BoundedOutputWriter(state_dir=Path(tempfile.gettempdir()), run_id="run-gv22-tmp", keep_dir_handle=True,
                                       defer_disk_stdout=True, dir_creator=lambda rid: (Path("unused") / rid, True, 55))

def _bare_srv(test, wake_users=1):
    """A ``_LoopbackAuthServer`` shell (never started) with a real ``_wake_r`` socket pair."""
    srv, (wake_r, wake_w) = object.__new__(_LoopbackAuthServer), socket.socketpair()
    for s in (wake_r, wake_w): test.addCleanup(s.close)
    srv._lock, srv._stop, srv._worker_pool = threading.Lock(), threading.Event(), mock.Mock(close_and_list=list)
    srv._sock = srv._address = srv._thread = srv._endpoint_identity = None
    srv._wake_r, srv._wake_w, srv._token_bytes, srv._conns, srv._workers = wake_r, wake_w, b"", set(), set()
    srv._wake_users, srv._closing_wake_r, srv._auth_stage, srv._slots = wake_users, False, {}, threading.BoundedSemaphore(1)
    srv._idle_timeout_s, srv._auth_timeout_s = -0.95, 1.0  # close() joins for 50 ms
    return srv, wake_r

class _ReadOnlyMeta:
    """A SQLite metadata store opened ``PRAGMA query_only=ON``: every write raises."""
    def has_meta_field(self, _rid, _field): return False
    def get_meta_observed(self, _rid): return None
    def save_process_meta(self, *_a, **_k): raise sqlite3.OperationalError("attempt to write a readonly database")
    save_observation = save_process_meta

class _Wrapper:
    """A ``RenameCapableTempFile``-like handle wrapper."""
    def __init__(self, handle: int) -> None: self.handle = handle

class _SlotHooks:
    """Real slot directories with fake integer (or wrapped) handles; every release is recorded."""
    def __init__(self, test: unittest.TestCase, *, wrap: bool = False) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gv22-slots-"))
        test.addCleanup(shutil.rmtree, self.tmp, True); self.wrap, self.counter = wrap, itertools.count(1000)
        self.made, self.tmps, self.dirs, self.closed, self.deleted = [], [], [], [], []
        for name, fn in (("_win32_create_slot_tmp", self.create_tmp), ("_win32_close_handle", self.closed.append),
                         ("_win32_delete_and_close", self.deleted.append)):
            patcher = mock.patch.object(slots, name, fn)
            patcher.start(); test.addCleanup(patcher.stop)
    def creator(self, run_id):
        d = self.tmp / run_id
        d.mkdir(); self.made.append(d)
        self.dirs.append(next(self.counter)); return d, True, self.dirs[-1]
    def create_tmp(self, _dir_h):
        self.tmps.append(next(self.counter)); return _Wrapper(self.tmps[-1]) if self.wrap else self.tmps[-1]

class SlotPoolPacingTests(unittest.TestCase):
    def _pool(self, hooks=None, **kw):
        hooks = hooks or _SlotHooks(self); pool = slots._Win32RunSlotPool(hooks.creator, **kw)
        self.addCleanup(pool.close); return pool, hooks
    @staticmethod
    def _fake_slot(i):
        return (f"run-fake{i}", None, None, None)
    def test_mint_wait_decisions(self) -> None:
        pool, _ = self._pool(size=3, low_water=1, quiet_window_s=0.004, publish_defer_s=0.02, debt_defer_s=0.02)
        pool._ready.extend(self._fake_slot(i) for i in range(3))
        self.assertIsNone(pool._mint_wait_locked(100.0), "a full pool waits until notified")
        pool._ready.pop(); pool._last_acquire = 100.0
        self.assertAlmostEqual(pool._mint_wait_locked(100.001), 0.003, places=6)  # quiet window above low water
        pool._in_flight["run-a"] = 100.0
        self.assertAlmostEqual(pool._mint_wait_locked(100.001), 0.019, places=6)  # fresh refill debt
        self.assertEqual(pool._mint_wait_locked(100.03), 0.0, "debt and quiet windows are bounded")
        pool._publishing, pool._publish_started = 1, 100.0
        self.assertAlmostEqual(pool._mint_wait_locked(100.005), 0.015, places=6)  # publish pause
        pool._ready.pop()  # at low water: still paused while the publish window lasts ...
        self.assertAlmostEqual(pool._mint_wait_locked(100.005), 0.015, places=6)
        self.assertEqual(pool._mint_wait_locked(100.021), 0.0, "... and a hung publish never starves the pool")
        pool._publishing = 0
        self.assertEqual(pool._mint_wait_locked(100.0011), 0.0, "low water bypasses debt and quiet windows")
    def test_publish_window_bookkeeping(self) -> None:
        pool, _ = self._pool(); self.assertIs(pool.is_publishing(), False)
        pool.begin_publish(); first = pool._publish_started
        pool.begin_publish(); self.assertEqual((pool._publishing, pool._publish_started), (2, first))
        pool.end_publish(); self.assertIs(pool.is_publishing(), True)
        pool.end_publish(); pool.end_publish()
        self.assertEqual((pool._publishing, pool._publish_started), (0, 0.0)); self.assertGreater(pool._last_publish_end, 0.0)
    def test_acquire_notifies_only_at_low_water_and_debt_release_is_idempotent(self) -> None:
        pool, hooks = self._pool(size=4, low_water=1); pool._activated = True  # no refill thread: decisions only
        for _ in range(4):
            rid = f"run-{next(hooks.counter)}"; d, _fresh, dh = hooks.creator(rid)
            pool._ready.append((rid, d, dh, hooks.create_tmp(dh)))
        with mock.patch.object(pool._cond, "notify_all", wraps=pool._cond.notify_all) as spy:
            first = pool.acquire()[0]
            self.assertEqual(spy.call_count, 1, "leaving full (size -> size-1) arms the bounded refill timer")
            second = pool.acquire()[0]
            self.assertEqual(spy.call_count, 1, "between full and low water the wakeup is deferred")
            third = pool.acquire()[0]; self.assertEqual(spy.call_count, 2, "a low-water acquire wakes the replenisher")
            pool.release_debt(first); pool.release_debt(first); pool.release_debt("")
            self.assertEqual((set(pool._in_flight), spy.call_count), ({second, third}, 4))  # a repeat still nudges
            self.assertIsNotNone(pool.take(second))
            self.assertFalse(pool.discard(second), "after take() the taker owns the slot and its refill debt")
            self.assertEqual((second in pool._in_flight, (hooks.tmp / second).exists(), spy.call_count), (True, True, 4))
            pool.release_debt(second)
            self.assertEqual((pool.discard(third), pool.discard(third), pool._in_flight, spy.call_count), (True, False, {}, 6))
        self.assertFalse((hooks.tmp / third).exists(), "a discarded slot dir is removed")
    def test_leaving_full_wakes_replenisher_after_debt_window(self) -> None:
        pool, _ = self._pool(size=3, low_water=1, debt_defer_s=0.03, quiet_window_s=0.0)
        pool.activate(); self.assertTrue(_wait_for(lambda: len(pool._ready) == 3))
        rid = pool.acquire()[0]
        self.assertTrue(_wait_for(lambda: len(pool._ready) == 3, 1.0), "refills after debt_defer_s, no second acquire")
        self.assertIn(rid, pool._in_flight)
    def test_publish_pauses_refill_then_end_publish_resumes(self) -> None:
        pool, _ = self._pool(size=3, publish_defer_s=5.0, debt_defer_s=0.0, quiet_window_s=0.0)
        pool.activate(); self.assertTrue(_wait_for(lambda: len(pool._ready) == 3))
        pool.begin_publish()
        claimed = [pool.acquire()[0] for _ in range(3)]; time.sleep(0.15)
        self.assertEqual(len(pool._ready), 0, "discretionary minting pauses during an active publish"); pool.end_publish()
        self.assertTrue(_wait_for(lambda: len(pool._ready) == 3), "slot_misses stay 0 once the publish ends")
        for rid in claimed: pool.release_debt(rid)
    def test_hung_publish_and_long_turn_never_starve(self) -> None:
        pool, _ = self._pool(size=3, publish_defer_s=0.05, debt_defer_s=0.0, quiet_window_s=0.0)
        pool.activate(); self.assertTrue(_wait_for(lambda: len(pool._ready) == 3))
        pool.begin_publish()  # never ended
        for _ in range(3): pool.acquire()
        self.assertTrue(_wait_for(lambda: len(pool._ready) == 3), "publish pause is bounded by publish_defer_s")
        long_pool, _ = self._pool(size=3, publish_defer_s=0.0, debt_defer_s=5.0, quiet_window_s=0.0)
        long_pool.activate(); self.assertTrue(_wait_for(lambda: len(long_pool._ready) == 3))
        a = long_pool.acquire()[0]; time.sleep(0.1)
        self.assertEqual(len(long_pool._ready), 2, "refill above low water waits out fresh debt"); b = long_pool.acquire()[0]
        self.assertTrue(_wait_for(lambda: len(long_pool._ready) == 2), "low water bypasses the debt window")
        time.sleep(0.1); self.assertEqual(len(long_pool._ready), 2)
        long_pool.release_debt(a); long_pool.release_debt(b)
        self.assertTrue(_wait_for(lambda: len(long_pool._ready) == 3))
    def test_close_cleans_every_slot_for_raw_and_wrapped_handles(self) -> None:
        for wrap in (False, True):
            with self.subTest(wrap=wrap):
                hooks = _SlotHooks(self, wrap=wrap)
                pool, _ = self._pool(hooks, size=3); pool.activate()
                self.assertTrue(_wait_for(lambda: len(pool._ready) == 3)); claimed = pool.acquire()
                self.assertIsInstance(claimed[2], _Wrapper if wrap else int)
                pool.close(); self.assertIsNone(pool.acquire())
                self.assertEqual(list(hooks.tmp.iterdir()), [], "zero leaked slot dirs")
                self.assertEqual(sorted(hooks.deleted), sorted(hooks.tmps), "every tmp released by raw handle")
                self.assertEqual(sorted(hooks.closed), sorted(hooks.dirs))
                self.assertEqual((pool._ready, pool._claimed, pool._in_flight), (type(pool._ready)(), {}, {}))
    def test_slot_tmp_delegation_fallback_unwrap_and_reexports(self) -> None:
        import recursion_core.daemon._win32_result_publish as pub; sentinel = pub.RenameCapableTempFile(handle=77)
        with mock.patch.object(pub, "create_rename_capable_slot_tmp", return_value=sentinel) as made:
            self.assertIs(slots._win32_create_slot_tmp(5), sentinel)
        made.assert_called_once_with(5)
        fake_wapi = SimpleNamespace(FILE_NON_DIRECTORY_FILE=1, FILE_SYNCHRONOUS_IO_NONALERT=2, FILE_OPEN_REPARSE_POINT=4,
                                    FILE_CREATE=2, FILE_SHARE_NO_DELETE=3, _nt_open=mock.Mock(return_value=(0, 99)))
        import recursion_core.win32 as w32pkg
        with mock.patch.dict(sys.modules, {"recursion_core.daemon._win32_result_publish": None,
                                           "recursion_core.win32._api": fake_wapi}), \
                mock.patch.object(w32pkg, "_api", fake_wapi, create=True):
            self.assertEqual(slots._win32_create_slot_tmp(5), 99); self.assertIs(slots._unwrap_slot_handle(_Wrapper(8)), 8)
        self.assertEqual(fake_wapi._nt_open.call_args.args[:2], (5, "result.json.tmp")); opaque = object()
        self.assertEqual([slots._unwrap_slot_handle(h) for h in (sentinel, _Wrapper(9), 11)], [77, 9, 11])
        self.assertIs(slots._unwrap_slot_handle(opaque), opaque)
        self.assertIs(fp._Win32RunSlotPool, slots._Win32RunSlotPool)
        self.assertIs(fp._win32_create_slot_tmp, slots._win32_create_slot_tmp)
        self.assertIs(fp._win32_open_run_dir_under, slots._win32_open_run_dir_under)
        self.assertIs(fp._win32_close_handle, cs._win32_close_handle)
        self.assertIs(fp._win32_delete_and_close, cs._win32_delete_and_close)
    def test_hooks_patched_on_fastpath_are_honored(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv22-fp-"))
        self.addCleanup(shutil.rmtree, tmp, True); closed, deleted = [], []
        with mock.patch.object(fp, "_win32_create_slot_tmp", lambda dh: object()), \
                mock.patch.object(fp, "_win32_close_handle", closed.append), \
                mock.patch.object(fp, "_win32_delete_and_close", deleted.append):
            pool = fp._Win32RunSlotPool(lambda rid: ((tmp / rid).mkdir() or tmp / rid, True, object()), size=2)
            pool.activate()
            self.assertTrue(_wait_for(lambda: len(pool._ready) == 2)); pool.close()
        self.assertEqual((len(closed), len(deleted), list(tmp.iterdir())), (2, 2, []))

class _RecFlusher(fp._CoalescedStdoutFlusher):
    def __init__(self, **kw) -> None:
        super().__init__(**kw); self.batches: list[list[str]] = []
    def _write_batch_locked(self, batch):
        self.batches.append(list(batch)); return super()._write_batch_locked(batch)

class BoundedStdoutFlushTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gv22-flush-")); self.addCleanup(shutil.rmtree, self.tmp, True)
        self.writes, self.fail_keys, self._lock = [], set(), threading.Lock()
        def fake_write(key, payload, _opener=None):
            with self._lock: self.writes.append((key, bytes(payload)))
            return key not in self.fail_keys
        patcher = mock.patch.object(fp, "_write_stdout_safe", fake_write)
        patcher.start(); self.addCleanup(patcher.stop)
    def _flusher(self, **kw) -> _RecFlusher:
        flusher = _RecFlusher(**kw)
        self.addCleanup(flusher.close); return flusher
    def _keys(self, n):
        return [os.fspath(self.tmp / "runs" / f"run-gv22-{i}") for i in range(n)]
    @staticmethod
    def _idle(flusher) -> bool:
        with flusher._cond: return not flusher._pending and not flusher._in_flight
    def test_background_cycles_write_at_most_max_dirs_in_fifo_order(self) -> None:
        cache, gate = fp._OutputTailCache(), threading.Event()
        flusher = self._flusher(quiet_s=0.005, max_wait_s=5.0, max_dirs_per_cycle=2, on_flushed=cache.on_flushed,
                                publish_busy=lambda: not gate.is_set())  # held until every run is queued
        keys = self._keys(6); self.fail_keys.add(keys[3])
        for key in keys: flusher.enqueue(key, b"a")
        for key in keys:
            flusher.finalize_run(key, b"b", cache=cache, run_id=os.path.basename(key), total=2, lines=["ab"])
        gate.set(); self.assertTrue(_wait_for(lambda: self._idle(flusher)))
        self.assertTrue(flusher.batches and all(len(b) <= 2 for b in flusher.batches), flusher.batches)
        self.assertEqual([k for b in flusher.batches for k in b], keys, "oldest dirs first, each once")
        self.assertEqual({k: p for k, p in self.writes}, dict.fromkeys(keys, b"ab"), "per-run bytes stay in order")
        self.assertTrue(flusher.has_failed(keys[3]))
        self.assertIsNone(cache.get(os.path.basename(keys[3])), "a failed run never keeps a complete tail")
        self.assertEqual(cache.get(os.path.basename(keys[0]))["lines"], ["ab"])
        self.assertEqual(cache._pinned, {}, "every landed tail is unpinned")
        self.assertIs(flusher.drain(2.0), False, "the failure is reported once ...")
        self.assertIs(flusher.drain(2.0), True, "... and not again")
    def test_yields_to_publish_within_budget_only(self) -> None:
        flusher = self._flusher(quiet_s=0.005, max_wait_s=0.15, publish_busy=lambda: True, publish_yield_s=0.01)
        t0 = time.monotonic(); flusher.enqueue(self._keys(1)[0], b"x")
        self.assertTrue(_wait_for(lambda: self.writes))
        self.assertGreaterEqual(time.monotonic() - t0, 0.14, "yields while the deferral budget remains")
        def broken(): raise RuntimeError("probe")
        for busy in (lambda: False, broken):
            with self.subTest(busy=busy):
                self.writes.clear(); other = self._flusher(quiet_s=0.005, max_wait_s=5.0, publish_busy=busy)
                t0 = time.monotonic(); other.enqueue(self._keys(2)[1], b"y")
                self.assertTrue(_wait_for(lambda: self.writes))
                self.assertLess(time.monotonic() - t0, 4.0, "an idle or broken probe never delays to max_wait_s")
    def test_drain_flush_run_close_and_backpressure_write_everything_now(self) -> None:
        busy = lambda: True  # noqa: E731
        flusher = self._flusher(quiet_s=0.005, max_wait_s=5.0, max_dirs_per_cycle=2, publish_busy=busy); keys = self._keys(6)
        for key in keys: flusher.enqueue(key, b"d")
        time.sleep(0.05); self.assertEqual(flusher.batches, [], "busy publish: nothing written yet")
        self.assertIs(flusher.drain(3.0), True)
        self.assertEqual(flusher.batches, [keys], "an explicit drain writes every dir at once"); k1, k2 = self._keys(8)[6:]
        flusher.enqueue(k1, b"1"); flusher.enqueue(k2, b"2")
        self.assertIs(flusher.flush_run(k1), True)
        with flusher._cond:
            self.assertNotIn(k1, flusher._pending)
            self.assertEqual(flusher._first_ts, flusher._pending[k2][4], "first_ts follows the oldest queued key")
        flusher.close(); self.assertIn((k2, b"2"), self.writes)
        bp = self._flusher(quiet_s=0.005, max_wait_s=5.0, max_dirs_per_cycle=1, publish_busy=busy,
                           max_pending_runs=3, backpressure_timeout_s=2.0)
        for key in keys[:4]: self.assertIs(bp.enqueue(key, b"p"), True)
        self.assertEqual(bp.batches[0], keys[:3], "backpressure drains every queued dir, not one per cycle")
    def test_close_past_deadline_fails_closed_and_invalidates_tails(self) -> None:
        cache, entered, seen = fp._OutputTailCache(), threading.Event(), []
        def slow(key, _payload, _opener=None): seen.append(key); entered.set(); time.sleep(0.15); return True
        flusher = self._flusher(quiet_s=0.001, max_wait_s=0.002, on_flushed=cache.on_flushed)
        k1, k2 = self._keys(2); cache.put(os.path.basename(k1), 1, ["a"], pinned=True)
        with mock.patch.object(fp, "_write_stdout_safe", slow):
            self.assertTrue(flusher.enqueue(k1, b"a") and entered.wait(2.0))
            flusher.finalize_run(k2, b"b", cache=cache, run_id=os.path.basename(k2), total=1, lines=["b"])
            worker, t0 = flusher._thread, time.monotonic(); flusher.close(timeout_s=0.01)
            self.assertLess(time.monotonic() - t0, 0.08, "never blocks on the wedged worker's write lock")
            self.assertTrue(flusher.has_failed(k1) and flusher.has_failed(k2), "in-flight and queued keys fail closed")
            self.assertEqual((cache.get(os.path.basename(k1)), cache.get(os.path.basename(k2)), cache._pinned), (None, None, {}))
            worker.join(2.0)
        self.assertEqual(seen, [k1], "the dropped queued key is never written after close")
    def _held_tail(self, entered=None):
        cache = fp._OutputTailCache()
        flusher, key = self._flusher(quiet_s=5.0, max_wait_s=5.0, on_flushed=cache.on_flushed), self._keys(1)[0]
        cache.put(os.path.basename(key), 1, ["a"], pinned=True)
        return cache, flusher, key, mock.patch.object(fp, "_write_stdout_safe", _slow_write(entered))
    def _assert_failed_closed(self, cache, flusher, key, t0) -> None:
        self.assertLess(time.monotonic() - t0, 0.08, "close(timeout_s=0.01) honors its deadline")
        self.assertTrue(flusher.has_failed(key), "the unlanded write is failed closed")
        self.assertEqual((cache.get(os.path.basename(key)), cache._pinned), (None, {}), "tail invalidated and unpinned")
    def test_close_fails_closed_a_concurrent_blocked_flush_run(self) -> None:
        entered, res = threading.Event(), []; cache, flusher, key, slow = self._held_tail(entered)
        with slow:
            self.assertTrue(flusher.enqueue(key, b"a"))
            caller = threading.Thread(target=lambda: res.append(flusher.flush_run(key, timeout_s=1.0)), daemon=True)
            caller.start(); self.assertTrue(entered.wait(2.0))
            t0 = time.monotonic(); flusher.close(timeout_s=0.01)
            self._assert_failed_closed(cache, flusher, key, t0); caller.join(2.0)
        self.assertEqual((res, cache.get(os.path.basename(key))), ([False], None), "a landed write never revives the tail")
    def test_close_after_premature_worker_exit_never_writes_past_deadline(self) -> None:
        cache, flusher, key, slow = self._held_tail()
        with slow:
            self.assertTrue(flusher.enqueue(key, b"a"))
            with flusher._cond: old, flusher._thread = flusher._thread, None; flusher._cond.notify_all()
            old.join(2.0)  # the worker exited early: the key stays queued
            t0 = time.monotonic(); flusher.close(timeout_s=0.01)
            self._assert_failed_closed(cache, flusher, key, t0)
            if flusher._thread is not None: flusher._thread.join(2.0)  # the daemon drain worker, never the caller
        self.assertIsNone(cache.get(os.path.basename(key)))

def _meta_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE crossos_runs(run_id TEXT PRIMARY KEY, record_json TEXT, updated_at REAL)")
    conn.execute("CREATE TABLE crossos_run_meta(run_id TEXT PRIMARY KEY, pid INTEGER, process_create_time TEXT, "
                 "pgid INTEGER, cgroup TEXT, observed_json TEXT, result_json TEXT, exit_code INTEGER, "
                 "member_pids_json TEXT, updated_at REAL)")
    return conn

class FrozenSqliteRowTests(unittest.TestCase):
    def test_write_rows_reuses_frozen_payloads_without_json_dumps(self) -> None:
        conn, rid = _meta_db(), "run-gv22-frozen"; self.addCleanup(conn.close)
        cur = {"run_id": rid, "cgroup": f"/in-process/recursion-run-{rid}.service",
               "observed": {"state": "terminated"}, "result": {"status": "ok"}, "exit_code": 0}
        run = {"run_id": rid, "state": "running"}
        batch = [(rid, ef._freeze_meta_row(rid, cur), ef._freeze_run_record(rid, run))]
        cur["observed"]["state"], run["state"] = "CORRUPT", "CORRUPT"
        def boom(*_a, **_k): raise AssertionError("json.dumps called again")
        with mock.patch.object(ef, "json", SimpleNamespace(dumps=boom, loads=json.loads)):
            ef._write_rows(conn, batch, background=False)
            self.assertIs(ef._freeze_run_record(rid, batch[0][2]), batch[0][2])
            self.assertEqual(ef._run_record_json(rid, batch[0][2]), batch[0][2].payload)
        meta = conn.execute("SELECT observed_json, result_json, exit_code, updated_at FROM crossos_run_meta").fetchone()
        self.assertEqual((json.loads(meta[0]), json.loads(meta[1]), meta[2]), ({"state": "terminated"}, {"status": "ok"}, 0))
        self.assertIsInstance(meta[3], float)
        self.assertEqual(json.loads(conn.execute("SELECT record_json FROM crossos_runs").fetchone()[0])["state"], "running")
        ef._write_rows(conn, [(rid, {"run_id": rid, "pid": 7}, {"run_id": rid, "state": "x"})], background=False)
        self.assertEqual(conn.execute("SELECT pid FROM crossos_run_meta").fetchone()[0], 7, "plain dicts still work")
        with self.assertRaises(TypeError):
            ef._freeze_meta_row(rid, {"run_id": rid, "pid": "nope"})
    def test_enqueue_locked_state_freezes_caller_run_dict(self) -> None:
        captured = []; flusher = ef.EphemeralSqliteFlusher(threading.RLock(), lambda batch, relax: captured.extend(batch))
        run = {"run_id": "run-gv22-q", "state": "running"}
        self.assertEqual(flusher.enqueue_locked_state("run-gv22-q", {"run_id": "run-gv22-q"}, run), (True, True))
        run["state"] = "CORRUPT"
        with flusher._db_lock: flusher.flush_locked(relax=False)
        rid, _cur, frozen = captured[0]; self.assertIsInstance(frozen, ef._FrozenRunJson)
        self.assertEqual(json.loads(frozen.payload)["state"], "running"); flusher.begin_close()
    def test_registry_rows_survive_caller_mutation(self) -> None:
        if events_db.sqlite_wal_refusal() is not None: self.skipTest("host SQLite WAL refusal")
        from recursion_core.hostos.persistence import persistence_for
        tmp = tempfile.mkdtemp(prefix="gv22-reg-"); self.addCleanup(shutil.rmtree, tmp, True)
        try: reg = DurableLocalRunRegistry(persistence_for(sys.platform).verify_state_root(
            tmp, create=True, repair=True).path, defer_ephemeral_runs=True)
        except Exception as exc: self.skipTest(f"no durable registry backend here: {type(exc).__name__}")  # noqa: BLE001
        self.addCleanup(reg.close); rid = "run-gv22-mut"
        cg = f"/in-process/recursion-run-{rid}.service"
        rec = {"run_id": rid, "tenant": "p", "engine": "recursion_loop", "state": "starting", "cgroup": None,
               "started_at": 1.0, "stop": None, "start_key": None}
        reg.put(dict(reg.put(rec), state="running", cgroup=cg))
        self.assertIsInstance(reg._deferred_runs[rid], ef._FrozenRunJson)
        obs = {"state": "terminated", "detail": "in_process_ended", "unit": cg, "stop_requested": False}
        res = {"status": "ok", "detail": "done"}
        self.assertIs(reg.enqueue_ephemeral_observation(rid, observed=obs, result=res, cgroup=cg), True)
        obs["state"], res["detail"] = "CORRUPT", "CORRUPT"; reg.flush_ephemeral()
        with reg._db_lock:
            meta = reg._conn.execute("SELECT observed_json, result_json FROM crossos_run_meta WHERE run_id=?", (rid,)).fetchone()
            run_row = reg._conn.execute("SELECT record_json FROM crossos_runs WHERE run_id=?", (rid,)).fetchone()
        self.assertEqual((json.loads(meta[0])["state"], json.loads(meta[1])["detail"]), ("terminated", "done"))
        self.assertEqual(json.loads(run_row[0])["state"], "running")
        self.assertEqual(reg.get_meta(rid)["observed"]["state"], "terminated")
        self.assertIs(reg.is_terminal_inproc_no_stop(rid), True)
        cases = {"stop_pending": ({"state": "stop_pending"}, {}), "stop": ({"stop": {"requested": True}}, {}),
                 "stop_requested": ({}, {"observed": dict(obs, state="terminated", stop_requested=True)}),
                 "live": ({}, {"observed": dict(obs, state="running")}),
                 "lost_reboot": ({}, {"observed": dict(obs, state="lost_reboot")}),
                 "os_managed": ({}, {"pid": 4242}), "foreign_cgroup": ({}, {"cgroup": "/user.slice/x.service"})}
        base_rec, base_meta = dict(reg._runs[rid]), dict(reg._meta[rid], observed=dict(obs, state="terminated"))
        for name, (rec_patch, meta_patch) in cases.items():
            with self.subTest(case=name):
                reg._runs[rid], reg._meta[rid] = dict(base_rec, **rec_patch), dict(base_meta, **meta_patch)
                self.assertIs(reg.is_terminal_inproc_no_stop(rid), False)
        self.assertIs(reg.is_terminal_inproc_no_stop("run-gv22-unknown"), False)
        reg._runs[rid], reg._meta[rid] = base_rec, base_meta

class ReconcilerAndBridgeTests(unittest.TestCase):
    def test_reconcile_run_skips_only_proven_terminal_inproc(self) -> None:
        registry, kill_tree = mock.Mock(), mock.Mock(); registry.get.return_value = None
        registry.get_meta.return_value = {"cgroup": "/user.slice/recursion-run-x.service"}
        rec = CrossOSExitReconciler(registry, kill_tree, mock.Mock())
        registry.is_terminal_inproc_no_stop.return_value = True
        rec.reconcile_run("run-a"); registry.get.assert_not_called()
        kill_tree.poll_natural_exit.assert_not_called(); registry.is_terminal_inproc_no_stop.return_value = False
        rec.reconcile_run("run-a"); registry.get.assert_called_once_with("run-a")
        kill_tree.poll_natural_exit.assert_called_once_with("/user.slice/recursion-run-x.service")
    def _control(self, active, result=None):
        ctl = SimpleNamespace(daemon=None, starter=SimpleNamespace(results={}, active=lambda rid: active[0]))
        ctl._row = lambda rid: SimpleNamespace(state="terminated", detail="in_process_ended", unit="u", stop_requested=False)
        def observe(run, *, full):
            run["observed"] = {"state": "terminated", "detail": "in_process_ended", "unit": "u", "stop_requested": False}
            run["recorded_state"], run["state"] = run["state"], "ended"
            if result[0] is not None: run["result"] = dict(result[0])
            run["output"] = {"bytes": 3, "lines": ["x"], "complete": True}
        ctl._observe = observe; return ctl
    def test_early_daemon_termination_is_still_publishing(self) -> None:
        rid = "run-gv22-pub"; active, result = [True], [None]
        ctl = self._control(active, result)
        fresh = lambda: {"run_id": rid, "cgroup": f"/in-process/recursion-run-{rid}.service", "state": "running"}  # noqa: E731
        run = fresh(); fb._observe_started_run(ctl, run)
        self.assertEqual((run["state"], run["observed"]["state"], run["observed"]["detail"], run["output"]["complete"]),
                         ("running", "running", "in_process_publishing", False))
        self.assertNotIn("recorded_state", run)
        result[0] = {"status": "ok"}; run = fresh()
        fb._observe_started_run(ctl, run)
        self.assertEqual((run["state"], run["observed"]["detail"], run["output"]["complete"]), ("ended", "in_process_ended", True))
        result[0], active[0] = None, False
        run = fresh(); fb._observe_started_run(ctl, run)
        self.assertEqual(run["state"], "ended")
        result[0], active[0], ctl.api = None, True, SimpleNamespace(call=lambda m, p: {"code": "ok", "runs": [fresh()]})
        listed = fb.dispatch_run_api(ctl, "run.list", {})["runs"][0]
        self.assertEqual((listed["state"], listed["observed"]["detail"]), ("running", "in_process_publishing"))
    def test_crossos_observe_holds_and_reobserves_a_late_outcome_once(self) -> None:
        rid = "run-gv22-race"
        fresh = lambda: {"run_id": rid, "cgroup": f"/in-process/recursion-run-{rid}.service", "state": "running"}  # noqa: E731
        def control(on_active):  # the real DaemonControl._observe over a stub row/result; active() runs the race
            st = {"row": ("terminated", "in_process_ended", False), "result": None}
            ctl = object.__new__(fp.CrossOSDaemonControl)
            ctl._row = lambda _r: SimpleNamespace(state=st["row"][0], detail=st["row"][1], unit="u", stop_requested=st["row"][2])
            ctl._result, ctl.starter = lambda _r: st["result"], SimpleNamespace(results={}, active=lambda _r: on_active(st))
            return ctl
        def published(st): st["result"] = {"status": "ok", "code": "ok", "detail": "done"}; return False
        def failed(st): st["row"] = ("terminated", "result_publish_failed", False); return False
        control(lambda st: True)._observe(run := fresh(), full=False)  # run.list and _run_observers path
        self.assertEqual((run["state"], run["observed"]["detail"]), ("running", "in_process_publishing"))
        for on_active, want in ((published, ("in_process_ended", "ok")), (failed, ("result_publish_failed", None))):
            with self.subTest(want=want):
                control(on_active)._observe(run := fresh(), full=False)
                self.assertEqual((run["state"], run["recorded_state"], run["observed"]["detail"],
                                  (run.get("result") or {}).get("status")), ("ended", "running", *want))
    @staticmethod
    def _xctl(st):  # the real CrossOSDaemonControl._observe over a stub row/result/output, run.status and run.list
        ctl = object.__new__(fp.CrossOSDaemonControl)
        ctl.daemon, ctl._output = None, lambda _r, live: {"bytes": 3, "lines": ["x"], "complete": not live}
        ctl._row = lambda _r: SimpleNamespace(state=st["row"][0], detail=st["row"][1], unit=st["unit"], stop_requested=False)
        ctl._result, ctl.api = lambda _r: st["result"], SimpleNamespace(call=lambda m, p: {"code": "ok", "runs": [st["fresh"]()]})
        ctl.starter = SimpleNamespace(results={}, is_inproc_publishing=lambda r: st["pub"](st), active=lambda r: st["act"](st))
        return ctl
    def _status_and_list(self, ctl, st):
        status = st["fresh"](); fb._observe_started_run(ctl, status)
        return status, fb.dispatch_run_api(ctl, "run.list", {})["runs"][0]
    def test_premature_polled_result_is_held_until_the_publish_commits(self) -> None:
        rid = "run-gv22-early"; unit = f"/in-process/recursion-run-{rid}.service"
        for row in (("running", "in_process"), ("terminated", "in_process_ended")):
            st = {"row": row, "unit": unit, "result": {"status": "ok", "code": "ok", "detail": "done"}, "pub": lambda s: True,
                  "act": lambda s: True, "fresh": lambda: {"run_id": rid, "cgroup": unit, "state": "running"}}
            ctl = self._xctl(st)
            with self.subTest(row=row):
                for run in self._status_and_list(ctl, st):  # result.json is on disk before the publish commits
                    self.assertEqual((run["state"], run["observed"]["detail"], "result" in run),
                                     ("running", "in_process_publishing", False))
                    self.assertIs(run.get("output", {"complete": False})["complete"], False)
                st["pub"] = lambda s: False
                for run in self._status_and_list(ctl, st): self.assertEqual(run["result"]["status"], "ok", "committed")
    def test_launch_intent_without_cgroup_is_held_then_rechecked(self) -> None:
        rid = "run-gv22-intent"; unit = f"/in-process/recursion-run-{rid}.service"
        for via in ("is_inproc_publishing", "active"):
            st = {"row": ("terminated", "in_process_ended"), "unit": unit, "result": None, "pub": lambda s: True,
                  "act": lambda s: True, "fresh": lambda: {"run_id": rid, "cgroup": None, "state": "starting"}}
            ctl = self._xctl(st)
            if via == "active": del ctl.starter.is_inproc_publishing  # the active() fallback
            with self.subTest(via=via):
                for run in self._status_and_list(ctl, st):
                    self.assertEqual((run["state"], run["observed"]["state"], run["observed"]["detail"], "recorded_state" in run),
                                     ("running", "running", "in_process_publishing", False))
                def landed(s): s["result"] = {"status": "ok", "code": "ok", "detail": "done"}; return False
                st["pub"] = st["act"] = landed  # the worker finishes: its result lands after the observation
                for run in self._status_and_list(ctl, st):
                    self.assertEqual((run["state"], run["result"]["status"]), ("ended", "ok"), "late outcome re-observed")
    def test_dispatch_skips_uuid_without_workspace_and_restores_ctx(self) -> None:
        seen = []; notify = mock.Mock()
        ctl = SimpleNamespace(starter=SimpleNamespace(supports_workspace_dir=True, failures={}),
                              _starts_lock=threading.Lock(), _starts_in_flight=0,
                              api=SimpleNamespace(call=lambda m, p: seen.append(getattr(fb._START_CTX, "workspace", None))
                                                  or {"code": "started"}),
                              _flight_pre_start_observers=SimpleNamespace(notify=notify),
                              _run_observers=SimpleNamespace(notify=mock.Mock()),
                              _flight_observers=SimpleNamespace(notify=mock.Mock()))
        fb._START_CTX.workspace = "outer"; self.addCleanup(setattr, fb._START_CTX, "workspace", None)
        for ws_hint, uuid_calls in ((None, 0), ("/ws", 1)):
            with self.subTest(ws_hint=ws_hint), \
                    mock.patch.object(fb, "_extract_start_api_params", lambda p, w=ws_hint: (dict(p), w, None)), \
                    mock.patch.object(fb, "_reserve_start_key_workspace", lambda c, p, w: (None, w, None)), \
                    mock.patch.object(fb, "_finalize_start_key_workspace", lambda *a: None), \
                    mock.patch.object(fb.uuid, "uuid4", wraps=fb.uuid.uuid4) as spy:
                notify.reset_mock()
                self.assertEqual(fb.dispatch_run_api(ctl, "run.start", {"engine": "recursion_loop"})["code"], "started")
                self.assertEqual((spy.call_count, seen[-1], fb._START_CTX.workspace), (uuid_calls, ws_hint, "outer"))
                self.assertEqual(notify.call_count, 2 * uuid_calls)

class _FakeSock:
    def __init__(self, chunks, timeout=None):
        self.chunks, self.timeouts, self._t = list(chunks), [], timeout
    def recv(self, n):
        if not self.chunks: return b""
        c = self.chunks.pop(0)
        if len(c) > n: self.chunks.insert(0, c[n:]); c = c[:n]
        return c
    def settimeout(self, t): self.timeouts.append(t)
    def gettimeout(self): return self._t

def _raw(body: bytes) -> bytes: return fr.HEADER.pack(len(body)) + body

class MethodTableRegisteredCacheTests(unittest.TestCase):
    def test_cached_tuple_and_invalidation(self) -> None:
        table = methods.MethodTable(); empty = table.registered()
        self.assertIsInstance(empty, tuple); self.assertEqual(empty, ())
        self.assertIs(table.registered(), empty)
        table.register('surface.prefs.set', lambda ctx, p: {'code': 'ok'}, tenant=methods.INSTALL_TENANT)
        table.register('session.turn', lambda ctx, p: {'code': 'ok'}, tenant=lambda pr, p: 't1')
        got = table.registered(); self.assertIsNot(got, empty)
        self.assertEqual(got, ('session.turn', 'surface.prefs.set'))
        self.assertIsInstance(got, tuple); self.assertIs(table.registered(), got)
        self.assertIn('session.turn', got); self.assertNotIn('session.list', got)
        self.assertNotIn([], got)  # unhashable probe: tuple semantics, no TypeError
        self.assertEqual((got[0], list(got)), ('session.turn', ['session.turn', 'surface.prefs.set']))

class FramingFastPathParityTests(unittest.TestCase):
    F1 = fr.encode_frame({"id": 1, "x": "a"}); F2 = fr.encode_frame({"id": "two", "x": "b"})
    def _both(self, chunks):
        out = []
        for reader in ("buffered", "fast"):
            sock, buf = _FakeSock(chunks), bytearray()
            try:
                if reader == "buffered":
                    msg = fr.read_frame_buffered(sock, buf, deadline=time.monotonic() + 5.0)
                else:
                    msg = lth._read_frame_fast(sock, buf, max_bytes=fr.MAX_FRAME_BYTES, timeout_s=5.0)[0]
                out.append(("ok", msg, bytes(buf)))
            except FrameError as exc:
                out.append(("err", str(exc), bytes(buf)))
        self.assertEqual(out[0], out[1]); return out[0]
    def test_exact_fragmented_and_pipelined(self) -> None:
        self.assertEqual(self._both([self.F1]), ("ok", {"id": 1, "x": "a"}, b""))
        self.assertEqual(self._both([self.F1[:2], self.F1[2:]])[1], {"id": 1, "x": "a"})
        self.assertEqual(self._both([self.F1[:6], self.F1[6:]])[1], {"id": 1, "x": "a"})
        self.assertEqual(self._both([self.F1 + self.F2]), ("ok", {"id": 1, "x": "a"}, self.F2))
        sock, buf = _FakeSock([self.F1 + self.F2]), bytearray()
        for want in ({"id": 1, "x": "a"}, {"id": "two", "x": "b"}):
            self.assertEqual(lth._read_frame_fast(sock, buf, max_bytes=fr.MAX_FRAME_BYTES, timeout_s=5.0), (want, False))
        self.assertEqual((bytes(buf), sock.timeouts), (b"", []))
    def test_refusals(self) -> None:
        cases = ((_raw(b'{"a":1,"a":2}'), "frame_not_json"), (_raw(b'{"a":NaN}'), "frame_not_json"),
                 (_raw(b'{"a":Infinity}'), "frame_not_json"), (_raw(b'{"a":"\\ud800"}'), "frame_not_json"),
                 (_raw(b'[1]'), "frame_not_object"),
                 (fr.HEADER.pack(fr.MAX_FRAME_BYTES + 1) + b"{}", "frame_too_large"))
        for raw, code in cases:
            with self.subTest(code=code, raw=raw[:16]):
                kind, detail, rest = self._both([raw]); self.assertEqual((kind, detail), ("err", code))
                if code == "frame_too_large": self.assertEqual(rest, b"")
    def test_eof_truncation_and_try_decode_chunk(self) -> None:
        self.assertEqual(self._both([]), ("ok", None, b""))
        self.assertEqual(self._both([self.F1[:5]])[:2], ("err", "frame_truncated")); buf = bytearray()
        self.assertEqual(fr.try_decode_chunk(self.F1 + self.F2[:3], buf), (True, {"id": 1, "x": "a"}))
        self.assertEqual(bytes(buf), self.F2[:3]); buf2 = bytearray()
        self.assertEqual(fr.try_decode_chunk(self.F1[:3], buf2), (False, None)); self.assertEqual(bytes(buf2), self.F1[:3])
    def test_partial_and_nonblocking_fall_back_to_bounded_read(self) -> None:
        sock, buf = _FakeSock([self.F1[:3], self.F1[3:]]), bytearray()
        self.assertEqual(lth._read_frame_fast(sock, buf, max_bytes=fr.MAX_FRAME_BYTES, timeout_s=5.0),
                         ({"id": 1, "x": "a"}, True))
        self.assertTrue(sock.timeouts and all(0 < t <= 5.0 for t in sock.timeouts))
        sock, buf = _FakeSock([self.F1[2:]]), bytearray(self.F1[:2])
        self.assertEqual(lth._read_frame_fast(sock, buf, max_bytes=fr.MAX_FRAME_BYTES, timeout_s=5.0, nonblocking=True),
                         ({"id": 1, "x": "a"}, True))
        self.assertTrue(sock.timeouts, "a timeout is configured before the recv")

class ConnWorkerPoolQosTests(unittest.TestCase):
    def test_qos_applied_once_per_worker_lifetime_and_failures_tolerated(self) -> None:
        import recursion_core.daemon._win32_qos as qos; calls, done = [], threading.Event()
        pool = lth._ConnWorkerPool(max_idle=1, idle_timeout_s=5.0)
        with mock.patch.object(qos, "apply_win32_worker_qos", lambda **kw: calls.append(kw), create=True):
            for _ in range(3):
                done.clear(); pool.submit(done.set)
                self.assertTrue(done.wait(2.0)); _wait_for(lambda: bool(pool._idle), 2.0)
            for t in pool.close_and_list(): t.join(2.0)
        self.assertEqual(calls, [{"elevate_priority": True}])
        def boom(**kw): raise OSError("denied")
        with mock.patch.object(qos, "apply_win32_worker_qos", boom, create=True):
            lth._apply_worker_qos()
    def test_missing_qos_helper_is_tolerated(self) -> None:
        with mock.patch.dict(sys.modules, {"recursion_core.daemon._win32_qos": None}):
            lth._apply_worker_qos(); pool, done = lth._ConnWorkerPool(max_idle=0), threading.Event()
            pool.submit(done.set); self.assertTrue(done.wait(2.0))
            for t in pool.close_and_list(): t.join(2.0)

class LoopbackServeOneNonblockingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close); self.addCleanup(self.b.close)
        self.a.setblocking(False); self.b.settimeout(2.0)
        srv = object.__new__(_LoopbackAuthServer); srv._idle_timeout_s, srv._max_frame_bytes = 2.0, fr.MAX_FRAME_BYTES
        srv._handler = lambda req, conn: {"ok": True, "result": {"code": "ok", "x": req.get("x")}}
        self.srv, self.buf = srv, bytearray()
    def _serve(self):
        select.select([self.a], (), (), 2.0); return self.srv._serve_one(self.a, None, self.buf, False, nonblocking=True)
    def _reply(self):
        return fr.read_frame(self.b, deadline=time.monotonic() + 2.0)
    def test_normal_pipelined_and_fragmented(self) -> None:
        self.b.sendall(fr.encode_frame({"id": 7, "x": "a"}))
        self.assertEqual(self._serve(), (True, False)); reply = self._reply()
        self.assertEqual((reply["id"], reply["result"]["x"], self.a.gettimeout()), (7, "a", 0.0))
        self.b.sendall(fr.encode_frame({"id": 1, "x": "a"}) + fr.encode_frame({"id": 2, "x": "b"}))
        self.assertEqual(self._serve(), (True, False)); self.assertTrue(self.buf)
        self.assertEqual(self.srv._serve_one(self.a, None, self.buf, False, nonblocking=True), (True, False))
        self.assertEqual([self._reply()["id"], self._reply()["id"]], [1, 2])
        frame = fr.encode_frame({"id": 3, "x": "c"}); self.b.sendall(frame[:3])
        timer = threading.Timer(0.05, self.b.sendall, args=(frame[3:],))
        timer.start(); self.addCleanup(timer.cancel)
        self.assertEqual(self._serve(), (True, False))
        self.assertEqual((self._reply()["id"], self.a.gettimeout()), (3, 0.0))
        self.assertEqual(self.srv._serve_one(self.a, None, self.buf, False, nonblocking=True), (True, False),
                         "a spurious wakeup returns to select")
    def test_invalid_json_and_clean_close(self) -> None:
        self.b.sendall(_raw(b"{x}")); self.assertFalse(self._serve()[0])
        self.assertEqual(self._reply()["error"]["code"], "request_invalid")
    def test_clean_close(self) -> None:
        self.b.shutdown(socket.SHUT_WR); self.assertEqual(self._serve(), (False, False))

class LocalUdsReaderTimeoutTests(unittest.TestCase):
    def _reader(self, sock, deadline_at=None):
        return local_uds._BoundedSocketReader(sock, local_uds.StreamLimits(), time.monotonic, None, deadline_at)
    def test_initial_timeout_and_tightening(self) -> None:
        poll = local_uds.StreamLimits().read_poll_s
        sock = _FakeSock([b"data"], timeout=poll); reader = self._reader(sock)
        self.assertEqual(reader._last_timeout, poll); self.assertTrue(reader._fill())
        self.assertEqual(sock.timeouts, [], "a pooled socket already at read_poll_s is not re-armed")
        for value in (None, 0, 0.0, -1.0, True, float("inf"), float("nan"), "x"):
            with self.subTest(value=value):
                self.assertIsNone(self._reader(_FakeSock([], timeout=value))._last_timeout)
        broken = mock.Mock(); broken.gettimeout.side_effect = OSError("closed")
        self.assertIsNone(self._reader(broken)._last_timeout)
        sock = _FakeSock([b"data"], timeout=2.0); self.assertTrue(self._reader(sock)._fill())
        self.assertEqual(sock.timeouts, [poll]); sock2 = _FakeSock([b"data"], timeout=poll)
        self.assertTrue(self._reader(sock2, deadline_at=time.monotonic() + 0.02)._fill())
        self.assertEqual(len(sock2.timeouts), 1); self.assertLess(sock2.timeouts[0], poll)
        sock3 = _FakeSock([b"data"], timeout=poll + 0.004)  # e.g. a pooled 54 ms socket with a 50 ms poll
        self.assertEqual((self._reader(sock3)._fill(), sock3.timeouts), (True, [poll]), "any tightening is applied")

class LateWorkerAndPublishFailureTests(unittest.TestCase):
    def test_late_conn_worker_keeps_wake_r_until_it_exits(self) -> None:
        srv, wake_r = _bare_srv(self); (a, b), release = socket.socketpair(), threading.Event()
        for s in (a, b): self.addCleanup(s.close)
        srv._conns = {a}
        worker = threading.Thread(target=lambda: (release.wait(5.0), srv._release_wake_user(worker, a)), daemon=True)
        srv._workers = {worker}; worker.start()
        srv.close(release_lock=False)
        self.assertEqual((worker.is_alive(), srv._wake_r is wake_r, wake_r.fileno() != -1), (True, True, True),
                         "a worker alive past the join deadline still selects on _wake_r")
        release.set(); worker.join(2.0)
        self.assertEqual((srv._wake_r, wake_r.fileno(), srv._wake_users, srv._workers), (None, -1, 0, set()))
    def test_selector_emfile_and_cleanup_errors_still_release_wake_users(self) -> None:
        emfile = mock.patch.object(lt.selectors, "DefaultSelector", side_effect=OSError(24, "too many open files"))
        srv, wake_r = _bare_srv(self); srv._sock = mock.Mock()
        with emfile, self.assertRaises(OSError): srv._accept_loop()
        self.assertEqual(srv._wake_users, 0, "accept loop: DefaultSelector EMFILE still releases its wake user")
        srv.close(release_lock=False); self.assertEqual((srv._wake_r, wake_r.fileno()), (None, -1))
        srv, wake_r = _bare_srv(self, wake_users=2)
        (a, b) = socket.socketpair(); self.addCleanup(b.close)
        srv._conns = {a}; self.assertTrue(srv._slots.acquire(blocking=False))
        with emfile, mock.patch.object(lt, "sys", SimpleNamespace(platform="linux")): srv._serve(a, None, b"")
        self.assertEqual((srv._wake_users, srv._conns, a.fileno(), srv._slots.acquire(blocking=False)), (1, set(), -1, True))
        srv._release_wake_user(); srv.close(release_lock=False)
        self.assertEqual((srv._wake_users, srv._wake_r, wake_r.fileno()), (0, None, -1), "POSIX _serve EMFILE too")
        srv, wake_r = _bare_srv(self); srv._sock, dropped = mock.Mock(), []
        srv._auth_stage = {i: SimpleNamespace(stage_id=i, deadline=time.monotonic() + 60.0) for i in (1, 2)}
        bad = mock.Mock(select=lambda _t: srv._stop.set() or [], close=mock.Mock(side_effect=RuntimeError("close")))
        def drop(staged, _sel, _reason=None): dropped.append(staged.stage_id); raise RuntimeError("drop")
        with mock.patch.object(lt.selectors, "DefaultSelector", lambda: bad), mock.patch.object(srv, "_drop_auth", drop), \
                self.assertRaises(RuntimeError):
            srv._accept_loop()
        self.assertEqual((dropped, bad.close.call_count, srv._wake_users), ([1, 2], 1, 0), "a failing drop or close")
        srv.close(release_lock=False); self.assertEqual(wake_r.fileno(), -1)
    def test_stalled_tmp_create_never_hands_off_dh_and_closes_both_itself(self) -> None:
        gate, entered, closed, deleted = threading.Event(), threading.Event(), [], []
        def stalled(_dh): entered.set(); gate.wait(5.0); return 77
        with _stalled_tmp(stalled, closed, deleted) as w:
            w.start_async_dir_prep(); self.assertTrue(entered.wait(2.0))
            self.assertEqual(w.take_result_handles(), (None, None), "times out without handing off dh")
            self.assertEqual((closed, deleted), ([], []), "dh is never closed under the running create")
            gate.set(); self.assertTrue(_wait_for(lambda: (closed, deleted) == ([55], [77])), "the late hop releases both, once")
            self.assertEqual(w.take_result_handles(), (None, None))
    def test_concurrent_timeouts_keep_deferred_close_and_base_exception_never_leaks(self) -> None:
        for boom in (False, True):
            gate, entered, closed, deleted, errors, barrier = threading.Event(), threading.Event(), [], [], [], threading.Barrier(2)
            def stalled(_dh, boom=boom):
                entered.set(); gate.wait(5.0)
                if boom: raise KeyboardInterrupt
                return 77
            def submit(fn):  # a private prep thread: the BaseException is recorded, never kills a shared worker
                def body():
                    try: fn()
                    except BaseException as exc: errors.append(type(exc))  # noqa: BLE001
                threading.Thread(target=body, daemon=True).start()
            with self.subTest(boom=boom), _stalled_tmp(stalled, closed, deleted, 0.05, submit) as w:
                w.start_async_dir_prep(); self.assertTrue(entered.wait(2.0))
                out = []
                callers = [threading.Thread(target=lambda f=f: (barrier.wait(2.0), out.append(f()))) for f in
                           (w.take_result_handles, w.close_result_handles)]
                for t in callers: t.start()
                for t in callers: t.join(2.0)
                self.assertEqual((sorted(map(str, out)), w._dh_close_deferred, closed, deleted), (["(None, None)", "None"], True, [], []),
                                 "a second timed-out waiter never clears the deferred close")
                gate.set()
                self.assertTrue(_wait_for(lambda: (closed, deleted) == ([55], [] if boom else [77])), (closed, deleted))
                self.assertTrue(_wait_for(lambda: not w._tmp_busy and not w._dh_close_deferred), "reset even on BaseException")
                self.assertTrue(_wait_for(lambda: errors == ([KeyboardInterrupt] if boom else [])), errors)
    def test_mark_publish_failed_and_reconcile_keep_the_detail(self) -> None:
        rid, reg, obs = "run-gv22-pubfail", mock.Mock(), mock.Mock(); daemon = SimpleNamespace(registry=reg)
        launcher = ipl.InProcessLoopLauncher(daemon=daemon, manager=SimpleNamespace(_observations=obs))
        self.addCleanup(launcher.close)
        launcher.mark_publish_failed(rid); launcher.mark_publish_failed("../not-a-run")
        for target in (reg, obs): target.state.assert_called_once_with(rid, "terminated", "result_publish_failed")
        run = SimpleNamespace(run_id=rid, state="terminated", detail="result_publish_failed", stop_requested=False)
        self.assertIs(ipl.in_process_reconcile(daemon, run, cgroup=f"/in-process/recursion-run-{rid}.service"), True)
        self.assertEqual(reg.state.call_count, 1, "never rewritten back to in_process_ended")
    def test_sticky_publish_failure_outlives_live_workers_and_late_finalize(self) -> None:
        for stop in (False, True):
            reg, rid = mock.Mock(), f"run-gv22-sticky-{int(stop)}"; daemon = SimpleNamespace(registry=reg)
            launcher = ipl.InProcessLoopLauncher(daemon=daemon); self.addCleanup(launcher.close)
            handle, worker = launcher(run_id=rid), threading.Thread(target=lambda: None)
            handle.track_worker(worker); launcher.release(rid)  # deferred: a tracked tool worker is still live
            launcher.mark_publish_failed(rid)
            run = SimpleNamespace(run_id=rid, state="running", detail="in_process", stop_requested=stop)
            with self.subTest(stop=stop):
                self.assertIs(ipl.in_process_reconcile(daemon, run), True)
                self.assertEqual((handle.is_running, reg.state.call_args.args), (True, (rid, "terminated", "result_publish_failed")))
                handle.worker_done(worker)  # the delayed _finalize_run
                self.assertEqual([c.args[2] for c in reg.state.call_args_list],
                                 ["in_process", "result_publish_failed", "result_publish_failed", "result_publish_failed"])
                self.assertIsNone(launcher.get_active_handle(rid))
    def test_read_only_sqlite_keeps_publish_failure_in_memory_and_reconcile_corrects_stale_rows(self) -> None:
        rid, reg = "run-gv22-ro", CrossOSDaemonRegistry(_ReadOnlyMeta()); daemon = SimpleNamespace(registry=reg)
        launcher = ipl.InProcessLoopLauncher(daemon=daemon); self.addCleanup(launcher.close)
        launcher(run_id=rid); launcher.release(rid)  # finalized: in_process_ended, held in _in_mem (no result yet)
        ended = reg.get(rid); self.assertEqual((ended.state, ended.detail), ("terminated", "in_process_ended"))
        with self.assertLogs("recursion_core.daemon.launcher", "ERROR"): launcher.mark_publish_failed(rid)  # write raises
        self.assertEqual((launcher.is_publish_failed(rid), reg._in_mem[rid].state, reg._in_mem[rid].detail),
                         (True, "terminated", "result_publish_failed"))
        stale = SimpleNamespace(run_id=rid, state="terminated", detail="in_process_ended", stop_requested=False)
        reg._in_mem[rid] = ended  # the stale pre-pin row a sweep may still hold
        with self.assertLogs("recursion_core.daemon.launcher", "ERROR"): self.assertIs(ipl.in_process_reconcile(daemon, stale), True)
        self.assertEqual((reg.get(rid).state, reg.get(rid).detail), ("terminated", "result_publish_failed"))
        launcher._publish_failed.clear(); launcher._pf_order.clear()  # a restarted launcher: the row alone keeps it
        kept = SimpleNamespace(run_id=rid, state="terminated", detail="result_publish_failed", stop_requested=False)
        self.assertIs(ipl.in_process_reconcile(daemon, kept, cgroup=f"/in-process/recursion-run-{rid}.service"), True)
        self.assertEqual(reg.get(rid).detail, "result_publish_failed")

def _old_is_canonical_loopback(host):
    lowered = host.lower()
    if lowered.startswith("[") and lowered.endswith("]"):
        addr = eb._parse_ip(lowered[1:-1]); return isinstance(addr, ipaddress.IPv6Address) and addr.is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost": return True
    addr = eb._parse_ip(bare); return isinstance(addr, ipaddress.IPv4Address) and addr.is_loopback

class EgressLoopbackReuseTests(unittest.TestCase):
    HOSTS = ("127.0.0.1", "127.0.0.1.", "127.0.0.1..", "[::1]", "[127.0.0.1]", "localhost", "localhost.",
             "localhost..", "169.254.169.254", "LOCALHOST", "[::2]", "10.0.0.1")
    def _eval_egress(self, url, env=None):
        try:
            t = eb.validate_egress(url, env=env or {}); return ("ok", t.transport, t.resolved_ips, t.proxy_required)
        except eb.EgressRefused as exc:
            return ("refused", exc.cause)
    def test_direct_and_validate_egress_parity(self) -> None:
        for host in self.HOSTS:
            with self.subTest(host=host):
                self.assertEqual(eb._is_canonical_loopback(host), _old_is_canonical_loopback(host))
        envs = (None, {"HTTP_PROXY": "http://u:secretpw@proxy.local:8080"}, {"HTTP_PROXY": "http://10.0.0.5:3128"})
        for host in self.HOSTS:
            for env in envs:
                url = f"http://{host}:8080/v1"
                with self.subTest(url=url, env=env):
                    new = self._eval_egress(url, env)
                    with mock.patch.object(eb, "_is_canonical_loopback", lambda h, **kw: _old_is_canonical_loopback(h)):
                        old = self._eval_egress(url, env)
                    self.assertEqual(new, old)
    def test_canonical_ip_parsed_once(self) -> None:
        for url in ("http://127.0.0.1:8080/v1", "http://[::1]:8080/v1"):
            with self.subTest(url=url), mock.patch.object(eb, "_parse_ip", wraps=eb._parse_ip) as spy:
                eb.validate_egress(url, env={}); self.assertEqual(spy.call_count, 1)

if __name__ == "__main__":
    unittest.main()
