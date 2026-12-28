"""Regression tests for pairing, host locks, and recorder state transitions."""

import os
import stat
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from recursion_core.events import turnlog
from recursion_core.hostos import persistence as host
from recursion_core.remote import pairing as pair
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount, StaleGeneration, View
from recursion_core.win32.fake import RecordingFake
from recursion_core.workspace import flight_recorder as flight

_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)


class UnhashableText(str):
    __hash__ = None


class Count(int):
    pass


class PairingTests(unittest.TestCase):
    def test_exact_positive_limits(self):
        for factory, keys in ((pair.AttemptLimiter, ("per_source", "overall", "max_sources")),
                              (pair.OfferBook, ("max_open", "max_wrong"))):
            for key in keys:
                for value in (True, Count(1), 1.5, 0, -1, None):
                    with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                        factory(**{key: value})

    def test_window_is_finite_and_positive(self):
        for value in (True, 0, -1, float("nan"), float("inf"), None, "3"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pair.AttemptLimiter(window_s=value)
        self.assertEqual(pair.AttemptLimiter(window_s=0.25).window_s, 0.25)

    def test_invalid_offer_clock_preserves_offer_and_attempts(self):
        clock = Mock(return_value=0)
        book = pair.OfferBook(clock=clock)
        offer = book.issue(scopes=["read"], label="tablet")
        for now in (True, float("nan"), float("inf"), -float("inf"), None):
            clock.return_value = now
            for fn, args, kwargs in (
                (book.issue, (), dict(scopes=["read"], label="phone")),
                (book.redeem, (offer.offer_id, offer.code), dict(source="peer")),
                (book.redeem, (offer.offer_id, "wrong"), dict(source="peer")),
                (book.state, (offer.offer_id,), {}),
                (book.cancel, (offer.offer_id,), {}),
            ):
                with self.subTest(now=now, method=fn.__name__), self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
                    fn(*args, **kwargs)
        self.assertEqual(list(book._offers), [offer.offer_id])
        self.assertEqual(book._offers[offer.offer_id].wrong, 0)
        self.assertFalse(book.limiter._all)
        clock.return_value = 1
        self.assertEqual(book.redeem(offer.offer_id, offer.code, source="peer").redeemed_at, 1)

    def test_offer_deadline_must_advance_and_stay_finite(self):
        for ttl in (1.0, sys.float_info.max):
            book = pair.OfferBook(clock=lambda: sys.float_info.max, ttl_s=ttl)
            with self.subTest(ttl=ttl), self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
                book.issue(scopes=["read"], label="tablet")
            self.assertFalse(book._offers)

    def test_bad_assertion_times_do_not_issue_or_consume(self):
        clock = Mock(return_value=1)
        book = pair.AssertionBook(clock=clock)
        token = book.issue("run")
        for now in (float("nan"), False, float("inf"), None):
            clock.return_value = now
            with self.subTest(now=now), self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
                book.issue("run")
            with self.subTest(now=now), self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
                book.accept(token, "run")
        self.assertEqual(list(book._by_id), [token])
        clock.return_value = 2
        book.accept(token, "run")

    def test_assertion_expiry_must_advance_on_issue_and_accept(self):
        book = pair.AssertionBook(clock=lambda: 2)
        token = book.issue("run")
        for ttl in (float("inf"), 0):
            with self.subTest(ttl=ttl), patch.object(pair, "DANGEROUS_ASSERTION_TTL_S", ttl):
                with self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
                    book.accept(token, "run")
                self.assertFalse(book._by_id[token].used)
        book.clock = lambda: sys.float_info.max
        with self.assertRaisesRegex(pair.PairingRefused, "clock_invalid"):
            book.issue("run")
        self.assertEqual(list(book._by_id), [token])

    def test_invalid_attempt_does_not_prune_or_record(self):
        for method in ("allow", "record_failure"):
            for source, now, error in (([], 100, TypeError), (UnhashableText("peer"), 100, TypeError),
                                       (1, 100, TypeError), ("peer", float("inf"), ValueError),
                                       ("peer", float("nan"), ValueError), ("peer", True, ValueError)):
                with self.subTest(method=method, source=source, now=now):
                    limiter = pair.AttemptLimiter(window_s=2)
                    limiter.record_failure("peer", 1)
                    with self.assertRaises(error):
                        getattr(limiter, method)(source, now)
                    self.assertEqual(list(limiter._all), [1])
                    self.assertEqual({k: list(v) for k, v in limiter._by_source.items()}, {"peer": [1]})

    def test_history_is_bounded_and_pruned_on_insert(self):
        limiter = pair.AttemptLimiter(per_source=2, overall=3, window_s=10)
        for now in range(8):
            limiter.record_failure("a", now)
        self.assertEqual(list(limiter._all), [5, 6, 7])
        self.assertEqual(list(limiter._by_source["a"]), [6, 7])
        limiter.record_failure("a", 17)
        self.assertEqual(list(limiter._all), [17])
        self.assertEqual(list(limiter._by_source["a"]), [17])

    def test_prune_empty_source_even_when_global_limit_reached(self):
        limiter = pair.AttemptLimiter(overall=1, window_s=5)
        limiter.record_failure("old", 0)
        limiter.record_failure("new", 4)
        self.assertFalse(limiter.allow("old", 5))
        self.assertEqual(list(limiter._by_source), ["new"])
        self.assertTrue(limiter.allow("new", 9))
        self.assertFalse(limiter._by_source)

    def test_shared_limiter_serializes_books(self):
        count = 8
        gate = threading.Barrier(count, timeout=10)
        limiter = pair.AttemptLimiter(overall=3)
        books = [pair.OfferBook(clock=lambda: 1, limiter=limiter) for _ in range(count)]

        def attempt(i):
            gate.wait()
            try:
                books[i].redeem("absent", "bad", source=str(i))
            except pair.PairingRefused as exc:
                return exc.code

        with ThreadPoolExecutor(count) as pool:
            results = list(pool.map(attempt, range(count)))
        self.assertCountEqual(results, ["pairing_code_invalid"] * 3 + ["pairing_rate_limited"] * (count - 3))
        self.assertTrue(all(book._lock is limiter._lock for book in books))
        self.assertEqual(len(limiter._all), 3)

    def test_direct_calls_hold_limiter_lock_while_pruning(self):
        limiter = pair.AttemptLimiter()
        observed = []
        prune = limiter._prune

        def probe():
            if limiter._lock.acquire(blocking=False):
                limiter._lock.release()
                return False
            return True

        with ThreadPoolExecutor(1) as pool:
            def checked(times, now):
                observed.append(pool.submit(probe).result(10))
                prune(times, now)

            with patch.object(limiter, "_prune", checked):
                limiter.record_failure("peer", 0)
                self.assertTrue(limiter.allow("peer", 1))
        self.assertEqual(observed, [True] * 4)

    def test_concurrent_direct_updates_keep_both_bounds(self):
        workers = 8
        gate = threading.Barrier(workers, timeout=10)
        limiter = pair.AttemptLimiter(per_source=5, overall=19)

        def record(i):
            gate.wait()
            for _ in range(100):
                limiter.record_failure(str(i % 2), 2)
                limiter.allow(str(i % 2), 2)

        with ThreadPoolExecutor(workers) as pool:
            list(pool.map(record, range(workers)))
        self.assertEqual(list(limiter._all), [2] * 19)
        self.assertEqual({k: list(v) for k, v in limiter._by_source.items()}, {"0": [2] * 5, "1": [2] * 5})
        self.assertFalse(limiter.allow("other", 2))

    def test_unhashable_keys_do_not_reach_offer_maps(self):
        book = pair.OfferBook()
        offer = book.issue(scopes=["read"], label="tablet")
        for value in (UnhashableText(offer.offer_id), []):
            with self.subTest(value=value):
                self.assertIsNone(book.state(value))
                self.assertFalse(book.cancel(value))
                with self.assertRaisesRegex(pair.PairingRefused, "source_invalid"):
                    book.redeem(offer.offer_id, offer.code, source=value)
                with self.assertRaisesRegex(pair.PairingRefused, "pairing_code_invalid"):
                    book.redeem(value, offer.code, source="peer")
        self.assertEqual(book.state(offer.offer_id), pair.OPEN)


class PersistenceTests(unittest.TestCase):
    local = r"D:\Apps\Local"
    state = local + r"\Recursion"
    sid = "S-1-5-21-111-222-333-1001"

    def setUp(self):
        self.win = host.Win32Persistence()
        self.api = RecordingFake(self.sid, self.local)
        self.addCleanup(self.api.kill)

    def test_path_mismatch_refused_before_open(self):
        for fn in (self.win.acquire_instance_lock, self.win.verify_state_root, self.win.verify_and_acquire_lock):
            with self.subTest(fn=fn.__name__):
                with self.assertRaises(host.PersistenceRefused) as caught:
                    fn(r"D:\Other\Recursion", api=self.api)
                self.assertEqual((caught.exception.code, caught.exception.reason), ("request_invalid", "path_mismatch"))
                self.assertNotIn("open_root", [c[0] for c in self.api.calls])

    def test_root_pinned_across_state_and_lock_operations(self):
        for repair in (True, False):
            with self.subTest(repair=repair), patch.object(self.api, "local_appdata", side_effect=[self.local]) as read:
                checked, lock = self.win.verify_and_acquire_lock(self.state, api=self.api, repair=repair)
                with lock:
                    self.assertEqual(checked.path, self.state)
                    self.assertEqual(lock.path, self.state + "\\" + host.WIN32_LOCK_NAME)
                    read.assert_called_once_with()
                self.assertFalse(self.api.open_handles())

    def test_bad_api_root_never_reaches_user_lock(self):
        for root in (None, "", 1):
            with self.subTest(root=root), patch.object(self.api, "local_appdata", return_value=root):
                with patch.object(host, "UserLock") as ctor, self.assertRaises(host.PersistenceRefused) as caught:
                    self.win.acquire_instance_lock(api=self.api)
                self.assertEqual(caught.exception.reason, "localappdata_missing")
                ctor.assert_not_called()

    def test_appdata_named_like_state_still_gets_child(self):
        api = RecordingFake(self.sid, self.state)
        expected = self.state + "\\Recursion\\" + host.WIN32_LOCK_NAME
        self.assertEqual(self.win.expected_lock_path("", api=api), expected)
        with self.win.acquire_instance_lock(api=api) as lock:
            self.assertEqual(lock.path, expected)

    def test_ownership_changes_before_registry_reader_locks(self):
        arrived, resume = threading.Event(), threading.Event()
        with host.InstanceLock("registry-test", "memory", lambda: None) as item:
            mutex = item._lock
            owner = threading.current_thread()

            class Gate:
                def __enter__(gate):
                    if threading.current_thread() is not owner:
                        arrived.set()
                        self.assertTrue(resume.wait(10))
                    return mutex.__enter__()

                def __exit__(gate, *args):
                    return mutex.__exit__(*args)

            with patch.object(item, "_lock", Gate()), ThreadPoolExecutor(1) as pool:
                reader = pool.submit(host.process_held_lock, item.path)
                try:
                    self.assertTrue(arrived.wait(10))
                    item.mark_service_owned()
                finally:
                    resume.set()
                self.assertIsNone(reader.result(10))

    def test_handoff_construction_error_releases_once(self):
        release, accept = Mock(), Mock()
        item = host.InstanceLock("", "memory", release)
        self.assertTrue(item.add_release_listener(accept, take_ownership=True))
        with patch.object(host, "InstanceLock", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            item.release()
        item.release()
        release.assert_called_once_with()
        accept.assert_not_called()

    def test_handoff_interruption_releases_and_propagates(self):
        for error in (RuntimeError, KeyboardInterrupt):
            with self.subTest(error=error):
                release, accept = Mock(), Mock(side_effect=error)
                item = host.InstanceLock("", "memory", release)
                self.assertTrue(item.add_release_listener(accept, take_ownership=True))
                if error is KeyboardInterrupt:
                    with self.assertRaises(error):
                        item.release()
                else:
                    item.release()
                self.assertFalse(accept.call_args.args[0].held)
                release.assert_called_once_with()

    def test_parent_release_error_retires_child_once(self):
        released = []
        release = self.api.release_handle

        def fail_once(handle):
            released.append(handle)
            release(handle)
            if len(released) == 1:
                raise OSError("parent release")

        with patch.object(self.api, "release_handle", fail_once), self.assertRaises(host.PersistenceRefused):
            self.win.verify_state_root(api=self.api, create=True)
        self.assertEqual(len(set(released)), 2)
        self.assertEqual(len(released), 2)
        self.assertEqual(self.api.open_handles(), [])

    def test_user_lock_built_before_folder_is_opened(self):
        with patch.object(host, "UserLock", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.win.verify_and_acquire_lock(api=self.api)
        self.assertFalse(self.api.open_handles())
        self.assertNotIn("open_root", [c[0] for c in self.api.calls])

    def test_win_lock_released_on_result_construction_error(self):
        for method, name in ((self.win.acquire_instance_lock, "InstanceLock"),
                             (self.win.verify_and_acquire_lock, "InstanceLock"),
                             (self.win.verify_and_acquire_lock, "StateRootCheck")):
            with self.subTest(method=method.__name__, record=name):
                with patch.object(host, name, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    method(api=self.api)
                self.assertEqual(self.api.open_handles(), [])
                with self.win.acquire_instance_lock(api=self.api) as lock:
                    self.assertTrue(lock.held)

    @contextmanager
    def posix_descriptors(self, bad_dir=False):
        backend = host.LinuxPersistence()
        ops = Mock(wraps=os, O_CREAT=1, O_RDWR=2, O_NOFOLLOW=4, O_CLOEXEC=8, path=os.path)
        ops.geteuid = Mock(return_value=7)
        ops.fstat = Mock(return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=7))
        ops.fchmod = Mock()
        flock = SimpleNamespace(LOCK_EX=1, LOCK_NB=2, LOCK_UN=4, flock=Mock())
        with open(os.devnull, "rb") as stream:
            fd = os.dup(stream.fileno())
            directory = -1 if bad_dir else os.dup(stream.fileno())
            ops.open = Mock(return_value=fd)
            checked = SimpleNamespace(path="/state")
            try:
                with (patch.object(host, "os", ops), patch.dict(sys.modules, fcntl=flock),
                      patch.object(backend, "_open_verified_dir_fd", return_value=(directory, checked))):
                    yield backend, ops, flock, fd
                for number in (fd, directory):
                    with self.assertRaises(OSError):
                        os.fstat(number)
            finally:
                for number in (fd, directory):
                    try:
                        os.fstat(number)
                    except OSError:
                        continue
                    with os.fdopen(number, "rb"):
                        pass

    def test_posix_bad_directory_release_retires_lock_descriptor(self):
        with self.posix_descriptors(bad_dir=True) as (backend, ops, flock, fd):
            with self.assertRaises(OSError):
                backend.acquire_instance_lock("/state")
            ops.open.assert_called_once()
            flock.flock.assert_not_called()

    def test_posix_mode_error_is_typed(self):
        with self.posix_descriptors() as (backend, ops, flock, fd):
            ops.fchmod.side_effect = PermissionError("denied")
            with self.assertRaises(host.PersistenceRefused) as caught:
                backend.acquire_instance_lock("/state")
            self.assertEqual((caught.exception.code, caught.exception.reason), ("scope_refused", "lock_mode"))
            ops.fchmod.assert_called_once_with(fd, 0o600)
            flock.flock.assert_not_called()

    def test_posix_interrupted_wrapper_unlocks_descriptor(self):
        with self.posix_descriptors() as (backend, ops, flock, fd):
            with patch.object(host, "InstanceLock", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                backend.acquire_instance_lock("/state")
            self.assertEqual(flock.flock.call_args_list, [call(fd, 3), call(fd, 4)])

    def test_exec_args_must_be_an_argument_sequence(self):
        for backend in (host.LinuxPersistence(), host.DarwinPersistence()):
            for bad in ("/bin/tool", b"/bin/tool", 4):
                with self.subTest(platform=backend.platform, value=bad):
                    with self.assertRaises(host.PersistenceRefused) as caught:
                        backend.plan_service(exec_args=bad)
                    self.assertEqual((caught.exception.code, caught.exception.reason), ("request_invalid", "exec_args"))

    def test_windows_plan_checks_action_and_sid_types(self):
        for kwargs, reason in ((dict(action=[]), "action"), (dict(action=UnhashableText("install")), "action"),
                               (dict(user_sid=1), "sid_refused"), (dict(user_sid=UnhashableText(self.sid)), "sid_refused")):
            with self.subTest(kwargs=kwargs), self.assertRaises(host.PersistenceRefused) as caught:
                self.win.plan_service(local_appdata=self.local, **kwargs)
            self.assertEqual((caught.exception.code, caught.exception.reason), ("request_invalid", reason))


class FlightTests(unittest.TestCase):
    def setUp(self):
        self.mount = Mount(snapshot_from_files({"/doc": b"original\n"}))

    def recorder(self, **kwargs):
        return self.enterContext(flight.CausalFlightRecorder(**kwargs))

    def start(self, rec, name="sample"):
        return rec.start_session(name, self.mount, self.mount.fork(self.mount.main))

    def test_writer_reentry_refused_before_lock(self):
        rec = self.recorder()
        bundle, _ = self.start(rec).finish()
        writer = SimpleNamespace(_writer=threading.current_thread())
        with patch.object(rec, "_turnlog", writer), patch.object(rec, "_lock") as mutex:
            mutex.__enter__.side_effect = AssertionError("waited for recorder lock")
            for fn, args in ((rec.stats, ()), (rec.submit, (bundle,))):
                with self.subTest(method=fn.__name__), self.assertRaises(flight.events_hooks.TurnLogRefusal) as caught:
                    fn(*args)
                self.assertEqual(caught.exception.reason, "writer_thread_reentry")
            mutex.__enter__.assert_not_called()

    def test_preexisting_recorder_honors_peer_spend_before_budget_decision(self):
        with tempfile.TemporaryDirectory() as folder:
            with flight.CausalFlightRecorder(turnlog_dir=folder, clock=lambda: 1, max_ssd_bytes_per_day=200000) as rec:
                ready = threading.Event()

                def publish():
                    flight.persist.save_dwpd_ledger(rec.turnlog_path, 0, 199999, last_observed_files=rec._last_file_sizes)
                    ready.set()

                with ThreadPoolExecutor(1) as pool:
                    worker = pool.submit(publish)
                    self.assertTrue(ready.wait(10))
                    _, receipt = self.start(rec).finish(failed=True)
                    worker.result(10)
                self.assertFalse(receipt.promoted)
                self.assertEqual(receipt.reason, "ssd_budget_exhausted")
                self.assertIsNone(rec.turnlog)
                self.assertEqual(rec.stats().ssd_bytes_written_today, 199999)
                self.assertEqual(flight.persist.load_dwpd_ledger(rec.turnlog_path, 0), 199999)

    @_NEED_LOCK
    def test_preexisting_recorder_adds_to_durable_spend(self):
        with tempfile.TemporaryDirectory() as folder:
            with flight.CausalFlightRecorder(turnlog_dir=folder, clock=lambda: 1) as rec:
                flight.persist.save_dwpd_ledger(rec.turnlog_path, 0, 123456, last_observed_files=rec._last_file_sizes)
                _, receipt = self.start(rec).finish(failed=True)
                self.assertTrue(receipt.promoted)
                expected = 123456 + receipt.ssd_bytes_written
                self.assertEqual(rec.stats().ssd_bytes_written_today, expected)
                self.assertEqual(flight.persist.load_dwpd_ledger(rec.turnlog_path, 0), expected)

    @_NEED_LOCK
    def test_two_recorders_share_durable_total_after_writer_handoff(self):
        with tempfile.TemporaryDirectory() as folder:
            def make_recorder():
                return flight.CausalFlightRecorder(turnlog_dir=folder, clock=lambda: 1)

            def first_writer():
                with make_recorder() as first:
                    _, receipt = self.start(first, "first").finish(failed=True)
                    self.assertTrue(receipt.promoted)
                return first.stats().ssd_bytes_written_today

            with make_recorder() as second, ThreadPoolExecutor(1) as pool:
                self.assertEqual(second.stats().ssd_bytes_written_today, 0)
                previous = pool.submit(first_writer).result(20)
                self.assertGreater(previous, 0)
                _, receipt = self.start(second, "second").finish(failed=True)
                self.assertTrue(receipt.promoted)
                self.assertEqual(second.stats().ssd_bytes_written_today, previous + receipt.ssd_bytes_written)
            self.assertEqual(flight.persist.load_dwpd_ledger(second.turnlog_path, 0),
                             second.stats().ssd_bytes_written_today)

    def test_day_reload_failure_retries_same_day(self):
        clock = Mock(return_value=0)
        rec = self.recorder(clock=clock)
        self.start(rec).finish(failed=True)
        self.assertGreater(rec.stats().ssd_bytes_written_today, 0)
        clock.return_value = 86400
        with patch.object(rec, "_reload_dwpd_locked", side_effect=OSError("unreadable")), self.assertRaises(OSError):
            rec.stats()
        self.assertEqual(rec._ssd_day_ordinal, 0)
        self.assertEqual(rec.stats().ssd_bytes_written_today, 0)
        self.assertEqual(rec._ssd_day_ordinal, 1)

    def test_backfill_save_retries_without_losing_or_doubling_bytes(self):
        with tempfile.TemporaryDirectory() as folder, flight.CausalFlightRecorder(turnlog_dir=folder) as rec:
            before = rec._last_file_sizes.copy(), rec._last_wal_state
            files = dict(db=4096, wal=4152, shm=0)
            wal = flight.persist.WalState(1, 2, 4096, (1,))
            delta = flight.persist.combined_physical_writes(before[0], files, before[1], wal)
            self.assertGreater(delta, 0)
            with (patch.object(flight.persist, "physical_turnlog_sizes", return_value=files),
                  patch.object(flight.persist, "read_wal_state", return_value=wal),
                  patch.object(flight.persist, "save_dwpd_ledger", side_effect=[OSError("io"), None]) as save):
                with self.assertRaises(OSError):
                    rec.stats()
                self.assertEqual(rec._ssd_bytes_written_today, 0)
                self.assertEqual((rec._last_file_sizes, rec._last_wal_state), before)
                self.assertEqual(rec.stats().ssd_bytes_written_today, delta)
                self.assertEqual(rec.stats().ssd_bytes_written_today, delta)
                self.assertEqual(save.call_count, 2)
                self.assertEqual(save.call_args_list[0], save.call_args_list[1])
                self.assertEqual((rec._last_file_sizes, rec._last_wal_state), (files, wal))

    def test_oversized_submission_preserves_unrelated_ring_entries(self):
        rec = self.recorder(max_ram_bytes=4096)
        seed, _ = self.start(rec, "keep").finish()
        before = rec.stats()
        for outcome in ("pass", "fail"):
            with self.subTest(outcome=outcome):
                giant = replace(seed, run_id="large", outcome=outcome, assistant_claim="t" * 5000)
                _, receipt = rec.submit(giant)
                self.assertEqual(rec.recent_bundles(), (seed,))
                self.assertEqual(receipt.ram_evicted, int(outcome == "pass"))
                self.assertEqual(rec.stats().ram_bytes_used, before.ram_bytes_used)

    def test_recorded_prose_charges_utf8_and_separators(self):
        rec = self.recorder()
        session = self.start(rec)
        initial = rec.stats().ram_bytes_used
        for record in (session.record_assistant_claim, session.record_cot):
            record("\u03bb")
            record("")
            record("a")
        self.assertEqual(rec.stats().ram_bytes_used, initial + 10)
        bundle, _ = session.finish()
        self.assertEqual((bundle.assistant_claim, bundle.cot_trace), ("\u03bb\n\na",) * 2)

    def test_final_prose_must_fit_both_separators(self):
        rec = self.recorder(max_ram_bytes=4096)
        session = self.start(rec)
        session.record_assistant_claim("first")
        session.record_cot("second")
        room = 4096 - rec.stats().ram_bytes_used
        with self.assertRaises(flight.RamBudgetExceeded):
            session.finish(assistant_claim="x" * (room - 2), cot_trace="y")
        bundle, _ = session.finish(assistant_claim="x" * (room - 3), cot_trace="y")
        self.assertEqual(bundle.approx_ram_bytes(), 4096)
        self.assertEqual(rec.stats().ram_bytes_used, 4096)

    def test_interrupted_bundle_build_releases_active_ram(self):
        rec = self.recorder()
        other = self.start(rec, "other")
        baseline = rec.stats().ram_bytes_used
        session = self.start(rec)
        session.read_file("/doc")
        self.assertGreater(rec.stats().ram_bytes_used, baseline)
        with patch.object(flight.persist, "compute_touched_tree_digest", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                session.finish()
        self.assertEqual(rec.stats().ram_bytes_used, baseline)
        self.assertFalse(rec.recent_bundles())
        other.abort()
        self.assertEqual(rec.stats().ram_bytes_used, 0)

    def test_stale_reads_never_change_capture(self):
        rec = self.recorder()
        session = self.start(rec)
        before = rec.stats()
        session.branch.commit({"/doc": b"external"}, session.pre_generation)
        for method, args in ((session.read_file, ("/doc",)), (session.list_dir, ()), (session.search_files, ("external",))):
            with self.subTest(method=method.__name__), self.assertRaises(StaleGeneration):
                method(*args)
        self.assertEqual(rec.stats(), before)
        bundle, _ = session.finish()
        self.assertFalse(bundle.steps)
        self.assertFalse(bundle.boundary.read_set)

    def test_read_operations_use_one_pinned_view(self):
        rec = self.recorder()
        for op, method, args in (("cat", "read_file", ("/doc",)), ("ls", "list_dir", ()), ("search", "search_files", ("original",))):
            with self.subTest(op=op), self.start(rec) as session:
                operation = getattr(flight.vfs_ops, op)
                expected = operation(session.branch.view(), *(args or ("/",)))
                observed = []

                def race(view, *values, **kwargs):
                    if not observed:
                        session.branch.commit({"/doc": b"external", "/added": b"extra"}, session.pre_generation)
                    observed.append(view)
                    return operation(view, *values, **kwargs)

                with patch.object(flight.vfs_ops, op, race):
                    result = getattr(session, method)(*args)
                self.assertIsInstance(observed[0], View)
                self.assertEqual(result, expected)

    def test_returned_step_is_detached_from_session(self):
        rec = self.recorder()
        session = self.start(rec)
        step = session.record_tool_output("rpc", "ok", args={"data": [{"x": 1}]})
        step.args["data"][0]["x"] = 2
        bundle, _ = session.finish()
        self.assertEqual(bundle.steps[0].args, {"data": [{"x": 1}]})

    def test_retained_and_returned_bundles_have_independent_maps(self):
        rec = self.recorder()
        session = self.start(rec)
        session.record_tool_output("rpc", "ok", args={"data": [1]})
        session.read_file("/doc")
        session.write_file("/doc", "new")
        original, _ = session.finish(retain_mount_in_ring=False)
        submitted, _ = rec.submit(replace(original, run_id="again"))

        def mutate(bundle):
            bundle.steps[0].args["data"].append(2)
            b = bundle.boundary
            for values in (b.read_pre_values, b.write_pre_values, b.write_post_values, b.content_blobs):
                values.clear()

        def check(bundle):
            self.assertEqual(bundle.steps[0].args["data"], [1])
            b = bundle.boundary
            self.assertTrue(b.read_pre_values and b.write_pre_values and b.write_post_values and b.content_blobs)

        mutate(original)
        check(submitted)
        mutate(submitted)
        for bundle in rec.recent_bundles():
            check(bundle)
            mutate(bundle)
        self.assertEqual(len(rec.recent_bundles()), 2)
        for bundle in rec.recent_bundles():
            check(bundle)

    def test_shutdown_between_session_creation_and_reservation(self):
        rec = self.recorder()
        reserve = rec._reserve_active_ram
        arrived, resume = threading.Event(), threading.Event()

        def gated(*args, **kwargs):
            arrived.set()
            self.assertTrue(resume.wait(10))
            return reserve(*args, **kwargs)

        with patch.object(rec, "_reserve_active_ram", gated), ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.start, rec)
            try:
                self.assertTrue(arrived.wait(10))
                rec.shutdown()
            finally:
                resume.set()
            session = pending.result(10)
        self.assertEqual(rec.stats().ram_bytes_used, 0)
        with self.assertRaises(flight.RecorderStoppedError):
            session.write_file("/doc", "late")
        session.abort()

    def test_write_data_types_checked_before_conversion(self):
        rec = self.recorder()
        session = self.start(rec)
        for bad in (True, 8, [65], (66,), None):
            with self.subTest(data=bad), self.assertRaises(TypeError):
                session.write_file("/doc", bad)
        self.assertEqual(session.branch.generation, session.pre_generation)
        for content in ("a", b"a", bytearray(b"a"), memoryview(b"a")):
            session.write_file("/doc", content)
            self.assertEqual(session.read_file("/doc"), b"a")

    def test_exit_code_must_be_exact_integer(self):
        rec = self.recorder()
        session = self.start(rec)
        before = rec.stats()
        for bad in (False, Count(0), "1", 1.25):
            with self.subTest(code=bad), self.assertRaises(TypeError):
                session.record_tool_output("rpc", "ok", exit_code=bad)
        self.assertEqual(rec.stats(), before)
        self.assertEqual(session.record_tool_output("rpc", "ok", exit_code=-1).exit_code, -1)

    def test_clock_type_and_finiteness(self):
        rec = self.recorder()
        for bad in (True, Count(1), "1", float("nan"), float("inf"), -float("inf")):
            with self.subTest(clock=bad), patch.object(rec, "_clock", return_value=bad), self.assertRaises(ValueError):
                rec.stats()

    def test_outcome_validation_and_receipt_key_types(self):
        rec = self.recorder()
        bundle, receipt = self.start(rec).finish(failed=True)
        self.assertEqual(rec.promoted_receipt(bundle.run_id), receipt)
        before = rec.stats()
        for bad in ([], UnhashableText("fail")):
            with self.subTest(outcome=bad), self.assertRaises(ValueError):
                rec.submit(replace(bundle, outcome=bad))
            with self.subTest(key=bad):
                self.assertIsNone(rec.promoted_receipt(bad))
        self.assertEqual(rec.stats(), before)

    def test_threshold_and_filename_checked_before_ledger_io(self):
        with tempfile.TemporaryDirectory() as folder:
            for key, invalid in (("inline_threshold", (True, -1, 0.5, Count(3))),
                                 ("turnlog_filename", (None, "", "../log", "a/b", UnhashableText("ok")))):
                for value in invalid:
                    with self.subTest(key=key, value=value), patch.object(flight.CausalFlightRecorder, "_reload_dwpd_locked") as read:
                        with self.assertRaises(ValueError):
                            flight.CausalFlightRecorder(turnlog_dir=folder, **{key: value})
                        read.assert_not_called()
            with flight.CausalFlightRecorder(turnlog_dir=folder, turnlog_filename="safe.db", inline_threshold=0) as rec:
                self.assertEqual(rec.turnlog_path.name, "safe.db")


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
