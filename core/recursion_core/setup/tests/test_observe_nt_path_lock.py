"""Per-path in-process serialization on Windows in ``setup.observe``.

Under free-threaded CPython 3.14t (``-X gil=0``), 16+ threads calling ``observe._persist`` on the
same ``record.json`` otherwise execute ``os.replace``, ``os.chmod`` and UCRT ``os.open`` truly in
parallel and starve behind exponential backoff retries. ``_NtPathLock`` serializes in-process
replace/chmod/read sections per normalized path on Windows without leaking lock table entries or
blocking distinct paths, while keeping ``_retry_nt_sharing`` intact for cross-process and antivirus
handles.
"""

from __future__ import annotations

import concurrent.futures
import ntpath
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.setup import observe

NATIVE_WIN = sys.platform == "win32" and os.name == "nt" and os.path is ntpath


class NtPathLockTests(unittest.TestCase):
    def test_same_path_serializes_case_and_separator_variants_on_windows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-lock-") as folder:
            path_a = os.path.join(folder, "Record.json")
            path_b = os.path.join(folder, "record.json").replace("\\", "/")
            entered_a = threading.Event()
            release_a = threading.Event()
            entered_b = threading.Event()
            order: list[str] = []

            def holder_a() -> None:
                with observe._NtPathLock(path_a):
                    order.append("a-enter")
                    entered_a.set()
                    self.assertTrue(release_a.wait(5.0))
                    order.append("a-exit")

            def waiter_b() -> None:
                self.assertTrue(entered_a.wait(5.0))
                with observe._NtPathLock(path_b):
                    order.append("b-enter")
                    entered_b.set()
                    order.append("b-exit")

            with mock.patch.object(observe.os, "name", "nt"):
                ta = threading.Thread(target=holder_a)
                tb = threading.Thread(target=waiter_b)
                ta.start()
                tb.start()
                self.assertTrue(entered_a.wait(5.0))
                self.assertFalse(entered_b.wait(0.05))
                release_a.set()
                ta.join(5.0)
                tb.join(5.0)

            self.assertEqual(order, ["a-enter", "a-exit", "b-enter", "b-exit"])
            self.assertNotIn(observe._nt_lock_key(path_a), observe._NT_PATH_LOCKS)

    def test_distinct_paths_do_not_block_each_other(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-lock-distinct-") as folder:
            path_a = os.path.join(folder, "a.json")
            path_b = os.path.join(folder, "b.json")
            both = threading.Barrier(2, timeout=5.0)

            def enter_both(path: str) -> None:
                with observe._NtPathLock(path):
                    both.wait()

            with mock.patch.object(observe.os, "name", "nt"):
                ta = threading.Thread(target=enter_both, args=(path_a,))
                tb = threading.Thread(target=enter_both, args=(path_b,))
                ta.start()
                tb.start()
                ta.join(5.0)
                tb.join(5.0)
                self.assertFalse(ta.is_alive())
                self.assertFalse(tb.is_alive())
            self.assertNotIn(observe._nt_lock_key(path_a), observe._NT_PATH_LOCKS)
            self.assertNotIn(observe._nt_lock_key(path_b), observe._NT_PATH_LOCKS)

    def test_reentrant_on_same_thread_and_cleans_refcount_on_interrupt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-lock-reenter-") as folder:
            path = os.path.join(folder, "record.json")
            key = observe._nt_lock_key(path)
            with mock.patch.object(observe.os, "name", "nt"):
                with self.assertRaises(KeyboardInterrupt):
                    with observe._NtPathLock(path):
                        with observe._NtPathLock(path):
                            self.assertIn(key, observe._NT_PATH_LOCKS)
                            self.assertEqual(observe._NT_PATH_LOCKS[key][1], 2)
                            raise KeyboardInterrupt("stop")
            self.assertNotIn(key, observe._NT_PATH_LOCKS)

    def test_posix_does_not_allocate_lock_table_entries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-lock-posix-") as folder:
            path = os.path.join(folder, "record.json")
            key = observe._nt_lock_key(path)
            with mock.patch.object(observe.os, "name", "posix"):
                with observe._NtPathLock(path):
                    self.assertNotIn(key, observe._NT_PATH_LOCKS)
            self.assertNotIn(key, observe._NT_PATH_LOCKS)

    def test_deadline_covers_full_30_attempt_budget_with_timer_headroom(self) -> None:
        self.assertGreaterEqual(observe._NT_SHARE_DEADLINE, 4.0)

    @unittest.skipUnless(NATIVE_WIN, "live Windows multi-thread lock stress")
    def test_live_windows_32_thread_persist_has_zero_failures_and_zero_leaked_locks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-lock-stress-") as td:
            home = td
            state_home = os.path.join(td, "state")
            os.makedirs(state_home, exist_ok=True)
            record = os.path.join(state_home, "recursion", "observe", "record.json")

            def worker(tid: int) -> list[str]:
                errs = []
                for j in range(25):
                    try:
                        text = observe._persist(
                            state_home,
                            home,
                            {"generated_at": f"2026-12-10T00:00:{j:02d}Z", "sources": []},
                        )
                        if '"code": "ok"' not in text:
                            errs.append(f"tid={tid} j={j}: malformed record")
                    except Exception as exc:
                        errs.append(
                            f"tid={tid} j={j}: {type(exc).__name__}({exc}, winerror={getattr(exc, 'winerror', None)})"
                        )
                return errs

            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                all_errs = [e for sub in pool.map(worker, range(32)) for e in sub]
            self.assertEqual(all_errs, [])
            self.assertNotIn(observe._nt_lock_key(record), observe._NT_PATH_LOCKS)


if __name__ == "__main__":
    unittest.main()
