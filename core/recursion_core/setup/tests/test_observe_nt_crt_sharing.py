"""Recover the Win32 sharing error code dropped by Windows CRT ``os.open`` in ``setup.observe._read_record``.

On Windows, ``os.open`` goes through UCRT ``_wopen``, which maps Win32 ``ERROR_SHARING_VIOLATION`` (32)
and ``ERROR_ACCESS_DENIED`` (5) to ``PermissionError(errno.EACCES)`` with ``winerror=None``. Clearing
``SetLastError(0)`` before ``os.open`` and attaching ``GetLastError()`` when ``winerror is None`` lets
``_retry_nt_sharing`` retry genuine Windows sharing violations without retrying non-sharing errors or
violating ``test_observe.NtSharingRetryTests.test_non_sharing_permission_error_is_not_retried``.
"""

from __future__ import annotations

import concurrent.futures
import errno
import ntpath
import os
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.setup import observe

NATIVE_WIN = sys.platform == "win32" and os.name == "nt" and os.path is ntpath


class _FakeKernel32:
    def __init__(self, codes: list[int]) -> None:
        self._codes = list(codes)
        self.cleared = 0
        self.last = 0

    def SetLastError(self, code: int) -> None:
        self.cleared += 1
        self.last = code

    def GetLastError(self) -> int:
        if self._codes:
            self.last = self._codes.pop(0)
        return self.last


class NtCrtOpenSharingTests(unittest.TestCase):
    def _record_file(self) -> str:
        holder = tempfile.TemporaryDirectory(prefix="obs-crt-share-")
        self.addCleanup(holder.cleanup)
        path = os.path.join(holder.name, "record.json")
        with open(path, "wb") as handle:
            handle.write(b'{"code":"ok"}\n')
        return path

    def test_os_open_crt_sharing_winerror_32_and_5_are_retried(self) -> None:
        path = self._record_file()
        real_open = os.open
        fake_k32 = _FakeKernel32([32, 5])
        calls = []

        def flaky_open(target, flags, *args, **kwargs):
            if target == path:
                calls.append(1)
                if len(calls) <= 2:
                    raise PermissionError(errno.EACCES, "Permission denied", path)  # CRT: winerror is None
            return real_open(target, flags, *args, **kwargs)

        with (
            mock.patch.object(observe.os, "name", "nt"),
            mock.patch.object(observe.os, "open", side_effect=flaky_open),
            mock.patch.object(observe.time, "sleep") as sleep,
            mock.patch.object(observe, "_nt_kernel32", return_value=fake_k32),
        ):
            text = observe._read_record(path, dir_fd=None)

        self.assertEqual(text, '{"code":"ok"}\n')
        self.assertEqual(len(calls), 3)
        self.assertEqual(fake_k32.cleared, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_before_runs_before_every_crt_sharing_retry(self) -> None:
        path = self._record_file()
        real_open = os.open
        fake_k32 = _FakeKernel32([32, 32])
        events = []

        def flaky_open(target, flags, *args, **kwargs):
            if target == path:
                events.append("open")
                if events.count("open") <= 2:
                    raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(target, flags, *args, **kwargs)

        def check_link(target, *, dir_fd=None):
            events.append("is_link")
            return False

        with (
            mock.patch.object(observe.os, "name", "nt"),
            mock.patch.object(observe.os, "open", side_effect=flaky_open),
            mock.patch.object(observe, "_is_link", side_effect=check_link),
            mock.patch.object(observe.time, "sleep"),
            mock.patch.object(observe, "_nt_kernel32", return_value=fake_k32),
        ):
            observe._read_record(path, dir_fd=None)

        # Initial _is_link, then (before -> open) x 3
        self.assertEqual(events, ["is_link", "is_link", "open", "is_link", "open", "is_link", "open"])

    def test_crt_sharing_stops_after_max_retries_with_winerror_attached(self) -> None:
        path = self._record_file()
        fake_k32 = _FakeKernel32([32] * observe._NT_SHARE_RETRIES)
        calls = []

        def always_share(target, flags, *args, **kwargs):
            calls.append(1)
            raise PermissionError(errno.EACCES, "Permission denied", path)

        with (
            mock.patch.object(observe.os, "name", "nt"),
            mock.patch.object(observe.os, "open", side_effect=always_share),
            mock.patch.object(observe.time, "sleep") as sleep,
            mock.patch.object(observe, "_nt_kernel32", return_value=fake_k32),
        ):
            with self.assertRaises(PermissionError) as caught:
                observe._read_record(path, dir_fd=None)

        self.assertEqual(getattr(caught.exception, "winerror", None), 32)
        self.assertEqual(len(calls), observe._NT_SHARE_RETRIES)
        self.assertEqual(sleep.call_count, observe._NT_SHARE_RETRIES - 1)

    def test_non_sharing_winerror_from_get_last_error_is_not_retried(self) -> None:
        for code in (0, 19):
            with self.subTest(last_error=code):
                path = self._record_file()
                fake_k32 = _FakeKernel32([code])
                calls = []

                def refuse_open(target, flags, *args, **kwargs):
                    calls.append(1)
                    raise PermissionError(errno.EACCES, "Permission denied", path)

                with (
                    mock.patch.object(observe.os, "name", "nt"),
                    mock.patch.object(observe.os, "open", side_effect=refuse_open),
                    mock.patch.object(observe.time, "sleep") as sleep,
                    mock.patch.object(observe, "_nt_kernel32", return_value=fake_k32),
                ):
                    with self.assertRaises(PermissionError):
                        observe._read_record(path, dir_fd=None)

                self.assertEqual(len(calls), 1)
                self.assertEqual(sleep.call_count, 0)

    def test_existing_winerror_is_never_overwritten_by_get_last_error(self) -> None:
        path = self._record_file()
        fake_k32 = _FakeKernel32([32])
        calls = []

        def refuse_open(target, flags, *args, **kwargs):
            calls.append(1)
            exc = PermissionError(errno.EACCES, "Write protect", path)
            exc.winerror = 19
            raise exc

        with (
            mock.patch.object(observe.os, "name", "nt"),
            mock.patch.object(observe.os, "open", side_effect=refuse_open),
            mock.patch.object(observe.time, "sleep") as sleep,
            mock.patch.object(observe, "_nt_kernel32", return_value=fake_k32),
        ):
            with self.assertRaises(PermissionError) as caught:
                observe._read_record(path, dir_fd=None)

        self.assertEqual(caught.exception.winerror, 19)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleep.call_count, 0)

    @unittest.skipUnless(NATIVE_WIN, "live Windows concurrent _persist stress")
    def test_live_windows_concurrent_persist_has_zero_sharing_failures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-live-stress-") as td:
            home = td
            state_home = os.path.join(td, "state")
            os.makedirs(state_home, exist_ok=True)

            def worker(tid: int) -> list[str]:
                errs = []
                for j in range(40):
                    try:
                        text = observe._persist(
                            state_home,
                            home,
                            {"generated_at": f"2026-12-08T00:00:{j:02d}Z", "sources": []},
                        )
                        if '"code": "ok"' not in text:
                            errs.append(f"tid={tid} j={j}: malformed record")
                    except Exception as exc:
                        errs.append(f"tid={tid} j={j}: {type(exc).__name__}({exc}, winerror={getattr(exc, 'winerror', None)})")
                return errs

            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                all_errs = [e for sub in pool.map(worker, range(16)) for e in sub]
            self.assertEqual(all_errs, [])


if __name__ == "__main__":
    unittest.main()
