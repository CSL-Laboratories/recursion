"""Stage-2 GV-21: deferred stdout flusher, tail parity, slot pool, control API, and Win32 reentrancy regressions."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.daemon import _inproc_fastpath as fp
from recursion_core.daemon._in_process_launcher import InProcessLoopLauncher, _BoundedOutputWriter
from recursion_core.daemon.control_adapter import OUTPUT_TAIL_BYTES, DaemonControl
from recursion_core.hostos.persistence import is_native_win32

_SPILL = 256 * 1024


def _raw_delta(text: str) -> bytes:
    """The exact bytes ``_BoundedOutputWriter.write_delta`` appends for ``text``."""
    return (json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "direct-main", "delta": text}},
                       separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


class _TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gv21-sec-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run_dir(self, run_id: str, state: Path | None = None) -> Path:
        run_dir = (state or self.tmp) / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        return run_dir

    def _flusher(self, **kwargs) -> fp._CoalescedStdoutFlusher:
        flusher = fp._CoalescedStdoutFlusher(**kwargs)
        self.addCleanup(flusher.close)
        return flusher


class _FakeLauncher:
    """Answers ``cached_output`` from a ``_DeferredStdoutBuffer`` and records every call."""

    def __init__(self, buf: fp._DeferredStdoutBuffer) -> None:
        self.buf, self.calls = buf, []

    def cached_output(self, run_id, live=False):
        self.calls.append((run_id, live))
        return self.buf.tail_snapshot(live)


class CoalescedStdoutFlusherAndTailParityTests(_TempCase):
    def test_zero_delta_creates_no_stdout_jsonl(self) -> None:
        cache = fp._OutputTailCache(maxsize=8)
        flusher = self._flusher(on_flushed=cache.on_flushed)
        run_dir = self._run_dir("run-zero")
        self.assertFalse(flusher.enqueue(run_dir, b""))
        writer = _BoundedOutputWriter(None, state_dir=self.tmp, run_id="run-zero", defer_disk_stdout=True,
                                      stdout_flusher=flusher, tail_cache=cache)
        writer.close()
        self.assertTrue(flusher.drain())
        flusher.close()
        self.assertFalse((run_dir / "stdout.jsonl").exists())
        self.assertIsNone(cache.get("run-zero"))
        self.assertEqual(len(cache), 0)
        self.assertIsNone(writer.tail_snapshot(False))

    def test_256kib_spill_boundary_262144_vs_262145(self) -> None:
        buf = fp._DeferredStdoutBuffer(max_bytes=1 << 30)
        self.assertTrue(buf.append(b"x" * _SPILL))
        self.assertFalse(buf.should_spill())
        self.assertTrue(buf.append(b"y"))
        self.assertEqual(buf.pending_bytes, _SPILL + 1)
        self.assertTrue(buf.should_spill())

        cache = fp._OutputTailCache(maxsize=8)
        flusher = self._flusher(on_flushed=cache.on_flushed)
        run_dir = self._run_dir("run-spill")
        writer = _BoundedOutputWriter(None, state_dir=self.tmp, run_id="run-spill", defer_disk_stdout=True,
                                      stdout_flusher=flusher, tail_cache=cache, pre_minted=(run_dir, None, None))
        overhead = len(_raw_delta(""))
        chunk = 8000
        texts: list[str] = []
        while sum(map(len, map(_raw_delta, texts))) + overhead + chunk <= _SPILL - overhead - 1:
            texts.append("a" * chunk)
        last = _SPILL - sum(len(_raw_delta(t)) for t in texts) - overhead
        self.assertGreater(last, 0)
        texts.append("b" * last)
        expected = b"".join(_raw_delta(t) for t in texts)
        self.assertEqual(len(expected), _SPILL)
        with mock.patch.object(flusher, "enqueue", wraps=flusher.enqueue) as enq:
            for text in texts:
                self.assertTrue(writer.write_delta(text))
            self.assertEqual(enq.call_count, 0, "<= 262144 pending bytes must stay in memory")
            self.assertFalse((run_dir / "stdout.jsonl").exists())
            self.assertTrue(writer.write_delta("z"))
            self.assertEqual(enq.call_count, 1, "crossing 262144 must spill immediately")
            self.assertEqual(len(enq.call_args[0][1]), _SPILL + len(_raw_delta("z")))
            self.assertTrue(writer.write_delta("tail"))
            writer.close()
        expected += _raw_delta("z") + _raw_delta("tail")
        self.assertTrue(flusher.drain())
        self.assertEqual((run_dir / "stdout.jsonl").read_bytes(), expected)
        self.assertEqual(cache.get("run-spill")["bytes"], len(expected))

    def _parity(self, label: str, data: bytes, *, chunk: int = 4093) -> list[dict]:
        run_id = "run-parity-" + label
        (self._run_dir(run_id) / "stdout.jsonl").write_bytes(data)
        disk = DaemonControl(None, None, None, None, self.tmp)
        buf = fp._DeferredStdoutBuffer(max_bytes=1 << 30)
        for idx in range(0, len(data), chunk):
            self.assertTrue(buf.append(data[idx:idx + chunk]))
        empty_state = self.tmp / ("empty-" + label)
        empty_state.mkdir()
        launcher = _FakeLauncher(buf)
        mem = fp.CrossOSDaemonControl(None, None, None, None, empty_state, inproc_launcher=launcher)
        out = []
        for live in (True, False):
            with self.subTest(case=label, live=live):
                want = disk._output(run_id, live)
                self.assertIsNotNone(want)
                self.assertEqual(fp.compute_output_tail(data, len(data), live=live), want)
                tail = data[-(OUTPUT_TAIL_BYTES + 1):]
                aligned = len(data) <= len(tail) or data[len(data) - len(tail) - 1:len(data) - len(tail)] == b"\n"
                self.assertEqual(fp.compute_output_tail(tail, len(data), live=live, aligned_start=aligned), want)
                self.assertEqual(buf.tail_snapshot(live), want)
                self.assertEqual(mem._output(run_id, live), want)
                self.assertEqual(launcher.calls[-1], (run_id, live))
                out.append(want)
        return out

    def test_memory_vs_disk_output_tail_parity(self) -> None:
        live, done = self._parity("short", b"one\ntwo\nthree\n", chunk=3)
        self.assertEqual(live["lines"], ["one", "two", "three"])
        self.assertEqual(done["lines"], ["one", "two", "three"])

        live, done = self._parity("partial", b"one\ntwo\npart", chunk=5)
        self.assertEqual(live["lines"], ["one", "two"])
        self.assertEqual(done["lines"], ["one", "two", "part"])
        self.assertEqual((live["complete"], done["complete"]), (False, True))

        lines = [(b"%02d" % i) + b"m" * 2997 + b"\n" for i in range(25)]
        data = b"".join(lines) + b"trailing-partial"
        self.assertGreater(len(data), OUTPUT_TAIL_BYTES)
        start = len(data) - OUTPUT_TAIL_BYTES
        self.assertNotEqual(data[start - 1:start], b"\n", "window must start mid-line")
        live, done = self._parity("midline", data)
        self.assertEqual(live["bytes"], len(data))
        self.assertFalse(any(line.startswith("m") for line in live["lines"]), "partial first line must be dropped")
        self.assertEqual(done["lines"][-1], "trailing-partial")
        self.assertNotIn("trailing-partial", live["lines"])

        prefix = b"".join(b"p" * 999 + b"\n" for _ in range(10))
        window_lines = [(b"W%02d" % i) + b"w" * 2044 + b"\n" for i in range(32)]
        data = prefix + b"".join(window_lines)
        self.assertEqual(len(data) - OUTPUT_TAIL_BYTES, len(prefix))
        self.assertEqual(data[len(prefix) - 1:len(prefix)], b"\n")
        live, done = self._parity("aligned", data)
        self.assertEqual(len(live["lines"]), 32)
        self.assertTrue(live["lines"][0].startswith("W00"), "aligned_start keeps the first window line")
        self.assertEqual(done["lines"], live["lines"])

    def test_close_never_inverts_chunk_order(self) -> None:
        run_dir = self._run_dir("run-order")
        entered, release = threading.Event(), threading.Event()
        real = fp._write_stdout_safe

        def gated(run_dir_str, payload, dir_opener=None):
            if payload.startswith(b"FIRST"):
                entered.set()
                release.wait(10.0)
            return real(run_dir_str, payload, dir_opener)

        flusher = self._flusher()
        with mock.patch.object(fp, "_write_stdout_safe", gated):
            self.assertTrue(flusher.enqueue(run_dir, b"FIRST\n"))
            self.assertTrue(entered.wait(5.0), "worker never started writing FIRST")
            self.assertTrue(flusher.enqueue(run_dir, b"SECOND\n"))
            closer = threading.Thread(target=flusher.close, name="gv21-close")
            closer.start()
            time.sleep(0.05)
            self.assertTrue(closer.is_alive(), "close() must wait for the in-flight FIRST write")
            release.set()
            closer.join(10.0)
            self.assertFalse(closer.is_alive())
        data = (run_dir / "stdout.jsonl").read_bytes()
        self.assertNotEqual(data, b"SECOND\nFIRST\n")
        self.assertEqual(data, b"FIRST\nSECOND\n")

    def test_drain_returns_false_on_refused_or_failed_write(self) -> None:
        run_dir = self._run_dir("run-drain")
        flusher = self._flusher()
        with self.subTest("refused"):
            with mock.patch.object(fp, "_write_stdout_safe", return_value=False):
                self.assertTrue(flusher.enqueue(run_dir, b"refused\n"))
                self.assertFalse(flusher.drain())
            self.assertTrue(flusher.has_failed(run_dir))
            self.assertGreaterEqual(flusher.fail_count, 1)
        with self.subTest("exception"):
            with mock.patch.object(fp, "_write_stdout_safe", side_effect=OSError("disk full")):
                self.assertTrue(flusher.enqueue(run_dir, b"boom\n"))
                self.assertFalse(flusher.drain())
            self.assertGreaterEqual(flusher.fail_count, 2)
        with self.subTest("recovery"):
            self.assertFalse((run_dir / "stdout.jsonl").exists())
            self.assertTrue(flusher.enqueue(run_dir, b"ok-1\nok-2\n"))
            self.assertTrue(flusher.drain())
            self.assertEqual((run_dir / "stdout.jsonl").read_bytes(), b"ok-1\nok-2\n")

    def test_concurrent_drain_waiters_both_report_failed_write(self) -> None:
        run_dir = self._run_dir("run-two-waiters")
        entered, release = threading.Event(), threading.Event()

        def gated(run_dir_str, payload, dir_opener=None):
            entered.set()
            release.wait(10.0)
            return False

        flusher = self._flusher()
        results: list[bool] = []
        with mock.patch.object(fp, "_write_stdout_safe", gated):
            self.assertTrue(flusher.enqueue(run_dir, b"doomed\n"))
            self.assertTrue(entered.wait(5.0), "worker never started the failing write")
            waiters = [threading.Thread(target=lambda: results.append(flusher.drain(10.0)), name=f"gv21-drain-{i}")
                       for i in range(2)]
            for t in waiters:
                t.start()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with flusher._cond:
                    if flusher._drain_waiters == 2:
                        break
                time.sleep(0.005)
            with flusher._cond:
                self.assertEqual(flusher._drain_waiters, 2, "both drain() calls must wait on the in-flight write")
            release.set()
            for t in waiters:
                t.join(10.0)
                self.assertFalse(t.is_alive())
        self.assertEqual(results, [False, False], "every concurrent waiter must report the failed write")
        self.assertTrue(flusher.has_failed(run_dir))
        self.assertTrue(flusher.enqueue(run_dir, b"ok\n"))
        self.assertTrue(flusher.drain())
        self.assertEqual((run_dir / "stdout.jsonl").read_bytes(), b"ok\n")

    def test_missing_run_dir_records_failure_and_omits_complete_tail(self) -> None:
        cache = fp._OutputTailCache(maxsize=8)
        flusher = self._flusher(on_flushed=cache.on_flushed)
        writer = _BoundedOutputWriter(None, state_dir=None, run_id="run-no-dir", defer_disk_stdout=True,
                                      stdout_flusher=flusher, tail_cache=cache)
        self.assertTrue(writer.write_delta("lost-output"))
        writer.close()
        self.assertTrue(flusher.has_failed("run-no-dir"))
        self.assertGreaterEqual(flusher.fail_count, 1)
        self.assertFalse(flusher.drain())
        self.assertIsNone(cache.get("run-no-dir"), "lost bytes must never publish a complete=True tail")

    def test_prior_failed_spill_prevents_complete_tail_publication(self) -> None:
        cache = fp._OutputTailCache(maxsize=8)
        flusher = self._flusher(on_flushed=cache.on_flushed)
        run_dir = self._run_dir("run-failed-spill")
        writer = _BoundedOutputWriter(None, state_dir=self.tmp, run_id="run-failed-spill", defer_disk_stdout=True,
                                      stdout_flusher=flusher, tail_cache=cache, pre_minted=(run_dir, None, None))
        with mock.patch.object(fp, "_write_stdout_safe", return_value=False):
            written = 0
            while written <= _SPILL:
                self.assertTrue(writer.write_delta("s" * 8000))
                written += len(_raw_delta("s" * 8000))
            self.assertFalse(flusher.drain())
            self.assertTrue(flusher.has_failed(run_dir))
        self.assertTrue(writer.write_delta("after-failed-spill"))
        writer.close()
        flusher.drain()
        self.assertIsNone(cache.get("run-failed-spill"), "a failed spill must block complete=True publication")
        self.assertTrue(flusher.has_failed(run_dir))

    @unittest.skipUnless(is_native_win32(), "native Win32 only")
    def test_win32_refuses_hard_linked_and_widened_dacl_stdout_jsonl(self) -> None:
        from recursion_core.win32 import _api as wapi, paths as wpaths

        run_dir = self._run_dir("run-acl")
        stdout_path = run_dir / "stdout.jsonl"
        self.assertTrue(fp._write_stdout_safe(str(run_dir), b"init\n"))
        self.assertEqual(stdout_path.read_bytes(), b"init\n")
        real = wapi.Api()
        fh = real._open_root_access(str(stdout_path), 0x00020080)  # READ_CONTROL | FILE_READ_ATTRIBUTES
        try:
            seen = real.describe(fh)
            self.assertEqual(real.links(fh), 1)
        finally:
            wapi._release(fh)
        self.assertTrue(wpaths.user_only_dacl(seen.dacl, real.current_user_sid()), seen.dacl)

        with self.subTest("hard_linked"):
            link_path = self.tmp / "stdout-hardlink.jsonl"
            os.link(stdout_path, link_path)
            try:
                self.assertEqual(os.stat(stdout_path).st_nlink, 2)
                self.assertFalse(fp._write_stdout_safe(str(run_dir), b"evil\n"))
                self.assertEqual(stdout_path.read_bytes(), b"init\n")
                flusher = self._flusher()
                self.assertTrue(flusher.enqueue(run_dir, b"evil\n"))
                self.assertFalse(flusher.drain())
                self.assertTrue(flusher.has_failed(run_dir))
                self.assertEqual(stdout_path.read_bytes(), b"init\n")
            finally:
                os.unlink(link_path)

        with self.subTest("widened_dacl"):
            subprocess.run(["icacls", str(stdout_path), "/grant", "*S-1-1-0:(R,W)"], check=True, capture_output=True)
            try:
                self.assertFalse(fp._write_stdout_safe(str(run_dir), b"evil2\n"))
                self.assertEqual(stdout_path.read_bytes(), b"init\n")
            finally:
                subprocess.run(["icacls", str(stdout_path), "/remove", "*S-1-1-0"], check=False, capture_output=True)

    @unittest.skipUnless(is_native_win32(), "native Win32 only")
    def test_win32_refuses_intermediate_parent_junction(self) -> None:
        real_parent = self.tmp / "real-parent"
        (real_parent / "run-j1").mkdir(parents=True)
        junction_parent = self.tmp / "junction-parent"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junction_parent), str(real_parent)],
                       check=True, capture_output=True)
        try:
            self.assertTrue((junction_parent / "run-j1").is_dir(), "junction must resolve before the refusal check")
            self.assertFalse(fp._write_stdout_safe(str(junction_parent / "run-j1"), b"escaped\n"))
            self.assertFalse((real_parent / "run-j1" / "stdout.jsonl").exists())
        finally:
            os.rmdir(junction_parent)  # removes only the junction, never the target's contents
        shutil.rmtree(self.tmp)
        self.assertFalse(self.tmp.exists())

    def test_cached_output_returns_unavailable_on_failed_flush_not_partial_disk(self) -> None:
        """P2-6: a failed deferred flush answers unavailable, never the partial on-disk ``complete: True`` tail."""
        state_dir, run_id = self.tmp / "state-p26", "run-p26-partial"
        run_dir = self._run_dir(run_id, state_dir)
        launcher = InProcessLoopLauncher("recursion_loop", state_dir=state_dir, cache_runs_handle=True)
        self.addCleanup(launcher.close)
        if not is_native_win32():  # cache_runs_handle only auto-wires the deferred flusher/cache on native Win32
            launcher._tail_cache = fp._OutputTailCache(maxsize=8)
            launcher._stdout_flusher = self._flusher(on_flushed=launcher._tail_cache.on_flushed)
        self.assertIsNotNone(launcher._stdout_flusher)
        (run_dir / "stdout.jsonl").write_bytes(b"partial-line\n")
        with mock.patch.object(fp, "_write_stdout_safe", return_value=False):
            self.assertTrue(launcher._stdout_flusher.enqueue(run_dir, b"lost-chunk\n"))
            self.assertFalse(launcher._stdout_flusher.drain())
        self.assertEqual((run_dir / "stdout.jsonl").read_bytes(), b"partial-line\n")
        ctrl = fp.CrossOSDaemonControl(None, None, None, None, state_dir, inproc_launcher=launcher)
        unavailable = {"unavailable": "stdout_flush_failed"}
        self.assertEqual(launcher.cached_output(run_id, live=False), unavailable)
        self.assertEqual(ctrl._output(run_id, live=False), unavailable, "must never fall through to partial disk")

        run_id2 = "run-p26-nodir"
        (self._run_dir(run_id2, state_dir) / "stdout.jsonl").write_bytes(b"stale\n")
        launcher._stdout_flusher.record_failure(run_id2)
        self.assertEqual(launcher.cached_output(run_id2, live=False), unavailable)
        self.assertEqual(ctrl._output(run_id2, live=False), unavailable, "run_id-keyed failure must not leak stale disk")


class _FakePool:
    def __init__(self) -> None:
        self.acquired, self.discarded, self.ids = 0, [], []

    def acquire(self):
        self.acquired += 1
        rid = f"run-slot{self.acquired:03d}"
        self.ids.append(rid)
        return rid, None, None

    def discard(self, run_id):
        self.discarded.append(run_id)
        return True


class _FakeKillTree:
    def request_stop(self, cgroup):
        return None

    def confirm(self, cgroup, timeout_s):
        return EMPTY


class _FlipMapping(Mapping):
    """A ``Mapping`` whose ``engine``/``client_key`` answer differently on every read after the first."""

    def __init__(self, base: dict, flips: dict) -> None:
        self._base, self._flips, self.reads = dict(base), dict(flips), {}

    def __getitem__(self, key):
        n = self.reads[key] = self.reads.get(key, 0) + 1
        if n > 1 and key in self._flips:
            return self._flips[key]
        return self._base[key]

    def __iter__(self):
        return iter(self._base)

    def __len__(self):
        return len(self._base)


class _LyingDict(dict):
    """A ``dict`` subclass whose overridden reads lie; the stored values say ``recursion_loop`` / unkeyed."""

    def get(self, key, default=None):
        return {"engine": "claude_code", "client_key": "ck-lie"}.get(key, super().get(key, default))

    def __getitem__(self, key):
        return {"engine": "claude_code", "client_key": "ck-lie"}.get(key, super().__getitem__(key))


class TailCacheSlotPoolAndControlApiTests(_TempCase):
    def test_lru_eviction_never_drops_unflushed_pinned_tail(self) -> None:
        cache = fp._OutputTailCache(maxsize=256)
        cache.put("run-pinned-a", 10, ["a"], pinned=True)
        cache.put("run-pinned-b", 20, ["b"], pinned=True)
        for i in range(300):
            cache.put(f"run-u-{i:03d}", i + 1, [str(i)])
        self.assertEqual(cache.get("run-pinned-a"), {"bytes": 10, "lines": ["a"], "complete": True})
        self.assertEqual(cache.get("run-pinned-b"), {"bytes": 20, "lines": ["b"], "complete": True})
        self.assertIsNone(cache.get("run-u-000"), "oldest unpinned tail is the one evicted")
        self.assertIsNotNone(cache.get("run-u-299"))
        cache.on_flushed(Path("runs") / "run-pinned-a", True)
        for i in range(300, 600):
            cache.put(f"run-u-{i:03d}", i + 1, [str(i)])
        self.assertIsNone(cache.get("run-pinned-a"), "an unpinned tail is evictable again")
        self.assertIsNotNone(cache.get("run-pinned-b"), "still-pinned tail survives further pressure")
        cache.on_flushed(Path("runs") / "run-pinned-b", False)
        self.assertIsNone(cache.get("run-pinned-b"))
        self.assertLessEqual(len(cache), 256)
        for i in range(600, 700):
            cache.put(f"run-u-{i:03d}", i + 1, [str(i)])
        self.assertLessEqual(len(cache), 256)

    def test_slot_pool_dormant_at_boot_and_close_cleans_unused_slots(self) -> None:
        state_dir = self.tmp / "state"
        state_dir.mkdir()
        launcher = InProcessLoopLauncher("recursion_loop", state_dir=state_dir, cache_runs_handle=True)
        try:
            self.assertFalse((state_dir / "runs").exists(), "launcher must stay dormant at boot")
            if is_native_win32():
                pool = launcher.slot_pool
                self.assertIsNotNone(pool)
                self.assertIs(pool._activated, False)
                self.assertIsNone(pool._thread)
                pool.activate()
                deadline = time.monotonic() + 3.0
                while not pool._ready and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertGreater(len(pool._ready), 0, "pool never minted a slot")
                minted = [p.name for p in (state_dir / "runs").iterdir()]
                self.assertTrue(minted and all(n.startswith("run-") for n in minted), minted)
            else:
                self.assertIsNone(launcher.slot_pool)
        finally:
            launcher.close()
        if is_native_win32():
            self.assertEqual(list((state_dir / "runs").iterdir()), [])
        shutil.rmtree(self.tmp)
        self.assertFalse(self.tmp.exists())

    def test_synthetic_slot_pool_dormant_mint_and_close(self) -> None:
        made: list[Path] = []
        tmp_handles, closed_dirs, deleted_tmps = [], [], []

        def dir_creator(run_id):
            d = self.tmp / "runs" / run_id
            d.mkdir(parents=True)
            made.append(d)
            return d, True, object()

        def create_tmp(dir_handle):
            handle = object()
            tmp_handles.append(handle)
            return handle

        with mock.patch.object(fp, "_win32_create_slot_tmp", create_tmp), \
                mock.patch.object(fp, "_win32_close_handle", closed_dirs.append), \
                mock.patch.object(fp, "_win32_delete_and_close", deleted_tmps.append):
            pool = fp._Win32RunSlotPool(dir_creator, size=3)
            self.assertIsNone(pool.acquire(), "dormant pool hands out nothing")
            self.assertEqual(made, [])
            self.assertIsNone(pool._thread)
            pool.activate()
            deadline = time.monotonic() + 3.0
            while len(pool._ready) < 3 and time.monotonic() < deadline:
                time.sleep(0.005)
            time.sleep(0.05)
            self.assertEqual(len(pool._ready), 3)
            self.assertEqual(len(made), 3, "never mints past size")
            slot = pool.acquire()
            self.assertIsNotNone(slot)
            claimed = slot[0]
            self.assertTrue(pool.discard(claimed))
            self.assertFalse((self.tmp / "runs" / claimed).exists())
            deadline = time.monotonic() + 3.0
            while len(pool._ready) < 3 and time.monotonic() < deadline:
                time.sleep(0.005)
            pool.close()
            self.assertIsNone(pool.acquire())
        self.assertEqual(list((self.tmp / "runs").iterdir()), [], "close() removes every unused slot dir")
        self.assertEqual(len(deleted_tmps), len(tmp_handles))
        self.assertEqual(len(closed_dirs), len(made))

    def _api(self, pool, calls):
        def starter(start_params):
            calls.append(dict(start_params))
            return {"cgroup": "/fake/" + start_params["run_id"]}
        return fp.CrossOSControlAPI(InMemoryRunRegistry(), _FakeKillTree(), starter, time.time, slot_pool=pool)

    def test_crossos_control_api_slot_eligibility_and_mutable_params_snapshot(self) -> None:
        pool, calls = _FakePool(), []
        api = self._api(pool, calls)
        with self.subTest("keyed"):
            ans = api.start({"tenant": "p", "engine": "recursion_loop", "prompt": "hi", "client_key": "ck-1"})
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(pool.acquired, 0)
        with self.subTest("external"):
            ans = api.start({"tenant": "p", "engine": "claude_code", "prompt": "hi"})
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(pool.acquired, 0)
        with self.subTest("unkeyed"):
            ans = api.start({"tenant": "p", "engine": "recursion_loop", "prompt": "hi"})
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(pool.acquired, 1)
            self.assertEqual(ans["run"]["run_id"], pool.ids[0])
            self.assertEqual(calls[-1]["run_id"], pool.ids[0])
            self.assertEqual(pool.discarded, [pool.ids[0]], "an untaken slot is discarded in finally")

        with self.subTest("dict_mutated_by_starter"):
            pool, calls = _FakePool(), []
            params = {"engine": "recursion_loop", "prompt": "hi", "tenant": "p"}

            def mutating_starter(start_params):
                calls.append(dict(start_params))
                params["client_key"] = "ck-mutated"
                params["engine"] = "claude_code"
                return {"cgroup": "/fake/" + start_params["run_id"]}

            api = fp.CrossOSControlAPI(InMemoryRunRegistry(), _FakeKillTree(), mutating_starter, time.time,
                                       slot_pool=pool)
            ans = api.start(params)
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(pool.acquired, 1)
            self.assertEqual(ans["run"]["run_id"], pool.ids[0])
            self.assertEqual(ans["run"]["engine"], "recursion_loop")
            self.assertIsNone(ans["run"]["start_key"])
            self.assertEqual(calls[0]["engine"], "recursion_loop")
            self.assertNotIn("client_key", calls[0])
            self.assertEqual(pool.discarded, pool.ids)

        with self.subTest("flip_mapping_engine"):
            pool, calls = _FakePool(), []
            api = self._api(pool, calls)
            flip = _FlipMapping({"tenant": "p", "engine": "recursion_loop", "prompt": "hi"}, {"engine": "claude_code"})
            ans = api.start(flip)
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(flip.reads["engine"], 1, "params must be read exactly once")
            self.assertEqual(pool.acquired, 1)
            self.assertEqual(calls[0]["engine"], "recursion_loop")
            self.assertEqual(ans["run"]["run_id"], pool.ids[0])
            self.assertEqual(pool.discarded, pool.ids)

        with self.subTest("flip_mapping_client_key"):
            pool, calls = _FakePool(), []
            api = self._api(pool, calls)
            flip = _FlipMapping({"tenant": "p", "engine": "recursion_loop", "prompt": "hi", "client_key": "ck-real"},
                                {"client_key": None, "engine": "recursion_loop"})
            ans = api.start(flip)
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(flip.reads["client_key"], 1)
            self.assertEqual(pool.acquired, 0, "a keyed snapshot never consumes a slot")
            self.assertEqual(calls[0]["client_key"], "ck-real")
            self.assertEqual(ans["run"]["start_key"]["client_key"], "ck-real")
            self.assertEqual(pool.discarded, [])

        with self.subTest("lying_dict_subclass"):
            pool, calls = _FakePool(), []
            api = self._api(pool, calls)
            ans = api.start(_LyingDict(tenant="p", engine="recursion_loop", prompt="hi"))
            self.assertEqual(ans["code"], "started", ans)
            self.assertEqual(pool.acquired, 1, "eligibility and start agree on one snapshot")
            self.assertEqual(calls[0]["engine"], "recursion_loop")
            self.assertNotIn("client_key", calls[0])
            self.assertEqual(pool.discarded, pool.ids)

        with self.subTest("starter_raises_discards_slot"):
            pool = _FakePool()

            def failing_starter(start_params):
                raise RuntimeError("launch refused")

            api = fp.CrossOSControlAPI(InMemoryRunRegistry(), _FakeKillTree(), failing_starter, time.time,
                                       slot_pool=pool)
            ans = api.start({"tenant": "p", "engine": "recursion_loop", "prompt": "hi"})
            self.assertEqual(ans["code"], "start_failed", ans)
            self.assertEqual(pool.acquired, 1)
            self.assertEqual(pool.discarded, pool.ids, "a refused start never leaks its slot")


@unittest.skipUnless(is_native_win32(), "native Win32 only")
class Win32ApiReentrantNtOpenTests(unittest.TestCase):
    def test_reentrant_same_thread_nt_open_preserves_outer_dynamic_utf16_name(self) -> None:
        import recursion_core.win32._api as wapi

        self.assertEqual(wapi._TLS.open_depth, 0)
        outer_name = f"run-outer-{uuid.uuid4()}"
        inner_name = f"run-inner-{uuid.uuid4()}"
        real_create = wapi._ntdll.NtCreateFile
        seen: dict = {}

        def read_name(attrs_arg):
            us = attrs_arg._obj.ObjectName.contents
            return us.Buffer, us.Length, ctypes.string_at(us.Buffer, us.Length).decode("utf-16-le")

        def stub(handle, access, attrs_arg, *rest):
            buf_addr, length, name = read_name(attrs_arg)
            if name == outer_name:
                seen["before"], seen["depth"] = name, wapi._TLS.open_depth
                seen["outer_addr"] = buf_addr
                seen["inner_result"] = wapi._nt_open(0, inner_name, 0, 1, 0)
                nbytes, _maxbytes, inner2_buf = wapi._utf16_name(f"run-inner2-{uuid.uuid4()}")
                seen["inner2_addr"] = ctypes.addressof(inner2_buf)
                seen["after"] = ctypes.string_at(buf_addr, length).decode("utf-16-le")
                return wapi.STATUS_OBJECT_NAME_NOT_FOUND
            if name == inner_name:
                seen["inner"], seen["inner_addr"] = name, buf_addr
                return wapi.STATUS_OBJECT_NAME_NOT_FOUND
            return real_create(handle, access, attrs_arg, *rest)  # unrelated opens pass through

        with mock.patch.object(wapi._ntdll, "NtCreateFile", stub):
            status, handle = wapi._nt_open(0, outer_name, 0, 1, 0)
        self.assertEqual((status, handle), (wapi.STATUS_OBJECT_NAME_NOT_FOUND, None))
        self.assertEqual(seen["before"], outer_name)
        self.assertEqual(seen["depth"], 1)
        self.assertEqual(seen["outer_addr"], ctypes.addressof(wapi._TLS.name_buf), "outer name uses the TLS buffer")
        self.assertEqual(seen["inner"], inner_name)
        self.assertEqual(seen["inner_result"], (wapi.STATUS_OBJECT_NAME_NOT_FOUND, None))
        self.assertNotEqual(seen["inner_addr"], seen["outer_addr"])
        self.assertNotEqual(seen["inner2_addr"], seen["outer_addr"])
        self.assertEqual(seen["after"], outer_name, "reentrant inner open overwrote the outer UTF-16 name")
        self.assertEqual(wapi._TLS.open_depth, 0)


if __name__ == "__main__":
    unittest.main()
