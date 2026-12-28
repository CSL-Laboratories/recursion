"""Free-threaded concurrency hardening regression tests for worker pools, commit fences, mesh, and rings."""

from __future__ import annotations

import asyncio
import gc
import hashlib
import inspect
import os
import struct
import tempfile
import threading
import time
import types
import unittest
from dataclasses import replace
from unittest import mock

from recursion_core.daemon._local_transport_helpers import _ConnWorkerPool
from recursion_core.mesh import (
    E_MESH_PQ_DEGRADED,
    E_RSL_FENCE_STALE,
    MeshError,
)
from recursion_core.mesh.pq_transport import (
    PqTransportSession,
    QuicHandshake,
    RelayPathOutcome,
    RosenpassStatus,
)
from recursion_core.mesh.storm_rsl import (
    InMemoryEtcdCas,
    RslEntry,
    RslRefFence,
    StormCoordinator,
)
from recursion_core.plugin_host import ring_lease as rl
from recursion_core.plugin_host import shm_ring as sr
from recursion_core.plugin_security.breaker import ConnectionBreaker, create_breaker_store
from recursion_core.plugin_security.loader import CoreHealth
from recursion_core.plugin_security.protocol import CommitFence, CoreService


def _run_bounded(fn, timeout_s: float = 3.0) -> list[BaseException]:
    errors: list[BaseException] = []

    def target() -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout_s)
    if thread.is_alive():
        raise AssertionError("deadlock or hang detected: bounded worker still alive")
    return errors


class _StubLoader:
    def permissions(self, plugin_id: str) -> frozenset[str]:
        return frozenset({"read"})

    def artifact(self, plugin_id: str) -> str | None:
        return None if plugin_id == "host" else "aa" * 32


class _StubGate:
    def is_vetoed(self, digest: str) -> bool:
        return False


class _InterruptAfterAddSet(set):
    def __init__(self, arm: list[bool]) -> None:
        super().__init__()
        self._arm = arm

    def add(self, item: object) -> None:
        super().add(item)
        if self._arm[0]:
            self._arm[0] = False
            raise KeyboardInterrupt("interrupted_after_add")


class _ReentrantExporter:
    """Writable PEP 688 buffer exporter that reads ring.leases on release."""

    def __init__(self, size: int, on_release) -> None:
        self._buf = bytearray(size)
        self._on_release = on_release

    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(self._buf)

    def __release_buffer__(self, mv: memoryview) -> None:
        mv.release()
        self._on_release()


class FreeThreadedConcurrencyHardeningTests(unittest.TestCase):
    def test_conn_worker_pool_close_waits_for_starting_worker_and_handles_start_failure(self) -> None:
        pool = _ConnWorkerPool(max_idle=2, idle_timeout_s=5.0, name="ft-pool-start-race")
        entered_start = threading.Event()
        allow_start = threading.Event()
        ran: list[bool] = []
        orig_start = threading.Thread.start

        def slow_start(thread: threading.Thread) -> None:
            if thread.name == "ft-pool-start-race":
                entered_start.set()
                allow_start.wait(2.0)
            orig_start(thread)

        with mock.patch.object(threading.Thread, "start", slow_start):
            submitter = threading.Thread(target=lambda: pool.submit(lambda: ran.append(True)), daemon=True)
            submitter.start()
            self.assertTrue(entered_start.wait(2.0))

            listed: list[list[threading.Thread]] = []
            closer_done = threading.Event()

            def do_close() -> None:
                listed.append(pool.close_and_list())
                closer_done.set()

            closer = threading.Thread(target=do_close, daemon=True)
            closer.start()
            self.assertFalse(closer_done.wait(0.15))
            allow_start.set()
            self.assertTrue(closer_done.wait(2.0))
            submitter.join(2.0)
            closer.join(2.0)
            self.assertFalse(submitter.is_alive())
            self.assertFalse(closer.is_alive())

        for worker in listed[0]:
            worker.join(2.0)
            self.assertFalse(worker.is_alive())
        self.assertEqual(ran, [True])

        # A failing Thread.start() must still unblock a waiting close_and_list() without leaking entries.
        pool2 = _ConnWorkerPool(max_idle=1, idle_timeout_s=5.0, name="ft-pool-fail-start")
        entered2 = threading.Event()
        allow2 = threading.Event()
        errs: list[Exception] = []

        def failing_start(thread: threading.Thread) -> None:
            if thread.name == "ft-pool-fail-start":
                entered2.set()
                allow2.wait(2.0)
                raise RuntimeError("simulated_start_failure")
            orig_start(thread)

        with mock.patch.object(threading.Thread, "start", failing_start):
            def sub2() -> None:
                try:
                    pool2.submit(lambda: None)
                except RuntimeError as exc:
                    errs.append(exc)

            t_sub = threading.Thread(target=sub2, daemon=True)
            t_sub.start()
            self.assertTrue(entered2.wait(2.0))
            out2: list[list[threading.Thread]] = []
            t_cls = threading.Thread(target=lambda: out2.append(pool2.close_and_list()), daemon=True)
            t_cls.start()
            time.sleep(0.05)
            allow2.set()
            t_sub.join(2.0)
            t_cls.join(2.0)
            self.assertFalse(t_sub.is_alive())
            self.assertFalse(t_cls.is_alive())
        self.assertEqual(len(errs), 1)
        self.assertEqual(out2, [[]])

    def test_conn_worker_pool_handles_registration_interrupt_and_post_launch_interrupt(self) -> None:
        # Interrupting registration after _pending.add or _threads.add must not wedge close_and_list.
        for attr in ("_pending", "_threads"):
            pool = _ConnWorkerPool(max_idle=1, idle_timeout_s=5.0, name=f"ft-reg-int-{attr}")
            setattr(pool, attr, _InterruptAfterAddSet([True]))
            with self.assertRaises(KeyboardInterrupt):
                pool.submit(lambda: None)
            self.assertEqual(pool._starting, 0)
            self.assertEqual(pool._threads, set())
            closed: list[list[threading.Thread]] = []
            self.assertEqual(_run_bounded(lambda: closed.append(pool.close_and_list())), [])
            self.assertEqual(closed, [[]])

        # Interrupting submit() inside Thread.start() after the worker launched must keep tracking it.
        pool2 = _ConnWorkerPool(max_idle=1, idle_timeout_s=5.0, name="ft-post-launch-int")
        task_entered = threading.Event()
        allow_exit = threading.Event()
        orig_start = threading.Thread.start

        def interrupt_after_launch(thread: threading.Thread) -> None:
            orig_start(thread)
            if thread.name == "ft-post-launch-int":
                if not task_entered.wait(2.0):
                    raise AssertionError("worker never entered task")
                raise KeyboardInterrupt("interrupted_during_start_wait")

        def blocking_task() -> None:
            task_entered.set()
            allow_exit.wait(5.0)

        with mock.patch.object(threading.Thread, "start", interrupt_after_launch):
            with self.assertRaises(KeyboardInterrupt):
                pool2.submit(blocking_task)

        self.assertEqual(pool2._starting, 0)
        tracked: list[list[threading.Thread]] = []
        self.assertEqual(_run_bounded(lambda: tracked.append(pool2.close_and_list())), [])
        self.assertEqual(len(tracked[0]), 1)
        worker = tracked[0][0]
        self.assertTrue(worker.is_alive())
        allow_exit.set()
        worker.join(2.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(pool2._threads, set())

        # Interrupting Thread.start() before _run entry/is_alive() cancels the worker so a delayed
        # startup returns immediately without executing first_fn or leaking back into _threads.
        pool3 = _ConnWorkerPool(max_idle=1, idle_timeout_s=5.0, name="ft-pre-entry-int")
        deferred: list[threading.Thread] = []
        cancelled_ran: list[bool] = []

        def interrupt_before_entry(thread: threading.Thread) -> None:
            if thread.name == "ft-pre-entry-int":
                deferred.append(thread)
                raise KeyboardInterrupt("interrupted_before_worker_entry")
            orig_start(thread)

        with mock.patch.object(threading.Thread, "start", interrupt_before_entry):
            with self.assertRaises(KeyboardInterrupt):
                pool3.submit(lambda: cancelled_ran.append(True))

        self.assertEqual(pool3._starting, 0)
        self.assertEqual(pool3._threads, set())
        self.assertEqual(len(deferred), 1)
        orig_start(deferred[0])
        deferred[0].join(2.0)
        self.assertFalse(deferred[0].is_alive())
        self.assertEqual(cancelled_ran, [])
        self.assertEqual(pool3._threads, set())
        self.assertEqual(pool3._pending, set())
        self.assertEqual(pool3.close_and_list(), [])

    def test_commit_fence_closes_breaker_transition_window_drains_reset_and_bounds_entries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ft_proto_") as td:
            store_path = os.path.join(td, "breaker.sqlite3")
            create_breaker_store(store_path)
            breaker = ConnectionBreaker(store_path)
            try:
                fence = CommitFence()
                core = CoreService(
                    loader=_StubLoader(),
                    gate=_StubGate(),
                    breaker=breaker,
                    health=CoreHealth(),
                    authority=None,
                    effect_permissions={"read": "read"},
                    authority_required=frozenset(),
                    commit_fence=fence,
                )

                # While breaker.report() executes after SQLite commit, trip_changed_since is already True.
                started = fence.position()
                seen_in_report: list[bool] = []
                orig_report = breaker.report

                def wrapped_report(conn: str, event_type: str) -> bool:
                    res = orig_report(conn, event_type)
                    seen_in_report.append(fence.trip_changed_since(conn, started))
                    return res

                with mock.patch.object(breaker, "report", side_effect=wrapped_report):
                    ans = core._op_breaker_report("host", "conn-a", "plan_limit")
                self.assertTrue(ans["tripped"])
                self.assertEqual(seen_in_report, [True])

                # While probe_reset(probe_ok=True) runs, trip_changed_since is True and reset drains fence.
                lease = core._op_breaker_probe_begin("host", "conn-a")["lease"]
                after_trip = fence.position()
                seen_in_reset: list[bool] = []
                orig_reset = breaker.reset_after_probe

                def wrapped_reset(conn: str, tok: str, ok: bool) -> bool:
                    res = orig_reset(conn, tok, ok)
                    seen_in_reset.append(fence.trip_changed_since(conn, after_trip))
                    return res

                reset_done = threading.Event()
                reset_ans: list[dict] = []

                def run_reset() -> None:
                    with mock.patch.object(breaker, "reset_after_probe", side_effect=wrapped_reset):
                        reset_ans.append(core._op_breaker_probe_reset("host", "conn-a", lease, True))
                    reset_done.set()

                with fence:
                    t_reset = threading.Thread(target=run_reset, daemon=True)
                    t_reset.start()
                    self.assertFalse(reset_done.wait(0.15), "probe_reset returned before draining commit fence")
                self.assertTrue(reset_done.wait(2.0))
                t_reset.join(2.0)
                self.assertEqual(reset_ans, [{"reset": True}])
                self.assertEqual(seen_in_reset, [True])

                # Interrupting registration on report or probe_reset must never leak _in_flight_trips.
                orig_enter = CommitFence._enter_trip_transition

                def interrupt_after_enter(self_fence: CommitFence, conn: str, token: object) -> None:
                    orig_enter(self_fence, conn, token)
                    if self_fence is fence:
                        raise KeyboardInterrupt("interrupted_enter")

                with mock.patch.object(CommitFence, "_enter_trip_transition", interrupt_after_enter):
                    with self.assertRaises(KeyboardInterrupt):
                        core._op_breaker_report("host", "conn-healthy", "plan_limit")
                self.assertEqual(fence._in_flight_trips, {})
                fresh_pos = fence.position()
                self.assertFalse(fence.trip_changed_since("conn-healthy", fresh_pos))

                with mock.patch.object(CommitFence, "_enter_trip_transition", interrupt_after_enter):
                    with self.assertRaises(KeyboardInterrupt):
                        core._op_breaker_probe_reset("host", "conn-healthy", "lease-x", True)
                self.assertEqual(fence._in_flight_trips, {})
                self.assertFalse(fence.trip_changed_since("conn-healthy", fence.position()))

                # Interrupting inside breaker.report still cleans up _in_flight_trips and fails closed
                # only for authorizations that started before the interrupted call.
                before_int = fence.position()
                with mock.patch.object(breaker, "report", side_effect=KeyboardInterrupt("mid_report")):
                    with self.assertRaises(KeyboardInterrupt):
                        core._op_breaker_report("host", "conn-healthy", "plan_limit")
                self.assertEqual(fence._in_flight_trips, {})
                self.assertTrue(fence.trip_changed_since("conn-healthy", before_int))
                self.assertFalse(fence.trip_changed_since("conn-healthy", fence.position()))
            finally:
                breaker.close()

        # CommitFence._trip_changes must stay bounded and fail closed for evicted connections.
        bounded = CommitFence()
        for idx in range(5000):
            bounded.mark_trip_change(f"conn-{idx}")
        self.assertLessEqual(len(bounded._trip_changes), 4096)
        self.assertTrue(bounded.trip_changed_since("conn-0", 0))
        self.assertFalse(bounded.trip_changed_since("conn-0", bounded.position()))

    def test_pq_transport_preserves_primary_error_drains_on_interrupt_and_avoids_finalizer_deadlock(self) -> None:
        key = "ab" * 32
        strict = RosenpassStatus(True, "strict", 10.0, 120.0, True)
        hybrid = QuicHandshake("1.7.0", "X25519MLKEM768", key)
        relay_path = RelayPathOutcome(12.0, False, False)

        # Primary MeshError must never be masked when plane_b_sink raises.
        def failing_sink(ev: dict[str, object]) -> None:
            if ev["event"] == "pq_degraded":
                raise ValueError("sink_boom")

        sess = PqTransportSession("peer-1", key, plane_b_sink=failing_sink)
        sess.complete_pq_handshake(strict, hybrid)
        with self.assertRaises(MeshError) as raised:
            sess.check_rosenpass_watchdog(replace(strict, active=False))
        self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)
        self.assertFalse(sess._notifying)
        self.assertEqual(list(sess._pending), [])

        # KeyboardInterrupt in sink must still drain remaining queued events before propagating.
        delivered: list[str] = []

        def ki_sink(ev: dict[str, object]) -> None:
            delivered.append(str(ev["event"]))
            if len(delivered) == 1:
                raise KeyboardInterrupt("stop_one")

        sess2 = PqTransportSession("peer-2", key, plane_b_sink=ki_sink)
        with sess2._lock:
            sess2._pending.append({"event": "first"})
            sess2._pending.append({"event": "second"})
        with self.assertRaises(KeyboardInterrupt):
            sess2._drain_plane_b()
        self.assertEqual(delivered, ["first", "second"])
        self.assertEqual(list(sess2._pending), [])
        self.assertFalse(sess2._notifying)

        # Interrupt right after acquiring notifier ownership during a watchdog refusal must preserve
        # E_MESH_PQ_DEGRADED, release ownership, and allow subsequent delivery of all queued events.
        queued_seen: list[str] = []
        sess_int = PqTransportSession("peer-int", key, plane_b_sink=lambda ev: queued_seen.append(str(ev["event"])))
        sess_int.complete_pq_handshake(strict, hybrid)
        queued_seen.clear()
        real_lock = sess_int._lock
        arm_interrupt = [True]

        class _InterruptOnNotifierExit:
            def __enter__(self):
                return real_lock.__enter__()

            def __exit__(self, *args):
                real_lock.__exit__(*args)
                if arm_interrupt[0] and sess_int._notifying:
                    arm_interrupt[0] = False
                    raise KeyboardInterrupt("interrupted_after_notifier_claim")

        sess_int._lock = _InterruptOnNotifierExit()  # type: ignore[assignment]
        with self.assertRaises(MeshError) as raised_int:
            sess_int.check_rosenpass_watchdog(replace(strict, active=False))
        self.assertEqual(raised_int.exception.code, E_MESH_PQ_DEGRADED)
        self.assertFalse(sess_int._notifying)
        self.assertEqual(len(sess_int._pending), 1)
        with self.assertRaises(MeshError) as raised_int2:
            sess_int.check_rosenpass_watchdog(replace(strict, active=False))
        self.assertEqual(raised_int2.exception.code, E_MESH_PQ_DEGRADED)
        self.assertEqual(queued_seen, ["pq_degraded", "pq_degraded"])
        self.assertEqual(list(sess_int._pending), [])
        self.assertFalse(sess_int._notifying)

        # A finalizer attached to a delivered event reading sent_frames must not deadlock _lock.
        finalizer_snapshots: list[tuple[int, int]] = []
        reentrant_events: list[str] = []

        class _EventFinalizer:
            def __del__(self) -> None:
                finalizer_snapshots.append((len(sess_re.sent_frames), len(sess_re.plane_b_events)))

        def attaching_sink(ev: dict[str, object]) -> None:
            reentrant_events.append(str(ev["event"]))
            if ev["event"] == "relay_up":
                ev["ctx"] = _EventFinalizer()

        sess_re = PqTransportSession("peer-re", key, plane_b_sink=attaching_sink)
        sess_re.complete_pq_handshake(strict, hybrid)
        self.assertEqual(_run_bounded(lambda: sess_re.send_relay_first(b"payload", relay_path, watchdog=strict)), [])
        gc.collect()
        self.assertEqual(reentrant_events, ["pq_handshake_ok", "relay_up", "relay_only"])
        self.assertEqual(len(finalizer_snapshots), 1)
        self.assertEqual(finalizer_snapshots[0][0], 1)

        # sent_frames and plane_b_events must return defensive copies, not live internal lists.
        sess3 = PqTransportSession("peer-3", key)
        sess3.complete_pq_handshake(strict, hybrid)
        sess3.send_relay_first(b"payload", relay_path, watchdog=strict)
        frames_copy = sess3.sent_frames
        events_copy = sess3.plane_b_events
        frames_copy.append(b"tamper")
        events_copy[0]["event"] = "tamper"
        events_copy.append({"event": "extra"})
        self.assertEqual(sess3.sent_frames, [b"payload"])
        self.assertEqual([e["event"] for e in sess3.plane_b_events], ["pq_handshake_ok", "relay_up", "relay_only"])

    def test_storm_coordinator_refuses_live_overflow_and_rsl_preserves_refusals_across_base_exc(self) -> None:
        def make_contract(idx: int, path: str, expires_at_ms: int = 10_000) -> dict[str, object]:
            return {
                "contract_id": f"sc_{idx:016x}",
                "agent_principal": f"agent:a{idx}",
                "base_commit": "a" * 40,
                "paths": [path],
                "symbols": [f"sym_{idx}"],
                "invariants": ["api_stable"],
                "expires_at_ms": expires_at_ms,
            }

        # Live capacity must fail closed instead of silently evicting unexpired contracts.
        storm = StormCoordinator(max_active=1)
        c_a = make_contract(1, "src/x.py", expires_at_ms=5_000)
        c_b = make_contract(2, "src/y.py", expires_at_ms=5_000)
        c_c = make_contract(3, "src/x.py", expires_at_ms=5_000)
        self.assertTrue(storm.declare_contract(c_a, now_ms=100)["accepted"])
        refused_b = storm.declare_contract(c_b, now_ms=100)
        self.assertEqual(
            refused_b,
            {"accepted": False, "capacity_exceeded": True, "overlap": False, "conflict_overlap_decision": None},
        )
        refused_c = storm.declare_contract(c_c, now_ms=100)
        self.assertFalse(refused_c["accepted"])
        self.assertTrue(refused_c["capacity_exceeded"])
        # Existing active contract remains intact and can be renewed at capacity.
        self.assertTrue(storm.declare_contract(c_a, now_ms=200)["accepted"])
        self.assertEqual(len(storm._active), 1)
        # Once the older contract expires, purging it admits new contracts.
        self.assertTrue(storm.declare_contract(make_contract(2, "src/y.py", expires_at_ms=9_000), now_ms=5_000)["accepted"])

        for bad_cap in (0, -1, True, "8"):
            with self.assertRaises(ValueError):
                StormCoordinator(max_active=bad_cap)  # type: ignore[arg-type]

        # Post-insertion storm_overlap sink Exception is recorded while returning the accepted decision;
        # post-insertion BaseException (CancelledError) is recorded and propagates with contract active.
        storm2 = StormCoordinator(max_active=4)
        self.assertTrue(storm2.declare_contract(make_contract(1, "src/shared.py"), now_ms=100)["accepted"])
        res_err = storm2.declare_contract(
            make_contract(2, "src/shared.py"),
            now_ms=100,
            plane_b_sink=lambda _ev: (_ for _ in ()).throw(RuntimeError("overlap_sink_down")),
        )
        self.assertTrue(res_err["accepted"])
        self.assertTrue(res_err["overlap"])
        self.assertEqual(len(storm2._active), 2)
        self.assertEqual(len(storm2.sink_errors), 1)
        self.assertEqual(storm2.sink_errors[0][0], "storm_overlap")
        self.assertIsInstance(storm2.sink_errors[0][1], RuntimeError)

        with self.assertRaises(asyncio.CancelledError):
            storm2.declare_contract(
                make_contract(3, "src/shared.py"),
                now_ms=100,
                plane_b_sink=lambda _ev: (_ for _ in ()).throw(asyncio.CancelledError("overlap_cancel")),
            )
        self.assertEqual(len(storm2._active), 3)
        self.assertEqual(len(storm2.sink_errors), 2)
        self.assertIsInstance(storm2.sink_errors[1][1], asyncio.CancelledError)

        # RslRefFence primary refusal must survive ValueError, CancelledError, KeyboardInterrupt, and SystemExit.
        ref = "refs/heads/main"
        bad_entry = RslEntry(1, 1, b"\x00" * 32, b"\x21" * 32, bytes(32))
        for exc_obj in (
            ValueError("sink_val"),
            asyncio.CancelledError("sink_cancel"),
            KeyboardInterrupt("sink_ki"),
            SystemExit(2),
        ):
            def _raise_exc(_ev, err=exc_obj):
                raise err

            fence = RslRefFence(InMemoryEtcdCas(), plane_b_sink=_raise_exc)
            with self.assertRaises(MeshError) as raised:
                fence.append_ref_update(ref, 0, bad_entry)
            self.assertEqual(raised.exception.code, E_RSL_FENCE_STALE)
            self.assertFalse(fence._in_flight)
            self.assertEqual(fence.rsl_entries, ())
            self.assertEqual(len(fence.sink_errors), 1)
            self.assertIs(fence.sink_errors[0][1], exc_obj)

        # Post-commit cancellation propagates while CAS and rsl_entries stay durably committed.
        good_entry = RslEntry(1, 1, hashlib.sha256(ref.encode()).digest(), b"\x21" * 32, bytes(32))
        cas = InMemoryEtcdCas()
        cancel_err = asyncio.CancelledError("post_commit_cancel")
        fence_ok = RslRefFence(cas, plane_b_sink=lambda _ev: (_ for _ in ()).throw(cancel_err))
        with self.assertRaises(asyncio.CancelledError):
            fence_ok.append_ref_update(ref, 0, good_entry)
        self.assertFalse(fence_ok._in_flight)
        self.assertEqual(fence_ok.rsl_entries, (good_entry,))
        self.assertEqual(cas.read(ref)[0], 1)
        self.assertEqual(len(fence_ok.sink_errors), 1)
        self.assertIs(fence_ok.sink_errors[0][1], cancel_err)

        # Pre-commit CAS cancellation clears _in_flight without mutating mirror.
        class CancellingCas(InMemoryEtcdCas):
            def compare_and_swap(self, *args, **kwargs):
                raise asyncio.CancelledError("cas_cancel")

        fence2 = RslRefFence(CancellingCas())
        with self.assertRaises(asyncio.CancelledError):
            fence2.append_ref_update(ref, 0, good_entry)
        self.assertFalse(fence2._in_flight)
        self.assertEqual(fence2.rsl_entries, ())

        # Evicting the 65th sink error must release the evicted exception outside _lock so its __del__
        # can read sink_errors without deadlocking (both StormCoordinator and RslRefFence).
        storm_ev = StormCoordinator(max_active=4)
        self.assertTrue(storm_ev.declare_contract(make_contract(1, "src/ev.py"), now_ms=100)["accepted"])
        storm_evicted: list[int] = []

        class _StormEvictErr(RuntimeError):
            def __del__(self) -> None:
                storm_evicted.append(len(storm_ev.sink_errors))

        def _storm_evict_run() -> None:
            for idx in range(65):
                def _sink(_ev, first=(idx == 0)) -> None:
                    raise (_StormEvictErr("evict") if first else RuntimeError("fill"))

                res = storm_ev.declare_contract(make_contract(2, "src/ev.py"), now_ms=100, plane_b_sink=_sink)
                self.assertTrue(res["accepted"])

        self.assertEqual(_run_bounded(_storm_evict_run), [])
        self.assertEqual(storm_evicted, [64])
        self.assertEqual(len(storm_ev.sink_errors), 64)

        rsl_evicted: list[int] = []
        fence_ev: list[RslRefFence] = []

        class _RslEvictErr(ValueError):
            def __del__(self) -> None:
                rsl_evicted.append(len(fence_ev[0].sink_errors))

        def _rsl_evict_run() -> None:
            idx = [0]

            def _rsl_sink(_ev) -> None:
                first = idx[0] == 0
                idx[0] += 1
                raise (_RslEvictErr("evict") if first else ValueError("fill"))

            fence_local = RslRefFence(InMemoryEtcdCas(), plane_b_sink=_rsl_sink)
            fence_ev.append(fence_local)
            for _ in range(65):
                with self.assertRaises(MeshError):
                    fence_local.append_ref_update(ref, 0, bad_entry)

        self.assertEqual(_run_bounded(_rsl_evict_run), [])
        self.assertEqual(rsl_evicted, [64])
        self.assertEqual(len(fence_ev[0].sink_errors), 64)

    def test_shm_ring_crc32c_uses_public_environ_and_threadsafe_fast_cache(self) -> None:
        src = inspect.getsource(sr.crc32c_masked)
        self.assertNotIn("._data", src)
        self.assertFalse(hasattr(sr, "_CRC_ENV"))
        self.assertTrue(hasattr(sr, "_CRC_LOCK"))

        orig_fast = sr._CRC_FAST
        self.addCleanup(setattr, sr, "_CRC_FAST", orig_fast)
        sr._CRC_FAST = (None, None, None)

        fake_mod = types.ModuleType("recursion_core._native_stub")
        fake_mod.is_fork_poisoned = lambda: False  # type: ignore[attr-defined]
        fake_mod.crc32c_masked = lambda data: sr.mask_crc32c(sr.crc32c(data))  # type: ignore[attr-defined]

        real_lock = sr._CRC_LOCK
        lock_enters = [0]

        class _CountingLock:
            def __enter__(self):
                lock_enters[0] += 1
                return real_lock.__enter__()

            def __exit__(self, *args):
                return real_lock.__exit__(*args)

        payloads = [f"frame-{i}".encode("ascii") * 17 for i in range(32)]
        expected = [sr.mask_crc32c(sr.crc32c(p)) for p in payloads]
        errors: list[BaseException] = []
        bar = threading.Barrier(8)

        def worker(tid: int) -> None:
            try:
                bar.wait(5.0)
                for r in range(60):
                    idx = (tid + r) % len(payloads)
                    got = sr.crc32c_masked(payloads[idx])
                    if got != expected[idx]:
                        raise AssertionError(f"mismatch {got} != {expected[idx]}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(sr, "_backend", return_value=fake_mod),
            mock.patch.object(sr, "_CRC_LOCK", _CountingLock()),
        ):
            os.environ.pop("RECURSION_NATIVE_SHADOW", None)
            threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10.0)
            self.assertFalse(any(t.is_alive() for t in threads))
            if sr._nd is not None:
                self.assertIs(sr._CRC_FAST[1], fake_mod)
                self.assertGreater(lock_enters[0], 0)
        self.assertEqual(errors, [])

    def test_ring_lease_locks_accessors_independently_closes_without_deadlock_and_tracks_slabs(self) -> None:
        buf = bytearray(rl.leased_bytes(16, 2))
        ring = rl.LeasedRing(buf, epoch=1, cap=16, slots=2, create=True)
        self.addCleanup(ring.close)
        ring.put(b"hello")
        lease = ring.lease()

        # Verify lease.live, len(lease), and ring.leases each independently block on ring._lock.
        try:
            for label, accessor, expected_val in (
                ("lease.live", lambda: lease.live, True),
                ("len(lease)", lambda: len(lease), 5),
                ("ring.leases", lambda: ring.leases, 1),
            ):
                got: list[object] = []
                done = threading.Event()

                def _reader(fn=accessor, out=got, ev=done) -> None:
                    out.append(fn())
                    ev.set()

                with ring._lock:
                    t = threading.Thread(target=_reader, daemon=True)
                    t.start()
                    self.assertFalse(done.wait(0.1), f"unlocked read bypassed ring._lock for {label}")
                self.assertTrue(done.wait(2.0), f"reader stuck for {label}")
                t.join(2.0)
                self.assertEqual(got, [expected_val], label)
        finally:
            if lease.live:
                ring.release(lease)
        self.assertFalse(lease.live)
        self.assertEqual(len(lease), 0)
        self.assertEqual(ring.leases, 0)

        # Closing a ring over a PEP 688 exporter whose __release_buffer__ reads ring.leases must not deadlock.
        release_obs: list[tuple[int, bool]] = []
        ring_holder: list[rl.LeasedRing] = []
        exporter = _ReentrantExporter(
            rl.leased_bytes(16, 2),
            lambda: release_obs.append((ring_holder[0].leases, rl._SHARED_LOCK.locked())),
        )
        ring_re = rl.LeasedRing(exporter, epoch=1, cap=16, slots=2, create=True)
        ring_holder.append(ring_re)
        self.assertEqual(_run_bounded(ring_re.close), [])
        self.assertEqual(release_obs, [(0, False)])

        # SlabPool._has_live_view must never mutate the slab length while observing concurrently.
        pool = rl.SlabPool(1, 16)
        slot, gen = pool.alloc()
        slab = pool._slabs[slot]
        observed_lens: set[int] = set()
        stop = threading.Event()

        def observe() -> None:
            while not stop.is_set():
                observed_lens.add(len(slab))

        def probe() -> None:
            while not stop.is_set():
                pool._has_live_view(slot)

        ot = threading.Thread(target=observe, daemon=True)
        pt = threading.Thread(target=probe, daemon=True)
        ot.start()
        pt.start()
        time.sleep(0.1)
        stop.set()
        ot.join(2.0)
        pt.join(2.0)
        self.assertEqual(observed_lens, {16})

        # Non-mutating view probe must refuse free while any view or sub-slice is live, and GC must release it.
        with pool.view(slot, gen) as mv:
            mv[:4] = b"TEST"
            sub = mv[:4]
            self.assertTrue(pool._has_live_view(slot))
            with self.assertRaises(rl.Refused):
                pool.free(slot, gen)
        self.assertTrue(pool._has_live_view(slot))
        self.assertEqual(bytes(sub), b"TEST")
        sub.release()
        self.assertFalse(pool._has_live_view(slot))

        gc_view = pool.view(slot, gen)
        self.assertTrue(pool._has_live_view(slot))
        del gc_view
        gc.collect()
        self.assertFalse(pool._has_live_view(slot))

        # Direct _TrackedSlab.__release_buffer__ must retain export on BufferError and refuse duplicates/foreign views.
        direct_mv = slab.__buffer__(0)
        self.assertTrue(slab.has_live_view())
        unpack_it = struct.iter_unpack("<I", direct_mv)
        with self.assertRaises(BufferError):
            slab.__release_buffer__(direct_mv)
        self.assertTrue(slab.has_live_view())
        del unpack_it
        slab.__release_buffer__(direct_mv)
        self.assertFalse(slab.has_live_view())
        with self.assertRaises(ValueError):
            slab.__release_buffer__(direct_mv)
        foreign_mv = memoryview(bytearray(4))
        try:
            with self.assertRaises(ValueError):
                slab.__release_buffer__(foreign_mv)
        finally:
            foreign_mv.release()
        self.assertFalse(slab.has_live_view())
        pool.free(slot, gen)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
