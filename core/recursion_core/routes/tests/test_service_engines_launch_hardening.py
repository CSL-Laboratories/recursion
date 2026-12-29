"""Hardening tests for RouteService completion, EngineTable seeding, and child_env validation."""

from __future__ import annotations

import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.routes import contract as c
from recursion_core.routes import engines, launch
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.engines import recursion_loop as rl
from recursion_core.routes.service import RouteService, _clone_result


def _route_request(request_id: str = "req-1", *, engine: str = "codex") -> dict:
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": request_id,
        "tenant": "tenant-a",
        "route": {
            "engine": engine,
            "model": "gpt-5",
            "connection": {"kind": "subscription", "id": "demo"},
        },
        "deadline_s": 30.0,
        "prompt": "hello",
    }


class RouteServiceCompletionHardeningTests(unittest.TestCase):
    def _counting_breaker(self) -> tuple[ConnectionBreaker, dict[str, int]]:
        counts = {"admit": 0, "record": 0}
        class CountingBreaker(ConnectionBreaker):
            def admit(self, *args, **kwargs):
                counts["admit"] += 1
                return super().admit(*args, **kwargs)
            def record(self, *args, **kwargs):
                counts["record"] += 1
                return super().record(*args, **kwargs)
        return CountingBreaker(time.monotonic), counts

    def test_concurrent_complete_and_abort_runs_strictly_once(self) -> None:
        breaker, counts = self._counting_breaker()
        entered = threading.Event()
        release = threading.Event()
        calls = {"exec": 0, "abort": 0}

        def prepare_run(req: dict, _deadline: float):
            def exec_fn() -> dict:
                calls["exec"] += 1
                entered.set()
                release.wait(2.0)
                return c.result(req["request_id"], None, text="done")

            def abort_fn() -> None:
                calls["abort"] += 1

            return None, exec_fn, abort_fn

        svc = RouteService({"codex": SimpleNamespace(prepare_run=prepare_run)}, breaker, time.monotonic)
        imm, complete = svc.prepare_in_process(_route_request("r-race"))
        self.assertIsNone(imm)
        self.assertIsNotNone(complete)

        results: list[dict] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def run_exec() -> None:
            try:
                res = complete(abort=False)
                with lock:
                    results.append(res)
            except BaseException as exc:  # noqa: BLE001 - capture worker errors
                with lock:
                    errors.append(exc)

        def run_abort() -> None:
            try:
                entered.wait(2.0)
                res = complete(abort=True)
                with lock:
                    results.append(res)
            except BaseException as exc:  # noqa: BLE001 - capture worker errors
                with lock:
                    errors.append(exc)

        t_exec = threading.Thread(target=run_exec)
        t_aborts = [threading.Thread(target=run_abort) for _ in range(4)]
        t_exec.start()
        for t in t_aborts:
            t.start()
        self.assertTrue(entered.wait(2.0))
        time.sleep(0.02)
        release.set()
        t_exec.join(3.0)
        for t in t_aborts:
            t.join(3.0)

        self.assertEqual(errors, [])
        self.assertEqual(counts, {"admit": 1, "record": 1})
        self.assertEqual(calls, {"exec": 1, "abort": 0})
        self.assertEqual(len(results), 5)
        for res in results:
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["text"], "done")
        results[0]["events"].append({"kind": "mutated"})
        self.assertEqual(results[1]["events"], [])

    def test_abort_first_blocks_later_exec_and_records_once(self) -> None:
        breaker, counts = self._counting_breaker()
        calls = {"exec": 0, "abort": 0}

        def prepare_run(req: dict, _deadline: float):
            def exec_fn() -> dict:
                calls["exec"] += 1
                return c.result(req["request_id"], None, text="unexpected")

            def abort_fn() -> None:
                calls["abort"] += 1

            return None, exec_fn, abort_fn

        svc = RouteService({"codex": SimpleNamespace(prepare_run=prepare_run)}, breaker, time.monotonic)
        imm, complete = svc.prepare_in_process(_route_request("r-abort-first"))
        self.assertIsNone(imm)
        res_abort = complete(abort=True)
        res_exec = complete(abort=False)
        self.assertEqual(res_abort["code"], c.ENGINE_ERROR)
        self.assertEqual(res_abort["detail"], "worker_start_failed")
        self.assertEqual(res_exec, res_abort)
        self.assertEqual(calls, {"exec": 0, "abort": 1})
        self.assertEqual(counts, {"admit": 1, "record": 1})

    def test_reentrant_complete_returns_typed_error_without_deadlock(self) -> None:
        breaker, counts = self._counting_breaker()
        nested: list[dict] = []
        holder: list = []

        def prepare_run(req: dict, _deadline: float):
            def exec_fn() -> dict:
                nested.append(holder[0](abort=True))
                return c.result(req["request_id"], None, text="outer")

            return None, exec_fn, lambda: None

        svc = RouteService({"codex": SimpleNamespace(prepare_run=prepare_run)}, breaker, time.monotonic)
        _, complete = svc.prepare_in_process(_route_request("r-reent"))
        holder.append(complete)
        outer = complete(abort=False)
        self.assertEqual(outer["text"], "outer")
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0]["code"], c.ENGINE_ERROR)
        self.assertEqual(nested[0]["detail"], "completion_in_progress")
        self.assertEqual(counts, {"admit": 1, "record": 1})

    def test_prepare_with_missing_or_noncallable_exec_invokes_abort_fn(self) -> None:
        for bad_exec in (None, "not-callable", 42):
            breaker = Mock()
            breaker.admit.return_value = {"admitted": True, "probe": "p1"}
            breaker.record.return_value = "probe_released"
            aborted = [0]

            def abort_fn() -> None:
                aborted[0] += 1

            adapter = SimpleNamespace(prepare_run=lambda *_a, _b=bad_exec: (None, _b, abort_fn))
            svc = RouteService({"codex": adapter}, breaker, lambda: 0.0)
            imm, complete = svc.prepare_in_process(_route_request("r-bad-exec"))
            self.assertIsNone(complete)
            self.assertIsNotNone(imm)
            self.assertEqual(imm["code"], c.ENGINE_ERROR)
            self.assertEqual(imm["detail"], "prepare_failed")
            self.assertEqual(aborted[0], 1)
            self.assertEqual(breaker.record.call_count, 1)

    def test_exec_failure_does_not_invoke_abort_and_preserves_canonical_outcome(self) -> None:
        for exc_cls in (RuntimeError, KeyboardInterrupt):
            breaker, clock = self._half_open_breaker()
            aborted = [0]
            adapter = SimpleNamespace(
                prepare_run=lambda *_a, _e=exc_cls: (None, lambda: (_ for _ in ()).throw(_e("boom")), lambda: aborted.__setitem__(0, aborted[0] + 1))
            )
            svc = RouteService({"codex": adapter}, breaker, lambda: clock[0])
            _, complete = svc.prepare_in_process(_route_request("r-exc"))
            if exc_cls is KeyboardInterrupt:
                with self.assertRaises(KeyboardInterrupt):
                    complete(abort=False)
                after_abort = complete(abort=True)
                self.assertEqual((after_abort["detail"], after_abort["breaker_effect"]), ("adapter_failed", "probe_released"))
                self.assertEqual(complete(abort=False), after_abort)
            else:
                res = complete(abort=False)
                self.assertEqual((res["code"], res["detail"], res["breaker_effect"]), (c.ENGINE_ERROR, "adapter_failed", "probe_released"))
                self.assertEqual(complete(abort=True), res)
            self.assertEqual(aborted[0], 0)

    def _half_open_breaker(self, cls=ConnectionBreaker):
        clock = [100.0]
        b = cls(lambda: clock[0])
        ConnectionBreaker.record(
            b, "subscription:demo", "gpt-5", "tenant-a",
            {"code": c.PLAN_LIMIT, "limit": c.limit_signal("connection", source="t", reset_at=110.0)},
        )
        clock[0] = 120.0
        return b, clock

    def _fake_rl_launcher(self, events_log: list[str], handles: list):
        class FakeWriter:
            def discard_unused(self) -> None:
                events_log.append("discard_unused")
        class FakeHandle:
            def __init__(self, run_id: str) -> None:
                self.run_id, self.cancel_event, self._output_writer = run_id, threading.Event(), FakeWriter()
            def fence(self, reason: str) -> None:
                events_log.append(f"fence:{reason}")
            def close(self) -> None:
                events_log.append("close")
        class FakeLauncher:
            is_in_process = True
            def __call__(self, argv, *, env, shell=False, run_id=""):
                h = FakeHandle(run_id); handles.append(h); return h
            def release(self, run_id: str) -> None:
                events_log.append(f"release:{run_id}")
        return FakeLauncher()

    def test_recursion_loop_exec_failure_preserves_output_writer_and_single_release(self) -> None:
        for exc_cls in (RuntimeError, KeyboardInterrupt):
            events_log: list[str] = []
            handles: list = []
            breaker = Mock()
            breaker.admit.return_value = {"admitted": True, "probe": "p1"}
            breaker.record.return_value = "probe_released"
            adapter = rl.RecursionLoopAdapter(
                self._fake_rl_launcher(events_log, handles), time.monotonic, lambda *_: "", {}, endpoint="http://127.0.0.1:9/v1",
            )
            try:
                svc = RouteService({"recursion_loop": adapter}, breaker, time.monotonic)
                imm, complete = svc.prepare_in_process(_route_request("r-rl-err", engine="recursion_loop"))
                self.assertIsNone(imm)
                self.assertIsNotNone(complete)
                self.assertEqual(len(handles), 1)
                with patch.object(rl.DirectLoopSession, "run_turn", side_effect=exc_cls("loop crashed")):
                    if exc_cls is KeyboardInterrupt:
                        with self.assertRaises(KeyboardInterrupt):
                            complete(abort=False)
                    else:
                        res = complete(abort=False)
                        self.assertEqual((res["code"], res["detail"]), (c.ENGINE_ERROR, "adapter_failed"))
                self.assertEqual(events_log, ["release:r-rl-err"])
                self.assertIsNotNone(handles[0]._output_writer)
                self.assertEqual(breaker.record.call_count, 1)
            finally:
                adapter.close()

    def test_record_or_finish_failure_still_signals_waiters_with_owner_outcome(self) -> None:
        breaker = Mock()
        breaker.admit.return_value = {"admitted": True, "probe": "p1"}
        entered = threading.Event()
        release = threading.Event()

        def failing_record(*_args):
            entered.set()
            release.wait(2.0)
            raise RuntimeError("breaker down")

        breaker.record.side_effect = failing_record
        adapter = SimpleNamespace(
            prepare_run=lambda req, _d: (None, lambda: c.result(req["request_id"], None, text="ok"), lambda: None)
        )
        svc = RouteService({"codex": adapter}, breaker, lambda: 0.0)
        _, complete = svc.prepare_in_process(_route_request("r-rec-fail"))
        waiter_out: list[dict] = []

        def waiter() -> None:
            entered.wait(2.0)
            waiter_out.append(complete(abort=True))

        wt = threading.Thread(target=waiter)
        wt.start()
        release.set()
        with self.assertRaises(RuntimeError):
            complete(abort=False)
        wt.join(3.0)
        self.assertFalse(wt.is_alive())
        self.assertEqual(len(waiter_out), 1)
        self.assertEqual(waiter_out[0]["status"], "ok")
        self.assertEqual(waiter_out[0]["text"], "ok")

    def test_clone_result_isolates_nested_containers_preserves_dag_and_rejects_cycles(self) -> None:
        class DictSub(dict):
            pass

        class ListSub(list):
            pass

        shared = [1, 2]
        payload = DictSub(
            events=ListSub([{"a": shared}, {"b": shared}]),
            meta=([3, 4], bytearray(b"xy")),
        )
        cloned = _clone_result(payload)
        self.assertIs(type(cloned), dict)
        self.assertIs(type(cloned["events"]), list)
        self.assertIs(cloned["events"][0]["a"], cloned["events"][1]["b"])
        self.assertIsNot(cloned["events"][0]["a"], shared)
        cloned["events"][0]["a"].append(99)
        cloned["meta"][0].append(5)
        cloned["meta"][1].extend(b"z")
        self.assertEqual(shared, [1, 2])
        self.assertEqual(payload["meta"][0], [3, 4])
        self.assertEqual(payload["meta"][1], bytearray(b"xy"))

        cyc: list = []
        cyc.append(cyc)
        with self.assertRaises(ValueError):
            _clone_result({"events": cyc})
        with self.assertRaises(ValueError):
            _clone_result({"bad": SimpleNamespace(x=1)})

        # Cyclic adapter result is translated to a stable typed ENGINE_ERROR without RecursionError.
        breaker = Mock()
        breaker.admit.return_value = {"admitted": True, "probe": "p1"}
        breaker.record.return_value = "probe_released"
        adapter = SimpleNamespace(
            prepare_run=lambda *_a: (None, lambda: {"events": cyc}, lambda: None)
        )
        svc = RouteService({"codex": adapter}, breaker, lambda: 0.0)
        _, complete = svc.prepare_in_process(_route_request("r-cyc"))
        res = complete(abort=False)
        self.assertEqual(res["code"], c.ENGINE_ERROR)
        self.assertEqual(res["detail"], "adapter_failed")
        self.assertEqual(res["breaker_effect"], "probe_released")

    def test_interrupt_on_lock_exit_still_records_and_signals_waiters(self) -> None:
        real_lock, wrapped = threading.Lock, [False]
        class InterruptOnFirstExitLock:
            def __init__(self) -> None:
                self._inner, self._fired = real_lock(), False
            def __enter__(self):
                self._inner.acquire(); return self
            def __exit__(self, exc_type, exc, tb):
                self._inner.release()
                if not self._fired:
                    self._fired = True
                    raise KeyboardInterrupt("async interrupt after claim")
                return False
        def make_lock():
            if not wrapped[0]:
                wrapped[0] = True
                return InterruptOnFirstExitLock()
            return real_lock()
        breaker = Mock()
        breaker.admit.return_value = {"admitted": True, "probe": "p1"}
        breaker.record.return_value = "probe_released"
        svc = RouteService({"codex": SimpleNamespace(prepare_run=lambda *_a: (None, lambda: {}, lambda: None))}, breaker, lambda: 0.0)
        with patch("recursion_core.routes.service.threading.Lock", side_effect=make_lock):
            _, complete = svc.prepare_in_process(_route_request("r-ki-claim"))
        with self.assertRaises(KeyboardInterrupt):
            complete(abort=False)
        self.assertEqual(breaker.record.call_count, 1)
        follow = complete(abort=True)
        self.assertEqual((follow["detail"], follow["breaker_effect"]), ("adapter_failed", "probe_released"))

    def test_interrupted_ownership_claim_prevents_duplicate_finalization(self) -> None:
        breaker, counts = self._counting_breaker()
        exec_calls, abort_calls = [0], [0]
        svc = RouteService(
            {"codex": SimpleNamespace(prepare_run=lambda req, _d: (
                None, lambda: (exec_calls.__setitem__(0, exec_calls[0] + 1), c.result(req["request_id"], None, text="ok"))[1],
                lambda: abort_calls.__setitem__(0, abort_calls[0] + 1)))},
            breaker, time.monotonic,
        )
        _, complete = svc.prepare_in_process(_route_request("r-claim-pre"))
        fired = [False]
        def trace_pre(frame, event, _arg):
            if event == "line" and frame.f_code.co_name == "_complete" and not fired[0]:
                if "my_token" in frame.f_locals and frame.f_locals.get("owner_claim") is None:
                    fired[0] = True
                    raise KeyboardInterrupt("before claim")
            return trace_pre
        sys.settrace(trace_pre)
        try:
            with self.assertRaises(KeyboardInterrupt):
                complete(abort=False)
        finally:
            sys.settrace(None)
        self.assertTrue(fired[0])
        self.assertEqual((counts["record"], exec_calls[0], abort_calls[0]), (0, 0, 0))
        res = complete(abort=False)
        self.assertEqual((res["status"], counts["record"], exec_calls[0], abort_calls[0]), ("ok", 1, 1, 0))

        # Interrupt right after with-lock releases post-claim: second caller must wait and never execute.
        breaker2, counts2 = self._counting_breaker()
        exec2, abort2 = [0], [0]
        second_done: list[dict] = []
        second_started = threading.Event()
        waiter_holder: list[threading.Thread] = []
        svc2 = RouteService(
            {"codex": SimpleNamespace(prepare_run=lambda req, _d: (
                None, lambda: (exec2.__setitem__(0, exec2[0] + 1), c.result(req["request_id"], None, text="ok"))[1],
                lambda: abort2.__setitem__(0, abort2[0] + 1)))},
            breaker2, time.monotonic,
        )
        _, comp2 = svc2.prepare_in_process(_route_request("r-claim-post"))
        fired2, seen_claim_line = [False], [0]
        def trace_post(frame, event, _arg):
            if event == "line" and frame.f_code.co_name == "_complete" and not fired2[0]:
                if frame.f_locals.get("owner_claim") is not None:
                    seen_claim_line[0] += 1
                    # First post-claim line event is the with-exit line; fire on the next line after lock release.
                    if seen_claim_line[0] >= 2:
                        fired2[0] = True
                        t = threading.Thread(target=lambda: (second_started.set(), second_done.append(comp2(abort=False))))
                        waiter_holder.append(t)
                        t.start()
                        second_started.wait(2.0)
                        time.sleep(0.02)
                        raise KeyboardInterrupt("after claim")
            return trace_post
        sys.settrace(trace_post)
        try:
            with self.assertRaises(KeyboardInterrupt):
                comp2(abort=False)
        finally:
            sys.settrace(None)
        self.assertTrue(fired2[0])
        waiter_holder[0].join(3.0)
        self.assertFalse(waiter_holder[0].is_alive())
        self.assertEqual((counts2["record"], exec2[0], abort2[0]), (1, 0, 1))
        self.assertEqual(len(second_done), 1)
        self.assertEqual(second_done[0]["detail"], "adapter_failed")

    def test_lock_exit_interrupt_cleans_up_recursion_loop_prepared_handle(self) -> None:
        events_log: list[str] = []
        handles: list = []
        real_lock, wrapped = threading.Lock, [False]
        class InterruptLock:
            def __init__(self) -> None:
                self._inner, self._fired = real_lock(), False
            def __enter__(self):
                self._inner.acquire(); return self
            def __exit__(self, *a):
                self._inner.release()
                if not self._fired:
                    self._fired = True
                    raise KeyboardInterrupt("lock exit")
                return False
        def make_lock():
            if not wrapped[0] and sys._getframe(1).f_code.co_name == "prepare_in_process":
                wrapped[0] = True
                return InterruptLock()
            return real_lock()
        breaker = Mock()
        breaker.admit.return_value = {"admitted": True, "probe": "p1"}
        breaker.record.return_value = "probe_released"
        adapter = rl.RecursionLoopAdapter(
            self._fake_rl_launcher(events_log, handles), time.monotonic, lambda *_: "", {}, endpoint="http://127.0.0.1:9/v1",
        )
        try:
            svc = RouteService({"recursion_loop": adapter}, breaker, time.monotonic)
            with patch.object(threading, "Lock", make_lock):
                _, complete = svc.prepare_in_process(_route_request("r-rl-ki", engine="recursion_loop"))
            self.assertIsNotNone(complete)
            with patch.object(rl.DirectLoopSession, "run_turn") as mock_turn:
                with self.assertRaises(KeyboardInterrupt):
                    complete(abort=False)
                self.assertEqual(mock_turn.call_count, 0)
            self.assertEqual(events_log, ["fence:start_abandoned", "discard_unused", "release:r-rl-ki"])
            self.assertIsNone(handles[0]._output_writer)
            self.assertEqual(breaker.record.call_count, 1)
            follow = complete(abort=True)
            self.assertEqual((follow["detail"], follow["breaker_effect"]), ("adapter_failed", "probe_released"))
            self.assertEqual(events_log, ["fence:start_abandoned", "discard_unused", "release:r-rl-ki"])
        finally:
            adapter.close()

    def test_interrupted_breaker_record_publishes_committed_or_normalized_effect(self) -> None:
        breaker, clock = self._half_open_breaker()
        svc = RouteService(
            {"codex": SimpleNamespace(prepare_run=lambda req, _d: (None, lambda: c.result(req["request_id"], None, text="ok"), lambda: None))},
            breaker, lambda: clock[0],
        )
        _, complete = svc.prepare_in_process(_route_request("r-ki-rec"))
        fired = [False]
        def trace_ret(frame, event, _arg):
            if event == "return" and frame.f_code is ConnectionBreaker.record.__code__ and not fired[0]:
                fired[0] = True
                raise KeyboardInterrupt("after record commit")
            return trace_ret
        sys.settrace(trace_ret)
        try:
            with self.assertRaises(KeyboardInterrupt):
                complete(abort=False)
        finally:
            sys.settrace(None)
        self.assertTrue(fired[0])
        self.assertEqual((complete(abort=True)["status"], complete(abort=True)["breaker_effect"]), ("ok", "closed"))
        self.assertTrue(breaker.admit("subscription:demo", "gpt-5", "tenant-a")["admitted"])

        class RaiseAfterCommitBreaker(ConnectionBreaker):
            def __init__(self, clk) -> None:
                super().__init__(clk); self.calls = 0
            def record(self, *args, **kwargs):
                self.calls += 1; super().record(*args, **kwargs); raise RuntimeError("post-commit")
        b2, clock2 = self._half_open_breaker(RaiseAfterCommitBreaker)
        svc2 = RouteService(
            {"codex": SimpleNamespace(prepare_run=lambda req, _d: (None, lambda: c.result(req["request_id"], None, text="ok"), lambda: None))},
            b2, lambda: clock2[0],
        )
        _, comp2 = svc2.prepare_in_process(_route_request("r-post-err"))
        with self.assertRaises(RuntimeError):
            comp2(abort=False)
        self.assertEqual((b2.calls, comp2(abort=True)["breaker_effect"]), (1, "closed"))

        b3 = Mock()
        b3.admit.return_value = {"admitted": True, "probe": "p1"}
        b3.record.side_effect = RuntimeError("pre-commit")
        stale = dict(c.result("r-stale", None, text="ok"), breaker_effect="opened")
        svc3 = RouteService({"codex": SimpleNamespace(prepare_run=lambda *_a: (None, lambda: stale, lambda: None))}, b3, lambda: 0.0)
        _, comp3 = svc3.prepare_in_process(_route_request("r-stale"))
        with self.assertRaises(RuntimeError):
            comp3(abort=False)
        self.assertEqual(comp3(abort=True)["breaker_effect"], "none")

    def test_clone_conversion_failures_scalar_subclasses_and_dag_depth(self) -> None:
        class HashableList(list):
            __hash__ = object.__hash__
        class BadDict(dict):
            def items(self):
                raise RuntimeError("boom")
        for bad in ({HashableList([1]): "v"}, {(HashableList([1]),): "v"}, {HashableList([1])},
                    frozenset([HashableList([1])]), BadDict(a=1)):
            with self.assertRaises(ValueError):
                _clone_result(bad)

        for bad_res in ({HashableList([1]): "v"}, BadDict(a=1)):
            b, clock = self._half_open_breaker()
            svc = RouteService({"codex": SimpleNamespace(prepare_run=lambda *_a, _r=bad_res: (None, lambda: _r, lambda: None))},
                               b, lambda: clock[0])
            _, comp = svc.prepare_in_process(_route_request("r-bad-clone"))
            res = comp(abort=False)
            self.assertEqual((res["code"], res["detail"], res["breaker_effect"]), (c.ENGINE_ERROR, "adapter_failed", "probe_released"))
            self.assertTrue(b.admit("subscription:demo", "gpt-5", "tenant-a")["admitted"])

        class SharedText(str):
            def __str__(self): return self
        class SharedBytes(bytes):
            def __bytes__(self): return self
        class SharedInt(int):
            def __int__(self): return self
        class SharedFloat(float):
            def __float__(self): return self
        st, sb, si, sf = SharedText("x"), SharedBytes(b"y"), SharedInt(7), SharedFloat(1.5)
        st.state, sb.state = [], []
        ct, cb, ci, cf = _clone_result(st), _clone_result(sb), _clone_result(si), _clone_result(sf)
        self.assertEqual((type(ct), type(cb), type(ci), type(cf)), (str, bytes, int, float))
        self.assertFalse(hasattr(ct, "state") or hasattr(cb, "state"))

        def nest(n: int, v: object) -> object:
            for _ in range(n):
                v = [v]
            return v
        tail = nest(20, 0)
        for too_deep in ([tail, nest(50, tail)], [nest(50, tail), tail], [tail, nest(44, tail)], [nest(44, tail), tail]):
            with self.assertRaises(ValueError):
                _clone_result(too_deep)
        ok_a, ok_b = _clone_result([tail, nest(43, tail)]), _clone_result([nest(43, tail), tail])
        self.assertEqual((len(ok_a), len(ok_b)), (2, 2))


class EngineTableConcurrencyTests(unittest.TestCase):
    def test_frozen_table_concurrent_factory_for_seeds_strictly_once(self) -> None:
        seed_calls = [0]
        seed_lock = threading.Lock()
        orig_seed = engines._seed

        def slow_seed():
            with seed_lock:
                seed_calls[0] += 1
            time.sleep(0.02)
            return orig_seed()

        with patch.object(engines, "_seed", side_effect=slow_seed):
            table = engines.EngineTable()
            table.freeze()
            threads = 10
            barrier = threading.Barrier(threads)
            found: list[object] = []
            errors: list[BaseException] = []
            out_lock = threading.Lock()

            def worker(idx: int) -> None:
                try:
                    barrier.wait(3.0)
                    target = "codex" if idx % 2 == 0 else "claude_code"
                    fn = table.factory_for(target)
                    with out_lock:
                        found.append((target, fn))
                except BaseException as exc:  # noqa: BLE001 - capture worker errors
                    with out_lock:
                        errors.append(exc)

            workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(5.0)

        self.assertEqual(errors, [])
        self.assertEqual(seed_calls[0], 1)
        self.assertEqual(len(found), threads)
        self.assertEqual(len({fn for name, fn in found if name == "codex"}), 1)
        self.assertEqual(len({fn for name, fn in found if name == "claude_code"}), 1)

    def test_replaced_seed_survives_concurrent_materialization_of_other_seed(self) -> None:
        custom_claude = lambda *args, **kwargs: None  # noqa: E731 - simple sentinel factory
        seed_calls = [0]
        orig_seed = engines._seed

        def counting_seed():
            seed_calls[0] += 1
            time.sleep(0.01)
            return orig_seed()

        with patch.object(engines, "_seed", side_effect=counting_seed):
            table = engines.EngineTable()
            table.register("claude_code", custom_claude, replace=True)
            table.freeze()
            barrier = threading.Barrier(8)
            results: list[tuple[object, object]] = []
            out_lock = threading.Lock()

            def worker() -> None:
                barrier.wait(3.0)
                pair = (table.factory_for("claude_code"), table.factory_for("codex"))
                with out_lock:
                    results.append(pair)

            workers = [threading.Thread(target=worker) for _ in range(8)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(5.0)

        self.assertEqual(seed_calls[0], 1)
        self.assertEqual(len(results), 8)
        for claude_fn, codex_fn in results:
            self.assertIs(claude_fn, custom_claude)
            self.assertIsNotNone(codex_fn)

    def test_items_holds_lock_for_atomic_snapshot(self) -> None:
        old_c = lambda *a, **k: "old_c"  # noqa: E731 - sentinel
        old_x = lambda *a, **k: "old_x"  # noqa: E731 - sentinel
        new_c = lambda *a, **k: "new_c"  # noqa: E731 - sentinel
        new_x = lambda *a, **k: "new_x"  # noqa: E731 - sentinel
        with patch.object(engines, "_seed", return_value=[("claude_code", old_c), ("codex", old_x)]):
            table = engines.EngineTable()
            self.assertEqual(tuple(table.items()), (("claude_code", old_c), ("codex", old_x)))
            entered = threading.Event()
            release = threading.Event()
            orig_ff = table.factory_for

            def slow_ff(name: str):
                fn = orig_ff(name)
                if name == "claude_code":
                    entered.set()
                    release.wait(2.0)
                return fn

            table.factory_for = slow_ff  # type: ignore[method-assign]
            snaps: list[tuple] = []
            t_read = threading.Thread(target=lambda: snaps.append(tuple(table.items())))
            t_read.start()
            self.assertTrue(entered.wait(2.0))

            def updater() -> None:
                table.register("claude_code", new_c, replace=True)
                table.register("codex", new_x, replace=True)

            t_upd = threading.Thread(target=updater)
            t_upd.start()
            time.sleep(0.02)
            release.set()
            t_read.join(3.0)
            t_upd.join(3.0)
            self.assertEqual(snaps, [(("claude_code", old_c), ("codex", old_x))])


class LaunchChildEnvHardeningTests(unittest.TestCase):
    def test_refuses_nul_crlf_c1_controls_and_equals_in_names_and_values_both_platforms(self) -> None:
        for plat in ("linux", "win32"):
            with patch.object(launch.sys, "platform", plat):
                for bad_parent in (
                    {"PATH": "/bin\x00/evil"},
                    {"HOME": "/tmp\nLD_PRELOAD=/x.so"},
                    {"HOME": "/tmp\rEVIL=1"},
                    {"TERM": "xterm\x1b[31m"},
                    {"PATH": "/bin\x80/c1"},
                    {"PATH": "/bin\x9f/c1"},
                    {"PATH": "/bin\u2028/ls"},
                    {"PATH": "/bad/\ud800"},
                ):
                    with self.assertRaises(launch.InvalidEnvError) as ctx:
                        launch.child_env(bad_parent)
                    self.assertIsInstance(ctx.exception, c.RouteError)
                    self.assertIsInstance(ctx.exception, ValueError)
                    self.assertEqual(ctx.exception.code, c.LAUNCH_REFUSED)

                for bad_extra in ("", "KEY=EVIL", "X\nY", "X\rY", "X\x00Y", "X\x80Y", "X\x9fY"):
                    with self.assertRaises(launch.InvalidEnvError):
                        launch.child_env({"PATH": "/bin"}, extra_names=(bad_extra,))

                for bad_cred in (
                    ("KEY=EVIL", "secret"),
                    ("", "secret"),
                    ("API_KEY\nX", "secret"),
                    ("API_KEY\x90X", "secret"),
                    ("API_KEY", "sk-secret\x00tail"),
                    ("API_KEY", "sk-secret\nINJECT=1"),
                    ("API_KEY", "sk-secret\rINJECT=1"),
                    ("API_KEY", "sk-secret\x81C1"),
                ):
                    with self.assertRaises(launch.InvalidEnvError) as ctx:
                        launch.child_env({"PATH": "/bin"}, credential=bad_cred)
                    self.assertNotIn("sk-secret", str(ctx.exception))
                    self.assertNotIn("INJECT=1", str(ctx.exception))

    def test_ignores_unallowlisted_weird_parent_entries_and_overrides_poisoned_credential(self) -> None:
        parent = {
            "=C:": r"C:\Users\demo",
            "UNRELATED_MULTILINE": "line1\nline2",
            "PATH": "/usr/bin",
            "OPENAI_API_KEY": "stale\x00poison",
        }
        for plat in ("linux", "win32"):
            with patch.object(launch.sys, "platform", plat):
                env = launch.child_env(
                    parent,
                    extra_names=("OPENAI_API_KEY",),
                    credential=("OPENAI_API_KEY", "sk-fresh"),
                )
            self.assertEqual(env, {"PATH": "/usr/bin", "OPENAI_API_KEY": "sk-fresh"})

    def test_win32_ascii_fold_avoids_unicode_kelvin_collision(self) -> None:
        parent = {
            "API_\u212aEY": "should-not-match",
            "PATH": r"C:\Windows\System32",
        }
        with patch.object(launch.sys, "platform", "win32"):
            env = launch.child_env(parent, extra_names=("API_KEY",))
        self.assertEqual(env, {"PATH": r"C:\Windows\System32"})

    def test_refuses_malformed_name_collections_and_credential_shape(self) -> None:
        class BrokenNames:
            __iter__ = 1
        class NoneIter:
            def __iter__(self): return None
        class RaisingIter:
            def __iter__(self): raise RuntimeError("secret-iter")
        class RaisingNext:
            def __iter__(self): return self
            def __next__(self): raise RuntimeError("secret-next")
        for bad_col in (
            None, 123, "PATH", b"", b"PATH", bytearray(), bytearray(b"PATH"), {"PATH": "1"},
            BrokenNames(), NoneIter(), RaisingIter(), RaisingNext(),
        ):
            for kw in ({"extra_names": bad_col}, {"never": bad_col}):
                with self.assertRaises(launch.InvalidEnvError) as ctx:
                    launch.child_env({"PATH": "/bin"}, **kw)  # type: ignore[arg-type]
                self.assertNotIn("secret-", str(ctx.exception))
        with self.assertRaises(launch.InvalidEnvError):
            launch.child_env({"PATH": "/bin"}, credential=("ONLY_ONE",))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
