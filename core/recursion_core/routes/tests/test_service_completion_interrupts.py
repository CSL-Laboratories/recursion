"""Interrupt-boundary, breaker-recovery, and scalar-metaclass tests for RouteService."""

from __future__ import annotations

import functools
import inspect
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock
from unittest.mock import Mock

from recursion_core.routes import contract as c
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.engines import recursion_loop as rl
from recursion_core.routes.service import RouteService, _call_exec, _call_exec_offset, _clone_result


def _route_request(rid: str = "r-int", engine: str = "codex", model: str = "gpt-5") -> dict:
    return {
        "contract": c.CONTRACT_VERSION, "request_id": rid, "tenant": "tenant-a",
        "deadline_s": 10.0, "prompt": "hello",
        "route": {"engine": engine, "model": model, "connection": {"kind": "subscription", "id": "demo"}},
    }


def _half_open_breaker(clock: list[float] | None = None, cls=ConnectionBreaker):
    clk = [100.0] if clock is None else clock
    breaker = cls(lambda: clk[0], cooldown_s=5.0, short_fault_s=60.0)
    lim_sig = c.limit_signal("connection", "header", reset_at=105.0)
    breaker.record("subscription:demo", "gpt-5", "tenant-a", c.result("r0", c.PLAN_LIMIT, limit=lim_sig))
    clk[0] = 106.0
    return breaker, clk


def _svc(breaker: object, clock_fn, make_res) -> RouteService:
    prep = lambda req, _d: (None, lambda: make_res(req["request_id"]), lambda: None)
    return RouteService({"codex": SimpleNamespace(prepare_run=prep)}, breaker, clock_fn)  # type: ignore[arg-type]


def _prime_opcode_trace() -> None:
    # CPython 3.12.0-3.12.3 only instruments a code object for opcode events after one traced call.
    def _warm(frame, _event, _arg):
        if frame.f_code is _call_exec.__code__:
            frame.f_trace_opcodes = True
            return _warm
        return None

    sys.settrace(_warm)
    try:
        _call_exec(lambda: {}, [])
    finally:
        sys.settrace(None)


class ServiceCompletionInterruptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        _prime_opcode_trace()
    def test_opcode_interrupt_across_exec_handoff_has_zero_abandonment_window(self) -> None:
        # Fuzz every opcode in _call_exec (before, at, and after CALL), both keeping and
        # clearing the trace hook before raising, across plain closures and partials.
        for clear_trace in (False, True):
            for kind in ("closure", "partial", "mock"):
                interrupted_steps = 0
                for step in range(1, 25):
                    breaker, clock = _half_open_breaker()
                    exec_calls, abort_calls = [0], [0]

                    def _run_py(req_id: str) -> dict:
                        exec_calls[0] += 1
                        return c.result(req_id, None, text="ok")

                    def _prep(req: dict, _deadline: float):
                        rid = req["request_id"]
                        if kind == "closure":
                            fn = lambda: _run_py(rid)
                        elif kind == "partial":
                            fn = functools.partial(_run_py, rid)
                        else:
                            fn = Mock(side_effect=lambda: _run_py(rid))
                        return None, fn, lambda: abort_calls.__setitem__(0, abort_calls[0] + 1)

                    svc = RouteService({"codex": SimpleNamespace(prepare_run=_prep)}, breaker, lambda: clock[0])
                    _, complete = svc.prepare_in_process(_route_request(f"r-{kind}-{clear_trace}-{step}"))
                    self.assertIsNotNone(complete)

                    seen = [0]

                    def trace_ops(frame, event, _arg):
                        if frame.f_code is _call_exec.__code__:
                            frame.f_trace_opcodes = True
                            if event == "opcode":
                                seen[0] += 1
                                if seen[0] == step:
                                    if clear_trace:
                                        sys.settrace(None)
                                    raise KeyboardInterrupt(f"opcode {step}")
                            return trace_ops
                        return None

                    sys.settrace(trace_ops)
                    interrupted = False
                    try:
                        res = complete(abort=False)
                    except KeyboardInterrupt:
                        interrupted = True
                    finally:
                        sys.settrace(None)

                    if not interrupted:
                        self.assertEqual((res["status"], exec_calls[0], abort_calls[0]), ("ok", 1, 0))
                        break
                    interrupted_steps += 1
                    # Exact partition: if exec_fn never entered, abort_fn ran once; once exec_fn
                    # entered (even if interrupted after return), abort_fn must NOT run.
                    self.assertEqual(
                        exec_calls[0] + abort_calls[0],
                        1,
                        f"kind={kind} clear={clear_trace} step={step} exec={exec_calls[0]} abort={abort_calls[0]}",
                    )
                    follow = complete(abort=True)
                    self.assertEqual(follow["code"], c.ENGINE_ERROR)
                    self.assertTrue(breaker.admit("subscription:demo", "gpt-5", "tenant-a")["admitted"])
                self.assertGreaterEqual(interrupted_steps, 5, f"kind={kind} clear={clear_trace}")

    def test_recursion_loop_pre_call_opcode_interrupt_runs_abort_handle(self) -> None:
        events: list[str] = []

        class _Writer:
            def discard_unused(self) -> None:
                events.append("discard_unused")

        class _Handle:
            def __init__(self, run_id: str) -> None:
                self.run_id = run_id
                self._output_writer = _Writer()
                self.cancel_event = threading.Event()

            def fence(self, reason: str) -> None:
                events.append(f"fence:{reason}")

            def close(self) -> None:
                events.append(f"close:{self.run_id}")

        class _Launcher:
            is_in_process = True

            def __call__(self, _argv, env, shell, run_id):
                return _Handle(run_id)

            def release(self, run_id: str) -> None:
                events.append(f"release:{run_id}")

        breaker, clock = _half_open_breaker()
        adapter = rl.RecursionLoopAdapter(
            _Launcher(), lambda: clock[0], lambda *_: "", {}, endpoint="http://127.0.0.1:9/v1"
        )
        try:
            svc = RouteService({"recursion_loop": adapter}, breaker, lambda: clock[0])
            _, complete = svc.prepare_in_process(_route_request("r-rl-op", engine="recursion_loop"))
            self.assertIsNotNone(complete)
            call_off = _call_exec_offset()
            fired = [False]

            def trace_before_call(frame, event, _arg):
                if frame.f_code is _call_exec.__code__:
                    frame.f_trace_opcodes = True
                    if event == "opcode" and frame.f_lasti == call_off and not fired[0]:
                        fired[0] = True
                        raise KeyboardInterrupt("before CALL exec_fn")
                    return trace_before_call
                return None

            sys.settrace(trace_before_call)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    complete(abort=False)
            finally:
                sys.settrace(None)
            self.assertTrue(fired[0])
            self.assertEqual(events, ["fence:start_abandoned", "discard_unused", "release:r-rl-op"])
            self.assertEqual(complete(abort=True)["breaker_effect"], "probe_released")
        finally:
            adapter.close()

    def test_interrupt_at_outer_finally_entry_still_records_and_wakes_waiter(self) -> None:
        breaker, clock = _half_open_breaker()
        svc = _svc(breaker, lambda: clock[0], lambda rid: c.result(rid, None, text="ok"))
        _, complete = svc.prepare_in_process(_route_request("r-fin-entry"))
        self.assertIsNotNone(complete)

        waiter_started = threading.Event()
        waiter_results: list[dict] = []
        waiter_holder: list[threading.Thread] = []
        fired = [False]

        def trace_fin(frame, event, _arg):
            if event == "line" and frame.f_code.co_name == "_complete" and not fired[0]:
                # Fire on the very first line inside finally after completed_ok is True.
                if frame.f_locals.get("completed_ok") is True:
                    fired[0] = True
                    t = threading.Thread(
                        target=lambda: (waiter_started.set(), waiter_results.append(complete(abort=True))),
                        daemon=True,
                    )
                    waiter_holder.append(t)
                    t.start()
                    waiter_started.wait(2.0)
                    time.sleep(0.02)
                    raise KeyboardInterrupt("interrupt at finally entry")
            return trace_fin

        sys.settrace(trace_fin)
        try:
            with self.assertRaises(KeyboardInterrupt):
                complete(abort=False)
        finally:
            sys.settrace(None)

        self.assertTrue(fired[0])
        self.assertEqual(len(waiter_holder), 1)
        waiter_holder[0].join(3.0)
        self.assertFalse(waiter_holder[0].is_alive(), "waiter deadlocked after interrupt at finally entry")
        self.assertEqual(len(waiter_results), 1)
        self.assertEqual(waiter_results[0]["code"], c.ENGINE_ERROR)
        self.assertEqual(waiter_results[0]["breaker_effect"], "probe_released")
        self.assertTrue(breaker.admit("subscription:demo", "gpt-5", "tenant-a")["admitted"])

    def test_c_callable_exec_handoff_pre_and_post_entry(self) -> None:
        call_off = _call_exec_offset()

        # 1. Self-clearing trace hook interrupting CALL before C callable `dict` (and returned
        #    local trace hooks with positional or split `(frame, *args)` signatures clearing both
        #    frame.f_trace and sys.settrace) must abort once.
        for hook_mode in ("self_clearing", "returned_local", "returned_varargs"):
            breaker, clock = _half_open_breaker()
            aborts = [0]
            prep = lambda _req, _d: (None, dict, lambda: aborts.__setitem__(0, aborts[0] + 1))
            svc = RouteService({"codex": SimpleNamespace(prepare_run=prep)}, breaker, lambda: clock[0])
            _, complete = svc.prepare_in_process(_route_request(f"r-c-dict-{hook_mode}"))
            self.assertIsNotNone(complete)
            fired = [False]

            def self_clear_trace(frame, event, _arg):
                if frame.f_code is _call_exec.__code__:
                    frame.f_trace_opcodes = True
                    if event == "opcode" and frame.f_lasti == call_off and not fired[0]:
                        fired[0] = True
                        sys.settrace(None)
                        raise KeyboardInterrupt("before dict CALL")
                    return self_clear_trace
                return None

            def local_clear_trace(frame, event, _arg):
                if event == "opcode" and frame.f_lasti == call_off and not fired[0]:
                    fired[0] = True
                    frame.f_trace = None
                    sys.settrace(None)
                    raise KeyboardInterrupt("before dict CALL local")
                return local_clear_trace

            def local_varargs_trace(frame, *args):
                if args and args[0] == "opcode" and frame.f_lasti == call_off and not fired[0]:
                    fired[0] = True
                    frame.f_trace = None
                    sys.settrace(None)
                    raise KeyboardInterrupt("before dict CALL varargs")
                return local_varargs_trace

            def global_dispatch(frame, event, _arg):
                if frame.f_code is _call_exec.__code__:
                    frame.f_trace_opcodes = True
                    return local_varargs_trace if hook_mode == "returned_varargs" else local_clear_trace
                return None

            sys.settrace(self_clear_trace if hook_mode == "self_clearing" else global_dispatch)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    complete(abort=False)
            finally:
                sys.settrace(None)
            self.assertTrue(fired[0])
            self.assertEqual(aborts[0], 1, f"hook_mode={hook_mode}")
            self.assertEqual(complete(abort=True)["breaker_effect"], "probe_released")

        # 2. Entered C callable functools.partial(sys.exit, 1) raises SystemExit with no callee
        #    frame -> must be classified as entered (aborts == 0); interrupting CALL beforehand
        #    must still abort once (aborts == 1).
        for interrupt_before in (False, True):
            breaker, clock = _half_open_breaker()
            aborts = [0]
            prep_exit = lambda _req, _d: (None, functools.partial(sys.exit, 1), lambda: aborts.__setitem__(0, aborts[0] + 1))
            svc = RouteService({"codex": SimpleNamespace(prepare_run=prep_exit)}, breaker, lambda: clock[0])
            _, complete = svc.prepare_in_process(_route_request(f"r-c-exit-{interrupt_before}"))
            self.assertIsNotNone(complete)
            if not interrupt_before:
                with self.assertRaises(SystemExit) as ctx:
                    complete(abort=False)
                self.assertEqual(ctx.exception.code, 1)
                self.assertEqual(aborts[0], 0)
            else:
                fired_exit = [False]

                def trace_before_exit(frame, event, _arg):
                    if frame.f_code is _call_exec.__code__:
                        frame.f_trace_opcodes = True
                        if event == "opcode" and frame.f_lasti == call_off and not fired_exit[0]:
                            fired_exit[0] = True
                            sys.settrace(None)
                            raise KeyboardInterrupt("before sys.exit CALL")
                        return trace_before_exit
                    return None

                sys.settrace(trace_before_exit)
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        complete(abort=False)
                finally:
                    sys.settrace(None)
                self.assertTrue(fired_exit[0])
                self.assertEqual(aborts[0], 1)
            self.assertEqual(complete(abort=True)["breaker_effect"], "probe_released")

        # 3. Full opcode sweep over a side-effecting C builtin (list.pop) with both clear_trace modes.
        for clear_trace in (False, True):
            interrupted_pop = 0
            for step in range(1, 25):
                breaker, clock = _half_open_breaker()
                aborts = [0]
                holder: list[dict] = []

                def _prep_pop(req: dict, _d: float):
                    holder[:] = [c.result(req["request_id"], None, text="c-ok")]
                    return None, holder.pop, lambda: aborts.__setitem__(0, aborts[0] + 1)

                svc = RouteService({"codex": SimpleNamespace(prepare_run=_prep_pop)}, breaker, lambda: clock[0])
                _, complete = svc.prepare_in_process(_route_request(f"r-c-pop-{clear_trace}-{step}"))
                seen = [0]

                def trace_pop(frame, event, _arg):
                    if frame.f_code is _call_exec.__code__:
                        frame.f_trace_opcodes = True
                        if event == "opcode":
                            seen[0] += 1
                            if seen[0] == step:
                                if clear_trace:
                                    sys.settrace(None)
                                raise KeyboardInterrupt(f"c-pop opcode {step}")
                        return trace_pop
                    return None

                sys.settrace(trace_pop)
                interrupted = False
                try:
                    res = complete(abort=False)
                except KeyboardInterrupt:
                    interrupted = True
                finally:
                    sys.settrace(None)
                ran = 1 - len(holder)
                if not interrupted:
                    self.assertEqual((res["status"], ran, aborts[0]), ("ok", 1, 0))
                    break
                interrupted_pop += 1
                self.assertEqual(ran + aborts[0], 1, f"clear={clear_trace} step={step} ran={ran} aborts={aborts[0]}")
                self.assertTrue(breaker.admit("subscription:demo", "gpt-5", "tenant-a")["admitted"])
            self.assertGreaterEqual(interrupted_pop, 5, f"clear={clear_trace}")

    def test_interrupt_at_outermost_finally_owner_check_still_wakes_waiter(self) -> None:
        src_lines, start_line = inspect.getsourcelines(RouteService.prepare_in_process)
        outer_guard_lines = [
            start_line + idx
            for idx, text in enumerate(src_lines)
            if "owner_claim is not None and owner_claim[0] is my_token:" in text
        ]
        self.assertEqual(len(outer_guard_lines), 2)
        target_line = outer_guard_lines[-1]

        breaker, clock = _half_open_breaker()
        svc = _svc(breaker, lambda: clock[0], lambda rid: c.result(rid, None, text="ok"))
        _, complete = svc.prepare_in_process(_route_request("r-outer-fin-guard"))
        self.assertIsNotNone(complete)

        waiter_results: list[dict] = []
        waiter_holder: list[threading.Thread] = []
        fired = [False]

        def trace_outer_guard(frame, event, _arg):
            if event == "line" and frame.f_code.co_name == "_complete" and frame.f_lineno == target_line and not fired[0]:
                fired[0] = True
                t = threading.Thread(target=lambda: waiter_results.append(complete(abort=True)), daemon=True)
                waiter_holder.append(t)
                t.start()
                raise KeyboardInterrupt("interrupt at outermost finally owner check")
            return trace_outer_guard

        sys.settrace(trace_outer_guard)
        try:
            with self.assertRaises(KeyboardInterrupt):
                complete(abort=False)
        finally:
            sys.settrace(None)

        self.assertTrue(fired[0])
        self.assertEqual(len(waiter_holder), 1)
        waiter_holder[0].join(3.0)
        self.assertFalse(waiter_holder[0].is_alive(), "waiter stalled after interrupt at outermost finally")
        self.assertEqual(len(waiter_results), 1)
        self.assertEqual(waiter_results[0]["status"], "ok")
        self.assertEqual(waiter_results[0]["breaker_effect"], "closed")
        self.assertEqual(complete(abort=True)["status"], "ok")

    def test_interrupt_inside_event_set_after_flag_before_notify_still_wakes_waiter(self) -> None:
        class _FlagBeforeNotifyEvent(threading.Event):
            def __init__(self) -> None:
                super().__init__()
                self.interrupted = False
                self.set_calls = 0

            def set(self) -> None:
                self.set_calls += 1
                with self._cond:
                    self._flag = True
                    if not self.interrupted:
                        self.interrupted = True
                        raise KeyboardInterrupt("interrupted after _flag=True, before notify_all")
                    self._cond.notify_all()

        breaker, clock = _half_open_breaker()
        record_calls = [0]
        orig_record = breaker.record

        def _counting_record(*args, **kwargs):
            record_calls[0] += 1
            return orig_record(*args, **kwargs)

        breaker.record = _counting_record  # type: ignore[method-assign]
        aborts = [0]
        ev = _FlagBeforeNotifyEvent()
        waiter_results: list[dict] = []
        waiter_holder: list[threading.Thread] = []
        complete_ref: list = []

        def _exec_with_blocked_waiter(rid: str) -> dict:
            t = threading.Thread(target=lambda: waiter_results.append(complete_ref[0](abort=True)), daemon=True)
            waiter_holder.append(t)
            t.start()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with ev._cond:
                    if ev._cond._waiters:
                        break
                time.sleep(0.005)
            with ev._cond:
                self.assertTrue(bool(ev._cond._waiters), "waiter did not block on done_event.wait()")
            return c.result(rid, None, text="ok")

        prep_waiter = lambda req, _d: (
            None,
            lambda: _exec_with_blocked_waiter(req["request_id"]),
            lambda: aborts.__setitem__(0, aborts[0] + 1),
        )
        svc = RouteService({"codex": SimpleNamespace(prepare_run=prep_waiter)}, breaker, lambda: clock[0])
        with mock.patch.object(threading, "Event", return_value=ev):
            _, complete = svc.prepare_in_process(_route_request("r-event-flag-only"))
        self.assertIsNotNone(complete)
        complete_ref.append(complete)

        with self.assertRaises(KeyboardInterrupt):
            complete(abort=False)

        self.assertTrue(ev.interrupted)
        self.assertEqual(ev.set_calls, 2)
        self.assertEqual(aborts[0], 0)
        self.assertEqual(record_calls[0], 1)
        waiter_holder[0].join(3.0)
        self.assertFalse(waiter_holder[0].is_alive(), "blocked waiter stayed asleep after flag-only Event.set()")
        self.assertEqual(len(waiter_results), 1)
        self.assertEqual(waiter_results[0]["status"], "ok")
        self.assertEqual(waiter_results[0]["breaker_effect"], "closed")

    def test_custom_breaker_already_open_reopen_and_replaced_short_recovery(self) -> None:
        lim_sig = c.limit_signal("model", "header", model="gpt-5", reset_at=200.0)

        # 1. Two previously admitted requests on a custom _keys breaker: first opens the slot,
        #    second commits a reopen (incrementing failures and replacing _keys) then raises.
        class _CustomKeysReopenBreaker:
            def __init__(self, *, pre_commit_raise: bool = False) -> None:
                self._keys: dict[tuple, dict] = {}
                self._pre_commit_raise = pre_commit_raise
                self.n = 0

            def admit(self, *_a, **_kw):
                return {"admitted": True, "code": None, "probe": None, "retry_at": None, "key": None}

            def state(self, conn, model=None):
                slot = (conn,) if model is None else (conn, model)
                return self._keys.get(slot, {}).get("state", "closed")

            def record(self, conn, model, _tenant, outcome, _probe=None):
                self.n += 1
                if self.n == 2 and self._pre_commit_raise:
                    raise RuntimeError("pre-commit failure on already-open slot")
                sig = outcome["limit"]
                slot = (conn,) if sig["scope"] == "connection" else (conn, sig["model"])
                prev = self._keys.get(slot, {"state": "closed", "failures": 0})
                self._keys = {**self._keys, slot: {"state": "open", "failures": prev["failures"] + 1, "open_until": 200.0 + self.n}}
                if self.n == 2:
                    raise RuntimeError("post-commit reopen failure")
                return "opened"

        cb_open = _CustomKeysReopenBreaker()
        svc_open = _svc(cb_open, lambda: 100.0, lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, comp_1 = svc_open.prepare_in_process(_route_request("r-reopen-1"))
        _, comp_2 = svc_open.prepare_in_process(_route_request("r-reopen-2"))
        self.assertEqual(comp_1(abort=False)["breaker_effect"], "opened")
        with self.assertRaises(RuntimeError):
            comp_2(abort=False)
        self.assertEqual(comp_2(abort=True)["breaker_effect"], "opened")

        # 1b. Negative control: custom already-open breaker raising PRE-commit reports "none".
        cb_pre = _CustomKeysReopenBreaker(pre_commit_raise=True)
        svc_pre = _svc(cb_pre, lambda: 100.0, lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, comp_p1 = svc_pre.prepare_in_process(_route_request("r-reopen-pre-1"))
        _, comp_p2 = svc_pre.prepare_in_process(_route_request("r-reopen-pre-2"))
        self.assertEqual(comp_p1(abort=False)["breaker_effect"], "opened")
        with self.assertRaises(RuntimeError):
            comp_p2(abort=False)
        self.assertEqual(comp_p2(abort=True)["breaker_effect"], "none")

        # 1c. Custom breaker exposing status(conn, model) without _keys: second admitted request
        #     extends open_until and raises post-commit -> recovery still reports "opened".
        class _CustomStatusBreaker:
            def __init__(self) -> None:
                self._info: dict[tuple, dict] = {}
                self.n = 0

            def admit(self, *_a, **_kw):
                return {"admitted": True, "code": None, "probe": None, "retry_at": None, "key": None}

            def state(self, conn, model=None):
                slot = (conn,) if model is None else (conn, model)
                return self._info.get(slot, {}).get("state", "closed")

            def status(self, conn, model=None):
                slot = (conn,) if model is None else (conn, model)
                return dict(self._info.get(slot, {"state": "closed", "failures": 0, "open_until": None}))

            def record(self, conn, _model, _tenant, outcome, _probe=None):
                self.n += 1
                sig = outcome["limit"]
                slot = (conn,) if sig["scope"] == "connection" else (conn, sig["model"])
                prev = self._info.get(slot, {"failures": 0})
                self._info[slot] = {"state": "open", "failures": prev["failures"] + 1, "open_until": 200.0 + self.n}
                if self.n == 2:
                    raise RuntimeError("post-commit status reopen")
                return "opened"

        cb_stat = _CustomStatusBreaker()
        svc_stat = _svc(cb_stat, lambda: 100.0, lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, comp_s1 = svc_stat.prepare_in_process(_route_request("r-stat-1"))
        _, comp_s2 = svc_stat.prepare_in_process(_route_request("r-stat-2"))
        self.assertEqual(comp_s1(abort=False)["breaker_effect"], "opened")
        with self.assertRaises(RuntimeError):
            comp_s2(abort=False)
        self.assertEqual(comp_s2(abort=True)["breaker_effect"], "opened")

        # 1d. Negative control: already-open custom breaker whose status() recomputes a fresh equal
        #     float on every read (self._expiry_ms / 1000.0) raising PRE-commit must report "none".
        class _ComputedStatusBreaker:
            def __init__(self) -> None:
                self._open = False
                self._expiry_ms = 200500
                self.n = 0

            def admit(self, *_a, **_kw):
                return {"admitted": True, "code": None, "probe": None, "retry_at": None, "key": None}

            def state(self, *_a):
                return "open" if self._open else "closed"

            def status(self, *_a):
                return {
                    "state": "open" if self._open else "closed",
                    "failures": 1 if self._open else 0,
                    "open_until": self._expiry_ms / 1000.0 if self._open else None,
                }

            def record(self, *_a):
                self.n += 1
                if self.n == 2:
                    raise RuntimeError("pre-commit failure with computed status float")
                self._open = True
                return "opened"

        cb_comp = _ComputedStatusBreaker()
        svc_comp = _svc(cb_comp, lambda: 100.0, lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, comp_c1 = svc_comp.prepare_in_process(_route_request("r-comp-stat-1"))
        _, comp_c2 = svc_comp.prepare_in_process(_route_request("r-comp-stat-2"))
        self.assertEqual(comp_c1(abort=False)["breaker_effect"], "opened")
        with self.assertRaises(RuntimeError):
            comp_c2(abort=False)
        self.assertEqual(comp_c2(abort=True)["breaker_effect"], "none")

        # 2. Custom breaker replacing self._short during record() with a freshly computed,
        #    numerically identical expiry then raising post-commit -> must report "short_fault";
        #    copying self._short and raising pre-commit -> must report "none".
        for pre_raise, expected_effect in ((False, "short_fault"), (True, "none")):
            class _ReplacedShortBreaker:
                def __init__(self, fail_early: bool) -> None:
                    self._short = {("subscription:demo", "gpt-5", "tenant-a"): 560.0}
                    self._fail_early = fail_early

                def admit(self, *_a, **_kw):
                    return {"admitted": True, "code": None, "probe": None, "retry_at": None, "key": None}

                def state(self, *_a):
                    return "closed"

                def record(self, conn, model, tenant, _outcome, _probe=None):
                    now = 500.0
                    self._short = {k: end for k, end in self._short.items() if end > now}
                    if self._fail_early:
                        raise RuntimeError("pre-commit after sweep")
                    self._short[(conn, model, tenant)] = now + 60.0
                    raise RuntimeError("post-commit replaced short")

            cb_rs = _ReplacedShortBreaker(pre_raise)
            svc_rs = _svc(cb_rs, lambda: 500.0, lambda rid: c.result(rid, c.SHORT_FAULT, detail="vague"))
            _, comp_rs = svc_rs.prepare_in_process(_route_request(f"r-rshort-{pre_raise}"))
            with self.assertRaises(RuntimeError):
                comp_rs(abort=False)
            self.assertEqual(comp_rs(abort=True)["breaker_effect"], expected_effect)

    def test_breaker_recovery_distinguishes_probe_released_opened_and_identical_short_fault(self) -> None:
        # 1. Premature opened: interrupt ConnectionBreaker._open right after _release(), before
        #    target slot is opened -> must report "probe_released", NOT "opened".
        breaker, clock = _half_open_breaker()
        lim_sig = c.limit_signal("model", "header", model="gpt-5", reset_at=200.0)
        svc = _svc(breaker, lambda: clock[0], lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, complete = svc.prepare_in_process(_route_request("r-premature-open"))
        fired = [False]

        def trace_open_after_release(frame, event, _arg):
            if event == "return" and frame.f_code is ConnectionBreaker._release.__code__ and not fired[0]:
                fired[0] = True
                raise KeyboardInterrupt("after release, before open")
            return trace_open_after_release

        sys.settrace(trace_open_after_release)
        try:
            with self.assertRaises(KeyboardInterrupt):
                complete(abort=False)
        finally:
            sys.settrace(None)
        self.assertTrue(fired[0])
        self.assertNotEqual(breaker.state("subscription:demo", "gpt-5"), "open")
        self.assertEqual(complete(abort=True)["breaker_effect"], "probe_released")

        # 1b. Positive post-commit opened: interrupt ConnectionBreaker._open AFTER state=OPEN
        #     commits -> recovery must report "opened".
        breaker_ok, clock_ok = _half_open_breaker()
        svc_ok = _svc(breaker_ok, lambda: clock_ok[0], lambda rid: c.result(rid, c.PLAN_LIMIT, limit=lim_sig))
        _, comp_open = svc_ok.prepare_in_process(_route_request("r-post-open"))
        fired_open = [False]

        def trace_after_open_commit(frame, event, _arg):
            if event == "return" and frame.f_code is ConnectionBreaker._open.__code__ and not fired_open[0]:
                fired_open[0] = True
                raise KeyboardInterrupt("after _open commit")
            return trace_after_open_commit

        sys.settrace(trace_after_open_commit)
        try:
            with self.assertRaises(KeyboardInterrupt):
                comp_open(abort=False)
        finally:
            sys.settrace(None)
        self.assertTrue(fired_open[0])
        self.assertEqual(breaker_ok.state("subscription:demo", "gpt-5"), "open")
        self.assertEqual(comp_open(abort=True)["breaker_effect"], "opened")

        # 2. Identical-expiry short_fault on a fixed clock: second request commits same numeric
        #    expiry as first and raises post-commit -> recovery must report "short_fault", not "none".
        fixed_clock = [500.0]

        class _RaiseSecondShortBreaker(ConnectionBreaker):
            def __init__(self, clk) -> None:
                super().__init__(clk, short_fault_s=60.0)
                self.n = 0

            def record(self, *args, **kwargs):
                self.n += 1
                eff = super().record(*args, **kwargs)
                if self.n == 2:
                    raise RuntimeError("post-commit on second short_fault")
                return eff

        b2 = _RaiseSecondShortBreaker(lambda: fixed_clock[0])
        svc2 = _svc(b2, lambda: fixed_clock[0], lambda rid: c.result(rid, c.SHORT_FAULT, detail="vague quota"))
        _, comp_a = svc2.prepare_in_process(_route_request("r-sf-1"))
        _, comp_b = svc2.prepare_in_process(_route_request("r-sf-2"))
        res_a = comp_a(abort=False)
        self.assertEqual(res_a["breaker_effect"], "short_fault")
        with self.assertRaises(RuntimeError):
            comp_b(abort=False)
        self.assertEqual(comp_b(abort=True)["breaker_effect"], "short_fault")

        # 3. Custom non-ConnectionBreaker recovery for probe_released and identical-expiry short_fault.
        class _CustomBreaker:
            def __init__(self) -> None:
                self._probe = "p-custom"
                self._short = {("subscription:demo", "gpt-5", "tenant-a"): 560.0}

            def admit(self, *_a, **_kw):
                return {"admitted": True, "code": None, "probe": self._probe, "retry_at": None, "key": None}

            def state(self, *_a):
                return "half_open"

            def _find_probe(self, probe):
                return {"probe": self._probe} if probe == self._probe else None

            def record(self, conn, model, tenant, outcome, probe=None):
                if outcome.get("code") == c.SHORT_FAULT and probe is None:
                    now = 500.0
                    self._short[(conn, model, tenant)] = now + 60.0
                    raise RuntimeError("custom short commit")
                self._probe = None
                raise RuntimeError("custom release commit")

        cb = _CustomBreaker()
        svc3 = _svc(cb, lambda: 500.0, lambda rid: c.result(rid, c.ENGINE_ERROR, detail="boom"))
        _, comp_c = svc3.prepare_in_process(_route_request("r-custom-rel"))
        with self.assertRaises(RuntimeError):
            comp_c(abort=False)
        self.assertEqual(comp_c(abort=True)["breaker_effect"], "probe_released")

        svc4 = _svc(cb, lambda: 500.0, lambda rid: c.result(rid, c.SHORT_FAULT, detail="vague"))
        _, comp_d = svc4.prepare_in_process(_route_request("r-custom-sf"))
        with self.assertRaises(RuntimeError):
            comp_d(abort=False)
        self.assertEqual(comp_d(abort=True)["breaker_effect"], "short_fault")

    def test_clone_rejects_metaclass_equality_bypass_on_scalar_subclasses(self) -> None:
        def _leaky(base: type, value):
            class _EqMeta(type):
                def __eq__(cls, other: object) -> bool:
                    return other is base or super().__eq__(other)

            cls = _EqMeta(f"_Leaky_{base.__name__}", (base,), {})
            obj = cls(value)
            obj.state = ["mutable"]
            return obj

        samples = {
            "s": (str, _leaky(str, "secret")),
            "i": (int, _leaky(int, 42)),
            "f": (float, _leaky(float, 3.5)),
            "b": (bytes, _leaky(bytes, b"raw")),
        }
        # Confirm the metaclass really fools `in` before testing _clone_result.
        self.assertTrue(type(samples["s"][1]) in (str, int, float, bool, bytes))

        cloned = _clone_result({k: obj for k, (_, obj) in samples.items()})
        for key, (base, orig) in samples.items():
            self.assertIs(type(cloned[key]), base)
            self.assertFalse(hasattr(cloned[key], "state"))
            if base in (str, bytes):
                self.assertIsNot(cloned[key], orig)


if __name__ == "__main__":
    unittest.main()
