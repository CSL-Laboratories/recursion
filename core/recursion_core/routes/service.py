"""Route service: the protocol entry point (CSL-797, candidate). See README.md.

``RouteService.handle(request_dict) -> result_dict`` is the only call a surface or the daemon makes:
validate, ask the connection breaker, run the engine adapter, book the outcome. Every answer is a
contract result with a typed code, so the same tests can drive a later port through JSON alone.
"""

from __future__ import annotations

import functools
import math
import sys
import threading
from collections.abc import Callable, Mapping

from recursion_core.routes import contract as c
from recursion_core.routes import limits as lim
from recursion_core.routes.breaker import ConnectionBreaker

TYPE_CHECKING = False
if TYPE_CHECKING:
    from recursion_core.routes.base import RouteAdapter


def _clone_inner(
    value: object,
    memo: dict[int, tuple[object, object, int]],
    active: set[int],
    depth: int,
) -> tuple[object, int]:
    if depth > 64:
        raise ValueError("route result nesting too deep")
    t = type(value)
    if value is None or t is str or t is int or t is float or t is bool or t is bytes:
        return value, 0
    if isinstance(value, str):
        out = str.__str__(value)
        if type(out) is not str:
            raise ValueError("invalid str route result value")
        return out, 0
    if isinstance(value, int):
        out = int.__int__(value)
        if type(out) is not int:
            raise ValueError("invalid int route result value")
        return out, 0
    if isinstance(value, float):
        out = float.__float__(value)
        if type(out) is not float:
            raise ValueError("invalid float route result value")
        return out, 0
    if isinstance(value, bytes):
        out = bytes.__getitem__(value, slice(None))
        if type(out) is not bytes:
            out = bytes(memoryview(value))
        if type(out) is not bytes:
            raise ValueError("invalid bytes route result value")
        return out, 0
    if isinstance(value, (dict, list, tuple, set, frozenset, bytearray)):
        obj_id = id(value)
        if obj_id in active:
            raise ValueError("cyclic route result")
        if obj_id in memo:
            _, cached, height = memo[obj_id]
            if depth + height > 64:
                raise ValueError("route result nesting too deep")
            return cached, height
        if isinstance(value, bytearray):
            try:
                cloned_ba = bytearray(memoryview(value))
            except Exception as exc:
                raise ValueError(f"invalid bytearray route result: {type(exc).__name__}") from None
            memo[obj_id] = (value, cloned_ba, 0)
            return cloned_ba, 0
        active.add(obj_id)
        try:
            nxt = depth + 1
            max_h = -1
            if isinstance(value, dict):
                cloned_d: dict = {}
                try:
                    items = list(value.items())
                except Exception as exc:
                    raise ValueError(f"invalid dict route result: {type(exc).__name__}") from None
                for k, v in items:
                    ck, kh = _clone_inner(k, memo, active, nxt)
                    cv, vh = _clone_inner(v, memo, active, nxt)
                    if kh > max_h:
                        max_h = kh
                    if vh > max_h:
                        max_h = vh
                    try:
                        cloned_d[ck] = cv
                    except TypeError as exc:
                        raise ValueError(f"unhashable route result key: {exc}") from None
                height = 0 if max_h < 0 else max_h + 1
                memo[obj_id] = (value, cloned_d, height)
                return cloned_d, height
            try:
                elems = list(value)
            except Exception as exc:
                raise ValueError(f"invalid container route result: {type(exc).__name__}") from None
            cloned_items: list[object] = []
            for item in elems:
                ci, ih = _clone_inner(item, memo, active, nxt)
                if ih > max_h:
                    max_h = ih
                cloned_items.append(ci)
            height = 0 if max_h < 0 else max_h + 1
            if isinstance(value, list):
                out_c: object = cloned_items
            elif isinstance(value, tuple):
                out_c = tuple(cloned_items)
            elif isinstance(value, frozenset):
                try:
                    out_c = frozenset(cloned_items)
                except TypeError as exc:
                    raise ValueError(f"unhashable route result element: {exc}") from None
            else:
                try:
                    out_c = set(cloned_items)
                except TypeError as exc:
                    raise ValueError(f"unhashable route result element: {exc}") from None
            memo[obj_id] = (value, out_c, height)
            return out_c, height
        finally:
            active.discard(obj_id)
    raise ValueError(f"unsupported route result value: {t.__name__}")


def _clone_result(value: object) -> object:
    """Return an isolated plain-container clone, preserving acyclic aliases and rejecting cycles."""
    cloned, _ = _clone_inner(value, {}, set(), 0)
    return cloned


def _call_exec(fn: Callable[[], dict], entered_flag: list[bool]) -> dict:
    out = fn()
    entered_flag.append(True)
    return out


_CALL_EXEC_OFFSET: int | None = None


def _call_exec_offset() -> int:
    global _CALL_EXEC_OFFSET
    if _CALL_EXEC_OFFSET is None:
        import dis

        _CALL_EXEC_OFFSET = next(
            ins.offset for ins in dis.get_instructions(_call_exec) if ins.opname.startswith("CALL")
        )
    return _CALL_EXEC_OFFSET


def _callable_code(obj: object) -> object:
    seen: set[int] = set()
    while isinstance(obj, functools.partial) and id(obj) not in seen:
        seen.add(id(obj))
        obj = obj.func
    code = getattr(obj, "__code__", None)
    if code is not None:
        return code
    call = getattr(type(obj), "__call__", None)
    return getattr(call, "__code__", None)


_TRACE_EVENTS = frozenset(("call", "line", "opcode", "return", "exception"))


def _is_trace_frame(caller_frame: object, nxt_frame: object, trace_codes: set[object]) -> bool:
    code = nxt_frame.f_code
    if code in trace_codes:
        return True
    locs = nxt_frame.f_locals
    names = code.co_varnames
    argc = code.co_argcount
    pos = [locs.get(names[i]) for i in range(argc)]
    if code.co_flags & 0x04:
        varargs = locs.get(names[argc + code.co_kwonlyargcount])
        if isinstance(varargs, tuple):
            pos.extend(varargs)
    return any(pos[i] is caller_frame and pos[i + 1] in _TRACE_EVENTS for i in range(len(pos) - 1))


def _entered_exec(exc: BaseException, fn: object, pre_trace_code: object = None) -> bool:
    tb = exc.__traceback__
    while tb is not None and tb.tb_frame.f_code is not _call_exec.__code__:
        tb = tb.tb_next
    if tb is None:
        return False
    call_off = _call_exec_offset()
    if tb.tb_lasti > call_off:
        return True
    if tb.tb_lasti < call_off:
        return False
    nxt = tb.tb_next
    fn_code = _callable_code(fn)
    if nxt is None:
        return fn_code is None and not isinstance(exc, KeyboardInterrupt)
    if fn_code is not None:
        return nxt.tb_frame.f_code is fn_code
    trace_codes = {
        c_obj
        for c_obj in (
            pre_trace_code,
            _callable_code(sys.gettrace()),
            _callable_code(tb.tb_frame.f_trace),
        )
        if c_obj is not None
    }
    return not _is_trace_frame(tb.tb_frame, nxt.tb_frame, trace_codes)


def _custom_short_state(breaker: object, short_key: tuple[str, str, str]) -> tuple[bool, object]:
    mapping = getattr(breaker, "_short", None)
    if not isinstance(mapping, Mapping):
        return False, None
    try:
        if short_key in mapping:
            return True, mapping[short_key]
    except Exception:
        pass
    return False, None


def _custom_slot_candidates(breaker: object, connection: str, target_model: str | None) -> list[object]:
    slots: list[object] = []
    slot_fn = getattr(breaker, "_slot", None)
    if callable(slot_fn):
        try:
            slots.append(slot_fn(connection, target_model))
        except Exception:
            pass
    default_slot = (connection,) if target_model is None else (connection, target_model)
    if default_slot not in slots:
        slots.append(default_slot)
    if target_model is None:
        if connection not in slots:
            slots.append(connection)
    else:
        disp = ConnectionBreaker.model_key(connection, target_model)
        if disp not in slots:
            slots.append(disp)
    return slots


def _is_num(val: object) -> bool:
    return type(val) is int or type(val) is float


def _finite_time(value: object) -> int | float | None:
    try:
        return value if _is_num(value) and math.isfinite(value) else None
    except OverflowError:
        return None


def _normalize_limit(res: dict) -> None:
    """Keep the typed rejection even if the adapter supplied an unusable model bucket."""
    if res.get("code") != c.PLAN_LIMIT:
        return
    res["retry_at"] = _finite_time(res.get("retry_at"))
    sig = res.get("limit")
    if not isinstance(sig, dict) or not isinstance(sig.get("source"), str):
        return
    scope = sig.get("scope")
    if scope not in ("connection", "model"):
        return
    model = sig.get("model") if scope == "model" else None
    if not isinstance(model, str) or not model:
        scope, model = "connection", None
    else:
        model = str.__str__(model)  # a str subclass need not be hashable
    res["limit"] = dict(sig, scope=scope, model=model, reset_at=_finite_time(sig.get("reset_at")))


def _custom_open_snapshot(breaker: object, connection: str, target_model: str | None) -> dict[str, object]:
    snap: dict[str, object] = {}
    slots = _custom_slot_candidates(breaker, connection, target_model)
    keys = getattr(breaker, "_keys", None)
    if isinstance(keys, Mapping):
        for slot in slots:
            try:
                if slot in keys:
                    rec = keys[slot]
                    snap["key_rec"] = (
                        (rec.get("state"), rec.get("failures"), rec.get("open_until"), rec.get("retry_at"))
                        if isinstance(rec, Mapping)
                        else rec
                    )
                    break
            except Exception:
                pass
    for attr in ("_open_until", "open_until", "_retry_at", "retry_at", "_failures", "failures"):
        val = getattr(breaker, attr, None)
        if isinstance(val, Mapping):
            for slot in slots:
                try:
                    if slot in val:
                        snap[f"attr:{attr}"] = val[slot]
                        break
                except Exception:
                    pass
        elif _is_num(val):
            snap[f"attr:{attr}"] = val
    arg_sets = ((connection, target_model), (connection,), ()) if target_model is None else ((connection, target_model), ())
    for meth_name in ("status", "snapshot"):
        meth = getattr(breaker, meth_name, None)
        if callable(meth):
            for args in arg_sets:
                try:
                    info = meth(*args)
                except Exception:
                    continue
                if isinstance(info, Mapping):
                    entry: Mapping = info
                    for slot in slots:
                        try:
                            if slot in info and isinstance(info[slot], Mapping):
                                entry = info[slot]
                                break
                        except Exception:
                            pass
                    snap[f"meth:{meth_name}"] = (
                        entry.get("state"),
                        entry.get("failures"),
                        entry.get("open_until"),
                        entry.get("retry_at"),
                    )
                break
    return snap


def _open_tuple_mutated(before: object, after: object, *, allow_identity: bool = False) -> bool:
    if not (isinstance(after, tuple) and len(after) == 4):
        return before is None or after != before or (allow_identity and after is not before)
    a_state, a_fail, a_until, a_retry = after
    if a_state is not None and a_state != "open":
        return False
    if not (isinstance(before, tuple) and len(before) == 4):
        return a_state == "open" or a_fail is not None or a_until is not None or a_retry is not None
    b_state, b_fail, b_until, b_retry = before
    if a_state == "open" and b_state != "open":
        return True
    if _is_num(a_fail) and _is_num(b_fail) and a_fail > b_fail:
        return True
    if a_until is not None and (a_until != b_until or (allow_identity and a_until is not b_until)):
        return True
    if a_retry is not None and (a_retry != b_retry or (allow_identity and a_retry is not b_retry)):
        return True
    return False


def _custom_open_mutated(
    before: dict[str, object],
    after: dict[str, object],
    had_retry: bool,
    retry_before: object,
    res: dict,
) -> bool:
    if "retry_at" in res and (
        not had_retry or res["retry_at"] != retry_before or res["retry_at"] is not retry_before
    ):
        return True
    for key, a_val in after.items():
        b_val = before.get(key)
        if key == "key_rec" or key.startswith("meth:"):
            if _open_tuple_mutated(b_val, a_val, allow_identity=(key == "key_rec")):
                return True
        elif key.endswith("failures"):
            if _is_num(a_val) and (key not in before or (_is_num(b_val) and a_val > b_val)):
                return True
        elif a_val is not None and (key not in before or a_val != b_val):
            return True
    return False


class RouteService:
    def __init__(self, adapters: Mapping[str, RouteAdapter], breaker: ConnectionBreaker,
                 clock: Callable[[], float], *, limits: Mapping | None = None) -> None:
        self._adapters, self._breaker, self._clock = dict(adapters), breaker, clock
        self._allowed_engines = frozenset(c.ENGINES) | frozenset(self._adapters)
        # The user's default limit behaviour; a request's own route.limits overrides it. Default: ask.
        self._limits = lim.validate_limits(
            limits if limits is not None else lim.DEFAULT_LIMITS,
            allowed_engines=self._allowed_engines, snapshot=True,
        )

    def _finish_handle(self, req: dict, limits: dict, deadline_at: float, res: dict) -> dict:
        notice = lim.notice(res, req["route"], limits)
        if notice is None:
            return res
        res["limit_notice"] = notice
        if limits["on_limit"] != "fallback":
            return res  # ask / wait: shown to the user; nothing else runs
        for route in limits["fallback"]:  # only the user's own routes, in the user's order
            if self._clock() >= deadline_at:
                break  # no time left for another attempt; the limit result stands
            nxt = dict(req, route=dict(route))
            other = self._run(nxt, deadline_at)
            notice["attempts"].append(lim.describe(route))
            event = c.event("fallback", "recursion.limits", {
                "from": notice["route"]["connection"], "to": c.connection_key(route), "model": route["model"],
                "code": other["code"]})
            if other["code"] not in lim.LIMIT_CODES:
                notice["switched_to"] = lim.describe(route)
                trail = [e for e in res["events"] if e["kind"] in ("fallback", "usage")]
                other["events"] = [*trail, event, *other["events"]]
                other["limit_notice"] = notice
                return other
            res["events"].extend(e for e in other["events"] if e["kind"] == "usage")
            res["events"].append(event)
        return res

    def _record_probe(
        self,
        connection: str,
        model: str,
        tenant: str,
        res: dict,
        probe: str | None,
        publish: Callable[[dict], None] | None = None,
        attempted: list[bool] | None = None,
    ) -> str:
        res["breaker_effect"] = "none"
        if publish is not None:
            publish(res)
        breaker = self._breaker
        is_cb = isinstance(breaker, ConnectionBreaker)
        probe_rec = None
        plan_slot = None
        plan_failures = 0
        short_key = (connection, model, tenant)
        had_short_before = False
        short_before = None
        state_fn = None if is_cb else getattr(breaker, "state", None)
        find_probe_fn = None if is_cb else getattr(breaker, "_find_probe", None)
        conn_before = model_before = target_before = None
        custom_open_before: dict[str, object] = {}
        had_retry_before = "retry_at" in res
        retry_before = res.get("retry_at")
        code = res.get("code")
        sig = res.get("limit") if code == c.PLAN_LIMIT else None
        valid_sig = (
            isinstance(sig, dict)
            and sig.get("scope") in ("connection", "model")
            and isinstance(sig.get("source"), str)
            and (sig["scope"] == "connection" or isinstance(sig.get("model"), str))
        )
        target_model = None if not valid_sig or sig["scope"] == "connection" else sig["model"]
        if is_cb:
            with breaker._lock:
                if probe is not None:
                    probe_rec = breaker._find_probe(probe)
                if valid_sig:
                    plan_slot = breaker._slot(connection, target_model)
                    existing = breaker._keys.get(plan_slot)
                    plan_failures = existing.get("failures", 0) if existing is not None else 0
                elif code == c.SHORT_FAULT:
                    short_before = breaker._short.get(short_key)
        else:
            if callable(state_fn):
                try:
                    conn_before = state_fn(connection)
                    model_before = state_fn(connection, model)
                    if valid_sig:
                        target_before = state_fn(connection, target_model)
                except Exception:
                    state_fn = None
            if callable(find_probe_fn) and probe is not None:
                try:
                    probe_rec = find_probe_fn(probe)
                except Exception:
                    find_probe_fn = None
            if valid_sig:
                custom_open_before = _custom_open_snapshot(breaker, connection, target_model)
            elif code == c.SHORT_FAULT:
                had_short_before, short_before = _custom_short_state(breaker, short_key)
        if attempted is not None:
            attempted[0] = True
        try:
            effect = lim.record_outcome(breaker, connection, model, tenant, res, probe)
        except BaseException:
            recovered = "none"
            if is_cb:
                with breaker._lock:
                    probe_gone = probe_rec is not None and probe_rec.get("probe") != probe
                    if plan_slot is not None:
                        after = breaker._keys.get(plan_slot)
                        if (
                            after is not None
                            and after.get("state") == "open"
                            and after.get("failures", 0) > plan_failures
                        ):
                            recovered = "opened"
                        elif probe_gone:
                            recovered = "probe_released"
                    elif code == c.SHORT_FAULT:
                        short_after = breaker._short.get(short_key)
                        if probe_gone:
                            recovered = "probe_released"
                        elif short_after is not None and (
                            short_after != short_before or short_after is not short_before
                        ):
                            recovered = "short_fault"
                    elif probe_gone:
                        if code is None and probe_rec.get("state") != "half_open":
                            recovered = "closed"
                        else:
                            recovered = "probe_released"
            else:
                probe_gone = False
                if callable(find_probe_fn) and probe_rec is not None:
                    try:
                        probe_gone = find_probe_fn(probe) is None
                    except Exception:
                        probe_gone = False
                if callable(state_fn):
                    try:
                        if valid_sig:
                            if state_fn(connection, target_model) == "open" and (
                                target_before != "open"
                                or _custom_open_mutated(
                                    custom_open_before,
                                    _custom_open_snapshot(breaker, connection, target_model),
                                    had_retry_before,
                                    retry_before,
                                    res,
                                )
                            ):
                                recovered = "opened"
                            elif probe_gone:
                                recovered = "probe_released"
                        elif code == c.SHORT_FAULT:
                            if probe_gone:
                                recovered = "probe_released"
                            else:
                                had_short_after, short_after = _custom_short_state(breaker, short_key)
                                if had_short_after and short_after is not None and (
                                    not had_short_before
                                    or short_after != short_before
                                    or short_after is not short_before
                                ):
                                    recovered = "short_fault"
                        elif code is None and probe is not None:
                            if (conn_before == "half_open" and state_fn(connection) == "closed") or (
                                model_before == "half_open" and state_fn(connection, model) == "closed"
                            ):
                                recovered = "closed"
                            elif probe_gone:
                                recovered = "probe_released"
                        elif probe_gone:
                            recovered = "probe_released"
                    except Exception:
                        pass
                elif valid_sig:
                    if _custom_open_mutated(
                        custom_open_before,
                        _custom_open_snapshot(breaker, connection, target_model),
                        had_retry_before,
                        retry_before,
                        res,
                    ):
                        recovered = "opened"
                    elif probe_gone:
                        recovered = "probe_released"
                elif code == c.SHORT_FAULT and not probe_gone:
                    had_short_after, short_after = _custom_short_state(breaker, short_key)
                    if had_short_after and short_after is not None and (
                        not had_short_before
                        or short_after != short_before
                        or short_after is not short_before
                    ):
                        recovered = "short_fault"
                elif probe_gone:
                    recovered = "probe_released"
            res["breaker_effect"] = recovered
            if publish is not None:
                publish(res)
            raise
        res["breaker_effect"] = effect
        if publish is not None:
            publish(res)
        return effect

    def _validate(self, request: object) -> tuple[dict, dict, float]:
        try:
            req = c.validate_request(request, allowed_engines=self._allowed_engines)
            deadline_s = float(req["deadline_s"])
        except OverflowError:
            # isfinite in validate_request also converts JSON integers to float.
            raise c.RouteError(c.REQUEST_INVALID, "deadline_s") from None
        limits = (
            lim.validate_limits(req["route"]["limits"], allowed_engines=self._allowed_engines, snapshot=True)
            if "limits" in req["route"]
            else self._limits
        )
        return req, limits, deadline_s

    def prepare_in_process(self, request: object) -> tuple[dict | None, Callable[[], dict] | None]:
        """Validate, admit, and launch an in-process adapter synchronously; return ``(immediate_res, finish_fn)``."""
        rid = request.get("request_id") if isinstance(request, Mapping) else None
        rid = rid if isinstance(rid, str) else ""
        try:
            req, limits, deadline_s = self._validate(request)
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail), None
        if limits["on_limit"] == "fallback" and limits["fallback"]:
            return None, None
        deadline_at = self._clock() + deadline_s
        route = req["route"]
        adapter = self._adapters.get(route["engine"])
        prep_fn = getattr(adapter, "prepare_run", None) if adapter is not None else None
        if not callable(prep_fn):
            return None, None
        connection, model, tenant = c.connection_key(route), route["model"], req["tenant"]
        remaining = deadline_at - self._clock()
        if remaining <= 0:
            return self._finish_handle(req, limits, deadline_at, c.result(rid, c.DEADLINE_EXCEEDED, detail="recursion deadline")), None
        admit = self._breaker.admit(connection, model, tenant, deadline_s=remaining)
        if not admit["admitted"]:
            denied = c.result(rid, admit["code"], detail=admit["key"], retry_at=admit["retry_at"])
            return self._finish_handle(req, limits, deadline_at, denied), None
        # Record in finally so even an interrupt releases the probe before propagating.
        early_res = exec_fn = abort_fn = None
        try:
            early_res, exec_fn, abort_fn = prep_fn(req, deadline_at)
        except Exception:
            pass
        finally:
            if early_res is not None and not isinstance(early_res, dict):
                early_res = c.result(rid, c.ENGINE_ERROR, detail="prepare_failed")
            elif early_res is None and not callable(exec_fn):
                early_res = c.result(rid, c.ENGINE_ERROR, detail="prepare_failed")
            if early_res is not None:
                try:
                    if callable(abort_fn):
                        try:
                            abort_fn()
                        except Exception:
                            pass
                finally:
                    _normalize_limit(early_res)
                    early_res["breaker_effect"] = lim.record_outcome(
                        self._breaker, connection, model, tenant, early_res, admit["probe"]
                    )
        if early_res is not None:
            return self._finish_handle(req, limits, deadline_at, early_res), None

        complete_lock = threading.Lock()
        done_event = threading.Event()
        owner_claim: tuple[object, int, str] | None = None
        exec_started: list[bool] = []
        aborted_once = False
        final_res: dict | None = None

        def _abort_once() -> None:
            nonlocal aborted_once
            if not aborted_once:
                aborted_once = True
                if callable(abort_fn):
                    abort_fn()

        def _publish(candidate: dict) -> None:
            nonlocal final_res
            final_res = _clone_result(candidate)

        def _complete(*, abort: bool = False) -> dict:
            nonlocal owner_claim, final_res
            my_token = object()
            tid = threading.get_ident()
            owner_detail = "worker_start_failed" if abort else "adapter_failed"
            record_attempted = [False]
            pre_trace_code = None
            reentrant = False
            res = None
            completed_ok = False
            completed: dict | None = None
            try:
                try:
                    with complete_lock:
                        if owner_claim is None:
                            owner_claim = (my_token, tid, owner_detail)
                        else:
                            reentrant = owner_claim[1] == tid and not done_event.is_set()
                    if owner_claim is None or owner_claim[0] is not my_token:
                        if reentrant:
                            return c.result(rid, c.ENGINE_ERROR, detail="completion_in_progress")
                        done_event.wait()
                        if final_res is not None:
                            return _clone_result(final_res)
                        detail = owner_claim[2] if owner_claim is not None else "adapter_failed"
                        return c.result(rid, c.ENGINE_ERROR, detail=detail)
                    if abort:
                        _abort_once()
                    else:
                        pre_trace_code = _callable_code(sys.gettrace())
                        res = _call_exec(exec_fn, exec_started)
                    completed_ok = True
                except BaseException as exc:
                    if owner_claim is None or owner_claim[0] is not my_token:
                        raise
                    if not abort and not exec_started and _entered_exec(exc, exec_fn, pre_trace_code):
                        exec_started.append(True)
                    if isinstance(exc, Exception):
                        completed_ok = True
                    else:
                        raise
                finally:
                    if owner_claim is not None and owner_claim[0] is my_token:
                        try:
                            if not exec_started:
                                _abort_once()
                        except Exception:
                            pass
                        if not isinstance(res, dict):
                            res = c.result(rid, c.ENGINE_ERROR, detail=owner_detail)
                        else:
                            try:
                                res = _clone_result(res)
                                _normalize_limit(res)
                            except Exception:
                                res = c.result(rid, c.ENGINE_ERROR, detail=owner_detail)
                        self._record_probe(
                            connection, model, tenant, res, admit["probe"], _publish, record_attempted
                        )
                        if completed_ok:
                            finished = self._finish_handle(req, limits, deadline_at, res)
                            if not isinstance(finished, dict):
                                completed = res
                            else:
                                try:
                                    completed = _clone_result(finished)
                                except Exception:
                                    completed = c.result(rid, c.ENGINE_ERROR, detail=owner_detail)
                                    completed["breaker_effect"] = res["breaker_effect"]
                            _publish(completed)
                        done_event.set()
            finally:
                if owner_claim is not None and owner_claim[0] is my_token:
                    try:
                        if not done_event.is_set():
                            try:
                                if not exec_started:
                                    _abort_once()
                            except Exception:
                                pass
                            if not record_attempted[0]:
                                fallback = c.result(rid, c.ENGINE_ERROR, detail=owner_detail)
                                self._record_probe(
                                    connection, model, tenant, fallback, admit["probe"], _publish, record_attempted
                                )
                    finally:
                        done_event.set()
            return _clone_result(completed)

        return None, _complete

    def handle(self, request: object) -> dict:
        rid = request.get("request_id") if isinstance(request, Mapping) else None
        rid = rid if isinstance(rid, str) else ""
        try:
            req, limits, deadline_s = self._validate(request)
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail)
        # One absolute deadline for the request, shared by every fallback. A later attempt does not
        # get a fresh deadline_s (11.2: the request stops at the deadline the caller set).
        deadline_at = self._clock() + deadline_s
        res = self._run(req, deadline_at)
        return self._finish_handle(req, limits, deadline_at, res)

    def _run(self, req: dict, deadline_at: float) -> dict:
        rid = req["request_id"]
        route = req["route"]
        adapter = self._adapters.get(route["engine"])
        if adapter is None:
            return c.result(rid, c.ENGINE_UNKNOWN, detail=f"no adapter for {route['engine']}")
        connection, model, tenant = c.connection_key(route), route["model"], req["tenant"]
        remaining = deadline_at - self._clock()
        if remaining <= 0:
            return c.result(rid, c.DEADLINE_EXCEEDED, detail="recursion deadline")
        # The probe lease is bounded by the time still left (plus grace), so a probe still running
        # inside its deadline is never joined by a second probe on the same connection (11.2, C1-18).
        admit = self._breaker.admit(connection, model, tenant, deadline_s=remaining)
        if not admit["admitted"]:
            return c.result(rid, admit["code"], detail=admit["key"], retry_at=admit["retry_at"])
        res = None
        try:
            res = adapter.run(req, deadline_at)
        except Exception:
            pass
        finally:
            if res is None:
                res = c.result(rid, c.ENGINE_ERROR, detail="adapter_failed")
            _normalize_limit(res)
            res["breaker_effect"] = lim.record_outcome(self._breaker, connection, model, tenant, res, admit["probe"])
        return res
