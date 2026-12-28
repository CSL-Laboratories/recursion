"""Route service: the protocol entry point (CSL-797, candidate). See README.md.

``RouteService.handle(request_dict) -> result_dict`` is the only call a surface or the daemon makes:
validate, ask the connection breaker, run the engine adapter, book the outcome. Every answer is a
contract result with a typed code, so the same tests can drive a later port through JSON alone.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from recursion_core.routes import contract as c
from recursion_core.routes import limits as lim
from recursion_core.routes.breaker import ConnectionBreaker

TYPE_CHECKING = False
if TYPE_CHECKING:
    from recursion_core.routes.base import RouteAdapter


class RouteService:
    def __init__(self, adapters: Mapping[str, RouteAdapter], breaker: ConnectionBreaker,
                 clock: Callable[[], float], *, limits: Mapping | None = None) -> None:
        self._adapters, self._breaker, self._clock = dict(adapters), breaker, clock
        self._allowed_engines = frozenset(c.ENGINES) | frozenset(self._adapters)
        # The user's default limit behaviour; a request's own route.limits overrides it. Default: ask.
        self._limits = lim.validate_limits(
            limits if limits is not None else lim.DEFAULT_LIMITS,
            allowed_engines=self._allowed_engines,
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

    def prepare_in_process(self, request: object) -> tuple[dict | None, Callable[[], dict] | None]:
        """Validate, admit, and launch an in-process adapter synchronously; return ``(immediate_res, finish_fn)``."""
        rid = request.get("request_id") if isinstance(request, Mapping) else None
        rid = rid if isinstance(rid, str) else ""
        try:
            req = c.validate_request(request, allowed_engines=self._allowed_engines)
            limits = (
                lim.validate_limits(req["route"]["limits"], allowed_engines=self._allowed_engines)
                if "limits" in req["route"]
                else self._limits
            )
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail), None
        if limits["on_limit"] == "fallback" and limits["fallback"]:
            return None, None
        deadline_at = self._clock() + float(req["deadline_s"])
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
        early_res = exec_fn = None
        try:
            early_res, exec_fn, abort_fn = prep_fn(req, deadline_at)
        except Exception:
            pass
        finally:
            if early_res is None and exec_fn is None:
                early_res = c.result(rid, c.ENGINE_ERROR, detail="prepare_failed")
            if early_res is not None:
                early_res["breaker_effect"] = self._breaker.record(connection, model, tenant, early_res, admit["probe"])
        if early_res is not None:
            return self._finish_handle(req, limits, deadline_at, early_res), None

        def _complete(*, abort: bool = False) -> dict:
            res = None
            try:
                if abort:
                    if callable(abort_fn):
                        abort_fn()
                else:
                    res = exec_fn()
            except Exception:
                pass
            finally:
                if res is None:
                    res = c.result(rid, c.ENGINE_ERROR, detail="worker_start_failed" if abort else "adapter_failed")
                res["breaker_effect"] = self._breaker.record(connection, model, tenant, res, admit["probe"])
            return self._finish_handle(req, limits, deadline_at, res)

        return None, _complete

    def handle(self, request: object) -> dict:
        rid = request.get("request_id") if isinstance(request, Mapping) else None
        rid = rid if isinstance(rid, str) else ""
        try:
            req = c.validate_request(request, allowed_engines=self._allowed_engines)
            limits = (
                lim.validate_limits(req["route"]["limits"], allowed_engines=self._allowed_engines)
                if "limits" in req["route"]
                else self._limits
            )
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail)
        # One absolute deadline for the request, shared by every fallback. A later attempt does not
        # get a fresh deadline_s (11.2: the request stops at the deadline the caller set).
        deadline_at = self._clock() + float(req["deadline_s"])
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
            res["breaker_effect"] = self._breaker.record(connection, model, tenant, res, admit["probe"])
        return res
