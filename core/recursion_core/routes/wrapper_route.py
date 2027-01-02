"""Cursor and Antigravity routes through their subscription_routes wrapper guards (R7, ENG-0).

Every launch goes through ``guard_cursor_then_spawn`` or ``guard_antigravity_then_spawn``: the pin, the
route home and the child env are checked before the launcher is called, and a refusal comes back as
``subscription_route_refused`` with the policy's cause. Both guards put no credential in the child env,
so a route whose connection is not ``subscription`` is refused ``launch_refused`` before any check.
``driver`` owns the run once the guard has passed, as in profile_route.
"""

from __future__ import annotations

import ntpath
import posixpath
from collections.abc import Callable

from recursion_core.routes import contract as c
from recursion_core.routes._mcp_inject import prepare_engine_mcp
from recursion_core.routes.base import Deadline, RouteAdapter, _Protocol, output_limit
from recursion_core.routes.launch import OutputLimit
from recursion_core.subscription_routes import (
    SAFE_ENV,
    AntigravityPin,
    SubscriptionRouteRefused,
    WrapperInstall,
    guard_antigravity_then_spawn,
    guard_cursor_then_spawn,
)

WRAPPER_ENGINES = ("cursor", "antigravity")
Driver = Callable[..., dict]


def check_operator_home(value: object) -> None:
    """``TypeError`` unless ``value`` is None or an absolute path.

    The route guard drops an operator home it cannot compare (a ``Path``, bytes, a relative path) and then has no
    operator home to keep a route out of, so a bad one is refused before an adapter exists.
    """
    if value is None:
        return
    if type(value) is not str or "\0" in value or not (posixpath.isabs(value) or ntpath.isabs(value)):
        raise TypeError("operator_home must be an absolute path string or None")


class WrapperRouteAdapter(RouteAdapter):
    """Cursor and Antigravity adapter bound to its verified pin and optional 0-arg pre_launch hook."""

    def __init__(
        self,
        engine: str,
        *args,
        argv: Callable[[dict], list[str]],
        driver: Driver,
        pin: WrapperInstall | tuple[str, str, str, AntigravityPin],
        operator_home: str | None = None,
        pre_launch: Callable[[], None] | None = None,
        **kwargs,
    ) -> None:
        if engine not in WRAPPER_ENGINES:
            raise ValueError(engine)
        if engine == "cursor":
            if not isinstance(pin, WrapperInstall):
                raise TypeError("cursor pin must be a WrapperInstall")
        else:
            if (
                not isinstance(pin, tuple)
                or len(pin) != 4
                or not all(isinstance(part, str) and part for part in pin[:3])
                or not isinstance(pin[3], AntigravityPin)
            ):
                raise TypeError("antigravity pin must be (version, binary_path, launcher_path, AntigravityPin)")
        if not callable(argv) or not callable(driver):  # a missing driver would show only once the engine runs
            raise TypeError("argv and driver must be callable")
        if pre_launch is not None and not callable(pre_launch):
            raise TypeError("pre_launch must be a 0-arg callable or None")
        check_operator_home(operator_home)
        super().__init__(*args, **kwargs)
        self.engine = engine
        self._argv = argv
        self._driver = driver
        self._pin = pin
        self._operator_home = operator_home
        self._pre_launch = pre_launch

    def run(self, request: dict, deadline_at: float) -> dict:
        rid, route = request["request_id"], request["route"]
        if self._pre_launch is not None:
            try:
                self._pre_launch()
            except c.RouteError as err:
                return c.result(rid, err.code, detail=err.detail)
        conn = route["connection"]
        if conn["kind"] != "subscription":
            return c.result(rid, c.LAUNCH_REFUSED, detail="wrapper route carries no credential")
        home = route.get("home")
        if not isinstance(home, str) or not home:
            return c.result(rid, c.LAUNCH_REFUSED, detail="route.home")
        env = {name: self._parent_env[name] for name in SAFE_ENV if name in self._parent_env and name != "HOME"}
        env["HOME"] = home
        try:
            argv = self._argv(request)
            mcp_ctx = prepare_engine_mcp(self.engine, request, self._parent_env)
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail)
        with mcp_ctx as mcp_inj:
            guarded_launcher = mcp_inj.wrap_post_guard_launcher(self._launcher)
            try:
                if self.engine == "cursor":
                    _decision, process = guard_cursor_then_spawn(
                        guarded_launcher,
                        argv,
                        env,
                        route_home=home,
                        wrapper=self._pin,
                        parent_env=self._parent_env,
                        operator_home=self._operator_home,
                    )
                else:
                    version, binary_path, launcher_path, agy_pin = self._pin
                    _decision, process = guard_antigravity_then_spawn(
                        guarded_launcher,
                        argv,
                        env,
                        version=version,
                        binary_path=binary_path,
                        launcher_path=launcher_path,
                        pin=agy_pin,
                        route_home=home,
                        parent_env=self._parent_env,
                        operator_home=self._operator_home,
                    )
            except c.RouteError as err:
                return c.result(rid, err.code, detail=err.detail)
            except SubscriptionRouteRefused as err:
                return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail=err.cause)
            except OSError as err:
                return c.result(rid, c.ENGINE_ERROR, detail=f"launch failed: {type(err).__name__}")
            events: list[dict] = []
            try:
                result = self._driver(process, request, deadline_at, events)
                over = output_limit(process)
                if over is not None:
                    if isinstance(result, dict) and isinstance(result.get("events"), list):
                        events = result["events"]  # what the drive reported, its usage event included, stays
                    raise over  # the run passed the cap before its terminal line was taken: the limit is the answer
                return result
            except Deadline:
                process.fence("deadline")
                return c.result(rid, c.DEADLINE_EXCEEDED, events=events, detail="recursion deadline")
            except _Protocol as err:
                process.fence("protocol_error")
                return c.result(rid, c.PROTOCOL_ERROR, events=events, detail=str(err))
            except OutputLimit as err:
                # The launcher froze and fenced the run already (fence reason output_limit:<stream>): no second fence.
                return c.result(rid, c.ENGINE_ERROR, events=events, detail=f"output_limit ({err.stream})")
            except OSError as err:
                process.fence("io_error")
                return c.result(rid, c.ENGINE_ERROR, events=events, detail=f"engine io: {type(err).__name__}")
            except BaseException as err:
                try:
                    process.fence("unexpected_error")
                except Exception as failed:  # a failed fence must not replace an interrupt with an ordinary error
                    err.add_note(f"fence failed: {type(failed).__name__}")
                raise
