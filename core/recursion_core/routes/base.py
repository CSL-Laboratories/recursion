"""Shared run loop for route adapters (CSL-797, candidate). See README.md."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping

from recursion_core.routes import contract as c
from recursion_core.routes._mcp_options import loads_unique
from recursion_core.routes.launch import EngineProcess, Launcher, OutputLimit, ReadTimeout

TYPE_CHECKING = False
if TYPE_CHECKING:
    from recursion_core.routes._mcp_inject import EphemeralMcpConfig

# credentials(connection_id, env_name) -> secret value. Owned by the core's custody layer (A3), injected.
Credentials = Callable[[str, str], str]


class Deadline(Exception):
    """Recursion's own deadline passed. Request-local: never an engine fault (PRODUCT.md S4)."""


class RouteAdapter:
    """One engine behind the route contract. Subclasses build argv/env and drive the protocol."""

    engine = ""

    def __init__(self, launcher: Launcher, clock: Callable[[], float], credentials: Credentials,
                 parent_env: Mapping[str, str], *, wall_clock: Callable[[], float] | None = None) -> None:
        self._launcher, self._clock, self._credentials = launcher, clock, credentials
        self._parent_env = dict(parent_env)  # explicit input; never os.environ
        # ``clock`` may be monotonic. Vendor epochs are translated with ``wall_clock`` (Unix seconds).
        self._wall = wall_clock if wall_clock is not None else time.time

    def vendor_reset(self, epoch: object) -> float | None:
        """Vendor ``resetsAt`` (Unix epoch) as an absolute reading of the breaker clock."""

        return c.vendor_reset(epoch, self._clock, self._wall)

    def run(self, request: dict, deadline_at: float) -> dict:
        from recursion_core.routes._mcp_inject import prepare_engine_mcp

        rid = request["request_id"]
        try:
            base_argv = _checked_argv(self.argv(request))
            base_env = self.env(request)
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail)
        try:
            mcp_ctx = prepare_engine_mcp(self.engine, request, self._parent_env)
        except c.RouteError as err:
            return c.result(rid, err.code, detail=err.detail)
        with mcp_ctx as mcp_inj:
            try:
                argv = _checked_argv(self.apply_mcp_argv(base_argv, mcp_inj))
                env = mcp_inj.apply_env(base_env)
            except c.RouteError as err:
                return c.result(rid, err.code, detail=err.detail)
            try:
                process = self._launcher(argv, env=env, shell=False)
            except c.RouteError as err:
                # The launcher's own typed refusal (for example the child-environment policy refusing a
                # value). Nothing was started, so this is a refusal before launch, not an engine fault.
                return c.result(rid, err.code, detail=err.detail)
            except OSError as err:
                return c.result(rid, c.ENGINE_ERROR, detail=f"launch failed: {type(err).__name__}")
            events: list[dict] = []
            try:
                result = self.drive(process, request, deadline_at, events)
                over = output_limit(process)
                if over is not None:
                    if isinstance(result, dict) and isinstance(result.get("events"), list):
                        events = result["events"]  # what the drive reported, its usage event included, stays
                    raise over  # the run passed the cap before its terminal line was taken: the limit is the answer
                return result
            except Deadline:
                process.fence("deadline")  # fenced for this request only; the breaker never hears of it
                return c.result(rid, c.DEADLINE_EXCEEDED, events=events, detail="recursion deadline")
            except _Protocol as err:
                process.fence("protocol_error")
                return c.result(rid, c.PROTOCOL_ERROR, events=events, detail=str(err))
            except OutputLimit as err:
                # The launcher froze and fenced the run already (fence reason output_limit:<stream>): no second fence.
                return c.result(rid, c.ENGINE_ERROR, events=events, detail=f"output_limit ({err.stream})")
            except OSError as err:
                # A child that exits before the request is written raises BrokenPipeError. That stays a
                # typed result, and the process is fenced, instead of escaping the route boundary.
                process.fence("io_error")
                return c.result(rid, c.ENGINE_ERROR, events=events, detail=f"engine io: {type(err).__name__}")
            except BaseException as err:
                try:
                    process.fence("unexpected_error")
                except Exception as failed:
                    err.add_note(f"fence failed: {type(failed).__name__}")
                raise

    # -- subclass hooks -----------------------------------------------------------------------
    def argv(self, request: dict) -> list[str]:
        raise NotImplementedError

    def apply_mcp_argv(self, argv: list[str], mcp_inj: EphemeralMcpConfig) -> list[str]:
        return mcp_inj.apply_argv(argv)

    def env(self, request: dict) -> dict[str, str]:
        raise NotImplementedError

    def drive(self, process: EngineProcess, request: dict, deadline_at: float, events: list[dict]) -> dict:
        raise NotImplementedError

    # -- helpers ------------------------------------------------------------------------------
    def credential(self, request: dict, allowed: tuple[str, ...]) -> tuple[str, str] | None:
        """The route's one credential, only when its connection is an API key it selects explicitly."""

        conn = request["route"]["connection"]
        if conn["kind"] != "api_key":
            return None
        name = c._exact_text(conn.get("credential_env"))
        if name is None or type(allowed) is not tuple or name not in allowed:
            raise c.RouteError(c.LAUNCH_REFUSED, f"credential_env {name or '':.64} not allowed for {self.engine}")
        try:
            value = self._credentials(conn["id"], name)
        except KeyError:
            value = ""
        if not isinstance(value, str) or not value:
            raise c.RouteError(c.LAUNCH_REFUSED, f"no credential for {conn['id']:.128}")
        return name, value

    def read_message(self, process: EngineProcess, deadline_at: float) -> dict | None:
        """Next JSON object from stdout, ``None`` at EOF. Raises ``Deadline`` or ``_Protocol``.

        A deadline, a clock reading or a wait that is not a finite number bounds nothing (a wait of NaN
        seconds never ends), so the deadline counts as passed.
        """

        if not c.finite_number(deadline_at):
            raise Deadline()
        now = self._clock()
        if not c.finite_number(now):
            raise Deadline()
        remaining = deadline_at - now
        if not c.finite_number(remaining) or remaining <= 0:  # two finite readings can differ by more than a float
            raise Deadline()
        try:
            line = process.read_line(remaining)
        except ReadTimeout:
            raise Deadline() from None
        if line is None:
            return None
        try:
            message = loads_unique(line)
        except (ValueError, TypeError):
            raise _Protocol("stdout line is not JSON") from None
        if not isinstance(message, dict):
            raise _Protocol("stdout line is not a JSON object")
        return message


def _checked_argv(argv: list[str]) -> list[str]:
    if type(argv) is not list and type(argv) is not tuple:
        raise c.RouteError(c.LAUNCH_REFUSED, "invalid argv")
    args = list(argv)
    if not args or type(args[0]) is not str or not args[0]:
        raise c.RouteError(c.LAUNCH_REFUSED, "invalid argv")
    try:
        for arg in args:
            if type(arg) is not str or "\0" in arg:
                raise c.RouteError(c.LAUNCH_REFUSED, "invalid argv")
            if not arg.isascii():
                arg.encode("utf-8")
    except UnicodeEncodeError:
        raise c.RouteError(c.LAUNCH_REFUSED, "invalid argv") from None
    return args


def output_limit(process: EngineProcess) -> OutputLimit | None:
    """The OutputLimit a process saw by the time its route has a result, or None. A process with no cap has no
    ``output_limit`` and answers None."""

    probe = getattr(process, "output_limit", None)
    over = probe() if callable(probe) else None
    return over if isinstance(over, OutputLimit) else None


class _Protocol(Exception):
    pass


def scalar(value: object) -> object:
    """Copy only scalar typed fields into events; never nested model payload.

    A number no float can hold (NaN, an infinity, ``10**400``) becomes None, so an event stays strict JSON.
    """

    return value if type(value) is str or type(value) is bool or c.finite_number(value) else None
