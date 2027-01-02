"""Sessions lane registrant (recursion_core.sessions.hooks, in control/hooks.py REGISTRANTS).

register(hooks) runs once at composition before serving: it registers the live
SessionsService (seam S13) backed by a CrossFamilyOrchestrator, wires the
non-conflicting session read/turn methods (session.list, session.status,
session.turn) into hooks.methods, and binds the orchestrator to the composition
via weak-key lookup (orchestrator_of(hooks)).

At service startup (SessionsService.start(context)), the service attaches a
DaemonSessionsBridge to context.control and context.control_registry: pre-existing
daemon runs are hydrated, every live run.start automatically populates a live
session and root thread, session.list/session.status stay synced with the control
registry, session.turn and cross-family subagent.spawn launch real daemon runs
via run.start, and cascading Stops execute real run.stop calls.

Code-Over-Doc Precedence: existing composition tests pin session.start as
unimplemented in default daemon boot and session.stop as unregistered in default
compose(); install(hooks, orchestrator, include_lifecycle_methods=True) enables
mounting session.start and session.stop on hooks.methods cleanly for full
session control API compositions with zero HookError conflicts.

session.steer, session.queue, session.interrupt, session.fork, queue.update and
queue.cancel are opt-in the same way (include_steering_methods=True): the default
composition leaves them unregistered. The SessionSteeringCoordinator they run over
is bound either way (steering_of(hooks)).
"""

from __future__ import annotations

import threading
import time
import weakref
from collections.abc import Callable, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

    from recursion_core.sessions.store import SessionRecord

from recursion_core.control.methods import INSTALL_TENANT, NotAccepted
from recursion_core.sessions._daemon_bridge import _TERMINAL_DAEMON_STATES, DaemonSessionsBridge
from recursion_core.sessions._session_budgets import StopTarget
from recursion_core.sessions.steering import SessionSteeringCoordinator
from recursion_core.sessions.subagents import ACCEPTED_CODES, CrossFamilyOrchestrator

__all__ = [
    "DaemonSessionsBridge",
    "SessionsService",
    "handlers",
    "install",
    "orchestrator_of",
    "register",
    "service_of",
    "steering_handlers",
    "steering_of",
]

SERVICE_NAME = "sessions"

_ORCHESTRATORS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_SERVICES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_STEERING: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


class _SteeredBridge(DaemonSessionsBridge):
    """The bridge, with the runs a cooperative interrupt left alive kept out of their session's status.

    A session's status is derived from its runs, and an engine that ends only the turn can keep its run alive. Such
    a run is set aside until it ends: the session stays idle, and then follows the runs of its later turns alone.
    A Stop takes the run back, because it has to reach it, and the session is stopped only when the run is.
    """

    def __init__(self, orchestrator: CrossFamilyOrchestrator, **options: Any) -> None:
        super().__init__(orchestrator, **options)
        self._aside: dict[str, list[str]] = {}  # session id -> its interrupted runs that are still alive

    def set_runs_aside(self, session_id: str) -> None:
        with self._lock:
            runs = [*self._aside.pop(session_id, ()), *self._session_runs.pop(session_id, ())]
            self._keep_aside_locked(session_id, runs)

    def _keep_aside_locked(self, session_id: str, runs: list[str]) -> None:
        alive = [run_id for run_id in runs if self._run_states.get(run_id) not in _TERMINAL_DAEMON_STATES]
        if alive:
            self._aside[session_id] = alive

    def take_runs_back(self, session_id: str, owns: Callable[[str], bool] = lambda _run_id: True) -> None:
        with self._lock:
            aside = list(self._aside.get(session_id, ()))
        mine = [run_id for run_id in aside if owns(run_id)]  # asks the store, so not under _lock
        with self._lock:
            kept = self._aside.pop(session_id, [])
            back = [run_id for run_id in kept if run_id in mine]
            self._keep_aside_locked(session_id, [run_id for run_id in kept if run_id not in mine])
            if back:
                self._session_runs[session_id] = [*back, *self._session_runs.get(session_id, ())]

    def session_run_ids(self, sid: str) -> list[str]:
        with self._lock:
            return list(dict.fromkeys((*self._aside.get(sid, ()), *super().session_run_ids(sid))))

    def live_run(self, sid: str) -> str | None:
        """The newest run of sid that, as far as is known, has not ended: the worker of an idle session."""
        with self._lock:
            runs = (*self._aside.get(sid, ()), *self._session_runs.get(sid, ()))
            return next((r for r in reversed(runs) if self._run_states.get(r) not in _TERMINAL_DAEMON_STATES), None)

    def stop_session_runs(
        self, session: SessionRecord, *, owns: Callable[[str], bool] = lambda _run_id: True,
    ) -> Mapping[str, Any]:
        self.take_runs_back(session.session_id, owns)
        return super().stop_session_runs(session, owns=owns)

    def _recompute_session_status(self, session_id: str, **options: Any) -> None:
        with self._lock:  # every sync of a run passes here, so one that has ended is forgotten
            self._keep_aside_locked(session_id, self._aside.pop(session_id, []))
        super()._recompute_session_status(session_id, **options)


class SessionsService:
    """S13 composition service hosting one CrossFamilyOrchestrator bound to DaemonControl."""

    def __init__(self, orchestrator: CrossFamilyOrchestrator | None = None) -> None:
        self.name = SERVICE_NAME
        self.orchestrator = orchestrator if orchestrator is not None else CrossFamilyOrchestrator()
        self._lock = threading.RLock()
        # One start or stop at a time, so a stop cannot detach a bridge that its start attaches afterwards.
        self._lifecycle_lock = threading.RLock()
        self._generation = 0  # starts and stops seen: one made from inside another, on its thread, overtakes it
        self._ready = False
        self.store = None
        self.control = None
        self.control_registry = None
        self._bridge: DaemonSessionsBridge | None = None
        self._wired: tuple[Any, ...] = ()  # the orchestrator callbacks of the attached bridge

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._ready

    def start(self, context) -> None:
        with self._lifecycle_lock:
            self._start(context)

    def _start(self, context) -> None:
        self._generation += 1
        generation = self._generation
        self._release()  # first, so a start that fails below leaves no earlier bridge wired
        if self._generation != generation:  # stopped, or started again, from inside that detach
            return
        store = getattr(context, "store", None)
        control = getattr(context, "control", None)
        registry = getattr(context, "control_registry", None)
        bridge = None
        if control is not None or registry is not None:
            bridge = _SteeredBridge(self.orchestrator, control=control, control_registry=registry)
        with self._lock:
            self.store, self.control, self.control_registry = store, control, registry
            self._bridge, self._ready = bridge, bridge is None
        if bridge is None:
            return
        try:
            bridge.attach()
        except BaseException:
            if self._bridge is bridge:
                self._release()
            else:
                self._discard(bridge)
            raise
        if self._bridge is not bridge:  # stopped, or started again, from inside attach on this thread
            self._discard(bridge)
            return
        orch = self.orchestrator
        with self._lock:
            self._wired = (
                orch._starter, orch._turn_starter, orch._stopper, orch._session_stopper, orch._refresh_hook)
            self._ready = True

    def _discard(self, bridge: DaemonSessionsBridge) -> None:
        """Take back what bridge registered after the detach that ran inside its own attach.

        attach goes on after such a detach, and a second detach does nothing for a bridge that says it is
        detached.
        """

        bridge._attached = True
        self._detach(bridge)

    def _detach(self, bridge: DaemonSessionsBridge) -> None:
        """Detach bridge, which unwires the orchestrator, and wire the bridge attached since, if any, again.

        Removing an observer calls into the daemon, which can start this service again from there.
        """

        bridge.detach()
        if self._bridge is not None:
            orch = self.orchestrator
            for setter, callback in zip((orch.set_starter, orch.set_turn_starter, orch.set_stopper,
                                         orch.set_session_stopper, orch.set_refresh_hook), self._wired):
                setter(callback)

    def _release(self) -> None:
        with self._lock:
            bridge, self._bridge = self._bridge, None
            self._ready = False
            self.store = self.control = self.control_registry = None
            self._wired = ()
        if bridge is not None:
            self._detach(bridge)

    def stop(self, context=None) -> None:
        with self._lifecycle_lock:
            self._generation += 1
            self._release()

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return self.orchestrator.dispatch(method, params)


def _session_id(params: object) -> str:
    sid = params.get("session_id") if isinstance(params, Mapping) else None
    if type(sid) is not str or not sid:
        raise NotAccepted({"code": "request_invalid", "detail": "session_id"})
    return sid


def _session_tenant(orchestrator: CrossFamilyOrchestrator):
    """Derive receipt tenant from the target session, raising NotAccepted when absent."""

    def tenant_of(_principal, params: Mapping[str, Any]) -> str:
        sid = _session_id(params)
        orchestrator.refresh(sid)
        rec = orchestrator.store.get_session(sid)
        if rec is None:
            raise NotAccepted({"code": "session_unknown", "session_id": sid})
        return rec.tenant or INSTALL_TENANT

    return tenant_of


def _command_adapter(fn: Callable[[Mapping[str, Any]], dict[str, Any]]):
    """Adapt an orchestrator method to MethodTable command semantics."""

    def wrapped(_ctx, params: dict[str, Any]) -> dict[str, Any]:
        answer = fn(params)
        if answer.get("code") not in ACCEPTED_CODES:  # nothing took effect: no receipt may replay it
            raise NotAccepted(answer)
        return answer

    return wrapped


def _target_tenant(orchestrator: CrossFamilyOrchestrator) -> tuple[Callable, Callable]:
    """Return (a tenant function, take) of a command that stops runs. take(params) is the StopTarget the first read.

    Resolving the tenant refreshes, and so can wait, before the handler runs. A detach during it would leave the
    handler no stopper to ask, and its answer "stopped" with every run going on would be kept as the receipt.
    MethodTable calls both on one thread with the same params object. A replay runs no handler: its target
    stays with the thread until the next such command there.
    """

    read = threading.local()

    def tenant_of(_principal, params: Mapping[str, Any]) -> str:
        read.__dict__.pop("last", None)  # a replay's: a refusal below must not leave it behind
        target = StopTarget(orchestrator, session_id=_session_id(params))
        orchestrator.refresh(target.session_id)
        with orchestrator.store._lock:
            rec = orchestrator.store.get_session(target.session_id) if target.known() else None
        if rec is None:
            raise NotAccepted(target.unknown())
        read.last = params, target
        return rec.tenant or INSTALL_TENANT

    def take(params: Mapping[str, Any]) -> StopTarget | None:
        of, target = read.__dict__.pop("last", (None, None))
        return target if of is params else None

    return tenant_of, take


def _stop_command(orchestrator: CrossFamilyOrchestrator) -> tuple[Callable, Callable]:
    """Return (the tenant function, the handler) of session.stop, which share one StopTarget per command."""

    tenant_of, take = _target_tenant(orchestrator)
    return tenant_of, _command_adapter(lambda params: orchestrator.session_stop(params, take(params)))


def _read_adapter(fn: Callable[[Mapping[str, Any]], dict[str, Any]]):
    """Adapt an orchestrator read method to MethodTable read semantics."""

    def wrapped(_ctx, params: dict[str, Any]) -> dict[str, Any]:
        return fn(params)

    return wrapped


def handlers(orchestrator: CrossFamilyOrchestrator) -> dict[str, Callable]:
    """Return MethodTable-compatible session handlers for orchestrator."""

    return {
        "session.start": _command_adapter(orchestrator.session_start),
        "session.turn": _command_adapter(orchestrator.session_turn),
        "session.status": _read_adapter(orchestrator.session_status),
        "session.list": _read_adapter(orchestrator.session_list),
        "session.stop": _command_adapter(orchestrator.session_stop),
    }


def _caller_origin(principal: object, claimed: object) -> object:
    """The origin of a message principal sends. Only the owner and their devices may name one themselves.

    A delegated session is a subagent, or the trigger it says it is. Anyone else, a plugin above all, is a
    trigger whatever it says, so a schedule cannot pass its message off as a person's.
    """

    kind = getattr(principal, "kind", None)
    in_run = getattr(principal, "in_run_unit", True) is not False
    if kind in ("owner", "device") and not in_run:
        return "human" if claimed is None else claimed
    if kind in ("owner", "device", "session") and claimed != "trigger":
        return "subagent"
    return "trigger"


def _observe(hooks, kind: str, latency_us: int) -> None:
    from recursion_core.events.hooks import observability_of

    loop = observability_of(hooks)
    if loop is not None:
        try:
            loop.observe(kind, latency_us=latency_us)
        except Exception:  # noqa: BLE001 - the command took effect; what observes it cannot undo its answer
            pass


def steering_handlers(
    steering: SessionSteeringCoordinator, hooks, *, interrupt: Callable | None = None,
) -> dict[str, Callable]:
    """Return MethodTable-compatible handlers of steering, timed for the observability bound to hooks, if any.

    interrupt is called in place of steering.session_interrupt, when given.
    """

    owner = weakref.ref(hooks)

    def adapt(kind: str, fn: Callable, *, with_origin: bool = False, with_principal: bool = False) -> Callable:
        def wrapped(ctx, params: dict[str, Any]) -> dict[str, Any]:
            command = _command_adapter(fn)
            if with_principal:  # beside the params, which are the client's and are what a receipt is kept for
                asker = {name: getattr(ctx.principal, name, None) for name in ("kind", "id")}
                command = _command_adapter(lambda data: fn(data, requested_by=asker))
            if with_origin:
                params = {**params, "origin": _caller_origin(ctx.principal, params.get("origin"))}
            began = time.perf_counter_ns()
            answer = command(ctx, params)
            _observe(owner(), kind, (time.perf_counter_ns() - began) // 1000)
            return answer

        return wrapped

    return {
        "session.steer": adapt("steer", steering.session_steer, with_origin=True),
        "session.queue": adapt("queue", steering.session_queue, with_origin=True),
        "session.interrupt": adapt("interrupt", interrupt or steering.session_interrupt, with_principal=True),
        "session.fork": adapt("fork", steering.session_fork, with_principal=True),
        "queue.update": adapt("queue", steering.queue_update, with_origin=True),
        "queue.cancel": adapt("queue", steering.queue_cancel),
    }


def _interrupt_command(steering: SessionSteeringCoordinator, hooks) -> tuple[Callable, Callable]:
    """Return (the tenant function, the handler) of session.interrupt, which share a StopTarget as session.stop's do."""

    tenant_of, take = _target_tenant(steering._orch)

    def interrupt(params: Mapping[str, Any], *, requested_by: Mapping[str, Any]) -> dict[str, Any]:
        return steering.session_interrupt(params, requested_by=requested_by, stop_target=take(params))

    return tenant_of, steering_handlers(steering, hooks, interrupt=interrupt)["session.interrupt"]


def _item_tenant(steering: SessionSteeringCoordinator, tenant_of: Callable) -> Callable:
    """Derive the receipt tenant of a queue command from the session its item is queued for."""

    def item_tenant_of(principal, params: Mapping[str, Any]) -> str:
        sid = steering.item_session(params.get("item_id"))
        if sid is None:
            raise NotAccepted({"code": "item_unknown"})
        return tenant_of(principal, {"session_id": sid})

    return item_tenant_of


def install(
    hooks,
    orchestrator: CrossFamilyOrchestrator | None = None,
    *,
    include_lifecycle_methods: bool = False,
    include_steering_methods: bool = False,
    capability_probe: Callable[[str], object] | None = None,
) -> SessionsService:
    """Register the sessions service and session handlers into hooks."""

    orch = orchestrator if orchestrator is not None else CrossFamilyOrchestrator()
    service = SessionsService(orch)
    hooks.service(service)
    table = handlers(orch)
    tenant_of = _session_tenant(orch)
    hooks.methods.register("session.list", table["session.list"])
    hooks.methods.register("session.status", table["session.status"])
    hooks.methods.register("session.turn", table["session.turn"], tenant=tenant_of)
    steering = SessionSteeringCoordinator(orch, capability_probe=capability_probe)
    if include_steering_methods:
        item_tenant_of = _item_tenant(steering, tenant_of)
        commands = {name: (tenant_of if name.startswith("session.") else item_tenant_of, handler)
                    for name, handler in steering_handlers(steering, hooks).items()}
        commands["session.interrupt"] = _interrupt_command(steering, hooks)
        for name, (of_tenant, handler) in commands.items():
            hooks.methods.register(name, handler, tenant=of_tenant)
    if include_lifecycle_methods:
        hooks.methods.register("session.start", table["session.start"], tenant=INSTALL_TENANT)
        stop_tenant_of, stop = _stop_command(orch)
        hooks.methods.register("session.stop", stop, tenant=stop_tenant_of)
    _ORCHESTRATORS[hooks] = orch
    _SERVICES[hooks] = service
    _STEERING[hooks] = steering
    return service


def orchestrator_of(hooks) -> CrossFamilyOrchestrator:
    """Return the CrossFamilyOrchestrator registered on hooks, or raise KeyError."""

    return _ORCHESTRATORS[hooks]


def service_of(hooks) -> SessionsService:
    """Return the SessionsService registered on hooks, or raise KeyError."""

    return _SERVICES[hooks]


def steering_of(hooks) -> SessionSteeringCoordinator:
    """Return the SessionSteeringCoordinator registered on hooks, or raise KeyError."""

    return _STEERING[hooks]


def register(hooks) -> None:
    """Composition entry called once by control.hooks.compose(). Opens nothing."""

    install(hooks, CrossFamilyOrchestrator(), include_lifecycle_methods=False)
