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
"""

from __future__ import annotations

import threading
import weakref
from collections.abc import Callable, Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control.methods import INSTALL_TENANT, NotAccepted
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.subagents import ACCEPTED_CODES, CrossFamilyOrchestrator

__all__ = [
    "DaemonSessionsBridge",
    "SessionsService",
    "handlers",
    "install",
    "orchestrator_of",
    "register",
    "service_of",
]

SERVICE_NAME = "sessions"

_ORCHESTRATORS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_SERVICES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


class SessionsService:
    """S13 composition service hosting one CrossFamilyOrchestrator bound to DaemonControl."""

    def __init__(self, orchestrator: CrossFamilyOrchestrator | None = None) -> None:
        self.name = SERVICE_NAME
        self.orchestrator = orchestrator if orchestrator is not None else CrossFamilyOrchestrator()
        self._lock = threading.RLock()
        # One start or stop at a time, so a stop cannot detach a bridge that its start attaches afterwards.
        self._lifecycle_lock = threading.RLock()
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
        self._release()  # first, so a start that fails below leaves no earlier bridge wired
        store = getattr(context, "store", None)
        control = getattr(context, "control", None)
        registry = getattr(context, "control_registry", None)
        bridge = None
        if control is not None or registry is not None:
            bridge = DaemonSessionsBridge(self.orchestrator, control=control, control_registry=registry)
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
        detached. Detaching also unwires the orchestrator, so a bridge attached in between is wired again.
        """

        bridge._attached = True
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
            bridge.detach()

    def stop(self, context=None) -> None:
        with self._lifecycle_lock:
            self._release()

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return self.orchestrator.dispatch(method, params)


def _session_tenant(orchestrator: CrossFamilyOrchestrator):
    """Derive receipt tenant from the target session, raising NotAccepted when absent."""

    def tenant_of(_principal, params: Mapping[str, Any]) -> str:
        sid = params.get("session_id") if isinstance(params, Mapping) else None
        if type(sid) is not str or not sid:
            raise NotAccepted({"code": "request_invalid", "detail": "session_id"})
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


def install(
    hooks,
    orchestrator: CrossFamilyOrchestrator | None = None,
    *,
    include_lifecycle_methods: bool = False,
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
    if include_lifecycle_methods:
        hooks.methods.register("session.start", table["session.start"], tenant=INSTALL_TENANT)
        hooks.methods.register("session.stop", table["session.stop"], tenant=tenant_of)
    _ORCHESTRATORS[hooks] = orch
    _SERVICES[hooks] = service
    return service


def orchestrator_of(hooks) -> CrossFamilyOrchestrator:
    """Return the CrossFamilyOrchestrator registered on hooks, or raise KeyError."""

    return _ORCHESTRATORS[hooks]


def service_of(hooks) -> SessionsService:
    """Return the SessionsService registered on hooks, or raise KeyError."""

    return _SERVICES[hooks]


def register(hooks) -> None:
    """Composition entry called once by control.hooks.compose(). Opens nothing."""

    install(hooks, CrossFamilyOrchestrator(), include_lifecycle_methods=False)
