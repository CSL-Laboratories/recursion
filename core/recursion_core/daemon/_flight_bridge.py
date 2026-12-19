"""Thread-safe daemon service control-method dispatch and route result-observer registries.

Extracted from ``control_adapter.py`` to keep ``DaemonControl`` and ``RouteStarter`` concise
while enforcing ``control_hooks`` gate admission, authorization, relayed-peer refusal, and
nested-effect checks uniformly for registered S13 service methods (such as ``flight.*``).
"""

from __future__ import annotations

import logging
import threading

from recursion_core.control import hooks as control_hooks

log = logging.getLogger(__name__)

RESERVED_CONTROL_METHODS = frozenset({
    'run.start',
    'run.status',
    'run.list',
    'run.stop',
    'route.list',
    'plugin.list',
    'plugin.status',
    'methods.list',
})


class ResultObserverRegistry:
    """Thread-safe registry of fail-safe background route-result observers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._observers: list = []

    def add(self, observer) -> None:
        with self._lock:
            if observer not in self._observers:
                self._observers.append(observer)

    def remove(self, observer) -> None:
        with self._lock:
            self._observers = [item for item in self._observers if item != observer]

    def notify(self, run_id: str, result) -> None:
        with self._lock:
            observers = tuple(self._observers)
        for observer in observers:
            try:
                observer(run_id, result)
            except Exception:  # noqa: BLE001 - a result observer never disrupts route settlement
                log.debug('run result observer failed for %s', run_id, exc_info=True)


class ServiceControlRegistry:
    """Thread-safe registry and authorized dispatcher for S13 service control methods."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handlers: dict[str, tuple] = {}  # method -> (handler, mutating)

    def register(self, method: str, handler, *, mutating: bool = False) -> None:
        if type(method) is not str or not method or method in RESERVED_CONTROL_METHODS:
            raise ValueError('control method name invalid or reserved')
        if not callable(handler):
            raise TypeError('control method handler must be callable')
        with self._lock:
            self._handlers[method] = (handler, bool(mutating))

    def unregister(self, method: str, handler=None) -> None:
        with self._lock:
            entry = self._handlers.get(method)
            if entry is not None and (handler is None or entry[0] == handler):
                self._handlers.pop(method, None)

    def names(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._handlers))

    def _lookup(self, method):
        if type(method) is not str:
            return None
        with self._lock:
            return self._handlers.get(method)

    @staticmethod
    def _pending_detail(hooks, method) -> str | None:
        if hooks is None or type(method) is not str:
            return None
        for svc in getattr(hooks, '_services', ()):
            declared = getattr(svc, 'control_methods', None)
            if declared is not None and method in declared:
                return 'daemon_closing' if getattr(svc, '_stopping', False) else 'service_starting'
        return None

    def dispatch(
        self,
        hooks,
        method,
        params,
        principal,
        *,
        enter_gate: bool,
        authorize: bool,
        relayed_peer,
    ) -> dict | None:
        """Dispatch ``method`` if registered or declared by a service; return None otherwise."""
        entry = self._lookup(method)
        if entry is not None:
            handler, mutating = entry
            pending_detail = 'service_starting'
        else:
            pending_detail = self._pending_detail(hooks, method)
            if pending_detail is None:
                return None
            handler, mutating = None, False

        if principal is relayed_peer or (principal is not None and not isinstance(principal, control_hooks.Principal)):
            return {'code': 'scope_refused', 'detail': 'relayed'}
        eff = control_hooks.OWNER if principal is None else principal
        if enter_gate and hooks is not None:
            if not hooks.gate.enter():
                return {'code': 'unavailable', 'detail': 'daemon_closing'}
        try:
            if authorize and hooks is not None:
                refusal = hooks.authorize(eff, method, params)
                if refusal is not None:
                    return dict(refusal)
            if mutating and hooks is not None and hooks.methods.command_open():
                return {'code': 'request_invalid', 'detail': 'nested_effect'}
            if handler is None:
                return {'code': 'unavailable', 'detail': pending_detail}
            try:
                answer = handler(method, {} if params is None else params)
            except Exception as exc:  # noqa: BLE001 - a handler failure never crashes daemon control
                log.error('control method %s failed (%s)', method, type(exc).__name__)
                return {'code': 'unavailable', 'detail': f'handler:{type(exc).__name__}'}
            if not isinstance(answer, dict) or not isinstance(answer.get('code'), str) or not answer.get('code'):
                return {'code': 'unavailable', 'detail': 'handler:invalid_answer'}
            return answer
        finally:
            if enter_gate and hooks is not None:
                hooks.gate.leave()
