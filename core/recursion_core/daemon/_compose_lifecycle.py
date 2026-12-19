"""Lock-ordered composition startup and teardown helpers for ``daemon.control_adapter``.

Keeps both the exclusive control-socket lock and the cross-OS ``HostPersistenceService``
state-root lock held across the lifetime of all composition-managed stores
(``events.sqlite3``, ``breaker.sqlite3``, and plugin ledgers; ``daemon.Registry``'s
``registry.sqlite3`` is opened earlier in ``daemon.__main__`` under ``daemon.UserLock``):

1. Startup acquires the socket lock, rejects a ``state_dir`` whose lock file would collide
   with ``daemon.UserLock`` (either the runtime socket directory or its parent ``XDG_RUNTIME_DIR``),
   and acquires the hostos state-root lock BEFORE ``open_store`` and ``start_services``.
2. Shutdown stops admitting new calls, shuts down the socket transport WITHOUT releasing the
   socket lock, runs ``hooks.finish_close(context)`` (closing ``events.sqlite3`` while the
   composition-owned hostos lock stays held), closes ``door``, ``plugins``, and ``breaker``,
   and releases the hostos state-root lock and socket lock ONLY as the final steps.
"""

from __future__ import annotations

import os
from typing import Any

from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos.persistence import (
    POSIX_LOCK_NAME,
    PersistenceRefused,
    canonical_lock_key,
)

__all__ = [
    "control_host_persistence_status",
    "start_composition_locks",
    "teardown_composition",
]


def control_host_persistence_status(control: Any) -> dict[str, Any]:
    """Return read-only live host persistence state for a ``DaemonControl`` instance."""

    return hostos_hooks.status_of(control)


def _close_server_keeping_lock(server: Any) -> bool:
    """Stop accepting connections and drain workers, keeping the socket lock if supported.

    Returns True when the caller still needs to invoke ``server.release_lock()`` after stores close.
    """

    if server is None:
        return False
    close_fn = getattr(server, "close", None)
    if not callable(close_fn):
        return False
    if getattr(server, "SUPPORTS_DEFERRED_LOCK_RELEASE", False) and callable(getattr(server, "release_lock", None)):
        close_fn(release_lock=False)
        return True
    close_fn()
    return False


def _collides_with_runtime_lock(state_dir: Any, runtime_dir: Any) -> bool:
    """True if ``state_dir``'s lock path matches ``runtime_dir`` or ``UserLock``'s parent dir."""

    try:
        state_real = os.path.realpath(os.fspath(state_dir))
        rt_real = os.path.realpath(os.fspath(runtime_dir))
    except OSError:
        return False
    state_lock = canonical_lock_key(os.path.join(state_real, POSIX_LOCK_NAME))
    candidates = {canonical_lock_key(os.path.join(rt_real, POSIX_LOCK_NAME))}
    # socket_directory(environ) returns <XDG_RUNTIME_DIR>/recursion, while daemon.UserLock locks
    # <XDG_RUNTIME_DIR>/recursion-daemon.lock one level up.
    if os.path.basename(rt_real.rstrip("/\\")) == "recursion":
        parent = os.path.dirname(rt_real.rstrip("/\\"))
        if parent:
            candidates.add(canonical_lock_key(os.path.join(parent, POSIX_LOCK_NAME)))
    return bool(state_lock and state_lock in candidates)


def start_composition_locks(
    *,
    server: Any,
    hooks: Any,
    context: Any,
    runtime_dir: Any,
    state_dir: Any,
) -> Any:
    """Acquire socket lock and composition-owned hostos lock before opening stores or services.

    If ``hooks`` did not register ``hostos.persistence`` (for example when the MCP lane is absent
    or ``control_hooks.bare()`` was composed), creates a standalone composition-owned
    ``HostPersistenceService`` so single-instance protection never fails open.
    """

    if runtime_dir is not None and state_dir is not None and _collides_with_runtime_lock(state_dir, runtime_dir):
        raise PersistenceRefused(
            "request_invalid",
            "state_dir_equals_runtime_dir",
            "state_dir must not collide with the runtime directory or UserLock directory",
        )
    if hasattr(server, "acquire_lock"):
        server.acquire_lock()
    hostos_svc = hostos_hooks.find_service(hooks)
    if hostos_svc is None:
        hostos_svc = hostos_hooks.HostPersistenceService(hooks=hooks)
    hostos_svc.acquire_for_composition(context)
    return hostos_svc


def teardown_composition(
    *,
    hooks: Any,
    context: Any,
    server: Any,
    door: Any,
    plugins: Any,
    breaker: Any,
    hostos_svc: Any = None,
) -> None:
    """Shut down a composition while keeping both locks held until every store is closed."""

    resolved_hostos = hostos_svc if hostos_svc is not None else hostos_hooks.find_service(hooks)
    lock_deferred = False
    try:
        if hooks is not None:
            hooks.begin_close()
    finally:
        try:
            lock_deferred = _close_server_keeping_lock(server)
        finally:
            try:
                if hooks is not None:
                    hooks.finish_close(context)
            finally:
                try:
                    if door is not None:
                        door.close()
                finally:
                    try:
                        for item in (plugins, breaker):
                            if item is not None:
                                item.close()
                    finally:
                        try:
                            if resolved_hostos is not None:
                                resolved_hostos.release_for_composition()
                        finally:
                            if lock_deferred and server is not None:
                                release_fn = getattr(server, "release_lock", None)
                                if callable(release_fn):
                                    release_fn()
