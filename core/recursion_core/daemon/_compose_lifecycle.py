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

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport import UnixControlServer
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos.persistence import (
    POSIX_LOCK_NAME,
    PersistenceRefused,
    canonical_lock_key,
)


__all__ = [
    "control_host_persistence_status",
    "start_composition_locks",
    "start_composition_runtime",
    "teardown_composition",
]


def control_host_persistence_status(control: Any) -> dict[str, Any]:
    """Return read-only live host persistence state for a ``DaemonControl`` instance."""

    return hostos_hooks.status_of(control)


def _note(failure: BaseException, label: str, exc: BaseException) -> None:
    """Keep ``exc`` as a note on ``failure``. Its ``repr`` may raise, and the steps left must still run."""

    try:
        shown = repr(exc)
    except Exception:  # noqa: BLE001
        shown = type(exc).__name__
    failure.add_note(f"{label} also failed: {shown}")


def _close_server_keeping_lock(server: Any, owed: list[Any]) -> None:
    """Stop accepting connections and drain workers, keeping the socket lock if supported.

    Appends ``server.release_lock`` to ``owed`` when the caller must still invoke it after stores close:
    always for a deferred release, even if ``close`` raises, and for any other server whose ``close`` raises.
    """

    close_fn = getattr(server, "close", None)
    if not callable(close_fn):
        return
    release_fn = getattr(server, "release_lock", None)
    if not callable(release_fn):
        close_fn()
    elif getattr(server, "SUPPORTS_DEFERRED_LOCK_RELEASE", False):
        owed.append(release_fn)
        close_fn(release_lock=False)
    else:
        try:
            close_fn()
        except BaseException:
            owed.append(release_fn)
            raise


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
    if hostos_svc is not None:
        hostos_svc.acquire_for_composition(context)
        return hostos_svc
    hostos_svc = hostos_hooks.HostPersistenceService(hooks=hooks)
    try:
        hostos_svc.acquire_for_composition(context)
        return hostos_svc
    except BaseException as cause:  # no rollback finds a service that is not registered: its lock would stay held
        try:
            hostos_svc.release_for_composition()
        except BaseException as exc:  # noqa: BLE001 - kept as a note on why the start failed
            _note(cause, "host lock release", exc)
        raise


def start_composition_runtime(
    *,
    hooks: Any,
    context: Any,
    server: Any,
    door: Any,
    plugins: Any,
    breaker: Any,
    control: Any,
    starter: Any,
    runtime_dir: Any,
    state_dir: Any,
    log: Any,
) -> tuple[Any, Any]:
    """Acquire locks, open stores, start owner + engine-MCP sockets, and publish door with full rollback."""
    from ._mcp_endpoint import RunLineageStore, build_engine_mcp_server

    hostos_svc = None
    mcp_server = None

    def release(cause: BaseException) -> None:
        """Roll back. ``cause``, why the start failed, is what the caller raises, whatever the rollback meets."""
        try:
            teardown_composition(
                hooks=hooks,
                context=context,
                server=server,
                mcp_server=mcp_server,
                door=door,
                plugins=plugins,
                breaker=breaker,
                hostos_svc=hostos_svc,
            )
        except BaseException as exc:  # noqa: BLE001 - kept as a note: every teardown step has run by now
            if exc is not cause:
                _note(cause, "startup rollback", exc)

    try:
        hostos_svc = start_composition_locks(
            server=server, hooks=hooks, context=context, runtime_dir=runtime_dir, state_dir=state_dir,
        )
        try:
            context.store = hooks.open_store(state_dir)
        except control_hooks.HookError:
            raise
        except Exception as exc:  # noqa: BLE001 - as the breaker store: the daemon starts, store methods refuse
            log.error(
                "event store cannot be opened (%s): approval methods answer store_absent; reads and Stop still work",
                type(exc).__name__,
            )
        hooks.start_services(context)
    except BaseException as cause:
        release(cause)
        raise
    try:
        server.start()
    except BaseException as cause:
        release(cause)
        raise
    try:
        lineage = RunLineageStore(state_dir=state_dir)
        engine_mcp_socket = None
        if isinstance(server, UnixControlServer):
            mcp_server = build_engine_mcp_server(runtime_dir, control, lineage=lineage)
            mcp_server.start()
            engine_mcp_socket = mcp_server.path
        configure = getattr(starter, "configure_mcp", None)
        if callable(configure):
            configure(
                engine_mcp_socket=engine_mcp_socket,
                control_socket=getattr(server, "path", None),
                lineage=lineage,
            )
    except BaseException as cause:
        release(cause)
        raise
    try:
        door.publish()  # only now: the socket lock is ours, so no live daemon's token file is replaced
    except BaseException as cause:
        release(cause)
        raise
    return hostos_svc, mcp_server


def _close_stores(plugins: Any, breaker: Any) -> None:
    """Attempt both closes, preserving the first failure if both raise."""
    failure = None
    try:
        if plugins is not None:
            plugins.close()
    except BaseException as exc:
        failure = exc
        raise
    finally:
        if breaker is not None:
            try:
                breaker.close()
            except BaseException as exc:
                if failure is None:
                    raise
                _note(failure, "breaker close", exc)


def teardown_composition(
    *,
    hooks: Any,
    context: Any,
    server: Any,
    door: Any,
    plugins: Any,
    breaker: Any,
    hostos_svc: Any = None,
    mcp_server: Any = None,
) -> None:
    """Shut down a composition while keeping all locks held until every store is closed.

    Every step runs even when an earlier one raises. The first failure is raised, later ones are notes on it.
    Each method is looked up inside its own step: a part that lacks one must not leave the locks held.
    """

    resolved_hostos = hostos_svc if hostos_svc is not None else hostos_hooks.find_service(hooks)
    owed: list[Any] = []
    failure: BaseException | None = None

    def attempt(label: str, step: Any, *args: Any) -> None:
        nonlocal failure
        try:
            step(*args)
        except BaseException as exc:  # noqa: BLE001 - every later step still runs; the first failure is raised below
            if failure is None:
                failure = exc
            else:
                _note(failure, label, exc)

    if hooks is not None:
        attempt("hooks begin_close", lambda: hooks.begin_close())
    attempt("engine MCP server close", _close_server_keeping_lock, mcp_server, owed)
    attempt("server close", _close_server_keeping_lock, server, owed)
    if hooks is not None:
        attempt("hooks finish_close", lambda: hooks.finish_close(context))
    if door is not None:
        attempt("door close", lambda: door.close())
    attempt("store close", _close_stores, plugins, breaker)
    if resolved_hostos is not None:
        attempt("host lock release", lambda: resolved_hostos.release_for_composition())
    for release_fn in owed:
        attempt("socket lock release", release_fn)
    if failure is not None:
        try:
            raise failure
        finally:
            failure = None  # no reference cycle through this frame
