"""Host persistence composition service and live lock-lifecycle hooks.

Wires ``recursion_core.hostos.persistence.persistence_for(sys.platform)`` into the
daemon's S13 service lifecycle:

* ``HostPersistenceService.start(context)`` verifies ``context.state_dir`` via
  ``verify_state_root(..., create=True, repair=True)`` (matching ``daemon.Registry``'s
  operator-owned state-root tightening while still refusing symlinks, reparse points, and
  foreign-owned directories) and acquires the real OS single-instance lock (POSIX
  ``flock`` on Linux/macOS, Win32 ``LockFileEx`` + protected owner-only DACL on native
  Windows, or an explicitly test-injected ``api_factory``).
* Registered with ``first=True`` so the persistence lock is acquired BEFORE all other
  lanes' services start and released AFTER ``hooks.finish_close`` closes ``events.sqlite3``.
  ``daemon.control_adapter.compose_control`` pre-acquires this service via
  ``acquire_for_composition(context)`` (right after the socket lock and before ``open_store``)
  and releases it via ``release_for_composition()`` only AFTER composition-managed stores
  (``events.sqlite3``, ``plugins``, and ``breaker.sqlite3``) have closed. (``daemon.Registry``'s
  ``registry.sqlite3`` is opened earlier in ``daemon.__main__`` under ``daemon.UserLock``.)
* Platform note: ``compose_control`` currently runs on Linux and macOS (its launcher gate
  refuses Windows until the deferred ``_entrypoints._linux()`` slice lifts that gate); native
  Windows CPython exercises ``Win32Persistence`` live through ``control_hooks.compose()`` +
  ``start_services(ctx)``. On native Windows, ``Win32Persistence`` places the protected
  owner-only DACL state root at ``<state_dir>\\Recursion`` and its lock at
  ``<state_dir>\\Recursion\\recursion-daemon.lock`` (matching ``win32.state`` layout),
  whereas POSIX places ``recursion-daemon.lock`` directly inside ``<state_dir>``.
* Concurrent duplicate starts on the same ``state_dir`` (same process or across
  processes) fail closed with ``PersistenceRefused("scope_refused", "already_running")``.
* Supervisor-held lock handoff: when an outer entrypoint in this exact process already
  holds a non-service ``InstanceLock`` for the same canonical lock path, the service
  binds to that lock (``lock_owner = "process"``) and registers a release listener on
  it. If that outer lock is ever released early while the service is running, the
  service immediately marks itself not ready (``lock_lost = True``) and triggers
  ``hooks.begin_close()`` so no further requests are admitted unprotected.
* When ``sys.platform == "win32"`` off native Windows with no injected ``api_factory``
  (for example under POSIX simulated-Windows test runs), the service never fabricates
  an in-memory lock: it stays honestly not ready (``lock_held = False``,
  ``state_root_verified = False``, ``unavailable_reason = "platform_unsupported"``).
* Registration note: ``control/hooks.py`` pins ``REGISTRANTS`` to 16 lane modules, so
  ``control.mcp.hooks.install(hooks)`` invokes ``hostos.hooks.install(hooks)`` during
  composition. Callers composing without the MCP lane may call ``register(hooks)``
  directly.

Importing this module starts no process, imports no ``subprocess``, and loads no
Windows DLL.
"""

from __future__ import annotations

import os
import sys
import threading
import weakref
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.hostos.persistence import (
    WIN32_STATE_NAME,
    InstanceLock,
    PersistenceRefused,
    StateRootCheck,
    canonical_lock_key,
    describe_host,
    is_native_win32,
    normalize_platform,
    persistence_for,
    process_held_lock,
)

__all__ = [
    "SERVICE_NAME",
    "HostPersistenceService",
    "find_service",
    "install",
    "register",
    "service_of",
    "status_of",
]

log = lazy_logger(__name__)
SERVICE_NAME = "hostos.persistence"

_SERVICE_LOCKS_LOCK = threading.Lock()
_SERVICES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_CONTROL_SERVICES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_SERVICE_ACTIVE_KEYS: dict[str, HostPersistenceService] = {}
_WIN32_UNAVAILABLE = frozenset({"platform_unsupported", "localappdata_missing"})
_WIN32_INVALID = frozenset({"path_refused", "sid_refused"})


def _map_win32_error(exc: Exception) -> PersistenceRefused:
    reason = getattr(exc, "reason", None)
    if not isinstance(reason, str) or not reason:
        reason = "state_dir_unavailable"
    code = "unavailable" if reason in _WIN32_UNAVAILABLE else ("request_invalid" if reason in _WIN32_INVALID else "scope_refused")
    return PersistenceRefused(code, reason, reason)


def _expected_lock_path_safe(backend: Any, state_abs: str, *, api: object | None = None) -> str:
    from recursion_core.win32.paths import Win32Refused

    try:
        return backend.expected_lock_path(state_abs, api=api)
    except Win32Refused as exc:
        raise _map_win32_error(exc) from None


def _require_win32_dir(seen: Any, win32_paths: Any) -> None:
    if seen.is_reparse:
        raise win32_paths.Win32Refused("reparse_point")
    if not seen.is_dir:
        raise win32_paths.Win32Refused("path_refused")


def _ensure_win32_parent_dir(state_abs: str) -> None:
    """Verify every existing ancestor by handle (refusing reparse points) before creating ``state_abs``."""

    from recursion_core.win32 import paths as win32_paths

    try:
        normalized = win32_paths.normalize_windows_path(state_abs)
        root, names = win32_paths.split_root(normalized)
        if not names:
            return
        real = win32_paths.backend(None)
        sid = real.current_user_sid()
        sddl = win32_paths.protected_sddl(sid)
        probe_attrs = getattr(real, "probe_attributes", None)
        folder_probe = probe_attrs if callable(probe_attrs) else real.describe
        handle = real.open_root(root)
        try:
            _require_win32_dir(folder_probe(handle), win32_paths)
            for name in names[:-1]:
                child = real.open_dir(handle, name)
                previous, handle = handle, child
                real.release_handle(previous)
                if handle is None:
                    raise PersistenceRefused(
                        "scope_refused", "state_dir_unavailable", f"parent directory missing for {state_abs}",
                    )
                _require_win32_dir(folder_probe(handle), win32_paths)
            leaf = real.open_dir(handle, names[-1])
            if leaf is not None:
                try:
                    _require_win32_dir(folder_probe(leaf), win32_paths)
                finally:
                    real.release_handle(leaf)
                return
            try:
                created = real.create_dir(handle, names[-1], sddl)
            except FileExistsError:
                created = real.open_dir(handle, names[-1])
                if created is not None:
                    try:
                        _require_win32_dir(folder_probe(created), win32_paths)
                    finally:
                        real.release_handle(created)
                return
            if created is not None:
                real.release_handle(created)
        finally:
            if handle is not None:
                real.release_handle(handle)
    except win32_paths.Win32Refused as exc:
        raise _map_win32_error(exc) from None
    except PersistenceRefused:
        raise
    except OSError as exc:
        raise PersistenceRefused("scope_refused", "state_dir_unavailable", f"{type(exc).__name__}: {exc}") from None


def _idle_status(
    platform: str | None = None,
    *,
    unavailable_reason: str | None = None,
    lock_lost: bool = False,
) -> dict[str, Any]:
    base = describe_host(platform)
    base.update(
        {
            "lock_held": False,
            "lock_path": None,
            "lock_owner": None,
            "lock_lost": lock_lost,
            "state_root_verified": False,
            "state_dir": None,
            "state_root_owner": None,
            "state_root_repaired": False,
            "unavailable_reason": unavailable_reason,
        }
    )
    return base


class HostPersistenceService:
    """S13 composition service holding live cross-OS state-root verification and instance lock."""

    def __init__(
        self,
        *,
        hooks: Any = None,
        platform: str | None = None,
        api_factory: Callable[[str], object] | None = None,
    ) -> None:
        self.name = SERVICE_NAME
        self._hooks_ref: weakref.ReferenceType[Any] | None = None
        if hooks is not None:
            try:
                self._hooks_ref = weakref.ref(hooks)
            except TypeError:
                self._hooks_ref = None
        self._platform_override = platform
        self._api_factory = api_factory
        self._lock = threading.RLock()
        self._ready = False
        self._backend_desc: dict[str, Any] | None = None
        self._state_check: StateRootCheck | None = None
        self._lock_handle: InstanceLock | None = None
        self._lock_owner: str | None = None
        self._lock_key: str = ""
        self._lock_lost = False
        self._unavailable_reason: str | None = None
        self._outer_listener: Callable[[InstanceLock | None], None] | None = None
        self._outer_generation = 0
        self._attached_control_ref: weakref.ReferenceType[Any] | None = None
        self._composition_owned = False

    def _get_hooks(self) -> Any:
        return None if self._hooks_ref is None else self._hooks_ref()

    @property
    def ready(self) -> bool:
        with self._lock:
            return (
                self._ready
                and not self._lock_lost
                and self._lock_handle is not None
                and self._lock_handle.held
            )

    def _attach_control_locked(self, control: Any) -> None:
        if control is None:
            return
        prev = None if self._attached_control_ref is None else self._attached_control_ref()
        if prev is not None and prev is not control:
            self._detach_control_locked()
        try:
            self._attached_control_ref = weakref.ref(control)
        except TypeError:
            self._attached_control_ref = None
            return
        with _SERVICE_LOCKS_LOCK:
            try:
                _CONTROL_SERVICES[control] = self
            except TypeError:
                pass

    def _detach_control_locked(self) -> None:
        ref = self._attached_control_ref
        self._attached_control_ref = None
        control = None if ref is None else ref()
        if control is not None:
            with _SERVICE_LOCKS_LOCK:
                try:
                    if _CONTROL_SERVICES.get(control) is self:
                        _CONTROL_SERVICES.pop(control, None)
                except TypeError:
                    pass

    def _on_outer_lock_released(self, generation: int, handed_off: InstanceLock | None) -> None:
        """Fail-closed reaction when an adopted supervisor lock is released while running.

        ``InstanceLock.release()`` atomically transfers the live OS lock handle into
        ``handed_off`` BEFORE dropping the OS lock so there is zero cross-process race window
        while open stores drain. ``_SERVICE_ACTIVE_KEYS`` also remains claimed until
        ``_release_locked()`` runs, and ``hooks.begin_close()`` closes admission immediately.
        """

        hooks_to_close = None
        orphan: InstanceLock | None = None
        with self._lock:
            if self._lock_owner != "process" or generation != self._outer_generation:
                orphan = handed_off
            else:
                self._ready = False
                self._lock_lost = True
                self._outer_listener = None
                hooks_to_close = self._get_hooks()
                if handed_off is not None and self._lock_key:
                    self._lock_handle = handed_off
                    self._lock_owner = "service"
                else:
                    orphan = handed_off
                    self._unavailable_reason = "lock_handoff_failed"
                    log.error("outer host persistence lock released without OS lock handoff; closing admission")
        if orphan is not None:
            orphan.release()
        if hooks_to_close is not None:
            log.error("supervisor-held host persistence lock was released while service was active; closing admission")
            begin_close = getattr(hooks_to_close, "begin_close", None)
            if callable(begin_close):
                begin_close()

    def _release_locked(self) -> None:
        self._detach_control_locked()
        lock_key = self._lock_key
        lock_handle = self._lock_handle
        lock_owner = self._lock_owner
        outer_listener = self._outer_listener
        self._ready = False
        self._backend_desc = None
        self._state_check = None
        self._lock_handle = None
        self._lock_owner = None
        self._lock_key = ""
        self._lock_lost = False
        self._unavailable_reason = None
        self._outer_listener = None
        try:
            if lock_handle is not None:
                if lock_owner == "process" and outer_listener is not None:
                    lock_handle.remove_release_listener(outer_listener)
                elif lock_owner == "service":
                    lock_handle.release()
        finally:
            if lock_key:
                self._unclaim_key(lock_key)

    def _claim_key_or_refuse(self, lock_key: str, expected_lock_path: str) -> None:
        with _SERVICE_LOCKS_LOCK:
            holder = _SERVICE_ACTIVE_KEYS.get(lock_key)
            if holder is not None and holder is not self:
                raise PersistenceRefused(
                    "scope_refused",
                    "already_running",
                    f"instance lock already held by active service at {expected_lock_path}",
                )
            _SERVICE_ACTIVE_KEYS[lock_key] = self

    def _unclaim_key(self, lock_key: str) -> None:
        if not lock_key:
            return
        with _SERVICE_LOCKS_LOCK:
            if _SERVICE_ACTIVE_KEYS.get(lock_key) is self:
                _SERVICE_ACTIVE_KEYS.pop(lock_key, None)

    def start(self, context: Any = None) -> None:
        """Verify ``context.state_dir`` and acquire the OS single-instance lock."""

        raw_state = getattr(context, "state_dir", None) if context is not None else None
        control = getattr(context, "control", None) if context is not None else None
        with self._lock:
            if raw_state is None:
                if self._composition_owned and self._lock_handle is not None and self._lock_handle.held:
                    self._attach_control_locked(control)
                    raise PersistenceRefused(
                        "request_invalid",
                        "composition_lock_active",
                        "cannot clear state_dir while composition owns the active host persistence lock",
                    )
                self._release_locked()
                self._attach_control_locked(control)
                return

            try:
                raw_path = os.fspath(raw_state)
            except TypeError as exc:
                raise PersistenceRefused("request_invalid", "path_refused", str(exc)) from None
            if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
                raise PersistenceRefused("request_invalid", "path_refused", "state_dir must be a non-empty path without NUL")
            state_abs = os.path.abspath(raw_path)
            raw_plat = sys.platform if self._platform_override is None else self._platform_override
            norm = normalize_platform(raw_plat)
            backend = persistence_for(raw_plat)
            desc = backend.describe_host()

            # Off native Windows with no explicitly injected test API (e.g. simulated-Windows
            # POSIX harness), never fabricate a fake lock: stay honestly not ready.
            if norm == "win32" and not is_native_win32() and self._api_factory is None:
                if self._composition_owned and self._lock_handle is not None and self._lock_handle.held:
                    self._attach_control_locked(control)
                    raise PersistenceRefused(
                        "request_invalid",
                        "composition_lock_active",
                        "cannot drop composition-owned lock on unsupported win32 fallback",
                    )
                self._release_locked()
                self._unavailable_reason = "platform_unsupported"
                self._attach_control_locked(control)
                log.warning("win32 host persistence unavailable off native Windows; service staying not ready")
                return

            injected_api = self._api_factory(state_abs) if self._api_factory is not None else None
            expected_lock_path = _expected_lock_path_safe(backend, state_abs, api=injected_api)
            lock_key = canonical_lock_key(expected_lock_path)

            if (
                self._lock_key == lock_key
                and not self._lock_lost
                and self._lock_handle is not None
                and self._lock_handle.held
            ):
                self._attach_control_locked(control)
                self._ready = True
                return

            if self._lock_key:
                # Fail closed while composition holds the lock (including after an outer-lock handoff
                # where _lock_lost is set) without rebinding control or releasing the active lock.
                if self._composition_owned and self._lock_handle is not None and self._lock_handle.held:
                    raise PersistenceRefused(
                        "request_invalid",
                        "composition_lock_active",
                        "cannot switch state_dir while composition owns the active host persistence lock",
                    )
                self._release_locked()

            self._claim_key_or_refuse(lock_key, expected_lock_path)
            acquired: InstanceLock | None = None
            lock_owner: str | None = None
            outer_listener: Callable[[InstanceLock | None], None] | None = None
            # A release may already have copied the old listener when stop detaches it.
            self._outer_generation += 1
            generation = self._outer_generation

            def listener(handed_off: InstanceLock | None = None) -> None:
                self._on_outer_lock_released(generation, handed_off)

            try:
                if norm == "win32" and injected_api is None:
                    # Verify every existing ancestor by handle (refusing reparse points) before
                    # creating a missing local_appdata parent folder; verify_state_root /
                    # verify_and_acquire_lock then creates or tightens the Recursion state root.
                    base_name = os.path.basename(state_abs.rstrip("\\/"))
                    if base_name.casefold() != WIN32_STATE_NAME.casefold() and not os.path.lexists(state_abs):
                        _ensure_win32_parent_dir(state_abs)

                # On native Windows, a held LockFileEx handle (FILE_SHARE_NO_DELETE) kernel-pins
                # the lock file and its directory chain against rename or unlink. When an outer
                # supervisor lock in this exact process already holds that canonical path with a
                # live handle verifier, verify the live state-root DACL AND re-verify the held
                # lock handle's owner/links/volume/DACL directly without a redundant walk.
                adopted_outer = (
                    process_held_lock(expected_lock_path)
                    if (norm == "win32" and injected_api is None)
                    else None
                )
                if adopted_outer is not None and (
                    adopted_outer.backend != backend.lock_backend or not adopted_outer.has_verifier
                ):
                    adopted_outer = None
                if adopted_outer is not None:
                    checked = backend.verify_state_root(state_abs, create=True, repair=True)
                    expected_lock_path = _expected_lock_path_safe(backend, checked.path)
                    resolved_key = canonical_lock_key(expected_lock_path)
                    if resolved_key and resolved_key != lock_key:
                        self._claim_key_or_refuse(resolved_key, expected_lock_path)
                        self._unclaim_key(lock_key)
                        lock_key = resolved_key
                        adopted_outer = process_held_lock(expected_lock_path)
                        if adopted_outer is not None and (
                            adopted_outer.backend != backend.lock_backend or not adopted_outer.has_verifier
                        ):
                            adopted_outer = None
                    if adopted_outer is not None and adopted_outer.verify_held():
                        if adopted_outer.add_release_listener(listener, take_ownership=True):
                            acquired = adopted_outer
                            lock_owner = "process"
                            outer_listener = listener
                    if acquired is None:
                        try:
                            acquired = backend.acquire_instance_lock(state_abs, service_owned=True)
                            lock_owner = "service"
                        except PersistenceRefused as exc:
                            if exc.reason != "already_running":
                                raise
                            outer = process_held_lock(expected_lock_path)
                            if outer is None:
                                raise
                            if not outer.add_release_listener(listener, take_ownership=True):
                                raise
                            acquired = outer
                            lock_owner = "process"
                            outer_listener = listener
                else:
                    try:
                        if norm == "win32" and injected_api is not None:
                            checked, acquired = backend.verify_and_acquire_lock(
                                create=True, repair=True, api=injected_api, service_owned=True,
                            )
                        else:
                            checked, acquired = backend.verify_and_acquire_lock(
                                state_abs, create=True, repair=True, service_owned=True,
                            )
                        lock_owner = "service"
                    except PersistenceRefused as exc:
                        if exc.reason != "already_running":
                            raise
                        outer = process_held_lock(expected_lock_path)
                        if outer is None:
                            raise
                        if norm == "win32" and injected_api is not None:
                            checked = backend.verify_state_root(create=True, repair=True, api=injected_api)
                        else:
                            checked = backend.verify_state_root(state_abs, create=True, repair=True)
                        expected_lock_path = _expected_lock_path_safe(backend, checked.path)
                        resolved_key = canonical_lock_key(expected_lock_path)
                        if resolved_key and resolved_key != lock_key:
                            self._claim_key_or_refuse(resolved_key, expected_lock_path)
                            self._unclaim_key(lock_key)
                            lock_key = resolved_key
                            outer = process_held_lock(expected_lock_path)
                            if outer is None:
                                raise
                        if not outer.add_release_listener(listener, take_ownership=True):
                            raise
                        acquired = outer
                        lock_owner = "process"
                        outer_listener = listener
                    else:
                        expected_lock_path = _expected_lock_path_safe(backend, checked.path)
                        resolved_key = canonical_lock_key(expected_lock_path)
                        if resolved_key and resolved_key != lock_key:
                            self._claim_key_or_refuse(resolved_key, expected_lock_path)
                            self._unclaim_key(lock_key)
                            lock_key = resolved_key
            except BaseException:
                if acquired is not None:
                    if lock_owner == "process" and outer_listener is not None:
                        acquired.remove_release_listener(outer_listener)
                    elif lock_owner == "service":
                        acquired.release()
                self._unclaim_key(lock_key)
                raise

            self._backend_desc = desc
            self._state_check = checked
            self._lock_handle = acquired
            self._lock_owner = lock_owner
            self._lock_key = lock_key
            self._lock_lost = False
            self._unavailable_reason = None
            self._outer_listener = outer_listener
            self._ready = True
            self._attach_control_locked(control)

    def acquire_for_composition(self, context: Any = None) -> None:
        """Pre-acquire the lock for a composition owner that holds it until all stores close."""

        with self._lock:
            self.start(context)
            self._composition_owned = True

    def release_for_composition(self) -> None:
        """Release a composition-owned lock after every SQLite/plugin store has closed (idempotent)."""

        with self._lock:
            self._composition_owned = False
            self._release_locked()

    def stop(self, context: Any = None) -> None:
        """Deterministically release the held OS instance lock unless composition-owned (idempotent)."""

        with self._lock:
            if self._composition_owned:
                self._ready = False
                return
            self._release_locked()

    def status(self) -> dict[str, Any]:
        """Return a JSON-safe read-only live status snapshot without disk I/O."""

        with self._lock:
            if self._backend_desc is None or self._state_check is None:
                return _idle_status(
                    self._platform_override,
                    unavailable_reason=self._unavailable_reason,
                    lock_lost=self._lock_lost,
                )
            held = (
                not self._lock_lost
                and self._lock_handle is not None
                and self._lock_handle.held
            )
            out = dict(self._backend_desc)
            out.update(
                {
                    "lock_held": held,
                    "lock_path": self._lock_handle.path if self._lock_handle is not None else None,
                    "lock_owner": self._lock_owner if held else None,
                    "lock_lost": self._lock_lost,
                    "state_root_verified": bool(self._state_check.verified),
                    "state_dir": self._state_check.path,
                    "state_root_owner": self._state_check.owner,
                    "state_root_repaired": bool(self._state_check.repaired),
                    "unavailable_reason": self._unavailable_reason,
                }
            )
            return out


def install(
    hooks: Any,
    *,
    platform: str | None = None,
    api_factory: Callable[[str], object] | None = None,
) -> HostPersistenceService:
    """Register ``HostPersistenceService`` first on ``hooks`` (thread-safe and idempotent per ``hooks``)."""

    with _SERVICE_LOCKS_LOCK:
        existing = _SERVICES.get(hooks)
        if existing is not None:
            if (platform is not None and platform != existing._platform_override) or (
                api_factory is not None and api_factory is not existing._api_factory
            ):
                from recursion_core.control.hooks import HookError

                raise HookError("hostos.persistence is already installed on hooks with different settings")
            return existing
        svc = HostPersistenceService(hooks=hooks, platform=platform, api_factory=api_factory)
        hooks.service(svc, first=True)
        _SERVICES[hooks] = svc
        return svc


def find_service(hooks: Any) -> HostPersistenceService | None:
    """Return the ``HostPersistenceService`` registered on ``hooks``, or ``None`` if absent."""

    if hooks is None:
        return None
    with _SERVICE_LOCKS_LOCK:
        try:
            return _SERVICES.get(hooks)
        except TypeError:
            return None


def service_of(hooks: Any) -> HostPersistenceService:
    """Return the ``HostPersistenceService`` registered on ``hooks``, or raise ``KeyError``."""

    with _SERVICE_LOCKS_LOCK:
        return _SERVICES[hooks]


def status_of(target: Any = None) -> dict[str, Any]:
    """Read-only live host persistence status for a service, hooks, or DaemonControl.

    Never holds ``_SERVICE_LOCKS_LOCK`` while acquiring ``svc._lock`` to preserve strict
    lock-order hierarchy (``svc._lock`` -> ``_SERVICE_LOCKS_LOCK``) under free-threaded 3.14t.
    """

    if isinstance(target, HostPersistenceService):
        return target.status()
    if target is not None:
        hooks = getattr(target, "_hooks", None)
        svc: HostPersistenceService | None = None
        with _SERVICE_LOCKS_LOCK:
            try:
                svc = _CONTROL_SERVICES.get(target)
            except TypeError:
                svc = None
            if svc is None and hooks is not None:
                try:
                    svc = _SERVICES.get(hooks)
                except TypeError:
                    svc = None
            if svc is None:
                try:
                    svc = _SERVICES.get(target)
                except TypeError:
                    svc = None
        if svc is not None:
            return svc.status()
    return _idle_status()


def register(hooks: Any) -> None:
    """Composition entry point: registers ``HostPersistenceService`` without performing I/O."""

    install(hooks)
