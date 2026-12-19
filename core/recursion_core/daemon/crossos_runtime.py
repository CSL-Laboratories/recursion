"""Cross-OS live local daemon runtime and native doctor for Windows, macOS, and Linux.

Composes a real local Recursion daemon natively on Windows, macOS, and Linux without
requiring Linux systemd user units or cgroup v2:

* Durable WAL ``EventStore`` (``events.sqlite3``) via ``open_crossos_event_store``.
* Live ``HostPersistenceService`` (``Win32Persistence``, ``DarwinPersistence``, or
  ``LinuxPersistence``) holding the real OS single-instance lock across the store lifecycle.
* Live ``LocalControlServer`` (``AF_UNIX`` on POSIX, authenticated ``127.0.0.1``
  ``TCP_NODELAY`` + Win32 DACL ``control.endpoint.json`` on Windows).
* Full ``DaemonControl`` + all ``control/hooks.py`` registrants (``workspace.hooks``
  FlightRecorder, ``sessions.hooks`` CrossFamilyOrchestrator, ``control.mcp.hooks``,
  ``approvals.hooks``, ``routes.driver_hooks`` including ``recursion_loop``, and
  ``hostos.hooks``) plus read-only ``host.persistence`` dispatch.
* Strictly read-only ``run_crossos_doctor()`` reporting host platform, Python &
  free-threading status, SQLite WAL safety, host persistence readiness, local control
  transport readiness, host desktop backend readiness, and event store readiness.
"""

from __future__ import annotations

import contextlib
import datetime
import hmac
import logging
import os
import secrets
import signal
import socket
import stat
import sys
import sysconfig
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp._ext_computer_use import dispatch_host_persistence
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport.errors import (
    InsecureSocketPath, PlatformNotSupported, RemoteBindRefused, TransportRefused,
)
from recursion_core.control_transport.handlers import TRANSPORT_VERSION
from recursion_core.daemon._compose_lifecycle import start_composition_locks, teardown_composition
from recursion_core.daemon._crossos_killtree import (
    CrossOSKillTree,
    IsolatedProcess,
    TrackedRun,
    close_win32_job,
    spawn_isolated_process,
    terminate_win32_job,
    verify_posix_process_group,
)
from recursion_core.daemon._crossos_store import CrossOSEventStore, open_crossos_event_store
from recursion_core.daemon._flight_bridge import ResultObserverRegistry
from recursion_core.daemon._local_endpoint import posix_open_verified_dir, posix_write_endpoint
from recursion_core.daemon._local_transport import (
    CheckedLocalControlAPI, LocalControlClient, LocalControlServer, TRANSPORT_LOOPBACK_AUTH,
    TRANSPORT_UNIX, check_local_endpoint, local_endpoint_path, select_transport_kind,
)
from recursion_core.daemon.control_adapter import (
    DEVICE_COOKIE, DEVICE_TOKEN_FILE, RELAYED_FOR_UNREADABLE, RELAYED_PEER, DaemonControl,
    StartRefused, _wire_size, admit_peer, relayed_for,
)
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.gui.client import ControlClient
from recursion_core.gui.hooks import bind_page
from recursion_core.hostos._computer_use_host import HostDesktopBackend
from recursion_core.hostos.persistence import (
    PersistenceRefused, is_native_win32, normalize_platform, persistence_for,
)

log = logging.getLogger(__name__)
DOCTOR_SCHEMA = "recursion.crossos_doctor.v1"
# Explicit non-Linux local principal: distinct from Linux cgroup-verified OWNER ("local") so
# authorizers can distinguish off-Linux local transport peers (where kernel cgroup v2 unit
# isolation is unavailable: Windows loopback peers have pid=None and macOS has no cgroup unit
# ancestry for grandchildren) from Linux cgroup-verified peers. On Linux, DaemonControl.handle
# and admit_peer (/proc/<pid>/cgroup) are ALWAYS enforced unconditionally.
CROSSOS_LOCAL_PRINCIPAL = control_hooks.Principal("owner", "crossos_local")
_STRIPPED_CHILD_ENV_KEYS = frozenset({
    "RECURSION_LOCAL_ENDPOINT",
    "RECURSION_CONTROL_SOCKET",
    "RECURSION_MCP_HOST_TOOLS",
})


class _EmptyDaemonRegistry:
    def get(self, run_id: str) -> object:
        raise KeyError(run_id)


class _CrossOSDaemonStub:
    def __init__(self) -> None:
        self.registry = _EmptyDaemonRegistry()
        self.closed = False


class _CrossOSStarter:
    """Local starter facade compatible with ``DaemonControl`` and ``WorkspaceFlightService``."""

    def __init__(
        self, routes: Mapping[str, Any] | None = None, *, kill_tree: CrossOSKillTree | None = None,
    ) -> None:
        self._routes = dict(routes or {})
        self._kill_tree = kill_tree
        self.results: dict[str, dict[str, Any]] = {}
        self.failures: dict[str, dict[str, Any]] = {}
        self._result_observers = ResultObserverRegistry()
        self._pid_lock = threading.Lock()
        self._active_pids: set[int] = set()

    def add_result_observer(self, observer: Callable[..., Any]) -> None:
        self._result_observers.add(observer)

    def remove_result_observer(self, observer: Callable[..., Any]) -> None:
        self._result_observers.remove(observer)

    def active(self, _run_id: str) -> bool:
        return False

    def active_pids(self) -> frozenset[int]:
        if self._kill_tree is not None:
            self._kill_tree.prune_exited()
        with self._pid_lock:
            return frozenset(self._active_pids)

    def release_pid(self, pid: int) -> None:
        with self._pid_lock:
            self._active_pids.discard(pid)

    def __call__(self, params: Mapping[str, Any]) -> dict[str, str]:
        run_id, engine = str(params.get("run_id", "")), str(params.get("engine", ""))
        entry = self._routes.get(engine)
        launcher = entry.get("starter") if isinstance(entry, Mapping) else None
        if callable(launcher):
            safe_params = dict(params)
            if isinstance(safe_params.get("env"), Mapping):
                safe_params["env"] = {
                    k: v for k, v in safe_params["env"].items() if k not in _STRIPPED_CHILD_ENV_KEYS
                }
            launched = dict(launcher(safe_params))
            iso = launched.pop("isolated", None)
            proc = launched.pop("process", None)
            term_fn = launched.pop("terminate", None)
            alive_fn = launched.pop("is_alive", None)
            if isinstance(iso, IsolatedProcess) and proc is None:
                proc = iso.process
            raw_pid = launched.get("pid")
            if raw_pid is None and proc is not None:
                raw_pid = getattr(proc, "pid", None)
            pid = raw_pid if type(raw_pid) is int and raw_pid > 0 else None
            if pid is not None:
                with self._pid_lock:
                    self._active_pids.add(pid)
            cgroup = launched.get("cgroup") if isinstance(launched.get("cgroup"), str) and launched.get("cgroup") else f"local-run:{run_id}"
            if self._kill_tree is not None:
                if isinstance(iso, IsolatedProcess) or proc is not None:
                    owned_job: int | None = None
                    verified_pgid: int | None = None
                    claimed = False
                    try:
                        if isinstance(iso, IsolatedProcess):
                            proc, owned_job, _iso_pgid = iso.claim()
                            claimed = True
                            if is_native_win32():
                                if owned_job is None:
                                    raise RuntimeError("isolated_job_required")
                            elif os.name != "nt":
                                verified_pgid = verify_posix_process_group(proc)
                            else:
                                raise RuntimeError("process_tree_isolation_unavailable")
                        elif is_native_win32():
                            # Already-running Windows Popen may have spawned children before assignment.
                            raise RuntimeError("isolated_job_required")
                        elif os.name != "nt":
                            verified_pgid = verify_posix_process_group(proc)
                        else:
                            raise RuntimeError("process_tree_isolation_unavailable")
                        launched["cgroup"] = cgroup
                        self._kill_tree.register(TrackedRun(
                            run_id=run_id, cgroup=cgroup, process=proc, job_handle=owned_job, pgid=verified_pgid,
                            on_exit=(lambda p=pid: self.release_pid(p)) if pid is not None else None,
                        ))
                    except Exception as exc:  # noqa: BLE001
                        if owned_job is not None:
                            with contextlib.suppress(OSError):
                                terminate_win32_job(owned_job)
                            close_win32_job(owned_job)
                        elif isinstance(iso, IsolatedProcess) and not claimed:
                            iso.terminate_and_close()
                        if verified_pgid is not None and proc is not None and proc.returncode is None and hasattr(os, "killpg"):
                            with contextlib.suppress(OSError):
                                os.killpg(verified_pgid, getattr(signal, "SIGKILL", 9))
                        if proc is not None and (claimed or not isinstance(iso, IsolatedProcess)):
                            with contextlib.suppress(Exception):
                                if proc.returncode is None and proc.poll() is None:
                                    proc.kill()
                        if pid is not None:
                            self.release_pid(pid)
                        self.failures[run_id] = {"code": "launch_refused", "detail": str(exc)}
                        raise StartRefused("launch_refused", str(exc)) from None
                elif callable(term_fn) and callable(alive_fn):
                    try:
                        launched["cgroup"] = cgroup
                        self._kill_tree.register(TrackedRun(
                            run_id=run_id, cgroup=cgroup, terminate_fn=term_fn, is_alive_fn=alive_fn,
                            on_exit=(lambda p=pid: self.release_pid(p)) if pid is not None else None,
                        ))
                    except Exception as exc:  # noqa: BLE001
                        if pid is not None:
                            self.release_pid(pid)
                        self.failures[run_id] = {"code": "launch_refused", "detail": str(exc)}
                        raise StartRefused("launch_refused", str(exc)) from None
                else:
                    if pid is not None:
                        self.release_pid(pid)
                    self.failures[run_id] = {"code": "launch_refused", "detail": "stoppable_handle_required"}
                    raise StartRefused("launch_refused", "stoppable_handle_required")
            return {k: v for k, v in launched.items() if isinstance(v, str)}
        self.failures[run_id] = {"code": "route_not_configured", "detail": engine}
        raise StartRefused("route_not_configured", engine)


class _LocalDeviceDoor:
    """Per-runtime CSPRNG token door (publishes 0600 ``gui-device-token`` on POSIX AF_UNIX)."""

    def __init__(self, runtime_dir: Path | None = None) -> None:
        self._runtime_dir = runtime_dir
        self._token = secrets.token_urlsafe(32)
        self._token_bytes = self._token.encode("ascii")
        self._published: tuple[int, int] | None = None

    @property
    def token(self) -> str:
        return self._token

    def publish(self) -> None:
        if self._runtime_dir is None or not hasattr(os, "geteuid"):
            return
        self._published = posix_write_endpoint(
            os.fspath(self._runtime_dir), DEVICE_TOKEN_FILE, self._token_bytes + b"\n",
        )

    def __call__(self, env: Mapping[str, Any]) -> bool:
        offered: list[str] = []
        header = env.get("HTTP_AUTHORIZATION")
        if isinstance(header, str) and header.startswith("Bearer "):
            offered.append(header[len("Bearer "):])
        cookie = env.get("HTTP_COOKIE")
        if isinstance(cookie, str):
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == DEVICE_COOKIE:
                    offered.append(value)
        return any(hmac.compare_digest(val.encode("utf-8", "replace"), self._token_bytes) for val in offered)

    def close(self) -> None:
        published, self._published = self._published, None
        if published is None or self._runtime_dir is None:
            return
        try:
            dir_fd = posix_open_verified_dir(os.fspath(self._runtime_dir), create=False)
        except (TransportRefused, OSError):
            return
        try:
            info = os.lstat(DEVICE_TOKEN_FILE, dir_fd=dir_fd)
            if (info.st_dev, info.st_ino) == published:
                os.unlink(DEVICE_TOKEN_FILE, dir_fd=dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)


def _compose_crossos_hooks() -> control_hooks.Hooks:
    """Compose all installed ``control/hooks.py`` registrants plus ``recursion_loop`` and cross-OS EventStore."""
    hooks = control_hooks.Hooks()
    for name, load in control_hooks._LOADERS:
        try:
            module = load()
            if module is None:
                continue
            if name == "recursion_core.events.hooks":
                hooks.set("event_store", open_crossos_event_store)
            elif name == "recursion_core.routes.driver_hooks":
                module.register(hooks, include_direct_loop=True)
            else:
                module.register(hooks)
        except control_hooks.HookError:
            raise
        except Exception as exc:
            raise control_hooks.HookError(f"registrant {name}: {type(exc).__name__}: {exc}") from exc
    hooks.freeze()
    return hooks


def _make_admit_predicate(starter: _CrossOSStarter) -> Callable[[Any], bool]:
    """Return peer admission predicate: strict Linux cgroup ``admit_peer``, or cross-OS owner/PID check."""
    if sys.platform.startswith("linux"):
        return admit_peer
    expected_uid = os.geteuid() if hasattr(os, "geteuid") else 0

    def _crossos_admit(cred: Any) -> bool:
        if getattr(cred, "uid", None) != expected_uid:
            return False
        pid = getattr(cred, "pid", None)
        if type(pid) is int and pid > 0 and pid in starter.active_pids():
            return False
        return True

    return _crossos_admit


def _make_control_handler(control: DaemonControl, transport_kind: str):
    """Cross-OS transport handler forwarding ``ping``/``health``/``control`` frames to ``DaemonControl``.

    On Linux, EVERY ``control`` frame goes unconditionally through ``control.handle(message, conn)``
    so ``peer_is_engine`` (/proc/<pid>/cgroup) is never bypassed even under ``loopback_auth``.
    On Windows and macOS (where Linux cgroups do not exist), authenticated owner-only peers are
    dispatched under the distinct ``CROSSOS_LOCAL_PRINCIPAL`` (or ``RELAYED_PEER`` when relayed).
    """

    def handle(message: dict[str, Any], conn: Any) -> dict[str, Any]:
        op = message.get("op")
        if op == "ping":
            return {"ok": True, "op": "pong"}
        if op == "health":
            return {"ok": True, "op": "health", "transport": transport_kind, "version": TRANSPORT_VERSION}
        if sys.platform.startswith("linux"):
            return control.handle(message, conn)
        if op != "control":
            return {"ok": False, "error": {"code": "unknown_op", "op": op}}
        method, params = message.get("method"), message.get("params")
        if not isinstance(method, str) or not isinstance(params, (dict, type(None))):
            return {"ok": False, "error": {"code": "request_invalid"}}
        if relayed_for(message) == RELAYED_FOR_UNREADABLE:
            return {"ok": False, "error": {"code": "request_invalid", "detail": "relayed_for must be a valid paired key id"}}
        reserved = _wire_size(message["id"]) + len(',"id":') if "id" in message else 0
        principal = RELAYED_PEER if relayed_for(message) is not None else CROSSOS_LOCAL_PRINCIPAL
        return {"ok": True, "result": control._answer(method, params, reserved, principal)}

    return handle


class CrossOSDaemonRuntime:
    """Live local Recursion daemon runtime composed natively for Windows, macOS, and Linux."""

    def __init__(
        self,
        *,
        state_dir: Path,
        runtime_dir: Path,
        hooks: control_hooks.Hooks,
        context: control_hooks.ServiceContext,
        control: DaemonControl,
        daemon: _CrossOSDaemonStub,
        server: LocalControlServer,
        hostos_svc: Any,
        store: events_db.EventStore | None,
        gui: LoopbackGUI | None = None,
        door: _LocalDeviceDoor | None = None,
        kill_tree: CrossOSKillTree | None = None,
        host_persistence_handler: Callable[..., Any] | None = None,
    ) -> None:
        self.state_dir, self.runtime_dir = state_dir, runtime_dir
        self.hooks, self.context, self.control = hooks, context, control
        self._daemon, self.server, self.hostos_service = daemon, server, hostos_svc
        self.store, self.gui, self._door, self._kill_tree = store, gui, door, kill_tree
        self._host_persistence_handler = host_persistence_handler
        self._close_lock = threading.Lock()
        self._closed = False

    @property
    def endpoint_path(self) -> str:
        return self.server.endpoint_path

    @property
    def transport_kind(self) -> str:
        return self.server.transport_kind

    @property
    def gui_address(self) -> tuple[str, int] | None:
        return None if self.gui is None else self.gui.address

    @property
    def gui_token(self) -> str | None:
        return None if self.gui is None or self._door is None else self._door.token

    @property
    def closed(self) -> bool:
        with self._close_lock:
            return self._closed

    def client(self, *, timeout_s: float = 5.0) -> LocalControlClient:
        return LocalControlClient(self.endpoint_path, timeout_s=timeout_s)

    def checked_api(self, *, timeout_s: float = 60.0) -> CheckedLocalControlAPI:
        return CheckedLocalControlAPI(self.endpoint_path, timeout_s=timeout_s)

    def status(self) -> dict[str, Any]:
        return {
            "closed": self.closed,
            "platform": normalize_platform(sys.platform),
            "transport_kind": self.transport_kind,
            "endpoint_path": self.server.path,
            "state_dir": str(self.state_dir),
            "runtime_dir": str(self.runtime_dir),
            "event_store_open": self.store is not None and not self.closed,
            "host_persistence": self.control.host_persistence_status(),
            "services": [{"name": svc.name, "ready": bool(svc.ready)} for svc in getattr(self.hooks, "_services", ())],
            "engines": list(self.hooks.engines.names()),
            "gui_address": list(self.gui_address) if self.gui_address is not None else None,
        }

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._daemon.closed = True
        try:
            if self.gui is not None:
                with contextlib.suppress(Exception):
                    self.gui.__exit__(None, None, None)
        finally:
            if self._host_persistence_handler is not None:
                with contextlib.suppress(Exception):
                    self.control.unregister_control_method("host.persistence", self._host_persistence_handler)
            teardown_composition(
                hooks=self.hooks, context=self.context, server=self.server, door=self._door,
                plugins=None, breaker=None, hostos_svc=self.hostos_service,
            )
            if self._kill_tree is not None:
                self._kill_tree.close()
            self.store = None

    def __enter__(self) -> CrossOSDaemonRuntime:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def compose_local_runtime(
    state_dir: str | os.PathLike[str],
    runtime_dir: str | os.PathLike[str],
    *,
    environ: Mapping[str, str] | None = None,
    routes: Mapping[str, Any] | None = None,
    with_gui: bool = False,
    transport: str = "auto",
    gui_port: int = 0,
    confirm_timeout_s: float = 5.0,
    clock: Callable[[], float] = time.monotonic,
) -> CrossOSDaemonRuntime:
    """Boot a live cross-OS Recursion local daemon runtime on Windows, macOS, or Linux."""
    del environ
    state_path = Path(os.path.abspath(os.fspath(state_dir)))
    runtime_path = Path(os.path.abspath(os.fspath(runtime_dir)))
    hooks = _compose_crossos_hooks()
    kill_tree = CrossOSKillTree()
    registry, daemon, starter = InMemoryRunRegistry(), _CrossOSDaemonStub(), _CrossOSStarter(routes=routes, kill_tree=kill_tree)
    api = ControlAPI(registry, kill_tree, starter, time.time, confirm_timeout_s=confirm_timeout_s)
    control = DaemonControl(
        api, registry, daemon, starter, state_path,
        routes=dict(routes or {}), hooks=hooks, wired_engines=hooks.engines.names(),
    )
    selected_kind = select_transport_kind(transport)
    server = LocalControlServer(
        runtime_path,
        _make_control_handler(control, selected_kind),
        transport=selected_kind,
        admit=_make_admit_predicate(starter),
    )
    context = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
        store=None, state_dir=state_path, clock=clock, closing=hooks.closing,
    )
    hostos_svc: Any = None
    door: _LocalDeviceDoor | None = None
    gui: LoopbackGUI | None = None
    hp_handler: Callable[..., Any] | None = None

    def _cleanup() -> None:
        daemon.closed = True
        if gui is not None:
            with contextlib.suppress(Exception):
                gui.__exit__(None, None, None)
        if hp_handler is not None:
            with contextlib.suppress(Exception):
                control.unregister_control_method("host.persistence", hp_handler)
        teardown_composition(
            hooks=hooks, context=context, server=server, door=door,
            plugins=None, breaker=None, hostos_svc=hostos_svc,
        )
        kill_tree.close()

    try:
        hostos_svc = start_composition_locks(
            server=server, hooks=hooks, context=context, runtime_dir=runtime_path, state_dir=state_path,
        )
        verified_state = hostos_svc.status().get("state_dir")
        effective_state = Path(verified_state) if isinstance(verified_state, str) and verified_state else state_path
        context.state_dir = effective_state
        control._state = effective_state
        store = hooks.open_store(effective_state)
        context.store = store
        hooks.start_services(context)

        def _host_persistence_method(_method: str, params: Mapping[str, Any]) -> dict[str, Any]:
            body = dict(params) if isinstance(params, Mapping) else {}
            body.setdefault("action", "status")
            return dispatch_host_persistence(body, status_provider=control.host_persistence_status)

        hp_handler = _host_persistence_method
        control.register_control_method("host.persistence", hp_handler, mutating=False)
        door = _LocalDeviceDoor(runtime_path)
        server.start()
        if selected_kind == TRANSPORT_UNIX:
            door.publish()
        if with_gui:
            gui_client = ControlClient(control.gui_transport)
            bind_page(gui_client, control, hooks)
            gui = LoopbackGUI(gui_client, door, port=gui_port)
            gui.__enter__()
    except BaseException:
        _cleanup()
        raise

    return CrossOSDaemonRuntime(
        state_dir=effective_state, runtime_dir=runtime_path, hooks=hooks, context=context,
        control=control, daemon=daemon, server=server, hostos_svc=hostos_svc, store=store,
        gui=gui, door=door, kill_tree=kill_tree, host_persistence_handler=hp_handler,
    )


def _check_row(check_id: str, state: str, detail: str, data: dict[str, Any]) -> dict[str, Any]:
    return {"id": check_id, "state": state, "detail": detail, "data": data}


def _doctor_platform() -> dict[str, Any]:
    norm, native_win = normalize_platform(sys.platform), is_native_win32()
    sim_win = os.name == "nt" and not native_win
    return _check_row(
        "platform.host",
        "warn" if sim_win else "ok",
        f"simulated windows environment ({sys.platform})" if sim_win else f"native {norm} host ({sys.platform})",
        {"sys_platform": sys.platform, "os_name": os.name, "normalized": norm, "native_win32": native_win},
    )


def _doctor_python() -> dict[str, Any]:
    major, minor, micro = sys.version_info[:3]
    ft_build = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    gil_enabled = bool(sys._is_gil_enabled()) if hasattr(sys, "_is_gil_enabled") else True
    mode = "free-threaded (GIL off)" if (ft_build and not gil_enabled) else ("free-threaded (GIL on)" if ft_build else "standard GIL")
    return _check_row(
        "runtime.python",
        "ok" if (major, minor) >= (3, 12) else "fail",
        f"{sys.implementation.name} {major}.{minor}.{micro} ({mode})",
        {"implementation": sys.implementation.name, "version": f"{major}.{minor}.{micro}",
         "free_threaded_build": ft_build, "gil_enabled": gil_enabled},
    )


def _doctor_sqlite() -> dict[str, Any]:
    ver = events_db.sqlite3.sqlite_version
    ver_info = events_db.sqlite3.sqlite_version_info
    wal_affected = events_db.sqlite_wal_affected(ver)
    wal_supported = ver_info >= (3, 7, 0) and not wal_affected
    refusal = events_db.sqlite_wal_refusal() if wal_affected else None
    detail = f"SQLite {ver} WAL-safe" if wal_supported else (refusal or f"SQLite {ver} lacks safe WAL")
    return _check_row(
        "storage.sqlite", "ok" if wal_supported else "fail", detail,
        {"sqlite_version": ver, "wal_affected": wal_affected, "wal_supported": wal_supported},
    )


def _doctor_persistence(state_dir: str | os.PathLike[str] | None) -> dict[str, Any]:
    backend = persistence_for(sys.platform)
    desc = backend.describe_host()
    native_ok = is_native_win32() if desc["platform"] == "win32" else (hasattr(os, "geteuid") and events_db.fcntl is not None)
    data: dict[str, Any] = {**desc, "ready": native_ok}
    if not native_ok:
        return _check_row("host.persistence", "warn", f"{desc['supervisor']} unavailable on simulated host", data)
    if state_dir is None:
        return _check_row("host.persistence", "ok", f"{desc['supervisor']} ({desc['lock_backend']}) ready", data)
    target = os.path.abspath(os.fspath(state_dir))
    data["checked_path"] = target
    try:
        checked = backend.verify_state_root(target, create=False, repair=False)
        data.update(state_root_verified=checked.verified, resolved_state_dir=checked.path)
        return _check_row("host.persistence", "ok", f"state root verified at {checked.path}", data)
    except PersistenceRefused as exc:
        data.update(state_root_verified=False, reason=exc.reason)
        if exc.reason in ("state_dir_missing", "localappdata_missing"):
            return _check_row("host.persistence", "warn", f"state root not initialized ({exc.reason})", data)
        return _check_row("host.persistence", "fail", f"state root check refused ({exc.reason})", data)


def _doctor_transport(
    runtime_dir: str | os.PathLike[str] | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    kind = select_transport_kind("auto")
    ready = is_native_win32() if kind == TRANSPORT_LOOPBACK_AUTH else (hasattr(os, "geteuid") and hasattr(socket, "AF_UNIX"))
    data: dict[str, Any] = {"selected_transport": kind, "backend_ready": ready}
    if not ready:
        return _check_row("transport.local_control", "warn", f"{kind} ACL backend unavailable on simulated host", data)
    env_ep = (environ.get("RECURSION_LOCAL_ENDPOINT") or "").strip() if environ is not None else ""
    if runtime_dir is None and not env_ep:
        return _check_row("transport.local_control", "ok", f"{kind} local control transport ready", data)
    try:
        ep = local_endpoint_path(os.path.abspath(os.fspath(runtime_dir)), transport=kind) if runtime_dir is not None else env_ep
        data["endpoint_path"] = ep
        info = check_local_endpoint(ep)
        data.update(endpoint_verified=True, endpoint_transport=info["transport"])
        noun = "endpoint descriptor" if info["transport"] == TRANSPORT_LOOPBACK_AUTH else "endpoint socket"
        return _check_row("transport.local_control", "ok", f"verified {noun} ({info['transport']})", data)
    except (RemoteBindRefused, PlatformNotSupported) as exc:
        data["endpoint_verified"] = False
        return _check_row("transport.local_control", "fail", str(exc), data)
    except InsecureSocketPath as exc:
        data["endpoint_verified"] = False
        reason = str(exc)
        if reason in ("endpoint_dir_missing", "endpoint_missing", "socket_missing"):
            return _check_row("transport.local_control", "warn", f"no daemon endpoint present ({reason})", data)
        return _check_row("transport.local_control", "fail", f"endpoint refused ({reason})", data)
    except (TransportRefused, OSError) as exc:
        data["endpoint_verified"] = False
        return _check_row("transport.local_control", "fail", f"{type(exc).__name__}: {exc}", data)


def _doctor_desktop() -> dict[str, Any]:
    try:
        caps = HostDesktopBackend(native_desktop=True).capabilities()
    except Exception as exc:  # noqa: BLE001
        return _check_row(
            "host.desktop",
            "fail",
            f"desktop probe failed ({type(exc).__name__})",
            {"display_available": False, "error": type(exc).__name__},
        )
    disp = bool(caps.get("display_available"))
    detail = (
        f"{caps['desktop_backend']} display ready ({caps['width']}x{caps['height']})"
        if disp else f"{caps['desktop_backend']} headless or display unavailable"
    )
    return _check_row("host.desktop", "ok" if disp else "warn", detail, caps)


def _doctor_event_store(state_dir: str | os.PathLike[str] | None) -> dict[str, Any]:
    wal_affected = events_db.sqlite_wal_affected(events_db.sqlite3.sqlite_version)
    lock_ready = events_db.fcntl is not None or is_native_win32()
    lock_backend = "posix_flock" if events_db.fcntl is not None else ("win32_lockfile_ex" if is_native_win32() else "none")
    data: dict[str, Any] = {"sqlite_wal_safe": not wal_affected, "lock_backend": lock_backend, "ready": (not wal_affected) and lock_ready}
    if wal_affected:
        return _check_row("storage.event_store", "fail", "SQLite WAL bug prevents opening EventStore", data)
    if not lock_ready:
        return _check_row("storage.event_store", "warn", "OS file lock backend unavailable on simulated host", data)
    if state_dir is None:
        return _check_row("storage.event_store", "ok", f"EventStore ready ({lock_backend})", data)
    folder = os.path.abspath(os.fspath(state_dir))
    if is_native_win32() and os.path.basename(folder.rstrip("\\/")).casefold() != "recursion":
        candidate = os.path.join(folder, "Recursion", events_hooks.STORE_FILE)
    else:
        candidate = os.path.join(folder, events_hooks.STORE_FILE)
    data["store_path"] = candidate
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        data["exists"] = False
        return _check_row("storage.event_store", "ok", "EventStore ready (will initialize on boot)", data)
    except OSError as exc:
        return _check_row("storage.event_store", "fail", f"EventStore path unreadable ({type(exc).__name__})", data)
    data["exists"] = True
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) != 0 or not stat.S_ISREG(st.st_mode):
        return _check_row("storage.event_store", "fail", "EventStore path is not a regular file", data)
    return _check_row("storage.event_store", "ok", "EventStore file present and ready", data)


def run_crossos_doctor(
    state_dir: str | os.PathLike[str] | None = None,
    runtime_dir: str | os.PathLike[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Return a strictly read-only, structured JSON doctor report natively on Windows, macOS, and Linux."""
    checks = [
        _doctor_platform(), _doctor_python(), _doctor_sqlite(),
        _doctor_persistence(state_dir), _doctor_transport(runtime_dir, environ=environ),
        _doctor_desktop(), _doctor_event_store(state_dir),
    ]
    return {
        "schema": DOCTOR_SCHEMA,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "platform": {
            "sys_platform": sys.platform, "os_name": os.name,
            "normalized": normalize_platform(sys.platform), "native_win32": is_native_win32(),
        },
        "ok": all(row["state"] != "fail" for row in checks),
        "checks": checks,
    }


__all__ = [
    "CROSSOS_LOCAL_PRINCIPAL",
    "CrossOSDaemonRuntime",
    "CrossOSEventStore",
    "DOCTOR_SCHEMA",
    "IsolatedProcess",
    "compose_local_runtime",
    "open_crossos_event_store",
    "run_crossos_doctor",
    "spawn_isolated_process",
]
