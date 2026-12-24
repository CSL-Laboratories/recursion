"""Native local daemon runtime and read-only doctor for Windows, macOS, and Linux."""

from __future__ import annotations

import contextlib
import datetime
import hmac
import logging
import os
import secrets
import signal
import stat
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control_transport.errors import TransportRefused
from recursion_core.control_transport.handlers import TRANSPORT_VERSION
from recursion_core.daemon._compose_lifecycle import start_composition_locks, teardown_composition
from recursion_core.daemon._crossos_cli import (
    check_row as _check_row, cli_main, doctor_python as _doctor_python, doctor_sqlite as _doctor_sqlite,
    doctor_transport as _doctor_transport_impl, format_doctor_text, run_local_doctor_cli, run_local_serve_cli,
)
from recursion_core.daemon._crossos_killtree import (
    CrossOSKillTree, IsolatedProcess, TrackedRun, close_win32_job, read_process_create_time,
    spawn_isolated_process, terminate_win32_job, verify_posix_process_group,
)
from recursion_core.daemon._crossos_registry import CrossOSExitReconciler, DurableLocalRunRegistry, adopt_persisted_process
from recursion_core.daemon._crossos_daemon import CrossOSDaemon
from recursion_core.daemon._crossos_plugins import build_crossos_plugin_host, compose_crossos_hooks as _compose_crossos_hooks, wire_crossos_plugin_security
from recursion_core.daemon._crossos_routes import CROSSOS_WIRED_ENGINES, build_crossos_route_starter
from recursion_core.daemon._crossos_store import CrossOSEventStore, open_crossos_event_store
from recursion_core.daemon._flight_bridge import ResultObserverRegistry, current_start_workspace
from recursion_core.daemon._win32_qos import (
    apply_win32_worker_qos, enter_daemon_runtime_tuning, leave_daemon_runtime_tuning,
    enter_daemon_timer_tuning, leave_daemon_timer_tuning, opt_out_win32_ecoqos,
)
from recursion_core.daemon._local_endpoint import posix_open_verified_dir, posix_write_endpoint, win32_unlink_owned_file, win32_write_endpoint
from recursion_core.daemon._local_transport import (
    CheckedLocalControlAPI, LocalControlClient, LocalControlServer, TRANSPORT_LOOPBACK_AUTH,
    TRANSPORT_UNIX, check_local_endpoint, local_endpoint_path, select_transport_kind,
)
from recursion_core.daemon.control_adapter import (
    DEVICE_COOKIE, DEVICE_TOKEN_FILE, RELAYED_FOR_UNREADABLE, RELAYED_PEER, DaemonControl,
    StartRefused, _wire_size, admit_peer, peer_is_engine, relayed_for,
)
from recursion_core.daemon._inproc_fastpath import CrossOSControlAPI, CrossOSDaemonControl, wire_crossos_inproc_fastpath
from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.hostos.persistence import PersistenceRefused, is_native_win32, normalize_platform, persistence_for

log = logging.getLogger(__name__)
DOCTOR_SCHEMA = "recursion.crossos_doctor.v1"
# Off-Linux local principal, distinct from the Linux cgroup-verified OWNER ("local"): Windows loopback
# peers have pid=None and macOS has no cgroup ancestry. Linux always enforces admit_peer/handle.
CROSSOS_LOCAL_PRINCIPAL = control_hooks.Principal("owner", "crossos_local")
_STRIPPED_CHILD_ENV_KEYS = frozenset({"RECURSION_LOCAL_ENDPOINT", "RECURSION_CONTROL_SOCKET", "RECURSION_MCP_HOST_TOOLS"})

class _CrossOSStarter:
    """Local starter facade compatible with ``DaemonControl`` and ``WorkspaceFlightService``."""

    supports_workspace_dir = True

    def __init__(self, routes: Mapping[str, Any] | None = None, *, kill_tree: CrossOSKillTree | None = None,
                 reconciler: CrossOSExitReconciler | None = None) -> None:
        self._routes = dict(routes or {})
        self._kill_tree, self._reconciler = kill_tree, reconciler
        self._route_starter = self._state_dir = self._ensure_engine_mcp = self._revoke_grant = self._daemon_registry = None
        self.results: dict[str, dict[str, Any]] = {}
        self.failures: dict[str, dict[str, Any]] = {}
        self._result_observers = ResultObserverRegistry()
        self._result_lock = threading.Lock()
        self._notified_results: set[str] = set()
        self._notifying_results: set[str] = set()
        self._pid_lock = threading.Lock()
        self._active_pids: set[int] = set()

    def set_reconciler(self, reconciler: CrossOSExitReconciler | None) -> None: self._reconciler = reconciler

    def add_result_observer(self, observer: Callable[..., Any]) -> None: self._result_observers.add(observer)

    def remove_result_observer(self, observer: Callable[..., Any]) -> None: self._result_observers.remove(observer)

    def restore_persisted_result(self, run_id: str, result: Mapping[str, Any]) -> None:
        with self._result_lock:
            self.results[run_id] = dict(result)
            self._notified_results.add(run_id)

    def _has_recorded_result_locked(self, run_id: str) -> bool:
        if run_id in self._notified_results or run_id in self._notifying_results or run_id in self.results:
            return True
        rs = self._route_starter
        if rs is None:
            return False
        with getattr(rs, "_lock", contextlib.nullcontext()):
            return run_id in getattr(rs, "results", ())

    def has_recorded_result(self, run_id: str) -> bool:
        with self._result_lock:
            return self._has_recorded_result_locked(run_id)

    def claim_result(self, run_id: str, result: Mapping[str, Any]) -> bool:
        with self._result_lock:
            if self.has_active_route_worker(run_id) or self._has_recorded_result_locked(run_id):
                return False
            self.results[run_id] = dict(result)
            return True

    def unclaim_result(self, run_id: str, result: Mapping[str, Any]) -> None:
        with self._result_lock:
            if (run_id not in self._notified_results and run_id not in self._notifying_results
                    and self.results.get(run_id) == result):
                self.results.pop(run_id, None)

    def record_result_and_notify(self, run_id: str, result: Mapping[str, Any]) -> None:
        payload, notified = dict(result), False
        with self._result_lock:
            if run_id in self._notified_results or run_id in self._notifying_results:
                return
            self.results.setdefault(run_id, payload)
            payload = self.results[run_id]
            self._notifying_results.add(run_id)
        try:
            try:
                if callable(self._revoke_grant):
                    self._revoke_grant(run_id)
            except Exception:
                log.warning("grant revocation failed for %s", run_id, exc_info=True)
            try:
                reg = self._daemon_registry
                persisted = reg is not None and reg.persist_in_process_result(run_id, payload)
                if not persisted and self._reconciler is not None:
                    self._reconciler._registry.save_observation(run_id, observed=None, result=payload)
            except Exception:
                log.warning("result metadata write failed for %s", run_id, exc_info=True)
            self._result_observers.notify(run_id, payload)
            notified = True
        finally:
            with self._result_lock:
                self._notifying_results.discard(run_id)
                if notified:
                    self._notified_results.add(run_id)

    def is_inproc_publishing(self, run_id: str) -> bool:
        fn = getattr(self._route_starter, "is_inproc_publishing", None)
        return callable(fn) and fn(run_id) is True

    def has_active_route_worker(self, run_id: str) -> bool:
        return self._route_starter is not None and self._route_starter.active(run_id)

    def active(self, run_id: str) -> bool:
        return self.has_active_route_worker(run_id)

    def track_active_pid(self, pid: int) -> None:
        if type(pid) is int and pid > 0:
            with self._pid_lock:
                self._active_pids.add(pid)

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
            ws_hint = current_start_workspace()
            if ws_hint is not None and "workspace_dir" not in safe_params:
                safe_params["workspace_dir"] = ws_hint
            if isinstance(safe_params.get("env"), Mapping):
                safe_params["env"] = {k: v for k, v in safe_params["env"].items() if k not in _STRIPPED_CHILD_ENV_KEYS}
            launched = dict(launcher(safe_params))
            iso, proc = launched.pop("isolated", None), launched.pop("process", None)
            term_primary, term_fallback = launched.pop("terminate", None), launched.pop("request_stop", None)
            term_fn = term_primary or term_fallback
            alive_fn = launched.pop("is_alive", None)
            if isinstance(iso, IsolatedProcess) and proc is None:
                proc = iso.process
            raw_pid = launched.get("pid")
            if raw_pid is None and proc is not None:
                raw_pid = getattr(proc, "pid", None)
            pid = raw_pid if type(raw_pid) is int and raw_pid > 0 else None
            if pid is not None:
                self.track_active_pid(pid)
            cgroup = launched.get("cgroup") if isinstance(launched.get("cgroup"), str) and launched.get("cgroup") else f"local-run:{run_id}"
            if self._kill_tree is not None and self._kill_tree.is_retired_cgroup(cgroup, run_id):
                cgroup = f"{cgroup}#{run_id}"
            if self._kill_tree is not None:
                if isinstance(iso, IsolatedProcess) or proc is not None:
                    owned_job: int | None = None
                    job_name: str | None = None
                    verified_pgid: int | None = None
                    claimed = os_registered = False
                    create_time: str | None = None
                    try:
                        if isinstance(iso, IsolatedProcess):
                            proc, owned_job, _iso_pgid = iso.claim()
                            claimed = True
                            create_time, job_name = iso.create_time, iso.job_name
                        if is_native_win32():
                            if owned_job is None:
                                raise RuntimeError("isolated_job_required")
                        elif os.name != "nt":
                            verified_pgid = verify_posix_process_group(proc)
                        else:
                            raise RuntimeError("process_tree_isolation_unavailable")
                        if create_time is None and pid is not None:
                            create_time = read_process_create_time(pid, proc=proc)
                        launched["cgroup"] = cgroup
                        self._kill_tree.register(TrackedRun(
                            run_id=run_id, cgroup=cgroup, process=proc, job_handle=owned_job,
                            job_name=job_name, pgid=verified_pgid, create_time=create_time,
                            capture_stdout=not launched.get("owns_pipes"),
                            on_exit=(lambda p=pid: self.release_pid(p)) if pid is not None else None,
                        ))
                        os_registered = True
                        if self._reconciler is not None:
                            self._reconciler.record_launch(
                                run_id, pid=pid, create_time=create_time, pgid=verified_pgid,
                                cgroup=cgroup, job_name=job_name,
                            )
                    except Exception as exc:  # noqa: BLE001
                        if os_registered:
                            self._kill_tree.unregister(cgroup, run_id=run_id)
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
                    cb_registered = False
                    try:
                        launched["cgroup"] = cgroup
                        self._kill_tree.register(TrackedRun(
                            run_id=run_id, cgroup=cgroup, terminate_fn=term_fn, is_alive_fn=alive_fn,
                            on_exit=(lambda p=pid: self.release_pid(p)) if pid is not None else None,
                        ))
                        cb_registered = True
                        if self._reconciler is not None:
                            self._reconciler.record_launch(
                                run_id, pid=pid, create_time=None, pgid=None, cgroup=cgroup,
                            )
                    except Exception as exc:  # noqa: BLE001
                        if cb_registered:
                            self._kill_tree.unregister(cgroup, run_id=run_id)
                        with contextlib.suppress(Exception):
                            term_fn()
                        if pid is not None:
                            self.release_pid(pid)
                        self.failures[run_id] = {"code": "launch_refused", "detail": str(exc)}
                        raise StartRefused("launch_refused", str(exc)) from None
                else:
                    if callable(term_fn):
                        with contextlib.suppress(Exception):
                            term_fn()
                    if pid is not None:
                        self.release_pid(pid)
                    self.failures[run_id] = {"code": "launch_refused", "detail": "stoppable_handle_required"}
                    raise StartRefused("launch_refused", "stoppable_handle_required")
            return {k: v for k, v in launched.items() if isinstance(v, str)}
        if self._route_starter is not None and engine in self._route_starter._routes:
            if callable(self._ensure_engine_mcp) and engine != "recursion_loop":
                self._ensure_engine_mcp()
            try:
                return self._route_starter(params)
            except StartRefused as exc:
                self.failures[run_id] = {"code": exc.code, "detail": exc.detail}
                raise
        self.failures[run_id] = {"code": "route_not_configured", "detail": engine}
        raise StartRefused("route_not_configured", engine)

class _LocalDeviceDoor:
    """Per-runtime CSPRNG token door (publishes owner-only ``gui-device-token`` on POSIX and Windows)."""

    def __init__(self, runtime_dir: Path | None = None) -> None:
        self._runtime_dir = runtime_dir
        self._token = secrets.token_urlsafe(32)
        self._token_bytes = self._token.encode("ascii")
        self._published: tuple[int, int] | None = None
        self._published_win32 = False

    @property
    def token(self) -> str:
        return self._token

    @property
    def token_path(self) -> str | None:
        if self._published is None or self._runtime_dir is None:
            return None
        return str(self._runtime_dir / DEVICE_TOKEN_FILE)

    def publish(self) -> None:
        if self._runtime_dir is None:
            return
        if hasattr(os, "geteuid"):
            self._published = posix_write_endpoint(
                os.fspath(self._runtime_dir), DEVICE_TOKEN_FILE, self._token_bytes + b"\n",
            )
            self._published_win32 = False
            return
        if is_native_win32():
            self._published = win32_write_endpoint(
                os.fspath(self._runtime_dir), DEVICE_TOKEN_FILE, self._token_bytes + b"\n",
            )
            self._published_win32 = True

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
        was_win32, self._published_win32 = self._published_win32, False
        if published is None or self._runtime_dir is None:
            return
        if was_win32:
            win32_unlink_owned_file(
                os.fspath(self._runtime_dir), DEVICE_TOKEN_FILE, published, expected_payload=self._token_bytes + b"\n",
            )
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

def _make_control_handler(
    control: DaemonControl, transport_kind: str, reconciler: CrossOSExitReconciler | None = None,
):
    """Use Linux peer checks for every control frame. Off Linux use the local owner or relayed peer."""

    def _pre_reconcile(method: Any, params: Any) -> None:
        if reconciler is None:
            return
        if method == "run.status" and isinstance(params, Mapping) and isinstance(params.get("run_id"), str):
            with contextlib.suppress(Exception):
                reconciler.reconcile_run(params["run_id"])
        elif method == "run.list":
            with contextlib.suppress(Exception):
                reconciler.reconcile_all()

    def handle(message: dict[str, Any], conn: Any) -> dict[str, Any]:
        op = message.get("op")
        if op == "ping":
            return {"ok": True, "op": "pong"}
        if op == "health":
            return {"ok": True, "op": "health", "transport": transport_kind, "version": TRANSPORT_VERSION}
        if sys.platform.startswith("linux"):
            if (
                op == "control"
                and relayed_for(message) != RELAYED_FOR_UNREADABLE
                and not peer_is_engine(getattr(getattr(conn, "peer", None), "pid", None))
            ):
                _pre_reconcile(message.get("method"), message.get("params"))
            return control.handle(message, conn)
        if op != "control":
            return {"ok": False, "error": {"code": "unknown_op", "op": op}}
        method, params = message.get("method"), message.get("params")
        if not isinstance(method, str) or not isinstance(params, (dict, type(None))):
            return {"ok": False, "error": {"code": "request_invalid"}}
        if relayed_for(message) == RELAYED_FOR_UNREADABLE:
            return {"ok": False, "error": {"code": "request_invalid", "detail": "relayed_for must be a valid paired key id"}}
        _pre_reconcile(method, params)
        reserved = _wire_size(message["id"]) + len(',"id":') if "id" in message else 0
        principal = RELAYED_PEER if relayed_for(message) is not None else CROSSOS_LOCAL_PRINCIPAL
        return {"ok": True, "result": control._answer(method, params, reserved, principal)}

    return handle

class CrossOSDaemonRuntime:
    """Live local Recursion daemon runtime composed natively for Windows, macOS, and Linux."""

    def __init__(
        self, *, state_dir: Path, runtime_dir: Path, hooks: control_hooks.Hooks,
        context: control_hooks.ServiceContext, control: DaemonControl, daemon: CrossOSDaemon,
        server: LocalControlServer, hostos_svc: Any, store: events_db.EventStore | None,
        gui: LoopbackGUI | None = None, door: _LocalDeviceDoor | None = None,
        kill_tree: CrossOSKillTree | None = None, run_registry: DurableLocalRunRegistry | None = None,
        reconciler: CrossOSExitReconciler | None = None, host_persistence_handler: Callable[..., Any] | None = None,
        plugins: Any = None, gc_tuned: tuple[bool, bool] | bool = False, timer_tuned: bool = False,
    ) -> None:
        if sys.platform.startswith("linux") and server.transport_kind == TRANSPORT_LOOPBACK_AUTH:
            raise TransportRefused("linux_requires_unix_peercred_transport")
        self.state_dir, self.runtime_dir = state_dir, runtime_dir
        self.hooks, self.context, self.control = hooks, context, control
        self._daemon, self.server, self.hostos_service = daemon, server, hostos_svc
        self.store, self.gui, self._door, self._kill_tree = store, gui, door, kill_tree
        self._run_registry, self._reconciler = run_registry, reconciler
        self._plugins, self._host_persistence_handler = plugins, host_persistence_handler
        self._close_lock, self._closed = threading.Lock(), False
        self._engine_mcp_server, self._gc_tuned, self._timer_tuned = None, gc_tuned, timer_tuned

    @property
    def plugins(self) -> Any:
        host = self._plugins
        return host._ensure_host() if getattr(type(host), "_is_lazy_empty_host", False) is True else host
    @plugins.setter
    def plugins(self, value: Any) -> None: self._plugins = value
    @property
    def endpoint_path(self) -> str: return self.server.endpoint_path
    @property
    def transport_kind(self) -> str: return self.server.transport_kind
    @property
    def gui_address(self) -> tuple[str, int] | None: return None if self.gui is None else self.gui.address
    @property
    def gui_token(self) -> str | None: return None if self.gui is None or self._door is None else self._door.token
    @property
    def gui_token_path(self) -> str | None: return None if self.gui is None or self._door is None else self._door.token_path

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
            "closed": self.closed, "platform": normalize_platform(sys.platform),
            "transport_kind": self.transport_kind, "endpoint_path": self.server.path,
            "state_dir": str(self.state_dir), "runtime_dir": str(self.runtime_dir),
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
        try:
            self._daemon.close()
            rs = getattr(getattr(self.control, "starter", None), "_route_starter", None)
            for adapter in getattr(getattr(rs, "_service", None), "_adapters", {}).values():
                close_ad = getattr(adapter, "close", None)
                if callable(close_ad):
                    with contextlib.suppress(Exception): close_ad()
            if self._engine_mcp_server is not None:
                with contextlib.suppress(Exception): self._engine_mcp_server.close()
            try:
                if self._reconciler is not None:
                    with contextlib.suppress(Exception): self._reconciler.stop()
                    try:
                        self._reconciler.snapshot_before_shutdown()
                    except Exception:
                        log.warning("snapshot_before_shutdown failed", exc_info=True)
                if self.gui is not None:
                    with contextlib.suppress(Exception): self.gui.__exit__(None, None, None)
            finally:
                if self._host_persistence_handler is not None:
                    with contextlib.suppress(Exception):
                        self.control.unregister_control_method("host.persistence", self._host_persistence_handler)
                # a terminal observation landing during adapter/launcher teardown still reaches registry.close()
                flush_fn = getattr(self._daemon, "flush_pending", None) or getattr(getattr(self._daemon, "registry", None), "flush_pending", None)
                if callable(flush_fn):
                    try:
                        flush_fn()
                    except Exception:
                        log.warning("flush_pending failed during shutdown", exc_info=True)
                teardown_failed = False  # a bool, not the exception: no exc->frame reference cycle
                try:  # a StoreError from registry.close() still propagates, after every handle is released
                    teardown_composition(
                        hooks=self.hooks, context=self.context, server=self.server, door=self._door,
                        plugins=self._plugins, breaker=self._run_registry, hostos_svc=self.hostos_service)
                except BaseException:
                    teardown_failed = True
                    raise
                finally:
                    self.store = None
                    if self._kill_tree is not None:  # a secondary close error never masks the first
                        with contextlib.suppress(Exception) if teardown_failed else contextlib.nullcontext():
                            self._kill_tree.close()
        finally:
            try:
                if self._timer_tuned:
                    self._timer_tuned = False
                    leave_daemon_timer_tuning()
            finally:
                if self._gc_tuned:
                    tuned, self._gc_tuned = self._gc_tuned, False
                    leave_daemon_runtime_tuning(tuned)

    def __enter__(self) -> CrossOSDaemonRuntime: return self
    def __exit__(self, *exc: object) -> None: self.close()

def compose_local_runtime(
    state_dir: str | os.PathLike[str], runtime_dir: str | os.PathLike[str], *,
    environ: Mapping[str, str] | None = None, routes: Mapping[str, Any] | None = None,
    routes_config: str | os.PathLike[str] | None = None, credentials: Callable[..., str] | None = None,
    with_gui: bool = False, transport: str = "auto", gui_port: int = 0, confirm_timeout_s: float = 5.0,
    workspace_roots: tuple[str | os.PathLike[str], ...] = (), config_dir: str | os.PathLike[str] | None = None,
    plugin_dirs: Sequence[str | os.PathLike[str]] = (), plugin_options: Mapping[str, Any] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> CrossOSDaemonRuntime:
    """Boot a live cross-OS Recursion local daemon runtime on Windows, macOS, or Linux."""
    opt_out_win32_ecoqos()
    apply_win32_worker_qos(elevate_priority=False)
    selected_kind = select_transport_kind(transport)
    if sys.platform.startswith("linux") and selected_kind == TRANSPORT_LOOPBACK_AUTH:
        raise TransportRefused("linux_requires_unix_peercred_transport")
    state_path = Path(os.path.abspath(os.fspath(state_dir)))
    runtime_path = Path(os.path.abspath(os.fspath(runtime_dir)))
    hooks = _compose_crossos_hooks(workspace_roots=workspace_roots)
    kill_tree = CrossOSKillTree()
    daemon = CrossOSDaemon()
    starter = _CrossOSStarter(routes=routes, kill_tree=kill_tree)
    active_handler: list[Callable[[dict[str, Any], Any], dict[str, Any]] | None] = [None]

    def _dispatch_frame(message: dict[str, Any], conn: Any) -> dict[str, Any]:
        fn = active_handler[0]
        if fn is None:
            return {"ok": False, "error": {"code": "unavailable", "detail": "runtime_starting"}}
        return fn(message, conn)

    server = LocalControlServer(runtime_path, _dispatch_frame, transport=selected_kind, admit=_make_admit_predicate(starter))
    context = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=None, control=None,
        store=None, state_dir=state_path, clock=clock, closing=hooks.closing,
    )
    hostos_svc = registry = reconciler = control = None
    door = gui = hp_handler = plugin_host = engine_mcp_server = None
    gc_tuned: tuple[bool, bool] | bool = False
    timer_tuned = False

    def _cleanup() -> None:
        nonlocal gc_tuned, timer_tuned
        try:  # a secondary rollback failure never masks the startup error nor leaks kill-tree handles
            with contextlib.suppress(Exception): daemon.close()
            if engine_mcp_server is not None:
                with contextlib.suppress(Exception): engine_mcp_server.close()
            if reconciler is not None:
                with contextlib.suppress(Exception): reconciler.stop()
            if gui is not None:
                with contextlib.suppress(Exception): gui.__exit__(None, None, None)
            if hp_handler is not None and control is not None:
                with contextlib.suppress(Exception): control.unregister_control_method("host.persistence", hp_handler)
            with contextlib.suppress(Exception):
                teardown_composition(hooks=hooks, context=context, server=server, door=door,
                                     plugins=plugin_host, breaker=registry, hostos_svc=hostos_svc)
        finally:
            with contextlib.suppress(Exception): kill_tree.close()
            try:
                if timer_tuned:
                    timer_tuned = False
                    with contextlib.suppress(Exception): leave_daemon_timer_tuning()
            finally:
                if gc_tuned:
                    tuned, gc_tuned = gc_tuned, False
                    with contextlib.suppress(Exception): leave_daemon_runtime_tuning(tuned)

    try:
        gc_tuned = enter_daemon_runtime_tuning()
        timer_tuned = enter_daemon_timer_tuning()
        hostos_svc = start_composition_locks(
            server=server, hooks=hooks, context=context, runtime_dir=runtime_path, state_dir=state_path)
        verified_state = hostos_svc.status().get("state_dir")
        effective_state = Path(verified_state) if isinstance(verified_state, str) and verified_state else state_path
        registry = DurableLocalRunRegistry(effective_state, defer_ephemeral_runs=True)
        reconciler = CrossOSExitReconciler(registry, kill_tree, starter)
        starter.set_reconciler(reconciler)
        daemon.bind(registry, kill_tree, reconciler)
        starter._daemon_registry = daemon.registry
        api: ControlAPI = CrossOSControlAPI(registry, kill_tree, starter, time.time, confirm_timeout_s=confirm_timeout_s)
        plugin_host = build_crossos_plugin_host(
            effective_state, config_dir=config_dir, environ=environ, plugin_dirs=plugin_dirs, plugin_options=plugin_options,
        )
        control = CrossOSDaemonControl(
            api, registry, daemon, starter, effective_state,
            routes=dict(routes or {}), plugins=plugin_host, hooks=hooks, wired_engines=CROSSOS_WIRED_ENGINES,
        )
        _route_starter, engine_mcp_server = build_crossos_route_starter(
            state_dir=effective_state, runtime_dir=runtime_path, routes=routes, routes_config=routes_config,
            environ=environ, credentials=credentials, hooks=hooks, daemon=daemon, kill_tree=kill_tree,
            reconciler=reconciler, starter=starter, control=control, clock=clock, control_socket=server.path,
        )
        wire_crossos_inproc_fastpath(api, control, _route_starter)

        def _on_stop_settled(run_id: str) -> None:
            engine_mcp_server.revoke_grant(run_id)
            ans = {"code": "stopped", "run_id": run_id, "state": "stopped", "repeat": True}
            control._flight_observers.notify("run.stop", {"run_id": run_id}, ans)
            control._run_observers.notify("run.stop", {"run_id": run_id}, ans)

        reconciler.set_stop_settled_callback(_on_stop_settled)
        active_handler[0] = _make_control_handler(control, selected_kind, reconciler=reconciler)
        context.state_dir, context.registry = effective_state, daemon.registry
        context.control_registry, context.control = registry, control
        reconciler.adopt_on_startup()
        store = hooks.open_store(effective_state)
        context.store = store
        hooks.start_services(context)
        wire_crossos_plugin_security(hooks, plugin_host=plugin_host)
        reconciler.start()

        def _host_persistence_method(_method: str, params: Mapping[str, Any]) -> dict[str, Any]:
            from recursion_core.control.mcp._ext_computer_use import dispatch_host_persistence
            body = dict(params) if isinstance(params, Mapping) else {}
            body.setdefault("action", "status")
            return dispatch_host_persistence(body, status_provider=control.host_persistence_status)

        hp_handler = _host_persistence_method
        control.register_control_method("host.persistence", hp_handler, mutating=False)
        door = _LocalDeviceDoor(runtime_path)
        server.start()
        if selected_kind == TRANSPORT_UNIX or with_gui:
            door.publish()
        if with_gui:
            from recursion_core.daemon.gui import LoopbackGUI
            from recursion_core.gui.client import ControlClient
            from recursion_core.gui.hooks import bind_page
            gui_client = ControlClient(control.gui_transport)
            bind_page(gui_client, control, hooks)
            gui = LoopbackGUI(gui_client, door, port=gui_port)
            gui.__enter__()
        runtime = CrossOSDaemonRuntime(
            state_dir=effective_state, runtime_dir=runtime_path, hooks=hooks, context=context,
            control=control, daemon=daemon, server=server, hostos_svc=hostos_svc, store=store,
            gui=gui, door=door, kill_tree=kill_tree, run_registry=registry, reconciler=reconciler,
            host_persistence_handler=hp_handler, plugins=plugin_host, gc_tuned=gc_tuned, timer_tuned=timer_tuned,
        )
    except BaseException:
        _cleanup()
        raise
    runtime._engine_mcp_server = engine_mcp_server
    return runtime

def _doctor_platform() -> dict[str, Any]:
    norm, native_win = normalize_platform(sys.platform), is_native_win32()
    sim_win = os.name == "nt" and not native_win
    return _check_row(
        "platform.host",
        "warn" if sim_win else "ok",
        f"simulated windows environment ({sys.platform})" if sim_win else f"native {norm} host ({sys.platform})",
        {"sys_platform": sys.platform, "os_name": os.name, "normalized": norm, "native_win32": native_win},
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
    runtime_dir: str | os.PathLike[str] | None, *, environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    return _doctor_transport_impl(runtime_dir, native_win32=is_native_win32(), environ=environ)

def __getattr__(name: str) -> Any:  # PEP 562: HostDesktopBackend loads lazily and stays patchable
    if name != "HostDesktopBackend":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from recursion_core.hostos._computer_use_host import HostDesktopBackend
    return globals().setdefault(name, HostDesktopBackend)

def _doctor_desktop() -> dict[str, Any]:
    try:
        caps = __getattr__("HostDesktopBackend")(native_desktop=True).capabilities()
    except Exception as exc:  # noqa: BLE001
        return _check_row("host.desktop", "fail", f"desktop probe failed ({type(exc).__name__})",
                          {"display_available": False, "error": type(exc).__name__})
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
    if wal_affected: return _check_row("storage.event_store", "fail", "SQLite WAL bug prevents opening EventStore", data)
    if not lock_ready: return _check_row("storage.event_store", "warn", "OS file lock backend unavailable on simulated host", data)
    if state_dir is None: return _check_row("storage.event_store", "ok", f"EventStore ready ({lock_backend})", data)
    folder = os.path.abspath(os.fspath(state_dir))
    if is_native_win32() and os.path.basename(folder.rstrip("\\/")).casefold() != "recursion":
        candidate = os.path.join(folder, "Recursion", events_hooks.STORE_FILE)
    else: candidate = os.path.join(folder, events_hooks.STORE_FILE)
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

def run_crossos_doctor(state_dir: str | os.PathLike[str] | None = None,
                       runtime_dir: str | os.PathLike[str] | None = None, *,
                       environ: Mapping[str, str] | None = None) -> dict[str, Any]:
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
    "CROSSOS_LOCAL_PRINCIPAL", "CrossOSDaemonRuntime", "CrossOSEventStore", "DOCTOR_SCHEMA",
    "DurableLocalRunRegistry", "IsolatedProcess", "adopt_persisted_process", "cli_main",
    "compose_local_runtime", "format_doctor_text", "open_crossos_event_store", "run_crossos_doctor",
    "run_local_doctor_cli", "run_local_serve_cli", "spawn_isolated_process",
]

if __name__ == "__main__":
    sys.exit(cli_main())
