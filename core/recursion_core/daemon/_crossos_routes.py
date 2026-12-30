"""Secure route configuration and production local route/MCP composition."""

from __future__ import annotations

import json, os, stat, sys, threading, weakref
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
else:
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport import with_ping_health
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.routes import ConnectionBreaker, RouteService
from ._crossos_store import _get_win32_fs, _win32_atomic_write_result, _win32_atomic_write_result_rel, _win32_publish_result_file
from ._in_process_launcher import InProcessHandle, InProcessLoopLauncher, _win32_delete_and_close, in_process_run_id, is_in_process_engine
from ._local_transport import LocalControlServer
from ._mcp_grants import RunCallerGrantStore
from ._win32_qos import apply_win32_worker_qos
from .control_adapter import RouteStarter, RoutesUnreadable, StartRefused, _clear_result_temp, _discard_opened_result_temp, _wire_size

log = lazy_logger(__name__)

CROSSOS_WIRED_ENGINES = (
    "claude_code", "codex", "opencode", "grok", "grok_build", "antigravity",
    "gemini_cli", "cursor", "pi", "hermes", "devin", "recursion_loop",
)
_MAX_ROUTES_BYTES = 262144

def _read_win32_verified_routes_bytes(path: Path) -> bytes:
    """Open and read a Windows routes file via kernel handle with strict owner-SID + protected DACL verification."""
    import msvcrt
    from recursion_core.control_transport.errors import InsecureSocketPath, PlatformNotSupported
    from recursion_core.win32 import _api as wapi, paths as wpaths
    from ._local_endpoint import validate_single_name, win32_allowed_owners, win32_open_verified_dir

    full = os.path.abspath(os.fspath(path))
    directory = os.path.dirname(full)
    try:
        leaf = validate_single_name(os.path.basename(full))
        real, dir_h, sid, _sddl, is_native = win32_open_verified_dir(directory, create=False, repair=False)
    except (InsecureSocketPath, PlatformNotSupported, wpaths.Win32Refused) as exc:
        if str(exc) == "endpoint_dir_missing":
            raise RoutesUnreadable("routes_missing") from None
        raise RoutesUnreadable("routes_permissions_refused") from None
    allowed_owners = win32_allowed_owners(real, sid, is_native=is_native)
    file_h: object | None = None
    try:
        status, fh = wapi._nt_open(
            dir_h, leaf, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN, wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL)
        if fh is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                raise RoutesUnreadable("routes_missing")
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise RoutesUnreadable("routes_not_regular")
            raise RoutesUnreadable("routes_permissions_refused")
        file_h = fh
        seen = real.describe(file_h)
        if seen.is_reparse:
            raise RoutesUnreadable("routes_permissions_refused")
        if seen.is_dir:
            raise RoutesUnreadable("routes_not_regular")
        if ((seen.owner or "").upper() not in allowed_owners or real.links(file_h) != 1
                or not real.local_volume(file_h) or not wpaths.user_only_dacl(seen.dacl, sid)):
            raise RoutesUnreadable("routes_permissions_refused")
        fd = msvcrt.open_osfhandle(file_h, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        file_h = None
        with os.fdopen(fd, "rb") as stream:
            if os.fstat(stream.fileno()).st_size > _MAX_ROUTES_BYTES:
                raise RoutesUnreadable("routes_too_large")
            raw = stream.read(_MAX_ROUTES_BYTES + 1)
        if len(raw) > _MAX_ROUTES_BYTES:
            raise RoutesUnreadable("routes_too_large")
        return raw
    except wpaths.Win32Refused:
        raise RoutesUnreadable("routes_permissions_refused") from None
    finally:
        if file_h is not None:
            real.release_handle(file_h)
        real.release_handle(dir_h)

def _fallback_engines(route):
    limits = route.get("limits")
    items = limits.get("fallback", []) if isinstance(limits, Mapping) else []
    if not isinstance(items, list) or not all(isinstance(f, Mapping) and isinstance(f.get("engine"), str)
                                              and f["engine"].strip() for f in items):
        raise RoutesUnreadable("invalid_fallback")
    return [f["engine"] for f in items]

def load_crossos_routes(path, *, wired_engines=CROSSOS_WIRED_ENGINES) -> dict[str, dict[str, Any]]:
    path = Path(path)
    try:
        if is_native_win32():
            raw = _read_win32_verified_routes_bytes(path)
        elif hasattr(os, "geteuid"):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or getattr(info, "st_reparse_tag", 0):
                raise RoutesUnreadable("routes_not_regular")
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise RoutesUnreadable("routes_permissions_refused")
            if info.st_size > _MAX_ROUTES_BYTES:
                raise RoutesUnreadable("routes_too_large")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise RoutesUnreadable("routes_changed")
                raw = stream.read(_MAX_ROUTES_BYTES + 1)
            if len(raw) > _MAX_ROUTES_BYTES:
                raise RoutesUnreadable("routes_too_large")
        else:
            raise RoutesUnreadable("routes_permissions_refused")
        if path.suffix.lower() == ".toml":
            import tomllib
            data = tomllib.loads(raw.decode("utf-8"))
        else:
            data = json.loads(raw, object_pairs_hook=_json_object)
    except (OSError, UnicodeError, ValueError) as exc:
        raise RoutesUnreadable(f"routes_unreadable:{type(exc).__name__}") from None
    from ._fleet_compose import parse_routes_data
    parsed = parse_routes_data(data, wired_engines=wired_engines, default_wired=CROSSOS_WIRED_ENGINES, error_cls=RoutesUnreadable)
    for entry in parsed.values():
        _fallback_engines(entry["route"])
    return parsed

def resolve_routes_config_path(state_dir: Path, routes_config: str | os.PathLike[str] | None) -> Path | None:
    path = Path(routes_config) if routes_config is not None else Path(state_dir) / "routes.toml"
    try:
        path.lstat()
    except FileNotFoundError:
        if routes_config is None:
            return None
        raise RoutesUnreadable("routes_missing") from None
    except OSError:
        raise RoutesUnreadable("routes_unreadable") from None
    return path

def ensure_default_recursion_loop_route(parsed_routes, *, environ=None):
    env = os.environ if environ is None else environ
    entry = parsed_routes.get("recursion_loop")
    if isinstance(entry, Mapping) and callable(entry.get("starter")):
        return parsed_routes
    route = {"engine": "recursion_loop", "model": env.get("RECURSION_LOOP_MODEL") or "local-default",
             "connection": {"kind": "subscription", "id": "local:recursion_loop"}, "inject_mcp": True}
    for key in ("endpoint", "local_engine", "serving_profile"):
        val = env.get("RECURSION_LOOP_" + key.upper())
        if val:
            route[key] = val
    if isinstance(entry, Mapping) and isinstance(entry.get("route"), Mapping):
        route.update(entry["route"])
    parsed_routes["recursion_loop"] = {"route": route, "deadline_s": (entry or {}).get("deadline_s", 120.0)}
    return parsed_routes

def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_key:{k}")
        out[k] = v
    return out

class _LazyEngineMcpServer:
    """Starts the dedicated scoped engine-MCP endpoint on first RouteStarter launch."""

    def __init__(self, factory, path: str, *, grants: RunCallerGrantStore | None = None) -> None:
        self._factory, self.path, self._grants = factory, path, grants
        self._on_close = self._server = None
        self._lock = threading.Lock()
        self._closed = False

    def ensure_started(self) -> str:
        with self._lock:
            if self._closed:
                raise RuntimeError("engine_mcp_server_closed")
            if self._server is None:
                srv = self._factory()
                srv.start()
                self._server = srv
            return str(self._server.path)

    def revoke_grant(self, run_id: str) -> None:
        if self._grants is not None:
            self._grants.revoke(run_id)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            srv, self._server = self._server, None
            on_close, self._on_close = self._on_close, None
        if callable(on_close):
            with suppress(Exception): on_close()
        if self._grants is not None:
            self._grants.clear()
        if srv is not None:
            srv.close()

class _LazyRouteAdapter:
    """Thread-safe proxy that builds its engine adapter on first use; an unused proxy closes as a no-op."""

    def __init__(self, build_fn, *, supports_prepare: bool) -> None:
        self._build_fn, self._supports_prepare = build_fn, supports_prepare
        self._lock = threading.Lock()  # guards _adapter/_closed; never held across _build_fn()
        self._build_lock = threading.Lock()  # serializes construction so at most one build runs
        self._adapter: Any = None
        self._closed = False

    def _ensure(self) -> Any:
        with self._lock:
            if self._closed:
                raise RuntimeError("route_adapter_closed")
            if self._adapter is not None:
                return self._adapter
        with self._build_lock:
            with self._lock:
                if self._closed:
                    raise RuntimeError("route_adapter_closed")
                if self._adapter is not None:
                    return self._adapter
            built = self._build_fn()
            with self._lock:
                if not self._closed:
                    self._adapter = built
                    return built
                discard = built
        # close() won the race while building: never publish; close the orphan outside all locks.
        close_fn = getattr(discard, "close", None)
        if callable(close_fn):
            close_fn()
        raise RuntimeError("route_adapter_closed")

    def run(self, request: dict, deadline_at: float) -> dict:
        return self._ensure().run(request, deadline_at)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            adapter, self._adapter = self._adapter, None
        if adapter is None:
            return
        close_fn = getattr(adapter, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        # Only reached for names not set in __init__ or defined on the class.
        if name.startswith("__") or (name == "prepare_run" and not self._supports_prepare):
            raise AttributeError(name)
        return getattr(self._ensure(), name)

class _BoundScopedMcpAPI:
    """Per-run bound facade forwarding in-process MCP calls under a verified ``caller_run_id``."""

    __slots__ = ("_parent", "_run_id")

    def __init__(self, parent: _ScopedMcpAPI, run_id: str) -> None:
        self._parent, self._run_id = parent, run_id

    @property
    def _mcp_provider(self):
        return self._parent._mcp_provider

    def call(self, method: str, params=None) -> dict[str, Any]:
        return self._parent.call_as(self._run_id, method, params)

class _ScopedMcpAPI:
    """Local MCP capabilities with daemon-authoritative per-run grant lineage enforcement."""

    def __init__(self, control, *, lineage: Any = None,
                 grants: RunCallerGrantStore | None = None) -> None:
        self._control, self._grants, self._initial_lineage = control, grants, lineage
        self._handler, self._lock = None, threading.Lock()

    @property
    def _engine_handler(self):
        from ._mcp_endpoint import EngineMcpHandler, RunLineageStore
        with self._lock:
            if self._handler is None:
                lineage = self._initial_lineage
                if lineage is None:
                    lineage = RunLineageStore(grants=self._grants)
                self._handler = EngineMcpHandler(self._control, lineage=lineage)
            return self._handler

    @property
    def _lineage(self):
        return self._engine_handler.lineage

    @property
    def _mcp_provider(self):
        return getattr(self._control, "_mcp_provider", None)

    def for_run(self, run_id: str) -> _BoundScopedMcpAPI:
        return _BoundScopedMcpAPI(self, run_id)

    def call(self, method, params=None):
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS, requires_caller_grant
        if method not in ENGINE_MCP_ALLOWED_METHODS or requires_caller_grant(method, params := dict(params or {})):
            return {"code": "scope_refused", "detail": "caller_lineage_unavailable"}
        return self._control._answer(method, params, 0, control_hooks.OWNER)

    def call_as(self, caller_run_id: str, method: str, params=None) -> dict[str, Any]:
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS
        if type(caller_run_id) is not str or not caller_run_id:
            return {"code": "scope_refused", "detail": "caller_lineage_unavailable"}
        if self._grants is not None and not self._grants.is_active(caller_run_id):
            return {"code": "scope_refused", "detail": "caller_grant_revoked"}
        if method not in ENGINE_MCP_ALLOWED_METHODS:
            return {"code": "scope_refused", "detail": "method_not_admitted_on_engine_mcp_socket"}
        resp = self._engine_handler._handle_run_scoped(caller_run_id, method, dict(params or {}), 0)
        if resp.get("ok"):
            return resp["result"]
        detail = str((resp.get("error") or {}).get("detail") or "scope_refused")
        return {"code": "scope_refused", "detail": detail}

    def handle(self, message, _conn):
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS, requires_caller_grant
        if not isinstance(message, Mapping) or message.get("op") != "control" or "relayed_for" in message:
            return {"ok": False, "error": {"code": "scope_refused"}}
        method, params = message.get("method"), message.get("params")
        if not isinstance(method, str) or not isinstance(params, (dict, type(None))):
            return {"ok": False, "error": {"code": "request_invalid"}}
        raw_grant = message.get("caller_grant")
        if raw_grant is not None:
            caller_run_id = self._grants.resolve(raw_grant) if self._grants is not None else None
            if caller_run_id is None:
                return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_grant_invalid_or_revoked"}}
            if method not in ENGINE_MCP_ALLOWED_METHODS:
                return {"ok": False, "error": {"code": "scope_refused", "detail": "method_not_admitted_on_engine_mcp_socket"}}
            reserved = _wire_size(message["id"]) + len(',"id":') if "id" in message else 0
            return self._engine_handler._handle_run_scoped(caller_run_id, method, params, reserved)
        if method not in ENGINE_MCP_ALLOWED_METHODS or requires_caller_grant(method, params):
            return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_lineage_unavailable"}}
        return {"ok": True, "result": self.call(method, params)}

def _clone_json_value(value: Any) -> Any:
    t = type(value)
    if t is str or t is int or t is float or t is bool or value is None:
        return value
    if t is dict:
        return {k: _clone_json_value(v) for k, v in value.items()}
    if t is list:
        return [_clone_json_value(item) for item in value]
    return json.loads(json.dumps(value))

class _WorkerSlot:
    __slots__ = ("wake", "task")

    def __init__(self) -> None:
        self.wake = threading.Semaphore(0)
        self.task: tuple[Any, tuple[Any, ...]] | None = None

class _RouteWorkerPool:
    """Bounded warm daemon worker pool eliminating per-run OS CreateThread spikes."""

    def __init__(self, *, max_idle: int = 4, idle_timeout_s: float = 30.0) -> None:
        self._max_idle, self._idle_timeout_s = max_idle, idle_timeout_s
        self._lock = threading.Lock()
        self._idle: list[_WorkerSlot] = []
        self._closed = False

    def submit(self, fn, *args) -> None:
        with self._lock:
            if self._closed:
                raise RuntimeError("route_worker_pool_closed")
            if self._idle:
                slot = self._idle.pop()
                slot.task = (fn, args)
                slot.wake.release()
                return
        threading.Thread(target=self._run, args=(fn, args), name="recursion-route-worker", daemon=True).start()

    def _run(self, first_fn, first_args) -> None:
        try:
            apply_win32_worker_qos(elevate_priority=True)
        except Exception:  # Scheduling hints must never cost the first job.
            pass
        fn, args = first_fn, first_args
        slot = _WorkerSlot()
        while True:
            fn(*args)
            fn, args = None, ()
            with self._lock:
                if self._closed or len(self._idle) >= self._max_idle:
                    return
                slot.task = None
                self._idle.append(slot)
            slot.wake.acquire(timeout=self._idle_timeout_s)
            with self._lock:
                if slot.task is not None:
                    fn, args = slot.task
                    slot.task = None
                    continue
                if slot in self._idle:
                    self._idle.remove(slot)
                return

    def close(self) -> None:
        with self._lock:
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
        for slot in idle:
            slot.wake.release()

class _CrossOSRouteStarter(RouteStarter):
    """``RouteStarter`` with warm in-process workers, failed-start grant revocation, and fast ephemeral results."""

    def __init__(self, *args, grants: RunCallerGrantStore | None = None, inproc_launcher=None, control=None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._grants, self._inproc_launcher, self._control = grants, inproc_launcher, control
        self._worker_pool = _RouteWorkerPool(max_idle=4, idle_timeout_s=30.0)
        weakref.finalize(self, self._worker_pool.close)

    @property
    def _control(self):
        ref = self._control_ref
        return ref() if isinstance(ref, weakref.ReferenceType) else ref

    @_control.setter
    def _control(self, value) -> None:
        # DaemonControl owns the starter. Keep the return link weak.
        try:
            self._control_ref = weakref.ref(value) if value is not None else None
        except TypeError:  # Some test stubs do not support weak references.
            self._control_ref = value

    def close(self) -> None:
        self._control = None
        self._worker_pool.close()

    def _start_in_process(self, params: Mapping[str, Any]) -> dict[str, str]:
        request, ws_dir = self._route_request(params, _clone_json_value)
        run_id = request["request_id"]
        from ._run_context import RunContext, bound_run
        ctx = RunContext(run_id, breaker=self._breaker, working_directory=ws_dir)
        ctx._inproc_durable = self._query_durable_inproc(run_id)  # stop_pending can clear the registry flag
        self._claim_run(ctx)
        complete_fn = None
        try:
            if self._inproc_launcher is not None:
                self._inproc_launcher.begin_pre_prep(run_id)
            if type(self._service) is RouteService:
                with bound_run(ctx):
                    early_res, complete_fn = self._service.prepare_in_process(request)
                if early_res is not None:
                    with self._lock:
                        self._active.pop(run_id, None)
                    if self._inproc_launcher is not None:
                        self._inproc_launcher.discard_pre_prep(run_id)
                    raise self._refuse(run_id, str(early_res.get("code") or "engine_exited"), str(early_res.get("detail") or ""))
            if complete_fn is not None:
                self._worker_pool.submit(self._drive_prepared, ctx, complete_fn)
                if ctx.cgroup is not None:
                    return {"cgroup": ctx.cgroup}
            else:
                self._worker_pool.submit(self._drive, ctx, request)
        except StartRefused:
            raise
        except BaseException as exc:
            if callable(complete_fn):
                with suppress(Exception): complete_fn(abort=True)
            if self._inproc_launcher is not None:
                self._inproc_launcher.discard_pre_prep(run_id)
            with self._lock:
                self._active.pop(run_id, None)
                if isinstance(exc, Exception):
                    self.failures[run_id] = {"code": "worker_start_failed", "detail": type(exc).__name__}
            if isinstance(exc, Exception):
                raise StartRefused("worker_start_failed", type(exc).__name__) from None
            raise
        return self._wait_for_launch(ctx, getattr(self._inproc_launcher, "discard_pre_prep", None))

    def __call__(self, params):
        rid = params.get("run_id") if isinstance(params, Mapping) else None
        if isinstance(rid, str) and rid and self.active(rid):
            raise self._refuse(rid, "start_in_flight", "")
        try:
            if isinstance(params, Mapping) and is_in_process_engine(params.get("engine")):
                return self._start_in_process(params)
            return super().__call__(params)
        except BaseException:
            if self._grants is not None and isinstance(rid, str) and rid and not self.active(rid):
                self._grants.revoke(rid)
            raise

    def is_inproc_publishing(self, run_id: str) -> bool:
        with self._lock:
            ctx = self._active.get(run_id)
        if ctx is None or bool(getattr(ctx, "_publish_failed_marked", False)):
            return False
        proc = getattr(ctx, "process", None)
        return isinstance(proc, InProcessHandle) and not bool(getattr(proc, "_result_written", False))

    def _query_durable_inproc(self, run_id) -> bool:
        try:
            reg = getattr(getattr(self._daemon, "registry", None), "_registry", None) or getattr(self._daemon, "_registry", None)
            fn = getattr(reg, "is_durable_inproc", None)
            return bool(fn(run_id)) if callable(fn) else False
        except Exception:
            return False

    def _is_durable_inproc_ctx(self, ctx) -> bool:
        durable = getattr(ctx, "_inproc_durable", None)
        return bool(durable) if durable is not None else self._query_durable_inproc(ctx.run_id)

    def _is_in_process_ctx(self, ctx) -> bool:
        return (ctx is not None and isinstance(ctx.process, InProcessHandle)
                and in_process_run_id(ctx.cgroup) == ctx.run_id)

    def _keep_unpublished_result(self, ctx):
        return not self._is_in_process_ctx(ctx) or self._is_durable_inproc_ctx(ctx)

    def _on_result_publish_failed(self, run_id):
        marked = False
        try:
            try:
                mark_failed = getattr(self._inproc_launcher, "mark_publish_failed", None)
                marked = callable(mark_failed) and mark_failed(run_id) is not False
            except Exception:
                log.exception("launcher could not mark publication failure for %s", run_id)
            if not marked:
                try:
                    state_fn = getattr(getattr(self._daemon, "registry", None), "state", None)
                    if callable(state_fn):
                        state_fn(run_id, "terminated", "result_publish_failed")
                except KeyError:
                    pass
                except Exception:
                    log.exception("registry could not mark publication failure for %s", run_id)
            if marked:
                with self._lock:
                    ctx = self._active.get(run_id)
                if ctx is not None:
                    ctx._publish_failed_marked = True  # only after sticky failure is observable (Dekker order)
        finally:
            try:
                if self._grants is not None:
                    self._grants.revoke(run_id)
            except Exception:  # noqa: BLE001
                log.exception("caller grant revocation for %s failed", run_id)
        control = self._control
        if control is None:
            return
        run = {"run_id": run_id}
        try:
            lookup = getattr(getattr(control, "registry", None), "get", None)
            if callable(lookup):
                run.update(lookup(run_id) or {})
        except Exception:
            log.debug("control record unavailable for %s", run_id, exc_info=True)
        run["state"] = "ended"
        run["observed"] = dict(run.get("observed") or {}, state="terminated", detail="result_publish_failed")
        run.pop("result", None)
        run.pop("output", None)
        # The lazy workspace service skips status events before its first run.start.
        hooks = getattr(control, "_hooks", None)
        if hooks is not None:
            try:
                from recursion_core.workspace.hooks import service_of
                service = service_of(hooks)
                if service.ready:
                    service._ensure_flight()
            except KeyError:
                pass  # No workspace service in this composition.
            except Exception:
                log.exception("could not prepare flight observer for %s", run_id)
        for name in ("_run_observers", "_flight_observers"):
            try:
                getattr(control, name).notify("run.status", {"run_id": run_id}, {"code": "ok", "run": run})
            except Exception:
                log.exception("could not notify %s of publication failure for %s", name, run_id)

    def _publish_win32_inproc(self, ctx, path, raw) -> bool:
        from ._win32_result_publish import RenameCapableTempFile
        use_hardlink = self._is_durable_inproc_ctx(ctx)
        launcher = self._inproc_launcher if self._inproc_launcher is not None else getattr(self, "_launcher", None)
        pool = getattr(launcher, "_slot_pool", None)
        begin, end = getattr(pool, "begin_publish", None), getattr(pool, "end_publish", None)
        release_debt = getattr(pool, "release_debt", None)
        dir_h = tmp_h = close_exc = None
        entered = tmp_consumed = ok = False

        def consume_tmp():
            nonlocal tmp_consumed
            tmp_consumed = True
            return tmp_h

        try:
            if callable(begin) and callable(end):
                begin()
                entered = True
            try:
                dir_h, tmp_h = ctx.process.take_result_handles()
                if tmp_h is not None and (dir_h is None or (use_hardlink and isinstance(tmp_h, RenameCapableTempFile))):
                    _win32_delete_and_close(consume_tmp())
                    tmp_h = None
                if dir_h is None:
                    return _win32_atomic_write_result(path, raw, publish_hardlink=use_hardlink)
                ok = _win32_atomic_write_result_rel(
                    dir_h, raw, preopened_tmp=consume_tmp(), path=path, publish_hardlink=use_hardlink,
                )
            finally:
                if dir_h is not None:
                    try:
                        dir_closed = bool(_get_win32_fs()["k32"].CloseHandle(dir_h))
                    except BaseException as exc:
                        dir_closed = False
                        if not isinstance(exc, Exception):
                            close_exc = exc
                    if ok and not dir_closed:
                        log.warning("result for %s committed but directory close failed", ctx.run_id)
                        if close_exc is not None:
                            ctx.process._result_written = ctx._publish_ok = True
                    if close_exc is not None:
                        raise close_exc
            return ok
        finally:
            try:
                if tmp_h is not None and not tmp_consumed:
                    _win32_delete_and_close(tmp_h)
            finally:
                try:
                    if entered:
                        end()
                finally:
                    if callable(release_debt):
                        release_debt(ctx.run_id)

    def _record_result(self, run_id, result) -> bool:
        with self._lock:
            ctx = self._active.get(run_id)
        is_inproc = self._is_in_process_ctx(ctx)
        keep_unpublished = self._keep_unpublished_result(ctx)
        native_win32 = is_native_win32()
        if not is_inproc and not native_win32:
            return super()._record_result(run_id, result)
        opened = False
        try:
            path = self._state / "runs" / run_id / "result.json"
            tmp = path.with_name("result.json.tmp")
            if not is_inproc:
                _clear_result_temp(tmp)
                fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
                opened = True
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(result, handle, sort_keys=True)
                    handle.flush()
                    os.fsync(handle.fileno())
                _win32_publish_result_file(tmp, path)
                opened = False
                return True
            raw = json.dumps(result, sort_keys=True).encode("utf-8")
            if native_win32:
                ok = self._publish_win32_inproc(ctx, path, raw)
            else:
                durable = self._is_durable_inproc_ctx(ctx)
                _clear_result_temp(tmp)
                fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
                opened = True
                try:
                    view = memoryview(raw)
                    while view:
                        n = os.write(fd, view)
                        if n <= 0:
                            raise OSError("short_result_write")
                        view = view[n:]
                    if durable:
                        os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(tmp, path)
                opened = False
                if durable and hasattr(os, "O_DIRECTORY"):
                    folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
                    try:
                        os.fsync(folder)
                    finally:
                        os.close(folder)
                ok = True
            if ok:
                ctx.process._result_written = True
                return True
            log.error("route result for %s was not written (Win32PublishError)", run_id)
        except Exception as exc:  # An in-process publication error must never trigger a retry by pathname.
            if not is_inproc and not isinstance(exc, (OSError, TypeError, ValueError)):
                raise
            log.error("route result for %s was not written (%s)", run_id, type(exc).__name__)
        finally:
            if opened:
                _discard_opened_result_temp(tmp)
        if keep_unpublished:
            with self._lock:
                self.results[run_id] = result
        return False

def _lazy_grok_build_factory(launcher, clock, credentials, environ, **options):
    from recursion_core.routes import driver_hooks

    return driver_hooks._make_cli_fleet_factory("grok_build")(launcher, clock, credentials, environ, **options)

def build_crossos_route_starter(*, state_dir, runtime_dir, routes, routes_config, environ, credentials,
                                hooks, daemon, kill_tree, reconciler, starter, control, clock, control_socket):
    env = dict(os.environ if environ is None else environ)
    path = resolve_routes_config_path(Path(state_dir), routes_config)
    parsed = load_crossos_routes(path) if path is not None else {}
    parsed.update(dict(routes or {}))
    ensure_default_recursion_loop_route(parsed, environ=env)
    configured = {k: v for k, v in parsed.items()
                  if isinstance(v, dict) and isinstance(v.get("route"), dict)
                  and "deadline_s" in v and not callable(v.get("starter"))}
    grants = RunCallerGrantStore()
    scoped_api = _ScopedMcpAPI(control, grants=grants)
    mcp_name = "mcp.endpoint.json" if os.name == "nt" else "mcp.sock"
    socket_path = os.path.join(os.path.abspath(os.fspath(runtime_dir)), mcp_name)
    server = _LazyEngineMcpServer(lambda: LocalControlServer(runtime_dir, with_ping_health(scoped_api.handle), name=mcp_name),
                                  socket_path, grants=grants)
    try:
        if credentials is None:
            def credentials(_connection, _name):
                raise KeyError("credential_not_supplied")
        engines = hooks.engines
        factories = dict(getattr(engines, "iter_raw_items", engines.items)())
        factories["grok_build"] = _lazy_grok_build_factory
        for engine, entry in configured.items():
            for name in (engine, *_fallback_engines(entry["route"])):
                if name not in factories:
                    raise RoutesUnreadable(f"engine_not_wired:{name}")
        adapters, inproc_launcher = {}, None
        if configured:
            from ._fleet_compose import _entry_option
        for engine, factory in factories.items():
            entry = configured.get(engine)
            if engine == "recursion_loop":
                launcher = InProcessLoopLauncher(engine, daemon=daemon, manager=daemon.manager, state_dir=state_dir,
                                                 cache_runs_handle=True)
                inproc_launcher = launcher
                options = {k: _entry_option(entry, k) for k in ("endpoint", "local_engine", "serving_profile", "max_turns")
                           if _entry_option(entry, k) is not None} if isinstance(entry, Mapping) else {}
                eager = bool(options)
                options.update(mcp_api=scoped_api, mcp_socket=socket_path)
            else:
                launcher = None
                options = {"binary": entry["binary"]} if isinstance(entry, Mapping) and entry.get("binary") else {}
                keys = {"pi": ("wrapper",), "hermes": ("wrapper",), "cursor": ("wrapper", "pin"),
                        "antigravity": ("antigravity_pin", "pin")}.get(engine)
                if entry and keys and (value := _entry_option(entry, *keys)) is not None:
                    options[keys[-1]] = value
                eager = bool(options)

            def _make_adapter(engine=engine, factory=factory, launcher=launcher, options=options):
                if launcher is None:
                    from ._crossos_launcher import CrossOSProcessLauncher
                    launcher = CrossOSProcessLauncher(engine, daemon, state_dir, kill_tree=kill_tree,
                                                      reconciler=reconciler, starter=starter)
                if factory is None:
                    factory = engines.factory_for(engine)
                return factory(launcher, clock, credentials, env, **options)

            # Validate operator options eagerly. Only the daemon MCP defaults are free.
            if eager:
                adapters[engine] = _make_adapter()
            else:
                adapters[engine] = _LazyRouteAdapter(_make_adapter, supports_prepare=(engine == "recursion_loop"))
        service = RouteService(adapters, ConnectionBreaker(clock), clock)
        route_starter = _CrossOSRouteStarter(
            service, configured, daemon, state_dir, environ=env, grants=grants, inproc_launcher=inproc_launcher, control=control,
        )
        def _close_route_resources() -> None:
            route_starter.close()
            if inproc_launcher is not None:
                inproc_launcher.close()

        server._on_close = _close_route_resources
        route_starter.configure_mcp(engine_mcp_socket=socket_path, control_socket=control_socket,
                                    lineage_provider=lambda: scoped_api._lineage, grants=grants)
        route_starter.add_result_observer(grants.revoke_result)
        route_starter.add_result_observer(starter.record_result_and_notify)
        starter._routes, starter._route_starter = parsed, route_starter
        starter._ensure_engine_mcp, starter._revoke_grant = server.ensure_started, grants.revoke
        starter._state_dir = Path(state_dir)

        def _revoke_on_stop(method: str, _params: Any, answer: Mapping[str, Any]) -> None:
            if method == "run.stop" and isinstance(answer, Mapping) and answer.get("code") in ("stopped", "pending", "stopping"):
                rid = answer.get("run_id")
                if isinstance(rid, str) and rid:
                    grants.revoke(rid)

        control.add_run_observer(_revoke_on_stop)
        control._routes = parsed
        return route_starter, server
    except BaseException:
        server.close()
        raise
