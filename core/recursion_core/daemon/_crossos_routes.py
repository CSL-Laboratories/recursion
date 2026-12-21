"""Secure route configuration and production local route/MCP composition."""

from __future__ import annotations

import json
import logging
import os
import stat
import threading
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport import with_ping_health
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.routes import ConnectionBreaker, RouteService, driver_hooks
from ._crossos_launcher import CrossOSProcessLauncher
from ._fleet_compose import _entry_option, parse_routes_data
from ._in_process_launcher import InProcessHandle, InProcessLoopLauncher, in_process_run_id
from ._local_transport import LocalControlServer
from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS, EngineMcpHandler, RunLineageStore
from ._mcp_grants import RunCallerGrantStore
from .control_adapter import (
    RouteStarter, RoutesUnreadable, _clear_result_temp, _discard_opened_result_temp, _wire_size,
)

log = logging.getLogger(__name__)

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
            dir_h, leaf,
            wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL,
        )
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
        if (seen.owner or "").upper() not in allowed_owners:
            raise RoutesUnreadable("routes_permissions_refused")
        if real.links(file_h) != 1 or not real.local_volume(file_h):
            raise RoutesUnreadable("routes_permissions_refused")
        if not wpaths.user_only_dacl(seen.dacl, sid):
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
        data = tomllib.loads(raw.decode("utf-8")) if path.suffix.lower() == ".toml" else json.loads(raw, object_pairs_hook=_json_object)
    except (OSError, UnicodeError, ValueError) as exc:
        raise RoutesUnreadable(f"routes_unreadable:{type(exc).__name__}") from None
    return parse_routes_data(data, wired_engines=wired_engines,
                             default_wired=CROSSOS_WIRED_ENGINES, error_cls=RoutesUnreadable)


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
        self._factory, self.path = factory, path
        self._grants = grants
        self._lock = threading.Lock()
        self._server = None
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
        if self._grants is not None:
            self._grants.clear()
        if srv is not None:
            srv.close()


class _BoundScopedMcpAPI:
    """Per-run bound facade forwarding in-process MCP calls under a verified ``caller_run_id``."""

    __slots__ = ("_parent", "_run_id")

    def __init__(self, parent: _ScopedMcpAPI, run_id: str) -> None:
        self._parent = parent
        self._run_id = run_id

    @property
    def _mcp_provider(self):
        return self._parent._mcp_provider

    def call(self, method: str, params=None) -> dict[str, Any]:
        return self._parent.call_as(self._run_id, method, params)


class _ScopedMcpAPI:
    """Local MCP capabilities with daemon-authoritative per-run grant lineage enforcement."""

    def __init__(self, control, *, lineage: RunLineageStore | None = None,
                 grants: RunCallerGrantStore | None = None) -> None:
        self._control = control
        self._lineage = lineage if lineage is not None else RunLineageStore()
        self._grants = grants
        self._engine_handler = EngineMcpHandler(control, lineage=self._lineage)

    @property
    def _mcp_provider(self):
        return getattr(self._control, "_mcp_provider", None)

    def for_run(self, run_id: str) -> _BoundScopedMcpAPI:
        return _BoundScopedMcpAPI(self, run_id)

    def call(self, method, params=None):
        if method not in ENGINE_MCP_ALLOWED_METHODS or method in ("run.start", "run.stop", "subagent.spawn"):
            return {"code": "scope_refused", "detail": "caller_lineage_unavailable"}
        return self._control._answer(method, dict(params or {}), 0, control_hooks.OWNER)

    def call_as(self, caller_run_id: str, method: str, params=None) -> dict[str, Any]:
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
        if not isinstance(message, Mapping) or message.get("op") != "control" or "relayed_for" in message:
            return {"ok": False, "error": {"code": "scope_refused"}}
        method = message.get("method")
        params = message.get("params")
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
        if method not in ENGINE_MCP_ALLOWED_METHODS or method in ("run.start", "run.stop", "subagent.spawn"):
            return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_lineage_unavailable"}}
        return {"ok": True, "result": self.call(method, params)}


class _CrossOSRouteStarter(RouteStarter):
    """``RouteStarter`` with failed-start grant revocation and non-fsync ephemeral in-process results."""

    def __init__(self, *args, grants: RunCallerGrantStore | None = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._grants = grants

    def __call__(self, params):
        rid = params.get("run_id") if isinstance(params, Mapping) else None
        if isinstance(rid, str) and rid and self.active(rid):
            raise self._refuse(rid, "start_in_flight", "")
        try:
            return super().__call__(params)
        except BaseException:
            if self._grants is not None and isinstance(rid, str) and rid and not self.active(rid):
                self._grants.revoke(rid)
            raise

    def _record_result(self, run_id, result):
        with self._lock:
            ctx = self._active.get(run_id)
        is_ephemeral_inproc = (
            ctx is not None
            and isinstance(ctx.process, InProcessHandle)
            and in_process_run_id(ctx.cgroup) == run_id
        )
        if not is_ephemeral_inproc:
            super()._record_result(run_id, result)
            return
        tmp = None
        opened = False
        try:
            path = self._state / "runs" / run_id / "result.json"
            tmp = path.with_name("result.json.tmp")
            _clear_result_temp(tmp)
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            opened = True
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(result, handle, sort_keys=True)
                handle.flush()
            os.replace(tmp, path)
        except (OSError, TypeError, ValueError) as exc:
            log.error("route result for %s was not written (%s)", run_id, type(exc).__name__)
            if opened:
                _discard_opened_result_temp(tmp)
            with self._lock:
                self.results[run_id] = result


def build_crossos_route_starter(*, state_dir, runtime_dir, routes, routes_config, environ, credentials,
                                hooks, daemon, kill_tree, reconciler, starter, control, clock,
                                control_socket):
    env = dict(os.environ if environ is None else environ)
    path = resolve_routes_config_path(Path(state_dir), routes_config)
    parsed = load_crossos_routes(path) if path is not None else {}
    # Preserve callable and display-only entries; only complete route records reach RouteStarter.
    parsed.update(dict(routes or {}))
    ensure_default_recursion_loop_route(parsed, environ=env)
    configured = {k: v for k, v in parsed.items()
                  if isinstance(v, dict) and isinstance(v.get("route"), dict)
                  and "deadline_s" in v and not callable(v.get("starter"))}
    grants = RunCallerGrantStore()
    lineage = RunLineageStore(grants=grants)
    scoped_api = _ScopedMcpAPI(control, lineage=lineage, grants=grants)
    mcp_name = "mcp.endpoint.json" if os.name == "nt" else "mcp.sock"
    socket_path = os.path.join(os.path.abspath(os.fspath(runtime_dir)), mcp_name)
    # Always serve engine MCP behind scoped_api on every OS: CrossOSProcessLauncher runs
    # engines outside systemd cgroup slices, so peer cgroup lineage is unavailable on Linux.
    server = _LazyEngineMcpServer(
        lambda: LocalControlServer(runtime_dir, with_ping_health(scoped_api.handle), name=mcp_name),
        socket_path,
        grants=grants,
    )
    try:
        if credentials is None:
            def credentials(_connection, _name):
                raise KeyError("credential_not_supplied")
        factories = dict(hooks.engines.items())
        factories["grok_build"] = driver_hooks._make_cli_fleet_factory("grok_build")
        for engine, entry in configured.items():
            if engine not in factories:
                raise RoutesUnreadable(f"engine_not_wired:{engine}")
            limits = entry.get("route", {}).get("limits")
            for fb in (limits.get("fallback") if isinstance(limits, Mapping) else ()) or ():
                if isinstance(fb, Mapping) and fb.get("engine") not in factories:
                    raise RoutesUnreadable(f"engine_not_wired:{fb.get('engine')}")
        adapters = {}
        for engine, factory in factories.items():
            entry = configured.get(engine)
            if engine == "recursion_loop":
                launcher = InProcessLoopLauncher(engine, daemon=daemon, manager=daemon.manager, state_dir=state_dir)
                options = {k: _entry_option(entry, k) for k in ("endpoint", "local_engine", "serving_profile", "max_turns")
                           if _entry_option(entry, k) is not None} if isinstance(entry, Mapping) else {}
                options.update(mcp_api=scoped_api, mcp_socket=socket_path)
            else:
                launcher = CrossOSProcessLauncher(engine, daemon, state_dir, kill_tree=kill_tree,
                                                  reconciler=reconciler, starter=starter)
                options = {"binary": entry["binary"]} if isinstance(entry, Mapping) and entry.get("binary") else {}
                if engine in ("pi", "hermes"):
                    value = _entry_option(entry, "wrapper")
                    if value is not None:
                        options["wrapper"] = value
                elif engine == "cursor":
                    value = _entry_option(entry, "wrapper", "pin")
                    if value is not None:
                        options["pin"] = value
                elif engine == "antigravity":
                    value = _entry_option(entry, "antigravity_pin", "pin")
                    if value is not None:
                        options["pin"] = value
            adapters[engine] = factory(launcher, clock, credentials, env, **options)
        service = RouteService(adapters, ConnectionBreaker(clock), clock)
        route_starter = _CrossOSRouteStarter(service, configured, daemon, state_dir, environ=env, grants=grants)
        route_starter.configure_mcp(engine_mcp_socket=socket_path, control_socket=control_socket, lineage=lineage)
        route_starter.add_result_observer(grants.revoke_result)
        route_starter.add_result_observer(starter.record_result_and_notify)
        starter._routes, starter._route_starter = parsed, route_starter
        starter._ensure_engine_mcp = server.ensure_started
        starter._revoke_grant = grants.revoke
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
