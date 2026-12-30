"""Scoped daemon-owned AF_UNIX listener and lineage guard for engine-launched MCP servers.

Owner-only ``<runtime_dir>/control.sock`` still refuses every peer inside ``recursion-run-*``.
Engine-injected MCP servers connect to ``<runtime_dir>/mcp.sock`` (0700 dir,
0600 socket, ``SO_PEERCRED`` same-UID) with a closed MCP method allowlist and kernel-verified
``/proc/<pid>/cgroup`` lineage enforcement for ``run.start``, ``run.stop``, and every
admitted ``subagent.*`` / ``thread.*`` method (own or descendant threads only, sender bound to the caller).
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import threading
from typing import Any

from recursion_core.control import hooks as control_hooks
from recursion_core.control_transport import UnixControlServer, with_ping_health
from recursion_core.routes import contract as route_contract

from . import RUN_ID
from ._flight_bridge import _find_retained_start

__all__ = [
    "ENGINE_MCP_ALLOWED_METHODS", "ENGINE_MCP_SOCKET_NAME", "EngineMcpHandler", "MAX_LINEAGE_DEPTH",
    "PeerCgroupUnreadable", "RunLineageStore", "admit_engine_mcp_peer", "build_engine_mcp_server",
    "current_caller_run_id", "peer_run_id", "prepare_route_mcp_request", "requires_caller_grant",
]

ENGINE_MCP_SOCKET_NAME = "mcp.sock"
MAX_LINEAGE_DEPTH = 16
_MAX_CGROUP_BYTES = 65536
_UNIT_CGROUP_RE = re.compile(r"^recursion-run-([a-zA-Z0-9_-]{1,64})\.service$")

ENGINE_MCP_ALLOWED_METHODS: frozenset[str] = frozenset({
    "run.list", "run.status", "run.start", "run.stop",
    "route.list", "plugin.list", "plugin.status",
    "subagent.spawn", "subagent.await", "thread.agents.list", "thread.message.send",
    "ext.tools.list", "ext.codemode.run", "ext.plugin.call", "ext.mcp.call",
    "ext.computer_use", "ext.host.persistence",
})

_RUN_START_ALLOWED_KEYS = frozenset({"tenant", "engine", "prompt", "client_key"})
_EXT_RUN_ID_METHODS = frozenset({"ext.codemode.run", "ext.plugin.call", "ext.computer_use"})
_THREAD_SCOPED_PREFIXES = ("thread.", "session.", "subagent.")
_CALLER_CTX = threading.local()
_NO_UID = object()


def _named_run_ids(params: Any) -> tuple[Any, ...]:
    """Run ids an ``ext.*`` call names: its own ``run_id`` and the one inside its approval ``effect``."""
    if not isinstance(params, Mapping):
        return ()
    effect = params.get("effect")
    nested = effect.get("run_id") if isinstance(effect, Mapping) else None
    return tuple(rid for rid in (params.get("run_id"), nested) if rid is not None)


def requires_caller_grant(method: str, params: Any = None) -> bool:
    """True iff the call acts on a run, thread, session, or subagent, so it needs a verified caller run.

    ``ext.*`` methods with an optional ``run_id`` need one only when ``params`` or its ``effect`` names a run.
    """
    if method in ("run.start", "run.stop") or method.startswith(_THREAD_SCOPED_PREFIXES):
        return True
    return method in _EXT_RUN_ID_METHODS and bool(_named_run_ids(params))


class PeerCgroupUnreadable(OSError):
    """Raised when a peer's ``/proc/<pid>/cgroup`` cannot be read or trusted."""


def current_caller_run_id() -> str | None:
    """Return the kernel-verified caller ``run_id`` bound to the active engine-MCP start thread."""
    val = getattr(_CALLER_CTX, "run_id", None)
    return val if type(val) is str and val else None


@contextmanager
def _bound_caller_run_id(run_id: str | None):
    prev_id = getattr(_CALLER_CTX, "run_id", None)
    prev_launched = getattr(_CALLER_CTX, "launched_ids", None)
    launched: list[str] = []
    _CALLER_CTX.run_id = run_id
    _CALLER_CTX.launched_ids = launched
    try:
        yield launched
    finally:
        _CALLER_CTX.run_id = prev_id
        _CALLER_CTX.launched_ids = prev_launched


def _wire_size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8", "surrogatepass"))


def _read_proc_cgroup(pid: int) -> str:
    """Read ``/proc/<pid>/cgroup`` with bounded size, raising ``PeerCgroupUnreadable`` on error."""
    try:
        fd = os.open(f"/proc/{pid}/cgroup", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise PeerCgroupUnreadable(f"cgroup_unreadable:{type(exc).__name__}") from None
    try:
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_CGROUP_BYTES:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
        if total > _MAX_CGROUP_BYTES:
            raise PeerCgroupUnreadable("cgroup_too_large")
    except OSError as exc:
        raise PeerCgroupUnreadable(f"cgroup_read_failed:{type(exc).__name__}") from None
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise PeerCgroupUnreadable("cgroup_invalid_utf8") from None


def peer_run_id(pid: Any) -> str | None:
    """Extract kernel-verified ``run_id`` from ``/proc/<pid>/cgroup``, or ``None`` if outside run units."""
    if type(pid) is not int or pid <= 0:
        raise PeerCgroupUnreadable("invalid_pid")
    found: set[str] = set()
    for line in _read_proc_cgroup(pid).splitlines():
        if not line:
            continue
        parts = line.split(":", 2)
        if len(parts) != 3:
            raise PeerCgroupUnreadable("cgroup_line_malformed")
        for segment in parts[2].split("/"):
            if "recursion-run-" not in segment:
                continue
            matched = _UNIT_CGROUP_RE.fullmatch(segment)
            if matched is None or not RUN_ID.fullmatch(matched.group(1)):
                raise PeerCgroupUnreadable("run_unit_cgroup_malformed")
            found.add(matched.group(1))
    if len(found) > 1:
        raise PeerCgroupUnreadable("ambiguous_run_unit_cgroup")
    return next(iter(found)) if found else None


def _peer_uid_matches(cred: Any) -> bool:
    """True iff the uid ``cred`` carries is exactly an ``int`` equal to ours; ``None``, ``bool``, etc. fail closed.

    ``PeerCred`` always carries a uid. A record without the attribute makes no uid claim to check here; the
    callers' kernel pid and cgroup checks still decide it. A host without ``geteuid`` cannot verify a uid.
    """
    uid = getattr(cred, "uid", _NO_UID)
    if uid is _NO_UID:
        return cred is not None
    geteuid = getattr(os, "geteuid", None)
    return type(uid) is int and geteuid is not None and uid == geteuid()


def admit_engine_mcp_peer(cred: Any) -> bool:
    """Admission callback for ``<runtime_dir>/mcp.sock``: fail closed on unreadable cgroups or bad UID."""
    if not _peer_uid_matches(cred):
        return False
    try:
        peer_run_id(getattr(cred, "pid", None))
    except PeerCgroupUnreadable:
        return False
    return True


class RunLineageStore:
    """In-memory daemon-authoritative parent->child run lineage store.

    Lineage is never read from on-disk files under ``state_dir`` because same-UID engine
    children can write to ``state_dir/runs/``; unknown lineage after a daemon restart
    fails closed and refuses descendant-scoped mutations.
    """

    def __init__(self, *, state_dir: Path | str | None = None, grants: Any = None) -> None:
        del state_dir  # intentionally unused: never trust engine-writable disk files for lineage
        self._lock = threading.RLock()
        self._parent_by_child: dict[str, str] = {}
        self._grants = grants

    @property
    def grants(self) -> Any:
        return self._grants

    @staticmethod
    def _session_store_parent(control: Any, child_run_id: str) -> str | None:
        store = getattr(_orchestrator_of(control), "store", None)
        subagents = getattr(store, "_subagents", None)
        if not isinstance(subagents, Mapping):
            return None
        lock = getattr(store, "_lock", None)
        try:
            items = tuple(subagents.values()) if lock is None else _locked_values(lock, subagents)
        except Exception:  # noqa: BLE001 - read-only fallback never breaks lineage checks
            return None
        for rec in items:
            if getattr(rec, "child_run_id", None) == child_run_id:
                parent = getattr(rec, "parent_run_id", None)
                if type(parent) is str and parent and parent != child_run_id:
                    return parent
        return None

    def parent_of(self, run_id: str, *, control: Any = None) -> str | None:
        if type(run_id) is not str or not run_id:
            return None
        with self._lock:
            cached = self._parent_by_child.get(run_id)
            if cached is not None:
                return cached
        return self._session_store_parent(control, run_id) if control is not None else None

    def _walk_ancestors(self, run_id: str, *, control: Any = None) -> set[str] | None:
        """Every ancestor of ``run_id`` at any depth, or ``None`` when the chain runs into a cycle."""
        if type(run_id) is not str or not run_id:
            return set()
        visited = {run_id}
        parent = self.parent_of(run_id, control=control)
        while parent is not None:
            if parent in visited:
                return None
            visited.add(parent)
            parent = self.parent_of(parent, control=control)
        visited.discard(run_id)
        return visited

    def is_descendant(self, ancestor: str, descendant: str, *, control: Any = None) -> bool:
        if type(ancestor) is not str or type(descendant) is not str or not ancestor or not descendant or ancestor == descendant:
            return False
        ancestors = self._walk_ancestors(descendant, control=control)
        return ancestors is not None and ancestor in ancestors

    def depth_of(self, run_id: str, *, control: Any = None) -> int:
        """Number of ancestors; a cyclic chain counts as at the cap, so it can start nothing."""
        ancestors = self._walk_ancestors(run_id, control=control)
        return MAX_LINEAGE_DEPTH if ancestors is None else len(ancestors)

    def record_child(self, parent_run_id: str, child_run_id: str) -> bool:
        if (
            type(parent_run_id) is not str or type(child_run_id) is not str
            or not RUN_ID.fullmatch(parent_run_id) or not RUN_ID.fullmatch(child_run_id)
            or parent_run_id == child_run_id
        ):
            return False
        with self._lock:
            existing = self._parent_by_child.get(child_run_id)
            if existing is not None:
                return existing == parent_run_id
            ancestors = self._walk_ancestors(parent_run_id)
            if ancestors is None or child_run_id in ancestors:
                return False
            self._parent_by_child[child_run_id] = parent_run_id
        return True


def _locked_values(lock: Any, mapping: Mapping[Any, Any]) -> tuple[Any, ...]:
    with lock:
        return tuple(mapping.values())


def _orchestrator_of(control: Any) -> Any:
    return getattr(getattr(control, "_mcp_provider", None), "orchestrator", None)


def _agent_in_thread(store: Any, thread_id: str, agent_id: Any) -> str | None:
    """Canonical id of ``agent_id`` (run, session, or subagent id) in ``thread_id``'s root thread."""
    if type(agent_id) is not str or not agent_id:
        return None
    with store._lock:
        root_tid = store._thread_root.get(thread_id)
        entry = store._canonical_agent_locked(root_tid, agent_id) if root_tid is not None else None
        return entry["agent_id"] if entry is not None else None


def _thread_run_ids(store: Any, thread_id: str) -> set[str]:
    """Every run bound to ``thread_id``'s root thread: root and turn runs plus subagent child runs."""
    with store._lock:
        root_tid = store._thread_root.get(thread_id)
        runs = {rid for rid, tid in store._root_runs.items() if tid == root_tid}
        subs = (sub for sub in store._subagents.values() if sub.root_thread_id == root_tid)
        return runs | {sub.child_run_id for sub in subs if sub.child_run_id}


def _result_run_id(result: Mapping[str, Any]) -> str | None:
    direct = result.get("run_id")
    if type(direct) is str and direct:
        return direct
    run_obj = result.get("run")
    if isinstance(run_obj, Mapping):
        nested = run_obj.get("run_id")
        if type(nested) is str and nested:
            return nested
    return None


def _scope_err(detail: str) -> dict[str, Any]:
    return {"ok": False, "error": {"code": "scope_refused", "detail": detail}}


def _scope_result(detail: str) -> dict[str, Any]:
    return {"ok": True, "result": {"code": "scope_refused", "detail": detail}}


class EngineMcpHandler:
    """Strictly scoped control handler for ``<runtime_dir>/mcp.sock``."""

    def __init__(self, control: Any, *, lineage: RunLineageStore | None = None) -> None:
        self._control = control
        self._lineage = lineage if lineage is not None else RunLineageStore(state_dir=getattr(control, "_state", None))

    @property
    def lineage(self) -> RunLineageStore:
        return self._lineage

    def handle(self, message: Any, conn: Any) -> dict[str, Any]:
        if not isinstance(message, Mapping) or message.get("op") != "control":
            op = message.get("op") if isinstance(message, Mapping) else None
            return {"ok": False, "error": {"code": "unknown_op", "op": op}}
        method, params = message.get("method"), message.get("params")
        if type(method) is not str or not isinstance(params, (dict, type(None))):
            return {"ok": False, "error": {"code": "request_invalid"}}
        if "relayed_for" in message:
            return _scope_err("relayed_requests_not_admitted_on_engine_mcp_socket")
        peer = getattr(conn, "peer", None)
        if not _peer_uid_matches(peer):
            return _scope_err("peer uid mismatch")
        try:
            caller_run_id = peer_run_id(getattr(peer, "pid", None))
        except PeerCgroupUnreadable:
            return _scope_err("peer cgroup unreadable")
        if method not in ENGINE_MCP_ALLOWED_METHODS:
            return _scope_err("method_not_admitted_on_engine_mcp_socket")
        reserved = _wire_size(message["id"]) + len(',"id":') if "id" in message else 0
        if caller_run_id is not None:
            return self._handle_run_scoped(caller_run_id, method, params, reserved)
        return {"ok": True, "result": self._control._answer(method, params, reserved, control_hooks.OWNER)}

    def _thread_in_scope(self, store: Any, caller_run_id: str, thread_id: str) -> bool:
        """True iff the caller, or a run descended from it, takes part in ``thread_id``'s root thread."""
        if _agent_in_thread(store, thread_id, caller_run_id) is not None:
            return True
        # The caller's own run may not be synced yet; never refresh on the untrusted thread_id.
        _orchestrator_of(self._control).refresh(caller_run_id, include_descendants=False)
        return _agent_in_thread(store, thread_id, caller_run_id) is not None or any(
            self._lineage.is_descendant(caller_run_id, rid, control=self._control)
            for rid in _thread_run_ids(store, thread_id)
        )

    def _owns_inbox(self, store: Any, caller_run_id: str, thread_id: str, agent_id: Any) -> bool:
        target = _agent_in_thread(store, thread_id, agent_id)
        if target is not None and target == _agent_in_thread(store, thread_id, caller_run_id):
            return True
        sub = store.get_subagent(target) if target is not None else None
        run_id = target if sub is None else sub.child_run_id
        return self._lineage.is_descendant(caller_run_id, run_id, control=self._control)

    def _handle_thread_scoped(
        self, caller_run_id: str, method: str, params: dict[str, Any] | None, reserved: int,
    ) -> dict[str, Any]:
        """Admit thread and subagent methods only inside the caller's own or descendant threads."""
        if method == "subagent.await":
            field, refusal = "subagent_id", "subagent_outside_caller_lineage"
        elif method in ("thread.agents.list", "thread.message.send", "thread.message.recv"):
            field, refusal = "thread_id", "thread_outside_caller_lineage"
        else:  # A method allowlisted later without a scope rule here must fail closed.
            return _scope_result("method_has_no_run_scope_rule")
        effective = dict(params or {})
        thread_id = effective.get(field)
        if type(thread_id) is not str or not thread_id:
            return {"ok": True, "result": {"code": "request_invalid", "detail": field}}
        store = getattr(_orchestrator_of(self._control), "store", None)
        if store is None:
            return _scope_result(refusal)
        if method == "subagent.await":
            sub = store.get_subagent(thread_id)
            if sub is None:
                return _scope_result(refusal)
            thread_id = sub.child_thread_id
        if not self._thread_in_scope(store, caller_run_id, thread_id):
            return _scope_result(refusal)
        if method == "thread.message.send":
            claimed = effective.get("from_agent_id")
            if claimed is not None and claimed != caller_run_id:
                sender = _agent_in_thread(store, thread_id, claimed)
                if sender is None or sender != _agent_in_thread(store, thread_id, caller_run_id):
                    return _scope_result("from_agent_id_mismatch")
            effective["from_agent_id"] = caller_run_id
        elif method == "thread.message.recv":
            if effective.get("agent_id") is None:
                effective["agent_id"] = caller_run_id
            if not self._owns_inbox(store, caller_run_id, thread_id, effective["agent_id"]):
                return _scope_result("agent_id_outside_caller_lineage")
        return {"ok": True, "result": self._control._answer(method, effective, reserved, control_hooks.OWNER)}

    def _handle_run_scoped(
        self, caller_run_id: str, method: str, params: dict[str, Any] | None, reserved: int,
    ) -> dict[str, Any]:
        if method == "run.stop":
            target = params.get("run_id") if isinstance(params, dict) else None
            if type(target) is not str or not target:
                return {"ok": True, "result": {"code": "request_invalid", "detail": "run_id"}}
            if not self._lineage.is_descendant(caller_run_id, target, control=self._control):
                return _scope_result("run_stop_requires_descendant_lineage")
            return {"ok": True, "result": self._control._answer(method, params, reserved, control_hooks.OWNER)}

        if method == "run.start":
            if self._lineage.depth_of(caller_run_id, control=self._control) >= MAX_LINEAGE_DEPTH:
                return _scope_result("lineage_depth_exceeded")
            effective = dict(params or {})
            effective.pop("parent_run_id", None)
            if not set(effective).issubset(_RUN_START_ALLOWED_KEYS):
                return {"ok": True, "result": {"code": "request_invalid", "detail": "arguments_invalid"}}
            tenant, client_key = effective.get("tenant"), effective.get("client_key")
            pre_existing_id: str | None = None
            if type(tenant) is str and type(client_key) is str:
                prior = _find_retained_start(self._control, tenant, client_key)
                if prior is not None:
                    pre_existing_id = str(prior["run_id"])
                    if not self._lineage.is_descendant(caller_run_id, pre_existing_id, control=self._control):
                        return _scope_result("client_key_outside_caller_lineage")
            with _bound_caller_run_id(caller_run_id) as launched_ids:
                result = self._control._answer("run.start", effective, reserved, control_hooks.OWNER)
            if isinstance(result, dict):
                child_id = _result_run_id(result)
                if child_id is not None and child_id != caller_run_id:
                    has_route_starter = callable(getattr(getattr(self._control, "starter", None), "configure_mcp", None))
                    is_keyed = type(tenant) is str and type(client_key) is str
                    if (
                        is_keyed and pre_existing_id is None and has_route_starter
                        and child_id not in launched_ids
                        and not self._lineage.is_descendant(caller_run_id, child_id, control=self._control)
                    ):
                        return _scope_result("client_key_outside_caller_lineage")
                    if pre_existing_id is None or pre_existing_id == child_id:
                        self._lineage.record_child(caller_run_id, child_id)
                    if self._lineage.is_descendant(caller_run_id, child_id, control=self._control):
                        result = {**result, "parent_run_id": caller_run_id}
            return {"ok": True, "result": result}

        if method == "subagent.spawn":
            if self._lineage.depth_of(caller_run_id, control=self._control) >= MAX_LINEAGE_DEPTH:
                return _scope_result("lineage_depth_exceeded")
            effective = dict(params or {})
            effective["parent_run_id"] = caller_run_id
            with _bound_caller_run_id(caller_run_id):
                result = self._control._answer("subagent.spawn", effective, reserved, control_hooks.OWNER)
            if isinstance(result, dict):
                child_id = result.get("child_run_id")
                if type(child_id) is str and child_id:
                    self._lineage.record_child(caller_run_id, child_id)
            return {"ok": True, "result": result}

        if method.startswith(_THREAD_SCOPED_PREFIXES):
            return self._handle_thread_scoped(caller_run_id, method, params, reserved)

        if method in _EXT_RUN_ID_METHODS and any(
            rid != caller_run_id and not self._lineage.is_descendant(caller_run_id, rid, control=self._control)
            for rid in _named_run_ids(params)
        ):
            return _scope_result("run_id_outside_caller_lineage")

        return {"ok": True, "result": self._control._answer(method, params, reserved, control_hooks.OWNER)}


def build_engine_mcp_server(
    runtime_dir: Path | str, control: Any, *, lineage: RunLineageStore | None = None, peer_cred: Any = None,
) -> UnixControlServer:
    """Create the scoped ``UnixControlServer`` at ``<runtime_dir>/mcp.sock`` (shorter than ``control.sock``)."""
    handler = EngineMcpHandler(control, lineage=lineage)
    kwargs: dict[str, Any] = {
        "name": ENGINE_MCP_SOCKET_NAME,
        "admit": admit_engine_mcp_peer, "max_connections": 16, "reading_max": 64,
        "listen_backlog": 128, "idle_timeout_s": 30.0, "first_request_timeout_s": 5.0,
    }
    if peer_cred is not None:
        kwargs["peer_cred"] = peer_cred
    server = UnixControlServer(Path(runtime_dir), with_ping_health(handler.handle), **kwargs)
    server.engine_mcp_handler = handler  # type: ignore[attr-defined]
    return server


def _same_socket_path(candidate: object, owner_socket: str | None) -> bool:
    if type(candidate) is not str or not candidate or not owner_socket:
        return False
    if candidate == owner_socket or os.path.normpath(candidate) == os.path.normpath(owner_socket):
        return True
    try:
        return os.path.realpath(candidate) == os.path.realpath(owner_socket)
    except OSError:
        return False


def prepare_route_mcp_request(
    request: dict[str, Any],
    *,
    run_id: str,
    engine_mcp_socket: str | None = None,
    control_socket: str | None = None,
    environ: Mapping[str, str] | None = None,
    lineage: RunLineageStore | None = None,
) -> tuple[str, str] | None:
    """Route daemon-launched MCP injection onto ``<runtime_dir>/mcp.sock`` and bind lineage."""
    if lineage is not None:
        caller = current_caller_run_id()
        if caller is not None and caller != run_id:
            lineage.record_child(caller, run_id)
            launched = getattr(_CALLER_CTX, "launched_ids", None)
            if isinstance(launched, list):
                launched.append(run_id)
    route = request.get("route")
    if not isinstance(route, dict):
        return None
    inject_flag = route.get("inject_mcp") if "inject_mcp" in route else request.get("inject_mcp")
    if inject_flag is False:
        return None
    raw_sock = next(
        (c[k] for c in (route, request) for k in ("mcp_socket", "control_socket") if k in c and c[k] is not None),
        None,
    )
    env_sock = environ.get("RECURSION_CONTROL_SOCKET") if isinstance(environ, Mapping) else None
    effective_sock = raw_sock if raw_sock is not None else (env_sock or None)
    if _same_socket_path(effective_sock, control_socket):
        if not engine_mcp_socket:
            return (route_contract.LAUNCH_REFUSED, "owner_control_socket_not_admitted_for_engine_mcp")
        route["mcp_socket"] = str(engine_mcp_socket)
        for container, key in ((route, "control_socket"), (request, "mcp_socket"), (request, "control_socket")):
            if _same_socket_path(container.get(key), control_socket):
                container.pop(key, None)
    elif inject_flag is True and effective_sock is None and engine_mcp_socket:
        route["mcp_socket"] = str(engine_mcp_socket)
    if (
        lineage is not None
        and lineage.grants is not None
        and (
            route.get("engine") == "recursion_loop"
            or route.get("mcp_socket") is not None
            or effective_sock is not None
        )
    ):
        request["_mcp_caller_grant"] = lineage.grants.issue(run_id)
    return None
