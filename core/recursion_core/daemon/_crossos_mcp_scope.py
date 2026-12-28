"""Scoped local MCP facade and peer admission for cross-OS daemon listeners."""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Mapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
else:
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

from recursion_core.control import hooks as control_hooks
from ._mcp_grants import RunCallerGrantStore
from .control_adapter import _wire_size

__all__ = [
    "_BoundScopedMcpAPI",
    "_GRANTLESS_ALLOWED_METHODS",
    "_ScopedMcpAPI",
    "_admit_same_uid_peer",
    "_build_engine_mcp_admit",
]

# Unauthenticated calls on the engine MCP listener are restricted to liveness probing.
_GRANTLESS_ALLOWED_METHODS: frozenset[str] = frozenset({"run.list"})
_MISSING = object()


def _admit_same_uid_peer(cred: Any) -> bool:
    """Admit only same-UID local peers on non-Linux transports."""
    uid = getattr(cred, "uid", None)
    if type(uid) is not int:
        return False
    expected = os.geteuid() if hasattr(os, "geteuid") else 0
    return uid == expected


def _build_engine_mcp_admit():
    """Return the platform peer admission callback for the engine-MCP listener."""
    if sys.platform.startswith("linux"):
        from ._mcp_endpoint import admit_engine_mcp_peer

        return admit_engine_mcp_peer
    return _admit_same_uid_peer


def _verify_peer(conn: Any) -> tuple[str | None, dict[str, Any] | None]:
    """Validate optional transport peer credentials; return ``(cgroup_run_id, error_reply)``."""
    if conn is None:
        return None, None
    peer = getattr(conn, "peer", None)
    if peer is None:
        return None, {"ok": False, "error": {"code": "scope_refused", "detail": "peer_credentials_missing"}}
    uid = getattr(peer, "uid", None)
    expected_uid = os.geteuid() if hasattr(os, "geteuid") else 0
    if type(uid) is not int or uid != expected_uid:
        return None, {"ok": False, "error": {"code": "scope_refused", "detail": "peer_uid_mismatch"}}
    if not sys.platform.startswith("linux"):
        return None, None
    state = getattr(conn, "state", None)
    pid = getattr(peer, "pid", None)
    if pid is None and isinstance(state, Mapping) and state.get("transport") == "loopback_auth":
        return None, None
    from ._mcp_endpoint import PeerCgroupUnreadable, peer_run_id

    try:
        return peer_run_id(pid), None
    except PeerCgroupUnreadable:
        return None, {"ok": False, "error": {"code": "scope_refused", "detail": "peer_cgroup_unreadable"}}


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

    def __init__(
        self,
        control,
        *,
        lineage: Any = None,
        grants: RunCallerGrantStore | None = None,
    ) -> None:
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

    def _grantless_refusal_detail(self) -> str:
        return "caller_grant_required" if self._grants is not None else "caller_lineage_unavailable"

    def _call_grantless(self, method: Any, params: Any, reserved: int) -> dict[str, Any]:
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS

        if type(method) is not str or method not in ENGINE_MCP_ALLOWED_METHODS or method not in _GRANTLESS_ALLOWED_METHODS:
            return {"code": "scope_refused", "detail": self._grantless_refusal_detail()}
        if params is not None and not isinstance(params, Mapping):
            return {"code": "request_invalid"}
        return self._control._answer(method, dict(params or {}), reserved, control_hooks.OWNER)

    def call(self, method, params=None):
        return self._call_grantless(method, params, 0)

    def call_as(self, caller_run_id: str, method: str, params=None) -> dict[str, Any]:
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS

        if type(caller_run_id) is not str or not caller_run_id:
            return {"code": "scope_refused", "detail": "caller_lineage_unavailable"}
        if self._grants is not None and not self._grants.is_active(caller_run_id):
            return {"code": "scope_refused", "detail": "caller_grant_revoked"}
        if type(method) is not str or method not in ENGINE_MCP_ALLOWED_METHODS:
            return {"code": "scope_refused", "detail": "method_not_admitted_on_engine_mcp_socket"}
        if params is not None and not isinstance(params, Mapping):
            return {"code": "request_invalid"}
        resp = self._engine_handler._handle_run_scoped(caller_run_id, method, dict(params or {}), 0)
        if resp.get("ok"):
            return resp["result"]
        detail = str((resp.get("error") or {}).get("detail") or "scope_refused")
        return {"code": "scope_refused", "detail": detail}

    def handle(self, message, conn):
        from ._mcp_endpoint import ENGINE_MCP_ALLOWED_METHODS

        if not isinstance(message, Mapping):
            return {"ok": False, "error": {"code": "scope_refused"}}
        op = message.get("op")
        if type(op) is not str or op != "control" or "relayed_for" in message:
            return {"ok": False, "error": {"code": "scope_refused"}}
        method, params = message.get("method"), message.get("params")
        if type(method) is not str or (params is not None and type(params) is not dict):
            return {"ok": False, "error": {"code": "request_invalid"}}
        cgroup_run_id, peer_err = _verify_peer(conn)
        if peer_err is not None:
            return peer_err
        msg_id = message.get("id", _MISSING)
        reserved = _wire_size(msg_id) + len(',"id":') if msg_id is not _MISSING else 0
        raw_grant = message.get("caller_grant", _MISSING)
        if raw_grant is not _MISSING:
            caller_run_id = self._grants.resolve(raw_grant) if self._grants is not None else None
            if caller_run_id is None:
                return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_grant_invalid_or_revoked"}}
            if cgroup_run_id is not None and cgroup_run_id != caller_run_id:
                return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_grant_cgroup_mismatch"}}
            if method not in ENGINE_MCP_ALLOWED_METHODS:
                return {"ok": False, "error": {"code": "scope_refused", "detail": "method_not_admitted_on_engine_mcp_socket"}}
            return self._engine_handler._handle_run_scoped(caller_run_id, method, params, reserved)
        if method not in ENGINE_MCP_ALLOWED_METHODS or method not in _GRANTLESS_ALLOWED_METHODS:
            return {"ok": False, "error": {"code": "scope_refused", "detail": self._grantless_refusal_detail()}}
        if cgroup_run_id is not None and self._grants is not None and not self._grants.is_active(cgroup_run_id):
            return {"ok": False, "error": {"code": "scope_refused", "detail": "caller_grant_revoked"}}
        return {"ok": True, "result": self._call_grantless(method, params, reserved)}
