"""Control-API client adapter for the GUI. The GUI's only way to read or act.

The GUI has no order path and no Stop of its own: every read, every O7 intervention
and the run Stop go through this client to the control API, exactly as the CLI does,
and their results come back unchanged. The transport is supplied by the core's adapter,
which attaches the device credential; the GUI never sees or stores it.

Routes the transport answers. In the running daemon the transport is in process
(``daemon/control_adapter.py`` ``DaemonControl.gui_transport``):

* ``GET /v1/routes`` -> ``{"routes": [route record, ...]}``: the daemon's route inventory
* ``POST /v1/operator`` with an ``o7.operator.v0`` command -> an O7 response from the loaded
  operator plugin, or a non-200 ``{"error": "unavailable: <reason>"}`` when there is no source
* ``POST /v1/runs/stop`` with ``{"run_id": ...}`` -> the Stop result as recorded
* ``POST /v1/control`` with ``{"method": ..., "params": {...}}`` -> the method's own answer, for the
  page methods only (seam S11, ``control.hooks`` ``page_methods``); any other method, or a daemon
  whose transport has no such path, answers 404. ``gui.hooks.bind_page`` attaches it once, at
  composition, before anything is served.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from typing import Callable

__all__ = ["ACTIONS", "COMMANDS", "PAGE_CONTROL", "READS", "ControlClient", "ControlError", "o7_command"]

READS = tuple("operator." + name for name in (
    "evidence.inspect", "strategies.inspect", "positions.inspect", "decisions.inspect",
    "uncertainty.inspect", "health.inspect", "budgets.inspect", "profiles.inspect",
    "audit.export", "recovery.inspect", "export.bundle"))
ACTIONS = ("operator.interventions.request_stop", "operator.interventions.request_reconciliation",
           "operator.interventions.request_revocation")
COMMANDS = READS + ACTIONS
_RUN_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_METHOD = re.compile(r"[a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){1,3}")
PAGE_CONTROL = "/v1/control"
MAX_RESPONSE_BYTES = 16 << 20

Transport = Callable[[str, str, "bytes | None"], "tuple[int, bytes]"]


class ControlError(Exception):
    """``refused`` is the control API's own reason when it answered with a typed refusal, else None."""

    def __init__(self, code: str, *, refused: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.refused = refused


def o7_command(command: str, surface: str, confirmed: bool, request_id: str | None = None) -> dict:
    """Build the O7 command both surfaces send. Interventions need explicit confirmation."""
    if command not in COMMANDS:
        raise ControlError("command_not_in_operator_contract")
    action = command in ACTIONS
    if action and confirmed is not True:
        raise ControlError("confirmation_required")
    return {
        "api_version": "o7.operator.v0", "candidate_maturity": "researched", "surface": surface,
        "command": command, "request_id": request_id or "req_" + secrets.token_hex(8),
        "arguments": {"scope": "operator_session"} if action else {},
        "confirmation": "explicit" if action else "not_required",
    }


class ControlClient:
    def __init__(self, transport: Transport) -> None:
        self._lock = threading.Lock()
        self._transport = transport
        self._attached = False
        self._attaching = False

    def attach(self, wrap: Callable[[Transport], Transport]) -> None:
        """Compose the transport once, at composition and before serving: ``wrap(transport)``.

        The composition root calls this (``gui.hooks.bind_page``) to add the page-method path. A
        second call is refused, so nothing re-wraps the transport while requests are served.
        """
        with self._lock:
            if self._attached or self._attaching:
                raise ControlError("transport_already_attached")
            self._attaching = True
            base = self._transport
        try:
            wrapped = wrap(base)
            if not callable(wrapped):
                raise ControlError("transport_invalid")
        except BaseException:
            with self._lock:
                self._attaching = False
            raise
        with self._lock:
            self._transport = wrapped
            self._attached = True
            self._attaching = False

    def _call(self, method: str, path: str, payload: object = None) -> object:
        try:
            body = None if payload is None else json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise ControlError("params_invalid") from None
        with self._lock:
            transport = self._transport
        try:
            status, raw = transport(method, path, body)
            if type(raw) not in (bytes, bytearray) or len(raw) > MAX_RESPONSE_BYTES:
                raise ControlError("control_api_unavailable")
            # Requests require finite numbers. In-process plugin replies may contain NaN or
            # infinities. The workspace maps them to null and the HTML view renders them as text.
            data = json.loads(raw)
        except ControlError:
            raise
        except Exception:  # noqa: BLE001 - any transport failure is "unavailable", nothing more
            raise ControlError("control_api_unavailable") from None
        if status != 200:
            code = data.get("error") if type(data) is dict else None
            # A typed refusal: the request arrived and the control API answered, with its own
            # error string, a status it gives before dispatching anything (4xx, 503). Any other
            # status (502 and 504 follow a dispatch) is not a statement that nothing ran.
            typed = type(code) is str and type(status) is int and (400 <= status < 500 or status == 503)
            raise ControlError("control_api_%d:%s" % (status, code if type(code) is str else "error"),
                               refused=code if typed else None)
        return data

    def routes(self) -> list:
        data = self._call("GET", "/v1/routes")
        routes = data.get("routes") if type(data) is dict else None
        if type(routes) is not list:
            raise ControlError("control_api_routes_invalid")
        return routes

    def operator(self, command: str, confirmed: bool = False) -> dict:
        data = self._call("POST", "/v1/operator", o7_command(command, "gui", confirmed))
        if type(data) is not dict:
            raise ControlError("control_api_response_invalid")
        return data

    def stop_run(self, run_id: str) -> dict:
        if type(run_id) is not str or not _RUN_ID.fullmatch(run_id):
            raise ControlError("run_id_invalid")
        data = self._call("POST", "/v1/runs/stop", {"run_id": run_id})
        if type(data) is not dict:
            raise ControlError("control_api_response_invalid")
        return data

    def control(self, method: str, params: dict | None = None) -> dict:
        """One page method (seam S11) through ``POST /v1/control``; its answer comes back unchanged."""
        if type(method) is not str or not _METHOD.fullmatch(method):
            raise ControlError("method_invalid")
        if params is not None and type(params) is not dict:
            raise ControlError("params_invalid")
        data = self._call("POST", PAGE_CONTROL, {"method": method, "params": dict(params or {})})
        if type(data) is not dict:
            raise ControlError("control_api_response_invalid")
        return data
