"""The GUI lane's registrant (``control/hooks.py`` ``REGISTRANTS``) and the workspace's page-method path.

``register(hooks)`` declares the workspace capability: the page methods (seam S11) that the
Classic-Chatbot workspace (``gui.workspace``) may call through ``POST /v1/control``. It only
registers: it opens nothing, starts no thread and reads no state. It registers no method handler
and no service, so the admission gate and every table answer stay what they were.

This module exposes the S1 widget compiler (``gui.workspace_widgets.WorkspaceWidgets``
and ``compile_widgets`` over ``gui.surface_ir``, ``gui.surface_render_plan`` with
``diff_render_plans``, and ``tui.frame_budget.FrameScheduler``) into the daemon's composition,
resolved lazily on first attribute access (PEP 562). These modules are reached from the
shipped entrypoints through this registrant and through ``gui.surface``.

``bind_page(client, control, hooks)`` is called once by the composition root
(``daemon/__main__.py``), after ``compose_control`` and before the page is served. It wraps the
GUI client's transport so that ``POST /v1/control`` reaches ``control.call`` for a method in
``hooks.page_methods()`` only, authorized first as the page's principal (``DEVICE``). Any other
method answers 404, exactly as a daemon with no page methods does; every other path goes to the
transport it wrapped, unchanged (Stop, the route inventory, the O7 reads).
"""

from __future__ import annotations

import json
import math

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control.hooks import DEVICE


__all__ = [
    "PAGE_METHODS", "WIDGET_COMPILER", "WIDGET_TRACKER", "WorkspaceWidgets",
    "bind_page", "page_transport", "register",
]

log = lazy_logger(__name__)
PAGE_CONTROL = "/v1/control"

# What the workspace calls. run.stop is not here: Stop goes through the page's own Stop path
# (``POST /v1/runs/stop``), which keeps its reserved request threads in ``daemon/gui.py``.
PAGE_METHODS = frozenset({
    "session.list", "session.start", "session.turn", "session.status",
    "run.list", "run.start", "run.status",
})
_MAX_PAGE_BODY = 1 << 20
_LAZY_WIDGET_NAMES = frozenset({"WorkspaceWidgets", "WIDGET_COMPILER", "WIDGET_TRACKER"})


def __getattr__(name: str):
    """Bind the widget compiler on first access (PEP 562) so importing this module stays light."""
    if name in _LAZY_WIDGET_NAMES:
        from .workspace_widgets import WorkspaceWidgets, compile_widgets

        resolved = compile_widgets if name == "WIDGET_COMPILER" else WorkspaceWidgets
        return globals().setdefault(name, resolved)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def _page_methods() -> frozenset:
    return PAGE_METHODS


def register(hooks) -> None:
    """Declare the workspace's page methods (S11). Opens nothing, starts nothing, reads nothing."""
    hooks.set("page_methods", _page_methods)


def _answer(status: int, value: object) -> tuple[int, bytes]:
    # Use Python's recursion limit even when the one-shot JSON encoder permits deeper nesting.
    encoder = json.JSONEncoder(sort_keys=True, allow_nan=False)
    return status, "".join(encoder.iterencode(value)).encode()


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _invalid_constant(value):
    raise ValueError(value)


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non_finite")
    return number


def _page_payload(body):
    if isinstance(body, str):
        if len(body) > _MAX_PAGE_BODY:
            raise ValueError("body too large")
        body = body.encode("utf-8")
    elif isinstance(body, memoryview):
        if body.nbytes > _MAX_PAGE_BODY:
            raise ValueError("body too large")
        body = body.tobytes()
    if not isinstance(body, (bytes, bytearray)) or len(body) > _MAX_PAGE_BODY:
        raise ValueError("invalid body")
    return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_invalid_constant, parse_float=_finite)


def page_transport(transport, call, hooks):
    """``transport`` plus ``POST /v1/control`` for ``hooks.page_methods()`` only, as the page (``DEVICE``)."""

    def send(method, path, body):
        if (method, path) != ("POST", PAGE_CONTROL):
            return transport(method, path, body)
        try:
            payload = _page_payload(body)
        except (ValueError, RecursionError, UnicodeError):
            return _answer(400, {"error": "request_invalid"})
        if type(payload) is not dict or not set(payload) <= {"method", "params"}:
            return _answer(400, {"error": "request_invalid"})
        name, params = payload.get("method"), payload.get("params")
        if params is None:
            params = {}
        if type(name) is not str or type(params) is not dict:
            return _answer(400, {"error": "request_invalid"})
        allowed = hooks.page_methods() if hooks is not None else frozenset()
        if name not in allowed:
            return _answer(404, {"error": "not_found"})
        refusal = hooks.authorize(DEVICE, name, params)
        if refusal is not None:
            return _answer(200, dict(refusal))
        try:
            answer = call(name, params)
        except Exception:  # noqa: BLE001 - after dispatch: not a statement that nothing ran
            log.exception("page method %s failed", name)
            return _answer(502, {"error": "page_method_failed"})
        try:
            return _answer(200, answer)
        except (TypeError, ValueError, RecursionError):
            return _answer(502, {"error": "answer_not_json"})

    return send


def bind_page(client, control, hooks) -> None:
    """Attach the page-method path to the GUI client, once, at composition (before serving)."""
    client.attach(lambda transport: page_transport(transport, control.call, hooks))
