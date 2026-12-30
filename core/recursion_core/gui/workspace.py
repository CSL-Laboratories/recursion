"""The Classic-Chatbot-First workspace: its page, its static assets and its JSON bridge.

Served by ``surface.Application`` behind the SAME door as every operator route, in the same order
(request line, ``Host``, ``Origin``, ``Sec-Fetch-Site``, the core's device door). This module is
reached only once the door has admitted the request; it never reads a token or a cookie.

Routes:

* ``GET /workspace``: the page. No inline script, no inline style, no event-handler attribute.
* ``GET /workspace/app.css``, ``GET /workspace/app.js`` and the native view ES modules
  (``/workspace/sanitize.js``, ``/workspace/model.js``, ``/workspace/views.js``): zero-dependency
  CSS and vanilla ES modules, built from ``workspace_ui``, ``workspace_assets`` and
  ``workspace_views``. No external fetch of any kind.
* ``GET /api/workspace/bootstrap``: engines, sessions, runs and subagent lineage (``workspace_bridge``).
* ``POST /api/workspace/dispatch``: ``{"op": ..., "params": {...}}`` -> the bridge's answer.
* ``POST /api/workspace/stop``: ``{"run_id": ..., "confirm": "explicit"}`` -> the run Stop through
  the control API. ``daemon/gui.py`` counts this path as a Stop, so it has Stop's reserved threads.

Every answer carries ``Cache-Control: no-store``, ``X-Content-Type-Options: nosniff``, a CSP
(the page's allows only same-origin script, style and fetch, and requires Trusted Types, so a
string can never reach an HTML sink), ``frame-ancestors 'none'`` and ``Referrer-Policy:
same-origin``. JSON is ASCII with ``<``, ``>`` and ``&`` escaped, so no answer byte can be read
as markup. A POST body must be ``application/json``, exactly ``Content-Length`` long (a body that
ends early is refused and never parsed: a cut run id could name another run), and at most
``MAX_BODY`` bytes.
"""

from __future__ import annotations

import json
import math

from .workspace_assets import APP_JS
from .workspace_bridge import BadInput, WorkspaceBridge
from .workspace_ui import APP_CSS, PAGE_HTML
from .workspace_views import MODEL_JS, SANITIZE_JS, VIEWS_JS

__all__ = ["CSP_ASSET", "CSP_JSON", "CSP_PAGE", "MAX_BODY", "PATHS", "STOP_PATH", "VIEW_MODELS", "Workspace"]

VIEW_MODELS = ("runs", "sessions", "start", "approvals", "plugins", "supervisory")
CSP_PAGE = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
            "font-src 'none'; object-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
            "require-trusted-types-for 'script'; trusted-types 'none'")
CSP_ASSET = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
CSP_JSON = CSP_ASSET
MAX_BODY = 262144
STOP_PATH = "/api/workspace/stop"
_STATIC = {
    "/workspace": ("text/html; charset=utf-8", CSP_PAGE, PAGE_HTML),
    "/workspace/app.css": ("text/css; charset=utf-8", CSP_ASSET, APP_CSS),
    "/workspace/app.js": ("text/javascript; charset=utf-8", CSP_ASSET, APP_JS),
    "/workspace/sanitize.js": ("text/javascript; charset=utf-8", CSP_ASSET, SANITIZE_JS),
    "/workspace/model.js": ("text/javascript; charset=utf-8", CSP_ASSET, MODEL_JS),
    "/workspace/views.js": ("text/javascript; charset=utf-8", CSP_ASSET, VIEWS_JS),
}
_GETS = frozenset(_STATIC) | {"/api/workspace/bootstrap"}
_POSTS = frozenset({"/api/workspace/dispatch", STOP_PATH})
PATHS = _GETS | _POSTS


class _Refused(Exception):
    def __init__(self, status: str, code: str) -> None:
        super().__init__(code)
        self.status, self.code = status, code


def _finite(value, depth=0):
    if depth > 64:
        return None
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _finite(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v, depth + 1) for v in value]
    return value


_STRICT_JSON_ENCODE = json.JSONEncoder(
    sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"),
).encode


def _json_bytes(value) -> bytes:
    try:
        text = _STRICT_JSON_ENCODE(value)
    except ValueError:
        text = _STRICT_JSON_ENCODE(_finite(value))
    if "<" in text or ">" in text or "&" in text:
        text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return text.encode("ascii")


def _no_duplicates(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _no_constant(_token):
    raise ValueError("not JSON")


def _finite_float(token):
    """``1e999`` is JSON text for a number no float holds: ``float`` would make it an infinity."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


class Workspace:
    """The workspace sub-application. ``serve`` is called by ``Application`` after its door."""

    def __init__(self, client, *, bridge=None) -> None:
        self.bridge = bridge if bridge is not None else WorkspaceBridge(client)

    def view_models(self) -> tuple[str, ...]:
        return VIEW_MODELS

    def supervisory_view_model(self) -> dict:
        return dict(self.bridge.dispatch("supervisory.snapshot", {}), view="supervisory")

    @staticmethod
    def _headers(content_type: str, csp: str, length: int) -> list:
        return [("Content-Type", content_type), ("Content-Length", str(length)), ("Cache-Control", "no-store"),
                ("Content-Security-Policy", csp), ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "same-origin"), ("X-Frame-Options", "DENY"),
                ("Cross-Origin-Resource-Policy", "same-origin"), ("Cross-Origin-Opener-Policy", "same-origin")]

    def _json(self, start_response, status: str, value) -> list[bytes]:
        raw = _json_bytes(value)
        start_response(status, self._headers("application/json; charset=utf-8", CSP_JSON, len(raw)))
        return [raw]

    def serve(self, env: dict, method: str, path: str, start_response) -> list[bytes]:
        if (method == "GET" and path not in _GETS) or (method == "POST" and path not in _POSTS) \
                or method not in ("GET", "POST"):
            return self._json(start_response, "405 Method Not Allowed", {"code": "method_not_allowed"})
        if path in _STATIC:
            content_type, csp, text = _STATIC[path]
            raw = text.encode("ascii")
            start_response("200 OK", self._headers(content_type, csp, len(raw)))
            return [raw]
        try:
            if path == "/api/workspace/bootstrap":
                if env.get("QUERY_STRING"):
                    raise _Refused("400 Bad Request", "query")
                return self._json(start_response, "200 OK", self.bridge.bootstrap())
            body = self._body(env)
            if path == STOP_PATH:
                if set(body) != {"run_id", "confirm"} or body["confirm"] != "explicit":
                    raise _Refused("400 Bad Request", "confirmation_required")
                if type(body["run_id"]) is not str:
                    raise _Refused("400 Bad Request", "run_id")
                return self._json(start_response, "200 OK", self.bridge.stop(body["run_id"]))
            if not set(body) <= {"op", "params"} or type(body.get("op")) is not str:
                raise _Refused("400 Bad Request", "op")
            params = body.get("params", {})
            return self._json(start_response, "200 OK", self.bridge.dispatch(body["op"], params))
        except _Refused as exc:
            return self._json(start_response, exc.status, {"code": "request_invalid", "detail": exc.code})
        except BadInput as exc:
            return self._json(start_response, "400 Bad Request", {"code": "request_invalid", "detail": exc.code})
        except Exception as exc:  # noqa: BLE001 - every answer carries the same headers
            return self._json(start_response, "500 Internal Server Error", {
                "code": "workspace_error", "detail": type(exc).__name__,
                "note": "The workspace could not finish this request. It does not know whether anything "
                        "that was sent took effect; check the run before sending it again."})

    @staticmethod
    def _body(env: dict) -> dict:
        raw = env.get("CONTENT_LENGTH") or "0"
        if type(raw) is not str or not raw.isascii() or not raw.isdigit() or len(raw) > len(str(MAX_BODY)):
            raise _Refused("400 Bad Request", "length")
        length = int(raw)
        if not 0 < length <= MAX_BODY:
            raise _Refused("400 Bad Request" if length else "411 Length Required", "length")
        if (env.get("CONTENT_TYPE") or "").split(";")[0].strip().lower() != "application/json":
            raise _Refused("415 Unsupported Media Type", "content type")
        try:
            data = env["wsgi.input"].read(length)
            if len(data) != length:
                raise ValueError("short body")  # never parse the part that arrived
            body = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates,
                              parse_float=_finite_float, parse_constant=_no_constant)
        except (KeyError, UnicodeError, ValueError, RecursionError):
            raise _Refused("400 Bad Request", "body") from None
        if type(body) is not dict:
            raise _Refused("400 Bad Request", "body")
        return body
