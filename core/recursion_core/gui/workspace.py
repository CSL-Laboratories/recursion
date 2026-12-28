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
from collections.abc import Mapping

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
_MAX_DEPTH = 64
_MAX_NODES = 262144
_MAX_TEXT = 16 * 1024 * 1024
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


class _ResponseTooLarge(ValueError):
    pass


def _finite(value, depth=0):
    """Bound the expanded tree before encoding, including repeated visits to shared values."""
    active = set()
    nodes, chars = _MAX_NODES, _MAX_TEXT

    def text(s):
        nonlocal chars
        chars -= len(s)
        if chars < 0:
            raise _ResponseTooLarge
        return s

    def visit(item, level):
        nonlocal nodes
        nodes -= 1
        if nodes < 0:
            raise _ResponseTooLarge
        if level > _MAX_DEPTH or id(item) in active:
            return None
        if isinstance(item, str):
            return text(item)
        if isinstance(item, float):
            return item if math.isfinite(item) else None
        if not isinstance(item, (dict, list, tuple)):
            return item
        active.add(id(item))
        try:
            if isinstance(item, dict):
                result = {}
                for key, child in item.items():
                    name = text(str(key))
                    if name in result:
                        raise ValueError("duplicate response key")
                    result[name] = visit(child, level + 1)
                return result
            return [visit(child, level + 1) for child in item]
        finally:
            active.remove(id(item))

    return visit(value, depth)


_STRICT_JSON_ENCODE = json.JSONEncoder(
    sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"),
).encode


def _json_bytes(value) -> bytes:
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


def _check_depth(text):
    """Count containers before the recursive decoder runs. Ignore quoted delimiters."""
    quoted = escaped = False
    depth = 0
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char in "[{":
                depth += 1
                if depth > _MAX_DEPTH:
                    raise ValueError("body too deep")
            elif char in "]}":
                depth -= 1


def _check_values(value):
    if type(value) is str:
        value.encode("utf-8")  # JSON escapes can introduce lone surrogates.
    elif type(value) is float and not math.isfinite(value):
        raise ValueError("number out of range")
    elif type(value) is dict:
        for key, child in value.items():
            key.encode("utf-8")
            _check_values(child)
    elif type(value) is list:
        for child in value:
            _check_values(child)


def _json_type(value):
    if type(value) is not str:
        return False
    media, *params = value.split(";")
    if media.strip().lower() != "application/json":
        return False
    for param in params:
        name, _, arg = param.partition("=")
        if name.strip().lower() == "charset" and arg.strip().lower() not in ("utf-8", '"utf-8"', "'utf-8'"):
            return False
    return True


class Workspace:
    """The workspace sub-application. ``serve`` is called by ``Application`` after its door."""

    def __init__(self, client, *, bridge=None) -> None:
        self.bridge = bridge if bridge is not None else WorkspaceBridge(client)

    def view_models(self) -> tuple[str, ...]:
        return VIEW_MODELS

    def supervisory_view_model(self) -> dict:
        snapshot = self.bridge.dispatch("supervisory.snapshot", {})
        if not isinstance(snapshot, dict):
            raise ValueError("supervisory snapshot must be a dict")
        return {**snapshot, "view": "supervisory"}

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
        if not isinstance(env, Mapping) or type(method) is not str or type(path) is not str:
            return self._json(start_response, "400 Bad Request", {"code": "request_invalid", "detail": "request"})
        if (method == "GET" and path not in _GETS) or (method == "POST" and path not in _POSTS) \
                or method not in ("GET", "POST"):
            return self._json(start_response, "405 Method Not Allowed", {"code": "method_not_allowed"})
        if path in _STATIC:
            content_type, csp, text = _STATIC[path]
            raw = text.encode("ascii")
            start_response("200 OK", self._headers(content_type, csp, len(raw)))
            return [raw]
        try:
            if env.get("QUERY_STRING"):
                raise _Refused("400 Bad Request", "query")
            if path == "/api/workspace/bootstrap":
                return self._json(start_response, "200 OK", self.bridge.bootstrap())
            body = self._body(env)
            if path == STOP_PATH:
                if set(body) != {"run_id", "confirm"} or body["confirm"] != "explicit":
                    raise _Refused("400 Bad Request", "confirmation_required")
                if type(body["run_id"]) is not str:
                    raise _Refused("400 Bad Request", "run_id")
                return self._json(start_response, "200 OK", self.bridge.stop(body["run_id"]))
            op = body.get("op")
            if not set(body) <= {"op", "params"} or type(op) is not str or not op.strip() or "\0" in op:
                raise _Refused("400 Bad Request", "op")
            params = body.get("params", {})
            if type(params) is not dict:
                raise _Refused("400 Bad Request", "params")
            return self._json(start_response, "200 OK", self.bridge.dispatch(op, params))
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
        if "HTTP_TRANSFER_ENCODING" in env:
            raise _Refused("400 Bad Request", "transfer encoding")
        raw = env.get("CONTENT_LENGTH") or "0"
        if type(raw) is not str or len(raw) > len(str(MAX_BODY)) or not raw.isascii() or not raw.isdigit():
            raise _Refused("400 Bad Request", "length")
        length = int(raw)
        if not 0 < length <= MAX_BODY:
            raise _Refused("400 Bad Request" if length else "411 Length Required", "length")
        if not _json_type(env.get("CONTENT_TYPE")):
            raise _Refused("415 Unsupported Media Type", "content type")
        try:
            read = env["wsgi.input"].read
            data = bytearray()
            while len(data) < length:
                left = length - len(data)
                part = read(left)
                if type(part) is not bytes or not 0 < len(part) <= left:
                    raise ValueError("invalid body read")
                data.extend(part)
            text = data.decode("utf-8")
            _check_depth(text)
            body = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
            _check_values(body)
        except (KeyError, AttributeError, TypeError, OSError, ValueError, RecursionError):
            raise _Refused("400 Bad Request", "body") from None
        if type(body) is not dict:
            raise _Refused("400 Bad Request", "body")
        return body
