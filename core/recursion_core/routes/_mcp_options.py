"""Socket validation and direct-loop MCP admission without importing bridge dependencies."""

from collections.abc import Mapping
import dataclasses
import json
import math
import re
import sys

from recursion_core.routes import contract as c

MAX_SOCKET_PATH_LEN = 4096
_CONTROL_OR_SURROGATE = re.compile(r"[\x00-\x1f\x7f" + chr(0xD800) + "-" + chr(0xDFFF) + r"]")
_WIN_PIPE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class McpInjectionError(c.RouteError):
    """Typed fail-closed refusal raised during MCP config preparation or validation."""

    def __init__(self, detail: str, *, code: str = c.LAUNCH_REFUSED) -> None:
        super().__init__(code, detail)


class ReadOnlyEnv(Mapping):
    """A copy of a mapping that nothing can write to. ``dataclasses.asdict()`` and ``deepcopy`` give a plain dict of it."""

    __slots__ = ("_items",)

    def __init__(self, items) -> None:
        self._items = dict(items)

    def __getitem__(self, key):
        return self._items[key]

    def __iter__(self):
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __repr__(self) -> str:
        return repr(self._items)

    def __deepcopy__(self, _memo) -> dict:
        return dict(self._items)


def reduce_by_fields(self) -> tuple:
    """``__reduce__`` for a frozen dataclass: a copy runs ``__post_init__``, so its mapping is read-only as well."""
    return type(self), tuple(getattr(self, item.name) for item in dataclasses.fields(self))


def _has_bad_chars(value: str) -> bool:
    return _CONTROL_OR_SURROGATE.search(value) is not None


def bad_windows_parts(parts: list[str]) -> bool:
    """True when a drive-path component is a traversal, a stream, a reserved device or a name Windows rewrites."""
    from recursion_core.win32.paths import is_device_name

    return any(part == ".." or part.endswith((" ", ".")) or any(ch in part for ch in '<>:"|?*')
               or is_device_name(part) for part in parts)


def is_windows_unc(path: str) -> bool:
    """``//host/share`` names a remote share on Windows, although it looks like an absolute POSIX path."""
    return path.startswith("//") and sys.platform == "win32"


def _unique_object(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate object key")
    return out


def _finite_float(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):  # NaN and Infinity are not JSON, and 1e999 reads as an infinity
        raise ValueError("not a finite number")
    return number


def loads_unique(text: str) -> object:
    """``json.loads`` that answers ``ValueError`` for a repeated key, a number that is not finite and nesting past
    the recursion limit.

    Readers disagree on which of two equal keys counts, so a document that repeats one has no single meaning.
    """
    try:
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_finite_float,
                          parse_float=_finite_float)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def validate_socket_path(socket_path: object) -> str:
    """Validate a control socket path; refuse control bytes, surrogates, relative paths, and traversal."""
    if type(socket_path) is not str or not socket_path:
        raise McpInjectionError("mcp_socket_invalid")
    if len(socket_path) > MAX_SOCKET_PATH_LEN:
        raise McpInjectionError("mcp_socket_too_long")
    if _has_bad_chars(socket_path) or socket_path.startswith("-"):
        raise McpInjectionError("mcp_socket_invalid")
    if socket_path.startswith("/"):
        if socket_path.endswith("/") or "\\" in socket_path or is_windows_unc(socket_path):
            raise McpInjectionError("mcp_socket_invalid")
        parts = [part for part in socket_path.split("/") if part]
        if not parts or any(part == ".." for part in parts):
            raise McpInjectionError("mcp_socket_traversal")
        return socket_path
    if socket_path.startswith("\\\\.\\pipe\\"):
        pipe = socket_path[len("\\\\.\\pipe\\"):]
        if not _WIN_PIPE_NAME.fullmatch(pipe):
            raise McpInjectionError("mcp_socket_invalid")
        return socket_path
    body = socket_path[4:] if socket_path.startswith("\\\\?\\") else socket_path
    if len(body) >= 3 and body[0].isascii() and body[0].isalpha() and body[1] == ":" and body[2] in ("\\", "/"):
        if body.endswith(("\\", "/")):
            raise McpInjectionError("mcp_socket_invalid")
        parts = [part for part in body[3:].replace("/", "\\").split("\\") if part]
        if not parts or bad_windows_parts(parts):
            raise McpInjectionError("mcp_socket_invalid")
        return socket_path
    raise McpInjectionError("mcp_socket_not_absolute")


def prepare_direct_loop_mcp(request, env, api, socket, fallback):
    """Return a prepared bridge or a worker resolver. Overrides must fail before launch."""
    route = request["route"]
    env = dict(env)  # the worker resolves later: a change to the caller's mapping must not pick its socket
    flag = route.get("inject_mcp")
    if flag is None:
        flag = request.get("inject_mcp")
    if flag is False:
        return None, False

    def resolve():
        from recursion_core.routes._mcp_inject import resolve_direct_loop_mcp
        return resolve_direct_loop_mcp(request, env, default_api=api, default_socket=socket,
                                       fallback_executor=fallback)

    # The full resolver gives the route priority. Be conservative even about shadowed values.
    for source in (route, request):
        if type(source) is not dict or "mcp_api" in source or "control_socket" in source:
            return resolve(), False
        for key in ("inject_mcp", "mcp_extensions"):
            value = source.get(key)
            if value is not None and type(value) is not bool:
                return resolve(), False
        path = source.get("mcp_socket")
        if path is not None and (type(path) is not str or type(socket) is not str or path != socket):
            return resolve(), False

    if socket is None:
        ambient = env.get("RECURSION_CONTROL_SOCKET", "")
        if type(ambient) is not str or ambient:
            return resolve(), False
        if api is None and flag is None:
            return None, False
    else:
        try:
            validate_socket_path(socket)
        except McpInjectionError:
            return resolve(), False
    if api is None or not callable(getattr(api, "call", None)):
        return resolve(), False

    # Snapshot the admitted options so callers cannot introduce a new override after launch.
    request = dict(request, route=dict(route))
    return None, resolve
