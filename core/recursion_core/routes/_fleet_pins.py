"""Strict JSON wrapper-pin parsers and fail-safe pinned route adapters for the CLI fleet.

Constructs real ``WrapperInstall`` / ``PackagePin`` (Cursor, Pi, Hermes) and
``(version, binary_path, launcher_path, AntigravityPin)`` (Antigravity) objects from validated
JSON metadata in ``routes.json`` or route dicts. Any missing field, unknown extra key, bad hex
digest, relative path, or traversal segment fails immediately with ``wrapper_pin_malformed``.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping

from recursion_core.routes import _fleet_drivers as fleet
from recursion_core.routes import contract as c
from recursion_core.routes.base import RouteAdapter
from recursion_core.routes.profile_route import ProfileRouteAdapter
from recursion_core.routes.wrapper_route import WRAPPER_ENGINES, WrapperRouteAdapter
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall

_HEX64 = frozenset("0123456789abcdef")
_WRAPPER_NESTED_KEYS = frozenset({"launcher_path", "install_root", "pin"})
_WRAPPER_PIN_KEYS = frozenset({"launcher_sha256", "package_files"})
_WRAPPER_FLAT_KEYS = frozenset({"launcher_path", "install_root", "launcher_sha256", "package_files"})
_AGY_FLAT_KEYS = frozenset({"version", "binary_path", "launcher_path", "binary_sha256", "launcher_sha256"})
_AGY_NESTED_KEYS = frozenset({"version", "binary_path", "launcher_path", "pin"})
_AGY_INNER_KEYS = frozenset({"binary_sha256", "launcher_sha256"})
_AGY_INNER_VER_KEYS = frozenset({"version", "binary_sha256", "launcher_sha256"})


def _pin_valid(engine: str, pin: object) -> bool:
    if engine == "cursor":
        return isinstance(pin, WrapperInstall) and isinstance(pin.pin, PackagePin)
    return (
        isinstance(pin, tuple)
        and len(pin) == 4
        and all(isinstance(part, str) and bool(part) for part in pin[:3])
        and isinstance(pin[3], AntigravityPin)
    )


def _is_drive_qualified(value: str) -> bool:
    return len(value) >= 2 and value[0].isascii() and value[0].isalpha() and value[1] == ":"


def _check_abs_path(value: object) -> str:
    if (type(value) is not str or not value or value.startswith("-")
            or fleet._CONTROL.search(value) or fleet._SURROGATE.search(value)):
        raise ValueError("wrapper_pin_malformed")
    if os.path.__name__ == "ntpath":
        if value[:8].lower() == "\\\\?\\unc\\":
            parts = [p for p in value[8:].replace("/", "\\").split("\\") if p]
            if len(parts) < 2 or any(p == ".." for p in parts):
                raise ValueError("wrapper_pin_malformed")
            return value
        body = value[4:] if value.startswith("\\\\?\\") else value
        if body.startswith("\\\\"):
            parts = [p for p in body[2:].replace("/", "\\").split("\\") if p]
            if len(parts) < 2 or any(p == ".." for p in parts):
                raise ValueError("wrapper_pin_malformed")
            return value
        if len(body) >= 3 and _is_drive_qualified(body) and body[2] in ("\\", "/"):
            parts = [p for p in body[3:].replace("/", "\\").split("\\") if p]
            if any(p == ".." for p in parts):
                raise ValueError("wrapper_pin_malformed")
            return value
        raise ValueError("wrapper_pin_malformed")
    if not value.startswith("/") or any(p == ".." for p in value.split("/")):
        raise ValueError("wrapper_pin_malformed")
    return value


def _check_hex64(value: object) -> str:
    if type(value) is not str or len(value) != 64 or any(ch not in _HEX64 for ch in value):
        raise ValueError("wrapper_pin_malformed")
    return value


def _check_rel_path(value: object) -> str:
    if (type(value) is not str or not value or value.startswith("/") or "\\" in value
            or _is_drive_qualified(value)
            or fleet._CONTROL.search(value) or fleet._SURROGATE.search(value)):
        raise ValueError("wrapper_pin_malformed")
    if any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("wrapper_pin_malformed")
    return value


def _check_version_str(value: object) -> str:
    if (type(value) is not str or not value.strip()
            or fleet._CONTROL.search(value) or fleet._SURROGATE.search(value)):
        raise ValueError("wrapper_pin_malformed")
    return value.strip()


def _validate_wrapper_install(raw: WrapperInstall) -> WrapperInstall:
    if not isinstance(raw.pin, PackagePin):
        raise ValueError("wrapper_pin_malformed")
    _check_abs_path(raw.launcher_path)
    _check_abs_path(raw.install_root)
    _check_hex64(raw.pin.launcher_sha256)
    if not isinstance(raw.pin.package_files, (list, tuple)):
        raise ValueError("wrapper_pin_malformed")
    seen: set[str] = set()
    for item in raw.pin.package_files:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("wrapper_pin_malformed")
        rel = _check_rel_path(item[0])
        _check_hex64(item[1])
        if rel in seen:
            raise ValueError("wrapper_pin_malformed")
        seen.add(rel)
    return raw


def parse_wrapper_pin(raw: object) -> WrapperInstall:
    """Strictly parse a ``WrapperInstall`` or JSON wrapper-pin mapping; refuse any malformed shape."""
    if isinstance(raw, WrapperInstall):
        return _validate_wrapper_install(raw)
    if not isinstance(raw, Mapping):
        raise ValueError("wrapper_pin_malformed")
    keys = set(raw)
    if keys == _WRAPPER_NESTED_KEYS:
        inner = raw["pin"]
        if not isinstance(inner, Mapping) or set(inner) != _WRAPPER_PIN_KEYS:
            raise ValueError("wrapper_pin_malformed")
        launcher_sha, raw_files = inner["launcher_sha256"], inner["package_files"]
    elif keys == _WRAPPER_FLAT_KEYS:
        launcher_sha, raw_files = raw["launcher_sha256"], raw["package_files"]
    else:
        raise ValueError("wrapper_pin_malformed")
    launcher_path = _check_abs_path(raw["launcher_path"])
    install_root = _check_abs_path(raw["install_root"])
    digest = _check_hex64(launcher_sha)
    if not isinstance(raw_files, (list, tuple)) or not raw_files:
        raise ValueError("wrapper_pin_malformed")
    seen: set[str] = set()
    rows: list[tuple[str, str]] = []
    for item in raw_files:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("wrapper_pin_malformed")
        rel, file_sha = _check_rel_path(item[0]), _check_hex64(item[1])
        if rel in seen:
            raise ValueError("wrapper_pin_malformed")
        seen.add(rel)
        rows.append((rel, file_sha))
    return WrapperInstall(launcher_path, install_root, PackagePin(digest, tuple(sorted(rows))))


def parse_antigravity_pin(raw: object) -> tuple[str, str, str, AntigravityPin]:
    """Strictly parse an Antigravity pin 4-tuple or JSON mapping; refuse any malformed shape."""
    if _pin_valid("antigravity", raw):
        assert isinstance(raw, tuple)
        version = _check_version_str(raw[0])
        if raw[0] != version:
            raise ValueError("wrapper_pin_malformed")
        _check_abs_path(raw[1])
        _check_abs_path(raw[2])
        pin_obj = raw[3]
        if _check_version_str(pin_obj.version) != version or pin_obj.version != version:
            raise ValueError("wrapper_pin_malformed")
        _check_hex64(pin_obj.binary_sha256)
        _check_hex64(pin_obj.launcher_sha256)
        return raw
    if not isinstance(raw, Mapping):
        raise ValueError("wrapper_pin_malformed")
    keys = set(raw)
    if keys == _AGY_FLAT_KEYS:
        bin_sha_raw, launch_sha_raw = raw["binary_sha256"], raw["launcher_sha256"]
        inner_ver = None
    elif keys == _AGY_NESTED_KEYS:
        inner = raw["pin"]
        if not isinstance(inner, Mapping) or set(inner) not in (_AGY_INNER_KEYS, _AGY_INNER_VER_KEYS):
            raise ValueError("wrapper_pin_malformed")
        bin_sha_raw, launch_sha_raw = inner["binary_sha256"], inner["launcher_sha256"]
        inner_ver = inner.get("version")
    else:
        raise ValueError("wrapper_pin_malformed")
    version = _check_version_str(raw["version"])
    if inner_ver is not None and _check_version_str(inner_ver) != version:
        raise ValueError("wrapper_pin_malformed")
    binary_path = _check_abs_path(raw["binary_path"])
    launcher_path = _check_abs_path(raw["launcher_path"])
    return (version, binary_path, launcher_path,
            AntigravityPin(version, _check_hex64(bin_sha_raw), _check_hex64(launch_sha_raw)))


class PinnedProfileRouteAdapter(ProfileRouteAdapter):
    """``ProfileRouteAdapter`` supporting validated JSON ``wrapper`` pins fail-safely."""

    def __init__(self, engine: str, *args, invalid_wrapper_detail: str | None = None, **kwargs) -> None:
        super().__init__(engine, *args, **kwargs)
        self._invalid_wrapper_detail = invalid_wrapper_detail

    def run(self, request: dict, deadline_at: float) -> dict:
        rid, route = request["request_id"], request["route"]
        if self._invalid_wrapper_detail is not None:
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail=self._invalid_wrapper_detail)
        if self._wrapper is None and "wrapper" in route and route["wrapper"] is not None:
            raw = route["wrapper"]
            try:
                parsed = parse_wrapper_pin(raw)
            except ValueError:
                return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail="wrapper_pin_malformed")
            if parsed is not raw:
                updated_route = dict(route)
                updated_route["wrapper"] = parsed
                return super().run({**request, "route": updated_route}, deadline_at)
        return super().run(request, deadline_at)


def wrapper_argv(engine: str, pin: object, binary: str | None) -> Callable[[dict], list[str]]:
    def build(request: dict) -> list[str]:
        model = fleet.validate_model(request["route"]["model"])
        if binary is not None:
            exe = binary
        elif engine == "cursor":
            assert isinstance(pin, WrapperInstall)
            exe = pin.launcher_path
        else:
            assert isinstance(pin, tuple)
            exe = pin[2]
        if engine == "cursor":
            return [exe, "agent", "--print", "--output-format", "stream-json", "--model", model]
        return [exe, "run", "--format", "json", "--model", model]
    return build


class PinnedWrapperProxy(RouteAdapter):
    """Deny-by-default proxy for Cursor and Antigravity when composed without a valid static pin.

    When a request supplies a valid pin object or JSON pin dict (``route['wrapper']`` for Cursor,
    ``route['antigravity_pin']`` or ``route['pin']`` for Antigravity), this delegates straight to
    ``WrapperRouteAdapter`` so ``guard_cursor_then_spawn`` or ``guard_antigravity_then_spawn``
    runs on every launch. Missing or malformed pins refuse with ``subscription_route_refused``
    before touching the launcher.
    """

    def __init__(
        self,
        engine: str,
        launcher,
        clock: Callable[[], float],
        credentials,
        parent_env: Mapping[str, str],
        *,
        driver: Callable[..., dict],
        binary: str | None = None,
        operator_home: str | None = None,
        pre_launch: Callable[[], None] | None = None,
        wall_clock: Callable[[], float] | None = None,
        invalid_pin_detail: str | None = None,
    ) -> None:
        if engine not in WRAPPER_ENGINES:
            raise ValueError(engine)
        if pre_launch is not None and not callable(pre_launch):
            raise TypeError("pre_launch must be a 0-arg callable or None")
        super().__init__(launcher, clock, credentials, parent_env, wall_clock=wall_clock)
        self.engine = engine
        self._driver = driver
        self._binary = fleet.validate_binary(binary, "") if binary is not None else None
        self._operator_home = operator_home
        self._pre_launch = pre_launch
        self._invalid_pin_detail = invalid_pin_detail

    def run(self, request: dict, deadline_at: float) -> dict:
        rid, route = request["request_id"], request["route"]
        if self._pre_launch is not None:
            try:
                self._pre_launch()
            except c.RouteError as err:
                return c.result(rid, err.code, detail=err.detail)
        if self._invalid_pin_detail is not None:
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail=self._invalid_pin_detail)
        if self.engine == "cursor":
            raw_pin = route.get("wrapper") if route.get("wrapper") is not None else route.get("pin")
        else:
            raw_pin = route.get("antigravity_pin") if route.get("antigravity_pin") is not None else route.get("pin")
        if raw_pin is None:
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail="wrapper_pin_missing")
        try:
            pin = parse_wrapper_pin(raw_pin) if self.engine == "cursor" else parse_antigravity_pin(raw_pin)
        except ValueError:
            return c.result(rid, c.SUBSCRIPTION_ROUTE_REFUSED, detail="wrapper_pin_malformed")
        adapter = WrapperRouteAdapter(
            self.engine,
            self._launcher,
            self._clock,
            self._credentials,
            self._parent_env,
            argv=wrapper_argv(self.engine, pin, self._binary),
            driver=self._driver,
            pin=pin,
            operator_home=self._operator_home,
            pre_launch=None,
            wall_clock=self._wall,
        )
        return adapter.run(request, deadline_at)
