"""Provider-neutral, fail-closed cross-OS Computer-Use driver and backends.

Separates read-only observation (``screenshot``, ``accessibility_tree``) from mutating
desktop input (``click``, ``move``, ``drag``, ``type_text``, ``key_press``, ``scroll``):
* Strict argument normalization and allowlists (screen coordinates clamped to ``<= 16384``,
  button/key/modifier allowlists, UTF-8 text bounds rejecting NUL and non-printable ASCII
  control characters except ``\\n``/``\\t``, scroll bounds).
* Mandatory redaction of password / secure-input accessibility nodes so secrets never leak.
* Bounded screenshot payloads (``<= 2 MiB``) with SHA-256 digest and dimensions.
* Per-session step and per-minute rate budget enforcement.
* ``HeadlessDesktopBackend``: deterministic virtual desktop with valid PNG rendering.
* ``HostDesktopBackend``: lazy OS-native probe & non-shell adapter (``shell=False`` + hard
  timeout) failing closed with ``unavailable`` on headless hosts.

Importing this module starts no process and imports no ``subprocess``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import os
import struct
import sys
import threading
import time
import zlib
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any, Protocol

__all__ = [
    "ALL_ACTIONS", "ALLOWED_BUTTONS", "ALLOWED_KEYS", "ALLOWED_MODIFIERS",
    "MAX_SCREENSHOT_BYTES", "MAX_SCREEN_DIM", "MAX_SCROLL_DELTA", "MAX_TYPE_TEXT_BYTES",
    "MUTATING_ACTIONS", "OBSERVE_ACTIONS",
    "ActionBudget", "ComputerUseBackend", "ComputerUseDriver", "ComputerUseError",
    "HeadlessDesktopBackend", "HostDesktopBackend",
    "normalize_action_arguments", "redact_accessibility_tree",
]

OBSERVE_ACTIONS = frozenset({"screenshot", "accessibility_tree"})
MUTATING_ACTIONS = frozenset({"click", "move", "drag", "type_text", "key_press", "scroll"})
ALL_ACTIONS = OBSERVE_ACTIONS | MUTATING_ACTIONS

MAX_SCREEN_DIM, MAX_SCREENSHOT_BYTES, MAX_TYPE_TEXT_BYTES = 16384, 2_097_152, 4096
MAX_SCROLL_DELTA, MAX_CLICKS, MAX_TREE_DEPTH, MAX_TREE_NODES = 5000, 3, 16, 256

ALLOWED_BUTTONS = frozenset({"left", "right", "middle"})
ALLOWED_MODIFIERS = frozenset({"shift", "ctrl", "alt", "meta", "cmd"})
ALLOWED_KEYS = frozenset(
    {chr(c) for c in range(ord("a"), ord("z") + 1)}
    | {chr(c) for c in range(ord("0"), ord("9") + 1)}
    | {f"f{n}" for n in range(1, 13)}
    | {
        "enter", "return", "tab", "escape", "esc", "space", "backspace", "delete",
        "insert", "home", "end", "page_up", "page_down", "up", "down", "left", "right",
        "caps_lock", "print_screen", "pause",
    }
)

_SECRET_ROLES = frozenset({"password", "password_text", "password_field", "secure_text", "secure_input", "pin", "secret"})
_SECRET_TOKENS = ("password", "passwd", "passphrase", "secret", "credential", "api_key", "pin_code")
_SENSITIVE_VALUE_KEYS = ("value", "text", "raw_value", "secret", "placeholder_secret")
_REDACTED = "[REDACTED]"
_PNG_SIG = b"\x89PNG\r\n\x1a\n"


class ComputerUseError(RuntimeError):
    """Typed fail-closed error raised by the Computer-Use driver or backend."""

    def __init__(self, code: str, reason: str, detail: str = "") -> None:
        self.code, self.reason, self.detail = code, reason, (detail or reason)
        super().__init__(f"{code} ({reason}): {self.detail}")


class ActionBudget:
    """Thread-safe per-session total-step and per-minute rate budget."""

    def __init__(
        self, *, max_steps: int = 200, max_actions_per_minute: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(max_steps) is not int or max_steps < 1:
            raise ValueError("max_steps must be an int >= 1")
        if type(max_actions_per_minute) is not int or max_actions_per_minute < 1:
            raise ValueError("max_actions_per_minute must be an int >= 1")
        self._lock, self._clock = threading.Lock(), clock
        self._max_steps, self._max_per_min, self._steps_used = max_steps, max_actions_per_minute, 0
        self._window: deque[float] = deque()

    def _prune_locked(self, now: float) -> None:
        cutoff = now - 60.0
        while self._window and self._window[0] <= cutoff:
            self._window.popleft()

    def consume(self) -> dict[str, int]:
        now = float(self._clock())
        with self._lock:
            self._prune_locked(now)
            if self._steps_used >= self._max_steps:
                raise ComputerUseError("scope_refused", "step_budget_exceeded", f"session step cap of {self._max_steps} reached")
            if len(self._window) >= self._max_per_min:
                raise ComputerUseError("scope_refused", "rate_budget_exceeded", f"rate cap of {self._max_per_min}/min reached")
            self._steps_used += 1
            self._window.append(now)
            return {
                "steps_used": self._steps_used, "steps_remaining": self._max_steps - self._steps_used,
                "window_count": len(self._window), "max_actions_per_minute": self._max_per_min,
            }

    def snapshot(self) -> dict[str, int]:
        now = float(self._clock())
        with self._lock:
            self._prune_locked(now)
            return {
                "max_steps": self._max_steps, "steps_used": self._steps_used,
                "steps_remaining": self._max_steps - self._steps_used,
                "max_actions_per_minute": self._max_per_min, "window_count": len(self._window),
            }


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    body = tag + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def _encode_grayscale_png(width: int, height: int, cursor_x: int, cursor_y: int) -> bytes:
    """Render a minimal deterministic valid 8-bit grayscale PNG showing a cursor crosshair."""

    w, h = max(1, min(width, 2048)), max(1, min(height, 2048))
    cx, cy = max(0, min(cursor_x, w - 1)), max(0, min(cursor_y, h - 1))
    bg_row = b"\x00" + (b"\x24" * w)
    rows: list[bytes] = []
    for y in range(h):
        if abs(y - cy) <= 2:
            buf = bytearray(bg_row)
            for x in range(max(0, cx - 2), min(w - 1, cx + 2) + 1):
                buf[1 + x] = 0xF0 if (x == cx or y == cy) else 0x80
            rows.append(bytes(buf))
        else:
            rows.append(bg_row)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    return _PNG_SIG + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", zlib.compress(b"".join(rows), level=1)) + _png_chunk(b"IEND", b"")


def _check_int(value: Any, name: str, lo: int, hi: int) -> int:
    if type(value) is not int or value < lo or value > hi:
        raise ComputerUseError("request_invalid", "invalid_argument", f"{name} must be an int in [{lo}, {hi}]")
    return value


def _check_unexpected(raw: Mapping[str, Any], allowed: frozenset[str]) -> None:
    extra = sorted(set(raw) - allowed)
    if extra:
        raise ComputerUseError("request_invalid", "unexpected_argument", f"unexpected argument(s): {', '.join(extra)}")


def _check_type_text(value: Any) -> str:
    if type(value) is not str:
        raise ComputerUseError("request_invalid", "invalid_argument", "text must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ComputerUseError("request_invalid", "invalid_argument", "text must be valid UTF-8") from None
    if not 1 <= len(encoded) <= MAX_TYPE_TEXT_BYTES:
        raise ComputerUseError("request_invalid", "invalid_argument", f"text UTF-8 length must be in [1, {MAX_TYPE_TEXT_BYTES}]")
    for ch in value:
        code = ord(ch)
        if code == 0 or ((code < 0x20 or code == 0x7F) and ch not in ("\n", "\t")):
            raise ComputerUseError("request_invalid", "control_char_refused", "text contains NUL or disallowed ASCII control char")
    return value


def _check_modifiers(raw: Any) -> list[str]:
    if raw is None or raw == "" or raw == []:
        return []
    if type(raw) is str:
        parts = [item.strip().lower() for item in raw.split(",") if item.strip()]
    elif type(raw) in (list, tuple):
        if any(type(item) is not str for item in raw):
            raise ComputerUseError("request_invalid", "invalid_argument", "modifiers entries must be strings")
        parts = [item.strip().lower() for item in raw if item.strip()]
    else:
        raise ComputerUseError("request_invalid", "invalid_argument", "modifiers must be a list of strings or CSV string")
    if len(parts) > len(ALLOWED_MODIFIERS):
        raise ComputerUseError("request_invalid", "invalid_argument", "too many modifiers")
    for mod in parts:
        if mod not in ALLOWED_MODIFIERS:
            raise ComputerUseError("request_invalid", "disallowed_modifier", f"modifier {mod!r} is not allowlisted")
    return sorted(set(parts))


def _check_button(value: Any) -> str:
    if type(value) is not str or value not in ALLOWED_BUTTONS:
        raise ComputerUseError("request_invalid", "disallowed_button", f"button {value!r} is not allowlisted")
    return value


def normalize_action_arguments(
    action: str, raw_args: Mapping[str, Any] | None, *, max_width: int = 1280, max_height: int = 720,
) -> dict[str, Any]:
    """Validate and normalize arguments for one Computer-Use action."""

    if type(action) is not str or action not in ALL_ACTIONS:
        raise ComputerUseError("request_invalid", "unknown_action", f"unsupported action {action!r}")
    if raw_args is None:
        raw: Mapping[str, Any] = {}
    elif isinstance(raw_args, Mapping):
        raw = raw_args
    else:
        raise ComputerUseError("request_invalid", "invalid_argument", "arguments must be an object")

    bound_w, bound_h = min(max(1, int(max_width)), MAX_SCREEN_DIM), min(max(1, int(max_height)), MAX_SCREEN_DIM)
    if action == "screenshot":
        _check_unexpected(raw, frozenset({"format"}))
        if raw.get("format", "png") != "png":
            raise ComputerUseError("request_invalid", "invalid_argument", "screenshot format must be 'png'")
        return {"format": "png"}
    if action == "accessibility_tree":
        _check_unexpected(raw, frozenset({"max_depth", "max_nodes"}))
        return {
            "max_depth": _check_int(raw.get("max_depth", 6), "max_depth", 1, MAX_TREE_DEPTH),
            "max_nodes": _check_int(raw.get("max_nodes", 128), "max_nodes", 1, MAX_TREE_NODES),
        }
    if action == "move":
        _check_unexpected(raw, frozenset({"x", "y"}))
        return {"x": _check_int(raw.get("x"), "x", 0, bound_w), "y": _check_int(raw.get("y"), "y", 0, bound_h)}
    if action == "click":
        _check_unexpected(raw, frozenset({"x", "y", "button", "clicks"}))
        return {
            "x": _check_int(raw.get("x"), "x", 0, bound_w), "y": _check_int(raw.get("y"), "y", 0, bound_h),
            "button": _check_button(raw.get("button", "left")), "clicks": _check_int(raw.get("clicks", 1), "clicks", 1, MAX_CLICKS),
        }
    if action == "drag":
        _check_unexpected(raw, frozenset({"x", "y", "to_x", "to_y", "button"}))
        return {
            "x": _check_int(raw.get("x"), "x", 0, bound_w), "y": _check_int(raw.get("y"), "y", 0, bound_h),
            "to_x": _check_int(raw.get("to_x"), "to_x", 0, bound_w), "to_y": _check_int(raw.get("to_y"), "to_y", 0, bound_h),
            "button": _check_button(raw.get("button", "left")),
        }
    if action == "type_text":
        _check_unexpected(raw, frozenset({"text"}))
        return {"text": _check_type_text(raw.get("text"))}
    if action == "key_press":
        _check_unexpected(raw, frozenset({"key", "modifiers"}))
        raw_key = raw.get("key")
        if type(raw_key) is not str or not raw_key or raw_key.lower() not in ALLOWED_KEYS:
            raise ComputerUseError("request_invalid", "disallowed_key", f"key {raw_key!r} is not allowlisted")
        return {"key": raw_key.lower(), "modifiers": _check_modifiers(raw.get("modifiers"))}
    _check_unexpected(raw, frozenset({"dx", "dy", "x", "y"}))
    out: dict[str, Any] = {
        "dx": _check_int(raw.get("dx", 0), "dx", -MAX_SCROLL_DELTA, MAX_SCROLL_DELTA),
        "dy": _check_int(raw.get("dy", 0), "dy", -MAX_SCROLL_DELTA, MAX_SCROLL_DELTA),
    }
    if "x" in raw or "y" in raw:
        out["x"] = _check_int(raw.get("x"), "x", 0, bound_w)
        out["y"] = _check_int(raw.get("y"), "y", 0, bound_h)
    return out


def _is_secret_node(node: Mapping[str, Any]) -> bool:
    if node.get("secure") is True or node.get("sensitive") is True or node.get("is_password") is True:
        return True
    for key in ("role", "kind", "type", "id", "name", "label"):
        val = node.get(key)
        if type(val) is str:
            low = val.strip().lower()
            if (key in ("role", "kind", "type") and low in _SECRET_ROLES) or any(tok in low for tok in _SECRET_TOKENS):
                return True
    return False


def redact_accessibility_tree(
    root: Mapping[str, Any], *, max_depth: int = MAX_TREE_DEPTH, max_nodes: int = MAX_TREE_NODES,
) -> dict[str, Any]:
    """Copy an accessibility tree while redacting password/secure nodes and bounding size."""

    budget = [max(1, min(int(max_nodes), MAX_TREE_NODES))]
    depth_cap = max(1, min(int(max_depth), MAX_TREE_DEPTH))

    def _walk(node: Mapping[str, Any], depth: int) -> dict[str, Any]:
        budget[0] -= 1
        secret = _is_secret_node(node)
        cleaned: dict[str, Any] = {
            k: (_REDACTED if (secret and k in _SENSITIVE_VALUE_KEYS) else copy.deepcopy(v))
            for k, v in node.items() if k != "children"
        }
        if secret:
            cleaned["redacted"] = True
            if not any(k in cleaned for k in ("value", "text")):
                cleaned["value"] = _REDACTED
        children_raw = node.get("children")
        if isinstance(children_raw, list) and depth < depth_cap and budget[0] > 0:
            kids: list[dict[str, Any]] = []
            for child in children_raw:
                if budget[0] <= 0:
                    cleaned["truncated"] = True
                    break
                if isinstance(child, Mapping):
                    kids.append(_walk(child, depth + 1))
            cleaned["children"] = kids
        elif isinstance(children_raw, list) and children_raw:
            cleaned["children"], cleaned["truncated"] = [], True
        return cleaned

    return _walk(root, 1)


class ComputerUseBackend(Protocol):
    """Pluggable desktop observation and input execution backend."""

    backend_name: str

    def screen_bounds(self) -> tuple[int, int]: ...
    def observe(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]: ...
    def execute(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]: ...
    def capabilities(self) -> dict[str, Any]: ...


class HeadlessDesktopBackend:
    """Deterministic stateful virtual desktop for hermetic tests and headless sandboxes."""

    backend_name = "headless_desktop"

    def __init__(self, *, width: int = 1280, height: int = 720, secret_value: str = "demo-secret-credential") -> None:
        if type(width) is not int or not 1 <= width <= MAX_SCREEN_DIM:
            raise ValueError(f"width must be an int in [1, {MAX_SCREEN_DIM}]")
        if type(height) is not int or not 1 <= height <= MAX_SCREEN_DIM:
            raise ValueError(f"height must be an int in [1, {MAX_SCREEN_DIM}]")
        self._lock = threading.RLock()
        self._width, self._height = width, height
        self._cursor, self._scroll, self._focused, self._submit_clicks = [0, 0], [0, 0], "search_input", 0
        self._widgets: dict[str, dict[str, Any]] = {
            "search_input": {"id": "search_input", "role": "textbox", "name": "Search", "bounds": [100, 100, 400, 140], "value": ""},
            "submit_button": {"id": "submit_button", "role": "button", "name": "Submit", "bounds": [100, 160, 220, 200], "value": "Submit"},
            "api_password": {"id": "api_password", "role": "password", "name": "API Password", "bounds": [100, 220, 400, 260], "secure": True, "value": secret_value},
        }
        self._audit: list[dict[str, Any]] = []

    def screen_bounds(self) -> tuple[int, int]:
        return self._width, self._height

    def capabilities(self) -> dict[str, Any]:
        return {"backend": self.backend_name, "display_available": True, "width": self._width, "height": self._height, "actions": sorted(ALL_ACTIONS)}

    def audit_log(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(copy.deepcopy(self._audit))

    def state_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cursor": {"x": self._cursor[0], "y": self._cursor[1]},
                "scroll": {"dx": self._scroll[0], "dy": self._scroll[1]},
                "focused": self._focused, "search_value": self._widgets["search_input"]["value"],
                "submit_clicks": self._submit_clicks, "audit_count": len(self._audit),
            }

    def _hit_widget(self, x: int, y: int) -> str | None:
        for wid, item in self._widgets.items():
            x0, y0, x1, y1 = item["bounds"]
            if x0 <= x <= x1 and y0 <= y <= y1:
                return wid
        return None

    def observe(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if action == "screenshot":
                raw = _encode_grayscale_png(self._width, self._height, self._cursor[0], self._cursor[1])
                return {
                    "mime_type": "image/png", "width": self._width, "height": self._height,
                    "bytes_len": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                    "data_base64": base64.b64encode(raw).decode("ascii"),
                }
            if action == "accessibility_tree":
                return {
                    "id": "root_window", "role": "window", "name": "Recursion Workspace", "focused": self._focused,
                    "children": [copy.deepcopy(self._widgets[k]) for k in ("search_input", "submit_button", "api_password")],
                }
            raise ComputerUseError("request_invalid", "unknown_action", action)

    def execute(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if action == "move":
                self._cursor = [arguments["x"], arguments["y"]]
            elif action == "click":
                self._cursor = [arguments["x"], arguments["y"]]
                hit = self._hit_widget(arguments["x"], arguments["y"])
                if hit is not None:
                    self._focused = hit
                    if hit == "submit_button":
                        self._submit_clicks += arguments["clicks"]
            elif action == "drag":
                self._cursor = [arguments["to_x"], arguments["to_y"]]
            elif action == "type_text":
                target = self._widgets.get(self._focused)
                if target is not None and target["role"] in ("textbox", "password"):
                    target["value"] = (target["value"] + arguments["text"])[-MAX_TYPE_TEXT_BYTES:]
            elif action == "key_press":
                key = arguments["key"]
                if key == "backspace":
                    target = self._widgets.get(self._focused)
                    if target is not None and target["role"] in ("textbox", "password"):
                        target["value"] = target["value"][:-1]
                elif key == "tab":
                    order = ("search_input", "submit_button", "api_password")
                    self._focused = order[(order.index(self._focused) + 1) % len(order)] if self._focused in order else order[0]
                elif key in ("enter", "return") and self._focused == "submit_button":
                    self._submit_clicks += 1
            elif action == "scroll":
                self._scroll[0] += arguments["dx"]
                self._scroll[1] += arguments["dy"]
                if "x" in arguments and "y" in arguments:
                    self._cursor = [arguments["x"], arguments["y"]]
            else:
                raise ComputerUseError("request_invalid", "unknown_action", action)
            self._audit.append({"action": action, "arguments": copy.deepcopy(arguments)})
            return self.state_snapshot()


class HostDesktopBackend:
    """Fail-closed OS-native desktop probe and non-shell command adapter."""

    backend_name = "host_desktop"

    def __init__(self, *, width: int = 1920, height: int = 1080, timeout_s: float = 5.0) -> None:
        self._width, self._height = min(max(1, int(width)), MAX_SCREEN_DIM), min(max(1, int(height)), MAX_SCREEN_DIM)
        self._timeout_s = max(0.5, min(float(timeout_s), 30.0))

    def screen_bounds(self) -> tuple[int, int]:
        return self._width, self._height

    @staticmethod
    def _which(binary: str) -> str | None:
        import shutil

        return shutil.which(binary)

    def _display_available(self) -> bool:
        return bool(sys.platform.startswith("linux") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")))

    def capabilities(self) -> dict[str, Any]:
        tools = {name: bool(self._which(name)) for name in ("xdotool", "scrot", "grim", "screencapture")}
        return {
            "backend": self.backend_name, "platform": sys.platform, "display_available": self._display_available(),
            "width": self._width, "height": self._height, "tools_detected": tools,
        }

    def _run_pinned(self, argv: list[str]) -> bytes:
        import subprocess

        try:
            done = subprocess.run(argv, shell=False, capture_output=True, timeout=self._timeout_s, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None
        if done.returncode != 0:
            raise ComputerUseError("engine_error", "host_desktop_failed", f"tool exited {done.returncode}")
        return done.stdout

    def observe(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._display_available():
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"no active desktop display on {sys.platform}")
        if action == "screenshot":
            grim = self._which("grim")
            if grim and os.environ.get("WAYLAND_DISPLAY"):
                raw = self._run_pinned([grim, "-t", "png", "-"])
                if len(raw) > MAX_SCREENSHOT_BYTES:
                    raise ComputerUseError("scope_refused", "screenshot_too_large", "screenshot exceeds 2 MiB")
                return {
                    "mime_type": "image/png", "width": self._width, "height": self._height,
                    "bytes_len": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                    "data_base64": base64.b64encode(raw).decode("ascii"),
                }
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {sys.platform}")

    def execute(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._display_available():
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"no active desktop display on {sys.platform}")
        xdotool = self._which("xdotool")
        if not xdotool or not os.environ.get("DISPLAY"):
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native input tool unavailable on {sys.platform}")
        btn_map = {"left": "1", "middle": "2", "right": "3"}
        if action == "move":
            argv = [xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"])]
        elif action == "click":
            argv = [xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"]),
                    "click", "--repeat", str(arguments["clicks"]), btn_map[arguments["button"]]]
        elif action == "drag":
            btn = btn_map[arguments["button"]]
            argv = [xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"]),
                    "mousedown", btn, "mousemove", "--", str(arguments["to_x"]), str(arguments["to_y"]), "mouseup", btn]
        elif action == "type_text":
            argv = [xdotool, "type", "--clearmodifiers", "--", arguments["text"]]
        elif action == "key_press":
            argv = [xdotool, "key", "--clearmodifiers", "--", "+".join([*arguments["modifiers"], arguments["key"]])]
        elif action == "scroll":
            btn = "5" if arguments["dy"] >= 0 else "4"
            argv = [xdotool, "click", "--repeat", str(max(1, min(abs(arguments["dy"]) // 100 or 1, 20))), btn]
        else:
            raise ComputerUseError("request_invalid", "unknown_action", action)
        self._run_pinned(argv)
        return {"executed": True, "action": action}


class ComputerUseDriver:
    """Enforces observe opt-in, normalization, budgets, output bounds, and secret redaction."""

    def __init__(self, backend: ComputerUseBackend, *, allow_observe: bool = False, budget: ActionBudget | None = None) -> None:
        self._backend, self._allow_observe = backend, bool(allow_observe)
        self._budget = ActionBudget() if budget is None else budget

    @property
    def backend(self) -> ComputerUseBackend:
        return self._backend

    @property
    def allow_observe(self) -> bool:
        return self._allow_observe

    @property
    def budget(self) -> ActionBudget:
        return self._budget

    def normalize(self, action: str, raw_args: Mapping[str, Any] | None) -> dict[str, Any]:
        width, height = self._backend.screen_bounds()
        return normalize_action_arguments(action, raw_args, max_width=width, max_height=height)

    def observe(self, action: str, normalized_args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        if action not in OBSERVE_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not an observe action")
        if not self._allow_observe:
            raise ComputerUseError("scope_refused", "observe_disabled", "desktop observation requires explicit allow_observe=True")
        budget_state = self._budget.consume()
        raw = self._backend.observe(action, copy.deepcopy(normalized_args))
        if action == "screenshot":
            b64, bytes_len = raw.get("data_base64"), raw.get("bytes_len")
            if type(b64) is not str:
                raise ComputerUseError("engine_error", "screenshot_invalid", "screenshot missing base64 data")
            decoded_len = len(base64.b64decode(b64.encode("ascii"), validate=True))
            if decoded_len > MAX_SCREENSHOT_BYTES or (type(bytes_len) is int and bytes_len > MAX_SCREENSHOT_BYTES):
                raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {MAX_SCREENSHOT_BYTES} bytes")
            return dict(raw), budget_state
        return redact_accessibility_tree(raw, max_depth=normalized_args["max_depth"], max_nodes=normalized_args["max_nodes"]), budget_state

    def execute_mutating(self, action: str, normalized_args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        if action not in MUTATING_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not a mutating action")
        budget_state = self._budget.consume()
        return dict(self._backend.execute(action, copy.deepcopy(normalized_args))), budget_state
