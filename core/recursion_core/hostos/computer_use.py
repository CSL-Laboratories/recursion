"""Provider-neutral, fail-closed cross-OS Computer-Use driver and backends.

Separates read-only observation (``screenshot``, ``accessibility_tree``) from mutating
desktop input (``click``, ``move``, ``drag``, ``type_text``, ``key_press``, ``scroll``):
* Strict argument normalization and allowlists (screen coordinates clamped to ``<= 16384``,
  button/key/modifier allowlists, UTF-8 text bounds rejecting NUL and non-printable ASCII
  control characters except ``\\n``/``\\t``, scroll bounds).
* Mandatory redaction of password / secure-input accessibility nodes so secrets never leak.
* Bounded screenshot payloads (``<= 720_000`` bytes, fitting 1 MiB transport frame after base64).
* Per-session step and per-minute rate budget enforcement.
* ``HeadlessDesktopBackend``: deterministic virtual desktop with valid PNG rendering.
* ``HostDesktopBackend``: lazy OS-native probe & non-shell adapter (``shell=False`` + hard
  timeout) failing closed with ``unavailable`` on headless hosts.

Importing this module starts no process and imports no ``subprocess``.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import math
import re
import struct
import threading
import time
import unicodedata
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Protocol

from recursion_core.hostos import cua_escrow, cua_plane
from recursion_core.hostos._computer_use_host import (
    TRUSTED_POSIX_BIN_DIRS,
    XDOTOOL_KEYSYMS,
    HostDesktopBackend,
    _XDOTOOL_KEYSYMS,
)

__all__ = [
    "ALL_ACTIONS", "ALLOWED_BUTTONS", "ALLOWED_KEYS", "ALLOWED_MODIFIERS",
    "MAX_SCREENSHOT_BYTES", "MAX_SCREEN_DIM", "MAX_SCROLL_DELTA", "MAX_TYPE_TEXT_BYTES",
    "MUTATING_ACTIONS", "OBSERVE_ACTIONS", "TRUSTED_POSIX_BIN_DIRS", "XDOTOOL_KEYSYMS",
    "ActionBudget", "ComputerUseBackend", "ComputerUseDriver", "ComputerUseError",
    "HeadlessDesktopBackend", "HostDesktopBackend",
    "normalize_action_arguments", "redact_accessibility_tree",
]

OBSERVE_ACTIONS = frozenset({"screenshot", "accessibility_tree"})
MUTATING_ACTIONS = frozenset({"click", "move", "drag", "type_text", "key_press", "scroll"})
ALL_ACTIONS = OBSERVE_ACTIONS | MUTATING_ACTIONS

MAX_SCREEN_DIM, MAX_SCREENSHOT_BYTES, MAX_TYPE_TEXT_BYTES = 16384, 720_000, 4096
MAX_SCROLL_DELTA, MAX_CLICKS, MAX_TREE_DEPTH, MAX_TREE_NODES = 5000, 3, 16, 256
_DISALLOWED_UNICODE_CATS = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})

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

_SECRET_FLAG_KEYS = frozenset({
    "secure", "sensitive", "ispassword", "password", "protected", "issecure", "axsecure", "secret",
})
_SECRET_ID_KEYS = frozenset({
    "role", "subrole", "kind", "type", "id", "name", "label", "title",
    "axrole", "axsubrole", "axroledescription", "axdescription", "ariarole", "arialabel",
})
_SECRET_ROLES = frozenset({
    "password", "passwordtext", "passwordfield", "securetext", "secureinput", "axsecuretextfield",
    "pin", "passcode", "secret",
})
_SECRET_SUBSTR = ("password", "passwd", "passphrase", "passcode", "secure", "secret", "credential", "token")
_SECRET_WORDS = frozenset({"pin", "secret", "password", "passcode", "secure", "credential", "token"})
# Keys are matched as "_"-joined lowercase words ("userPIN" -> "_user_pin_"). Ordinary compounds are cut out first,
# from a fixed list, so an unknown compound of a secret word ("tokenBlob") stays secret.
_ORDINARY_KEY_RE = re.compile(
    r"(?:tokeni[sz](?:e|ed|er|ers|es|ing|ation)|secretar(?:y|ies|ial|iat)|_insecure"
    r"|(?:token|cookie|pin|otp|cvv)s?_?(?:count|counter|type|kind|limit|length|len|size|budget|usage|used|total|index"
    r"|offset|rate|per|ttl|expiry|expires|expiration)|cookies?_?(?:consent|policy|banner|notice|settings|enabled)"
    r"|_(?:max|min|num|total|input|output|prompt|completion|cached|used|remaining)_?tokens"
    r"|^_(?:(?:is|can|auto|allow|should)_)?pin_to_(?:taskbar|start|top|bottom|left|right|side|desktop|dock|toolbar"
    r"|sidebar|screen|home|menu|window))(?=_)"
)
_SECRET_KEY_RE = re.compile(r"_bearer_|_(?:user)?pin(?:code|number)?s?_|(?:otp|ssn|cvv|cvc)(?:code|number)?s?_")
_SECRET_KEY_SUBSTR = _SECRET_SUBSTR + ("pwd", "apikey", "privatekey", "cookie")
_SECRET_STATE_WORDS = _SECRET_WORDS | frozenset({"sensitive", "protected"})
_CHILD_CONTAINER_KEYS = frozenset({"children", "childnodes", "axchildren", "subnodes", "nodes", "elements", "items"})
_SAFE_STRUCTURAL_KEYS = frozenset({
    "id", "role", "subrole", "kind", "type", "bounds", "x", "y", "width", "height",
    "secure", "sensitive", "ispassword", "protected", "issecure", "axsecure",
    "redacted", "truncated", "focused", "enabled", "visible", "count",
    "axrole", "axsubrole", "ariarole",
})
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
        self._minted = 0

    def mint_escrow(self, ledger: cua_escrow.EscrowLedger, units: int | None = None) -> int:
        with self._lock:
            rem = self._max_steps - self._steps_used
            if units is None:
                units = rem
            if type(units) is not int or not 1 <= units <= rem or self._minted + units > self._max_steps:
                raise ComputerUseError("scope_refused", "step_budget_exceeded", "invalid escrow allocation")
            ledger.mint(units)
            self._minted += units
            return units

    def _now(self) -> float:
        # Only a finite clock can order the window: +/-inf empties it, which would lift the rate cap.
        now = self._clock()
        if type(now) is int:
            with contextlib.suppress(OverflowError):
                return float(now)
        elif type(now) is float and math.isfinite(now):
            return now
        raise ComputerUseError("engine_error", "budget_clock_invalid", "the budget clock must give a finite number")

    def _prune_locked(self, now: float) -> None:
        cutoff = now - 60.0
        while self._window and self._window[0] <= cutoff:
            self._window.popleft()

    def _check_locked(self, now: float) -> None:
        self._prune_locked(now)
        if self._steps_used >= self._max_steps:
            raise ComputerUseError("scope_refused", "step_budget_exceeded", f"session step cap of {self._max_steps} reached")
        if len(self._window) >= self._max_per_min:
            raise ComputerUseError("scope_refused", "rate_budget_exceeded", f"rate cap of {self._max_per_min}/min reached")

    def check(self) -> None:
        """Verify step and rate capacity without consuming a step."""
        now = self._now()
        with self._lock:
            self._check_locked(now)

    def consume(self) -> dict[str, int]:
        now = self._now()
        with self._lock:
            self._check_locked(now)
            self._steps_used += 1
            self._window.append(now)
            return {
                "steps_used": self._steps_used, "steps_remaining": self._max_steps - self._steps_used,
                "window_count": len(self._window), "max_actions_per_minute": self._max_per_min,
            }

    def snapshot(self) -> dict[str, int]:
        now = self._now()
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
    """Stream-render a valid 8-bit grayscale PNG at exact ``(width, height)`` with cursor crosshair."""
    if not (1 <= width <= MAX_SCREEN_DIM and 1 <= height <= MAX_SCREEN_DIM):
        raise ValueError(f"PNG dimensions must be within [1, {MAX_SCREEN_DIM}]")
    cx, cy = max(0, min(cursor_x, width - 1)), max(0, min(cursor_y, height - 1))
    bg_row = b"\x00" + (b"\x24" * width)
    comp = zlib.compressobj(level=1)
    idat_parts: list[bytes] = []

    def _feed_bg(rows: int) -> None:
        rem = rows
        while rem > 0:
            batch = min(rem, 64)
            idat_parts.append(comp.compress(bg_row * batch))
            rem -= batch

    y_lo, y_hi = max(0, cy - 2), min(height - 1, cy + 2)
    _feed_bg(y_lo)
    for y in range(y_lo, y_hi + 1):
        buf = bytearray(bg_row)
        for x in range(max(0, cx - 2), min(width - 1, cx + 2) + 1):
            buf[1 + x] = 0xF0 if (x == cx or y == cy) else 0x80
        idat_parts.append(comp.compress(bytes(buf)))
    _feed_bg(height - 1 - y_hi)
    idat_parts.append(comp.flush())
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return _PNG_SIG + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", b"".join(idat_parts)) + _png_chunk(b"IEND", b"")


def _check_int(value: Any, name: str, lo: int, hi: int) -> int:
    if type(value) is not int or value < lo or value > hi:
        raise ComputerUseError("request_invalid", "invalid_argument", f"{name} must be an int in [{lo}, {hi}]")
    return value


def _clamp_limit(value: Any, name: str, hi: int) -> int:
    """Clamp a caller's limit to ``[1, hi]``; only an exact int or a finite exact float is a limit."""
    if type(value) is not int and not (type(value) is float and math.isfinite(value)):
        raise ComputerUseError("request_invalid", "invalid_argument", f"{name} must be a finite number")
    return min(max(1, int(value)), hi)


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
        if ch in ("\n", "\t"):
            continue
        cat = unicodedata.category(ch)
        if ch == "\x00" or cat in _DISALLOWED_UNICODE_CATS:
            raise ComputerUseError(
                "request_invalid", "control_char_refused",
                f"text contains disallowed character U+{ord(ch):04X} (category {cat})",
            )
    return value


def _check_modifiers(raw: Any) -> list[str]:
    if raw is None:
        return []
    if type(raw) is str:
        parts = [item.strip().lower() for item in raw.split(",") if item.strip()]
    elif type(raw) is list or type(raw) is tuple:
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

    # Pixels are 0-based, so the last valid coordinate is one less than the size.
    last_x = _clamp_limit(max_width, "max_width", MAX_SCREEN_DIM) - 1
    last_y = _clamp_limit(max_height, "max_height", MAX_SCREEN_DIM) - 1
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
        return {"x": _check_int(raw.get("x"), "x", 0, last_x), "y": _check_int(raw.get("y"), "y", 0, last_y)}
    if action == "click":
        _check_unexpected(raw, frozenset({"x", "y", "button", "clicks"}))
        return {
            "x": _check_int(raw.get("x"), "x", 0, last_x), "y": _check_int(raw.get("y"), "y", 0, last_y),
            "button": _check_button(raw.get("button", "left")), "clicks": _check_int(raw.get("clicks", 1), "clicks", 1, MAX_CLICKS),
        }
    if action == "drag":
        _check_unexpected(raw, frozenset({"x", "y", "to_x", "to_y", "button"}))
        return {
            "x": _check_int(raw.get("x"), "x", 0, last_x), "y": _check_int(raw.get("y"), "y", 0, last_y),
            "to_x": _check_int(raw.get("to_x"), "to_x", 0, last_x), "to_y": _check_int(raw.get("to_y"), "to_y", 0, last_y),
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
    if out["dx"] == 0 and out["dy"] == 0:
        raise ComputerUseError("request_invalid", "invalid_argument", "scroll requires non-zero dx or dy")
    if "x" in raw or "y" in raw:
        out["x"] = _check_int(raw.get("x"), "x", 0, last_x)
        out["y"] = _check_int(raw.get("y"), "y", 0, last_y)
    return out


def _norm_key(key: str) -> str:
    return key.lower().replace("_", "").replace("-", "")


def _is_truthy_flag(val: Any) -> bool:
    kind = type(val)
    if kind is int or kind is float:
        return val != 0
    return val is True or (kind is str and val.strip().lower() in ("true", "1", "yes"))


def _is_sensitive_value_key(key: str, *, inherited_secret: bool) -> bool:
    norm = _norm_key(key)
    if norm in _SAFE_STRUCTURAL_KEYS:
        return False
    if not inherited_secret and norm == "name":
        return False
    return True


def _key_words(key: str) -> str:
    """The words of ``key`` as "_a_b_", without ordinary compounds such as "tokenCount"."""
    words = re.sub(r"([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])", r"\1\3_\2", key)
    return _ORDINARY_KEY_RE.sub("_", "_" + re.sub(r"[^a-z]+", "_", words.lower()).strip("_") + "_")


def _str_is_secret_marker(val: str, *, include_states: bool = False) -> bool:
    low = val.strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", low)
    if re.fullmatch(r"[a-z0-9_.-]+", low):  # an identifier is judged like a key; a label ("PIN, length 4") is not
        val = _key_words(val)
        low = compact = val.replace("_", "")
    if compact in _SECRET_ROLES or any(tok in low for tok in _SECRET_SUBSTR):
        return True
    words = {w.lower() for w in re.split(r"[^a-zA-Z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", val)) if w}
    return bool(words & (_SECRET_STATE_WORDS if include_states else _SECRET_WORDS))


def _key_holds_secret(key: str, val: Any) -> bool:
    """True when ``key`` names a secret and ``val`` is neither empty nor an explicit "false" flag."""
    words = _key_words(key)
    if not (_SECRET_KEY_RE.search(words) or any(tok in words.replace("_", "") for tok in _SECRET_KEY_SUBSTR)):
        return False
    kind = type(val)
    if val is None or kind is bool or kind is int or kind is float:
        return bool(val)
    if kind is str:
        return val != "" and val.strip().lower() not in ("false", "0", "no")
    if isinstance(val, (Mapping, list, tuple)):
        return len(val) > 0
    return True


_META_MAX_DEPTH = 8
_META_MAX_ITEMS = 64


def _meta_list_is_secret(items: list[Any] | tuple[Any, ...], depth: int) -> bool:
    if depth > _META_MAX_DEPTH or len(items) > _META_MAX_ITEMS:
        return True
    for item in items:
        if type(item) is str and _str_is_secret_marker(item, include_states=True):
            return True
        if isinstance(item, Mapping) and _meta_mapping_is_secret(item, depth + 1):
            return True
        if isinstance(item, (list, tuple)) and _meta_list_is_secret(item, depth + 1):
            return True
    return False


def _meta_mapping_is_secret(meta: Mapping[str, Any], depth: int = 0) -> bool:
    if depth > _META_MAX_DEPTH or len(meta) > _META_MAX_ITEMS:
        return True
    pair_key = next((meta[k] for k in ("name", "key", "attr", "attribute") if type(meta.get(k)) is str), None)
    if pair_key is not None and ("value" in meta or "val" in meta):
        pair_val = meta["value"] if "value" in meta else meta["val"]
        norm_pk = _norm_key(pair_key)
        if (norm_pk in _SECRET_FLAG_KEYS and _is_truthy_flag(pair_val)) or _key_holds_secret(pair_key, pair_val):
            return True
        if norm_pk in _SECRET_ID_KEYS and type(pair_val) is str and _str_is_secret_marker(pair_val, include_states=True):
            return True
    for key, val in meta.items():
        if type(key) is not str:
            continue
        norm_k = _norm_key(key)
        if (norm_k in _SECRET_FLAG_KEYS and _is_truthy_flag(val)) or _key_holds_secret(key, val):
            return True
        if norm_k in _SECRET_ID_KEYS and type(val) is str and _str_is_secret_marker(val, include_states=True):
            return True
        if isinstance(val, Mapping) and norm_k not in _CHILD_CONTAINER_KEYS:
            if _meta_mapping_is_secret(val, depth + 1):
                return True
        elif isinstance(val, (list, tuple)) and norm_k not in _CHILD_CONTAINER_KEYS:
            if _meta_list_is_secret(val, depth + 1):
                return True
    return False


def _is_secret_node(node: Mapping[str, Any]) -> bool:
    for key, val in node.items():
        if type(key) is not str:
            continue
        norm_k = _norm_key(key)
        if (norm_k in _SECRET_FLAG_KEYS and _is_truthy_flag(val)) or _key_holds_secret(key, val):
            return True
        if norm_k in _SECRET_ID_KEYS and type(val) is str and _str_is_secret_marker(val):
            return True
        if isinstance(val, Mapping) and norm_k not in _CHILD_CONTAINER_KEYS:
            if _meta_mapping_is_secret(val, 1):
                return True
        elif isinstance(val, (list, tuple)) and norm_k not in _CHILD_CONTAINER_KEYS:
            if _meta_list_is_secret(val, 1):
                return True
    return False


def _is_scalar(val: Any) -> bool:
    kind = type(val)  # by identity: a forged metaclass answers == as it likes
    return kind is str or kind is int or kind is float or kind is bool


def _clip(val: Any) -> str:
    """At most 64 characters of an unrecognized value, as an exact str; one that cannot be printed is redacted."""
    try:
        return "%.64s" % (val,)  # str(val)[:64] would run a str subclass's own __getitem__
    except Exception:  # noqa: BLE001 - a hostile or over-long value must not break observation
        return _REDACTED


def redact_accessibility_tree(
    root: Mapping[str, Any], *, max_depth: int = MAX_TREE_DEPTH, max_nodes: int = MAX_TREE_NODES,
) -> dict[str, Any]:
    """Recursively copy an accessibility tree while redacting secret subtrees and bounding size."""
    budget = [_clamp_limit(max_nodes, "max_nodes", MAX_TREE_NODES)]
    depth_cap = _clamp_limit(max_depth, "max_depth", MAX_TREE_DEPTH)
    any_trunc = [False]

    def _walk_val(val: Any, depth: int, secret: bool, sens_key: bool, trunc: list[bool]) -> Any:
        if isinstance(val, Mapping):
            if depth >= depth_cap or budget[0] <= 0:
                trunc[0] = any_trunc[0] = True
                return {"truncated": True}
            return _walk_map(val, depth + 1, secret)
        if isinstance(val, (list, tuple)):
            items: list[Any] = []
            for item in val:
                if isinstance(item, Mapping):
                    if depth >= depth_cap or budget[0] <= 0:
                        trunc[0] = any_trunc[0] = True
                        break
                    items.append(_walk_map(item, depth + 1, secret))
                elif isinstance(item, (list, tuple)):
                    if depth >= depth_cap or budget[0] <= 0:
                        trunc[0] = any_trunc[0] = True
                        break
                    items.append(_walk_val(item, depth + 1, secret, sens_key, trunc))
                elif _is_scalar(item):
                    items.append(_REDACTED if (secret and sens_key) else item)
                elif item is None:
                    items.append(None)
                else:
                    items.append(_REDACTED if secret else _clip(item))
            return items
        if _is_scalar(val):
            return _REDACTED if (secret and sens_key) else val
        if val is None:
            return None
        return _REDACTED if secret else _clip(val)

    def _walk_map(node: Mapping[str, Any], depth: int, parent_secret: bool) -> dict[str, Any]:
        budget[0] -= 1
        secret = parent_secret or _is_secret_node(node)
        cleaned: dict[str, Any] = {}
        trunc = [False]
        for k, v in node.items():
            if type(k) is not str:
                continue
            sens_key = _is_sensitive_value_key(k, inherited_secret=parent_secret)
            cleaned[k] = _walk_val(v, depth, secret, sens_key, trunc)
        if secret:
            cleaned["redacted"] = True
            if not any(k in cleaned for k in ("value", "text", "AXValue")):
                cleaned["value"] = _REDACTED
        if trunc[0]:
            cleaned["truncated"] = True
        return cleaned

    out = _walk_map(root, 1, False)
    if any_trunc[0]:
        out["truncated"] = True
    return out


class ComputerUseBackend(Protocol):
    """Pluggable desktop observation and input execution backend."""

    backend_name: str

    def screen_bounds(self) -> tuple[int, int]: ...
    def check_available(self, action: str) -> None: ...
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

    def check_available(self, action: str) -> None:
        if action not in ALL_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", str(action))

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


class ComputerUseDriver:
    """Enforces observe opt-in, normalization, preflight, budgets, output bounds, and secret redaction."""

    def __init__(
        self, backend: ComputerUseBackend, *, allow_observe: bool = False, budget: ActionBudget | None = None,
        escrow_ledger: cua_escrow.EscrowLedger | None = None,
        perception_plane: cua_plane.PerceptionProcess | None = None,
        actuator_plane: cua_plane.ActuatorProcess | None = None, require_escrow: bool = False,
        trusted_issuer_pubkeys: Iterable[str] | None = None, token_verifier: Callable[..., bool] | None = None,
    ) -> None:
        if actuator_plane is not None and escrow_ledger is not None and actuator_plane.ledger is not escrow_ledger:
            raise ValueError("actuator and driver must share the same escrow ledger")
        self._escrow_ledger, self._require_escrow = escrow_ledger, require_escrow
        self._perception_plane, self._actuator_plane = perception_plane, actuator_plane
        self._token_verifier = token_verifier
        self._trusted_issuer_pubkeys = (cua_escrow._normalize_trusted_issuers(trusted_issuer_pubkeys)
                                        if trusted_issuer_pubkeys is not None else None)
        self._backend, self._allow_observe = backend, bool(allow_observe)
        self._budget = ActionBudget() if budget is None else budget

    @property
    def escrow_ledger(self) -> cua_escrow.EscrowLedger | None:
        return self._escrow_ledger

    @property
    def perception_plane(self) -> cua_plane.PerceptionProcess | None:
        return self._perception_plane

    @property
    def actuator_plane(self) -> cua_plane.ActuatorProcess | None:
        return self._actuator_plane

    @property
    def require_escrow(self) -> bool:
        return self._require_escrow

    @property
    def backend(self) -> ComputerUseBackend: return self._backend

    @property
    def allow_observe(self) -> bool: return self._allow_observe

    @property
    def budget(self) -> ActionBudget: return self._budget

    def normalize(self, action: str, raw_args: Mapping[str, Any] | None) -> dict[str, Any]:
        width, height = self._backend.screen_bounds()
        return normalize_action_arguments(action, raw_args, max_width=width, max_height=height)

    def preflight(self, action: str) -> None:
        """Non-mutating budget and backend availability check run before burning one-shot approvals."""
        self._budget.check()
        checker = getattr(self._backend, "check_available", None)
        if callable(checker):
            checker(action)

    def consume_budget(self) -> dict[str, int]:
        return self._budget.consume()

    def reserve_observe_budget(self, action: str) -> dict[str, int]:
        if action not in OBSERVE_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not an observe action")
        if not self._allow_observe:
            raise ComputerUseError("scope_refused", "observe_disabled", "desktop observation requires explicit allow_observe=True")
        self.preflight(action)
        return self._budget.consume()

    def run_observe_unlocked(self, action: str, normalized_args: dict[str, Any]) -> dict[str, Any]:
        if action not in OBSERVE_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not an observe action")
        observer = self._perception_plane if self._perception_plane is not None else self._backend
        raw = observer.observe(action, copy.deepcopy(normalized_args))
        if action == "screenshot":
            b64, bytes_len = raw.get("data_base64"), raw.get("bytes_len")
            if type(b64) is not str:
                raise ComputerUseError("engine_error", "screenshot_invalid", "screenshot missing base64 data")
            try:
                decoded_len = len(base64.b64decode(b64.encode("ascii"), validate=True))
            except ValueError:  # binascii.Error, or UnicodeEncodeError for non-ASCII text
                raise ComputerUseError("engine_error", "screenshot_invalid", "screenshot is not valid base64") from None
            if decoded_len > MAX_SCREENSHOT_BYTES or (type(bytes_len) is int and bytes_len > MAX_SCREENSHOT_BYTES):
                raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {MAX_SCREENSHOT_BYTES} bytes")
            return dict(raw)
        return redact_accessibility_tree(raw, max_depth=normalized_args["max_depth"], max_nodes=normalized_args["max_nodes"])

    def observe(self, action: str, normalized_args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        budget_state = self.reserve_observe_budget(action)
        return self.run_observe_unlocked(action, normalized_args), budget_state

    def run_mutating_unlocked(
        self, action: str, normalized_args: dict[str, Any], *,
        escrow_token: cua_escrow.CapabilityToken | None = None,
        live_snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if action not in MUTATING_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not a mutating action")
        escrow_active = (self._require_escrow or self._escrow_ledger is not None
                         or self._token_verifier is not None or self._trusted_issuer_pubkeys is not None
                         or self._actuator_plane is not None or escrow_token is not None)
        if escrow_active:
            if escrow_token is None or live_snapshot is None:
                raise ComputerUseError("scope_refused", "E_CUA_NO_ESCROW_TOKEN",
                                       "mutating action requires signed escrow capability token and live snapshot")
            if escrow_token.action != action:
                raise ComputerUseError("scope_refused", "E_CUA_TOKEN_ACTION_MISMATCH", "action differs from token")
            actuator = self._actuator_plane
            if actuator is None:
                if self._token_verifier is None and not self._trusted_issuer_pubkeys:
                    raise ComputerUseError("scope_refused", "E_CUA_UNTRUSTED_ISSUER",
                                           "escrow actuation requires a pinned trust anchor or verifier")
                if self._escrow_ledger is None:
                    raise ComputerUseError("scope_refused", "E_CUA_NO_ESCROW_TOKEN", "no escrow ledger configured")
                actuator = cua_plane.ActuatorProcess(
                    self._escrow_ledger, self._backend.execute, verifier=self._token_verifier,
                    trusted_issuer_pubkeys=self._trusted_issuer_pubkeys,
                )
            return dict(actuator.actuate(escrow_token, live_snapshot, normalized_args))
        return dict(self._backend.execute(action, copy.deepcopy(normalized_args)))

    def execute_mutating(
        self, action: str, normalized_args: dict[str, Any], *,
        escrow_token: cua_escrow.CapabilityToken | None = None,
        live_snapshot: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, int]]:
        if action not in MUTATING_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", f"{action} is not a mutating action")
        self.preflight(action)
        budget_state = self._budget.consume()
        return self.run_mutating_unlocked(
            action, normalized_args, escrow_token=escrow_token, live_snapshot=live_snapshot,
        ), budget_state
