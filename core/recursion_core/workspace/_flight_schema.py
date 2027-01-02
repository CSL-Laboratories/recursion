"""Schema constants, path containment, request validation, and secret redaction for live flight control.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import math
import os
import re
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.vfs import names as vfs_names
from recursion_core.workspace._types import (
    DEFAULT_MAX_RAM_BYTES,
    AmbientBoundary,
    FlightBundle,
    utf8_safe,
)

# Resolve postponed annotations through the same lazy exports as external callers.
_schema = sys.modules[__name__]


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"replay", "split_rubric"})


def __getattr__(name: str) -> Any:
    if name == "replay":
        from recursion_core.workspace import replay as value
    elif name == "split_rubric":
        from recursion_core.workspace import split_rubric as value
    else:
        raise AttributeError(name)
    return globals().setdefault(name, value)


FLIGHT_METHODS = frozenset({
    "flight.status",
    "flight.list",
    "flight.record",
    "flight.replay",
    "flight.grade",
})
MUTATING_FLIGHT_METHODS = frozenset({"flight.record"})

FLIGHT_SUBDIR = "flight"
BUNDLES_SUBDIR = "bundles"
WORKSPACES_SUBDIR = "workspaces"
HMAC_KEY_FILENAME = ".flight_hmac.key"
FLIGHT_ENVELOPE_SCHEMA = "causal_flight_stored_bundle.v1"

MAX_FLIGHT_BUDGET_BYTES = 500_000_000  # hard <= 500 MB ring ceiling (TBW1 + bundles)
DEFAULT_FLIGHT_BUDGET_BYTES = MAX_FLIGHT_BUDGET_BYTES
MIN_FLIGHT_BUDGET_BYTES = 1024
MIN_TBW1_DISK_BUDGET_BYTES = 131_072  # 128 KiB floor for on-disk SQLite TBW1 sub-budget
DEFAULT_MAX_CACHE_RAM_BYTES = DEFAULT_MAX_RAM_BYTES // 2  # 16 MiB cap on live bundle/mount RAM cache

DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200
MAX_STEPS = 256
MAX_BASE_FILES = 256
MAX_BASE_FILE_BYTES = 4 * 1024 * 1024
MAX_BASE_TOTAL_BYTES = 8 * 1024 * 1024
MAX_PROSE_BYTES = 256 * 1024
MAX_RUBRIC_CHECKS = 64
MAX_BUNDLE_FILE_BYTES = 16 * 1024 * 1024
MAX_IN_MEMORY_BUNDLES = 256
MAX_TRACKED_RUNS = 256
MAX_WORKSPACE_CAPTURE_FILES = 1024

_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VFS_TOOLS = frozenset({"vfs.cat", "vfs.ls", "vfs.search", "vfs.write", "vfs.delete", "vfs.apply_patch"})
_VALID_OUTCOMES = frozenset({"fail", "fail_to_recover", "pass"})
_TERMINAL_STATES = frozenset({"ended", "stopped", "start_failed", "failed", "lost_reboot"})
_FAILED_STATES = frozenset({"start_failed", "failed", "lost_reboot"})
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_SECRET_KEY_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE",
    "SIGNING",
    "DATABASE_URL",
    "DB_URL",
    "PGPASS",
    "BEARER",
    "CONNECTION_STRING",
    "CONN_STR",
    "SESSION_ID",
)
_SECRET_KEY_WORDS = frozenset({
    "KEY",
    "AUTH",
    "DSN",
    "COOKIE",
    "PAT",
    "JWT",
    "CERT",
    "APIKEY",
    "PASS",
})
# Userinfo ends before the first "/", "?" or "#", but a password after "user:" may hold a raw "?" or "#".
# That form looks the same as "host:port?q=a@b", so both are redacted. Any other "@" is path or query text.
_URL_CRED_RE = re.compile(r"://[^/?#\s:@]*(?::[^/\s@]*)?@")
_BEARER_VALUE_RE = re.compile(r"(?i)^\s*(?:bearer|basic)\s+\S+")

_RECORD_KEYS = frozenset({
    "bundle_id",
    "run_id",
    "mode",
    "workspace_dir",
    "cwd",
    "base_files",
    "steps",
    "ambient",
    "failed",
    "recovered",
    "hard_task",
    "assistant_claim",
    "cot_trace",
    "rubric",
})
_LIST_KEYS = frozenset({"limit", "after", "outcome"})
_REPLAY_KEYS = frozenset({
    "bundle_id",
    "rubric",
    "corrected_actions",
    "corrected_claim",
    "corrected_cot",
    "cold_reload",
})
_GRADE_KEYS = frozenset({
    "bundle_id",
    "rubric",
    "corrected_actions",
    "corrected_claim",
    "corrected_cot",
    "cold_reload",
})
_STEP_KEYS = frozenset({"tool", "path", "args", "output", "exit_code", "span_id", "parent_span_id"})
_AMBIENT_KEYS = frozenset({"permissions", "feature_flags", "env_boundary", "target_constraints"})
_RUBRIC_KEYS = frozenset({"rubric_id", "checks"})
_CHECK_KEYS = frozenset({"check_id", "kind", "path", "key_path", "expected", "weight"})
_MAX_INT_BITS = 2048  # Python always prints an int this short, whatever its digit limit


def _shown_key(key: Any) -> str:
    """Name a refused key in an error detail: bounded, always UTF-8, and never by the object's own ``__format__``."""
    return utf8_safe(key[:128] if type(key) is str else type(key).__name__[:128], 128)


def _valid_utf8_str(value: Any, *, allow_empty: bool = False, max_bytes: int | None = None) -> bool:
    if type(value) is not str:
        return False
    if not allow_empty and not value:
        return False
    if (max_bytes is not None and len(value) > max_bytes) or "\x00" in value:
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if max_bytes is not None and len(encoded) > max_bytes:
        return False
    return True


def _validate_params_mapping(
    params: Any,
    allowed_keys: frozenset[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if params is None:
        return {}, None
    if not isinstance(params, Mapping):
        return None, {"code": "request_invalid", "detail": "params"}
    out: dict[str, Any] = {}
    for k, v in params.items():
        if type(k) is not str:
            return None, {"code": "request_invalid", "detail": "params"}
        if k not in allowed_keys:
            return None, {"code": "request_invalid", "detail": f"unknown_field:{_shown_key(k)}"}
        out[k] = v
    return out, None


def validate_bundle_id(value: Any, field_name: str = "bundle_id") -> tuple[str | None, dict[str, Any] | None]:
    """Validate a strict path-safe bundle/run identifier (zero path traversal)."""
    if type(value) is not str or not value:
        return None, {"code": "request_invalid", "detail": field_name}
    if ".." in value or "/" in value or "\\" in value or "\x00" in value:
        return None, {"code": "request_invalid", "detail": f"invalid_{field_name}"}
    if not _BUNDLE_ID_RE.fullmatch(value) or vfs_names.is_device(value):  # Windows opens NUL.json as the device
        return None, {"code": "request_invalid", "detail": f"invalid_{field_name}"}
    return value, None


def _is_link_or_reparse(path: str | Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
        or bool(getattr(info, "st_reparse_tag", 0))
    )


def _workspace_roots(roots: tuple[str | Path, ...]) -> tuple[Path, ...]:
    if isinstance(roots, (str, bytes, os.PathLike)):
        raise ValueError("workspace_roots must be a collection of paths")
    paths = []
    for root in roots:
        if not isinstance(root, (str, os.PathLike)):
            raise ValueError("invalid workspace root")
        path = os.fspath(root)
        if type(path) is not str or not path or "\x00" in path:
            raise ValueError("invalid workspace root")
        paths.append(Path(os.path.abspath(path)))
    return tuple(paths)


def _relative_parts_under(root_abs: str, cand_abs: str) -> tuple[str, ...] | None:
    """Return path components of ``cand_abs`` strictly below ``root_abs``, or None if outside."""
    try:
        common = os.path.commonpath([root_abs, cand_abs])
    except ValueError:
        return None
    if os.path.normcase(common) != os.path.normcase(root_abs):
        return None
    try:
        rel = os.path.relpath(cand_abs, root_abs)
    except ValueError:
        return None
    if rel == ".":
        return ()
    parts = tuple(p for p in re.split(r"[/\\]+", rel) if p and p != ".")
    if any(p == ".." for p in parts):
        return None
    return parts


def validate_contained_workspace_dir(
    raw_path: Any,
    allowed_roots: tuple[Path, ...],
    *,
    state_dir: Path | None = None,
    flight_dir: Path | None = None,
) -> tuple[Path | None, dict[str, Any] | None]:
    """Verify ``raw_path`` is a real directory strictly contained inside ``allowed_roots``.

    Refuses Win32 trailing-dot/space/ADS aliases, symlinks/reparse points, any path resolving
    inside or containing ``flight_dir``, and any path resolving inside ``state_dir`` outside
    ``<state_dir>/workspaces/`` (or containing ``state_dir`` as a descendant).
    """
    if not _valid_utf8_str(raw_path, allow_empty=False, max_bytes=4096):
        return None, {"code": "request_invalid", "detail": "workspace_dir"}
    if not allowed_roots or isinstance(allowed_roots, (str, bytes)):
        return None, {"code": "scope_refused", "detail": "workspace_root_unconfigured"}
    raw_text = str(raw_path)
    raw_parts = re.split(r"[/\\]+", raw_text)
    if ".." in raw_parts:
        return None, {"code": "scope_refused", "detail": "workspace_path_traversal"}
    state_real = (
        os.path.realpath(os.path.abspath(os.fspath(state_dir)))
        if state_dir is not None
        else None
    )
    flight_target = flight_dir if flight_dir is not None else ((state_dir / FLIGHT_SUBDIR) if state_dir is not None else None)
    flight_real = (
        os.path.realpath(os.path.abspath(os.fspath(flight_target)))
        if flight_target is not None
        else None
    )
    cand_input = Path(raw_text)
    for root in allowed_roots:
        if not root.is_dir() or _is_link_or_reparse(root):
            continue
        root_abs = os.path.abspath(os.fspath(root))
        root_real = os.path.realpath(root_abs)
        if cand_input.is_absolute():
            cand_abs = os.path.abspath(os.fspath(cand_input))
            rel_parts = _relative_parts_under(root_abs, cand_abs)
            if rel_parts is None:
                rel_parts = _relative_parts_under(root_real, cand_abs)
            if rel_parts is None:
                continue
        else:
            rel_parts = tuple(p for p in raw_parts if p and p != ".")
        if any(part.rstrip(". ") != part or ":" in part for part in rel_parts):
            return None, {"code": "scope_refused", "detail": "workspace_path_alias_refused"}
        cur = Path(root_real)
        if _is_link_or_reparse(cur):
            continue
        symlink_hit = False
        missing = False
        for part in rel_parts:
            cur = cur / part
            if not os.path.lexists(cur):
                missing = True
                break
            if _is_link_or_reparse(cur):
                symlink_hit = True
                break
        if symlink_hit:
            return None, {"code": "scope_refused", "detail": "workspace_symlink_refused"}
        if missing:
            continue
        try:
            cand_real = os.path.realpath(os.fspath(cur), strict=True)
        except OSError:
            continue
        if _relative_parts_under(root_real, cand_real) is None:
            return None, {"code": "scope_refused", "detail": "workspace_path_outside_root"}
        # Post-realpath protection across ALL roots (guards Win32 8.3 short names, trailing dots,
        # extra roots containing state_dir, and ancestors whose tree walk would enter state/flight).
        if flight_real is not None:
            if (
                _relative_parts_under(flight_real, cand_real) is not None
                or _relative_parts_under(cand_real, flight_real) is not None
            ):
                return None, {"code": "scope_refused", "detail": "workspace_protected_state_dir"}
        if state_real is not None:
            rel_from_state = _relative_parts_under(state_real, cand_real)
            if rel_from_state is not None:
                if (
                    not rel_from_state
                    or os.path.normcase(rel_from_state[0]) != os.path.normcase(WORKSPACES_SUBDIR)
                ):
                    return None, {"code": "scope_refused", "detail": "workspace_protected_state_dir"}
            elif _relative_parts_under(cand_real, state_real) is not None:
                return None, {"code": "scope_refused", "detail": "workspace_contains_state_dir"}
        try:
            info = os.lstat(cand_real)
        except OSError:
            return None, {"code": "request_invalid", "detail": "workspace_dir_unreadable"}
        if _is_link_or_reparse(cand_real) or not stat.S_ISDIR(info.st_mode):
            return None, {"code": "request_invalid", "detail": "workspace_dir_not_directory"}
        return Path(cand_real), None
    return None, {"code": "scope_refused", "detail": "workspace_path_outside_root"}


def _snapshot_json(obj: Any, depth: int = 0) -> Any:
    """Validate and copy in one traversal so only checked values reach the dispatcher."""
    if depth > 32:
        raise ValueError("JSON nests too deep")
    kind = type(obj)
    if obj is None or kind is bool or (kind is int and obj.bit_length() <= _MAX_INT_BITS):
        return obj
    if kind is float and math.isfinite(obj):
        return obj
    if kind is str:
        if not obj.isascii():
            obj.encode("utf-8")
        return obj
    if kind is list:
        return [_snapshot_json(v, depth + 1) for v in obj.copy()]
    if kind is dict:
        out = {}
        for key, value in obj.copy().items():
            if type(key) is not str:
                raise ValueError("invalid JSON key")
            out[_snapshot_json(key, depth + 1)] = _snapshot_json(value, depth + 1)
        return out
    raise ValueError("invalid JSON value")


def _check_json_finite(obj: Any, depth: int = 0) -> bool:
    try:
        _snapshot_json(obj, depth)
    except ValueError:
        return False
    return True


def _parse_rubric(raw: Any) -> tuple[_schema.split_rubric.SplitRubric | None, dict[str, Any] | None]:
    from recursion_core.workspace import split_rubric

    if not isinstance(raw, Mapping):
        return None, {"code": "request_invalid", "detail": "rubric"}
    raw = dict(raw)  # one read of each mapping, here and below: what is checked is what is used
    for key in raw:
        if type(key) is not str or key not in _RUBRIC_KEYS:
            return None, {"code": "request_invalid", "detail": f"rubric_unknown_field:{_shown_key(key)}"}
    rubric_id = raw.get("rubric_id", "split_rubric.v1")
    if not _valid_utf8_str(rubric_id, allow_empty=False, max_bytes=128):
        return None, {"code": "request_invalid", "detail": "rubric_id"}
    raw_checks = raw.get("checks")
    if type(raw_checks) is list:
        raw_checks = raw_checks[:MAX_RUBRIC_CHECKS + 1]
    if type(raw_checks) is not list or not (1 <= len(raw_checks) <= MAX_RUBRIC_CHECKS):
        return None, {"code": "request_invalid", "detail": "rubric_checks"}
    checks: list[split_rubric.RubricCheck] = []
    for idx, item in enumerate(raw_checks):
        if not isinstance(item, Mapping):
            return None, {"code": "request_invalid", "detail": f"rubric_check:{idx}"}
        item = dict(item)
        for ck in item:
            if type(ck) is not str or ck not in _CHECK_KEYS:
                return None, {"code": "request_invalid", "detail": f"rubric_check_unknown_field:{_shown_key(ck)}"}
        check_id = item.get("check_id")
        kind = item.get("kind")
        if not _valid_utf8_str(check_id, allow_empty=False, max_bytes=128):
            return None, {"code": "request_invalid", "detail": f"rubric_check_id:{idx}"}
        if type(kind) is not str or kind not in split_rubric.CHECK_KINDS:
            return None, {"code": "request_invalid", "detail": f"rubric_check_kind:{idx}"}
        path = item.get("path")
        if path is not None:
            if not _valid_utf8_str(path, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"rubric_check_path:{idx}"}
            try:
                path = vfs_names.canonical(path)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"rubric_check_path:{idx}"}
        key_path = item.get("key_path")
        if key_path is not None and not _valid_utf8_str(key_path, allow_empty=False, max_bytes=256):
            return None, {"code": "request_invalid", "detail": f"rubric_check_key_path:{idx}"}
        weight = item.get("weight", 1.0)
        if not split_rubric.valid_weight(weight):
            return None, {"code": "request_invalid", "detail": f"rubric_check_weight:{idx}"}
        expected = item.get("expected")
        if not _check_json_finite(expected):
            return None, {"code": "request_invalid", "detail": f"rubric_check_expected:{idx}"}
        if kind == "only_allowed_writes":
            if not isinstance(expected, (list, tuple)):
                return None, {"code": "request_invalid", "detail": f"rubric_check_expected:{idx}"}
            canon_allowed: list[str] = []
            for p in expected:
                if not _valid_utf8_str(p, allow_empty=False, max_bytes=1024):
                    return None, {"code": "request_invalid", "detail": f"rubric_check_expected:{idx}"}
                try:
                    canon_allowed.append(vfs_names.canonical(p))
                except ValueError:
                    return None, {"code": "request_invalid", "detail": f"rubric_check_expected:{idx}"}
            expected = tuple(canon_allowed)
        try:
            checks.append(split_rubric.RubricCheck(
                check_id=check_id,
                kind=kind,
                path=path,
                key_path=key_path,
                expected=expected,
                weight=float(weight),
            ))
        except ValueError:
            return None, {"code": "request_invalid", "detail": f"rubric_check_invalid:{idx}"}
    return split_rubric.SplitRubric(tuple(checks), rubric_id=rubric_id), None


def _parse_actions(
    raw: Any,
    field_name: str = "steps",
) -> tuple[tuple[_schema.replay.TrajectoryAction, ...] | None, dict[str, Any] | None]:
    from recursion_core.workspace import replay

    if type(raw) is not list or len(raw := raw[:MAX_STEPS + 1]) > MAX_STEPS:
        return None, {"code": "request_invalid", "detail": field_name}
    actions: list[replay.TrajectoryAction] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            return None, {"code": "request_invalid", "detail": f"{field_name}:{idx}"}
        item = dict(item)
        for k in item:
            if type(k) is not str or k not in _STEP_KEYS:
                return None, {"code": "request_invalid", "detail": f"{field_name}_unknown_field:{_shown_key(k)}"}
        tool = item.get("tool")
        if not _valid_utf8_str(tool, allow_empty=False, max_bytes=64):
            return None, {"code": "request_invalid", "detail": f"{field_name}_tool:{idx}"}
        path = item.get("path")
        if path is not None:
            if not _valid_utf8_str(path, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"{field_name}_path:{idx}"}
            try:
                path = vfs_names.canonical(path)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"{field_name}_path:{idx}"}
        raw_args = item.get("args")
        if raw_args is not None and not isinstance(raw_args, Mapping):
            return None, {"code": "request_invalid", "detail": f"{field_name}_args:{idx}"}
        try:
            args = {} if raw_args is None else _snapshot_json(raw_args if type(raw_args) is dict else dict(raw_args))
        except ValueError:
            return None, {"code": "request_invalid", "detail": f"{field_name}_args:{idx}"}
        if tool == "vfs.write":
            target = path or args.get("path")
            if not _valid_utf8_str(target, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"{field_name}_write_path:{idx}"}
            try:
                vfs_names.canonical(target)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"{field_name}_write_path:{idx}"}
            if type(args.get("is_binary", False)) is not bool:
                return None, {"code": "request_invalid", "detail": f"{field_name}_args:{idx}"}
            if args.get("is_binary") or "content_b64" in args:
                b64_val = args.get("content_b64")
                if type(b64_val) is not str:
                    return None, {"code": "request_invalid", "detail": f"{field_name}_content_b64:{idx}"}
                if len(b64_val) > 4 * ((MAX_BASE_FILE_BYTES + 2) // 3):
                    return None, {"code": "request_invalid", "detail": f"{field_name}_content_too_large:{idx}"}
                try:
                    raw_bytes = base64.b64decode(b64_val.encode("ascii"), validate=True)
                except (ValueError, UnicodeEncodeError):
                    return None, {"code": "request_invalid", "detail": f"{field_name}_content_b64:{idx}"}
                if len(raw_bytes) > MAX_BASE_FILE_BYTES:
                    return None, {"code": "request_invalid", "detail": f"{field_name}_content_too_large:{idx}"}
            else:
                text_val = args.get("content_utf8", args.get("content", ""))
                if not _valid_utf8_str(text_val, allow_empty=True, max_bytes=MAX_BASE_FILE_BYTES):
                    return None, {"code": "request_invalid", "detail": f"{field_name}_content_utf8:{idx}"}
        elif tool in ("vfs.cat", "vfs.delete"):
            target = path or args.get("path")
            if not _valid_utf8_str(target, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"{field_name}_vfs_path:{idx}"}
            try:
                vfs_names.canonical(target)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"{field_name}_vfs_path:{idx}"}
        elif tool == "vfs.ls":
            target = path or args.get("path", "/")
            if not _valid_utf8_str(target, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"{field_name}_vfs_path:{idx}"}
            try:
                vfs_names.canonical(target)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"{field_name}_vfs_path:{idx}"}
        elif tool == "vfs.search":
            if not _valid_utf8_str(args.get("pattern"), allow_empty=False, max_bytes=256):
                return None, {"code": "request_invalid", "detail": f"{field_name}_pattern:{idx}"}
            prefix = args.get("prefix", path or args.get("path", "/"))
            if not _valid_utf8_str(prefix, allow_empty=False, max_bytes=1024):
                return None, {"code": "request_invalid", "detail": f"{field_name}_prefix:{idx}"}
            try:
                vfs_names.canonical(prefix)
            except ValueError:
                return None, {"code": "request_invalid", "detail": f"{field_name}_prefix:{idx}"}
        elif tool == "vfs.apply_patch":
            if not _valid_utf8_str(args.get("patch"), allow_empty=False, max_bytes=MAX_BASE_FILE_BYTES):
                return None, {"code": "request_invalid", "detail": f"{field_name}_patch:{idx}"}
        output = item.get("output", "")
        if not _valid_utf8_str(output, allow_empty=True, max_bytes=MAX_BASE_FILE_BYTES):
            return None, {"code": "request_invalid", "detail": f"{field_name}_output:{idx}"}
        exit_code = item.get("exit_code", 0)
        if type(exit_code) is not int or not (-255 <= exit_code <= 255):
            return None, {"code": "request_invalid", "detail": f"{field_name}_exit_code:{idx}"}
        span_id = item.get("span_id", "span-root")
        if not _valid_utf8_str(span_id, allow_empty=False, max_bytes=128):
            return None, {"code": "request_invalid", "detail": f"{field_name}_span_id:{idx}"}
        parent_span_id = item.get("parent_span_id")
        if parent_span_id is not None and not _valid_utf8_str(parent_span_id, allow_empty=False, max_bytes=128):
            return None, {"code": "request_invalid", "detail": f"{field_name}_parent_span_id:{idx}"}
        actions.append(replay.TrajectoryAction(
            tool=tool,
            path=path,
            args=args,
            output=output,
            exit_code=exit_code,
            span_id=span_id,
            parent_span_id=parent_span_id,
        ))
    return tuple(actions), None


def _parse_ambient(raw: Any) -> tuple[AmbientBoundary | None, dict[str, Any] | None]:
    if raw is None:
        return AmbientBoundary.create(), None
    if not isinstance(raw, Mapping):
        return None, {"code": "request_invalid", "detail": "ambient"}
    raw = dict(raw)
    for k in raw:
        if type(k) is not str or k not in _AMBIENT_KEYS:
            return None, {"code": "request_invalid", "detail": f"ambient_unknown_field:{_shown_key(k)}"}
    perms = raw.get("permissions", ())
    if (type(perms) is not list and type(perms) is not tuple) or len(perms) > 64:
        return None, {"code": "request_invalid", "detail": "ambient_permissions"}
    perms = tuple(perms)
    for p in perms:
        if not _valid_utf8_str(p, allow_empty=False, max_bytes=128):
            return None, {"code": "request_invalid", "detail": "ambient_permissions"}
    flags = raw.get("feature_flags", {})
    if not isinstance(flags, Mapping) or len(flags := dict(flags)) > 64:
        return None, {"code": "request_invalid", "detail": "ambient_feature_flags"}
    for fk, fv in flags.items():
        if not _valid_utf8_str(fk, allow_empty=False, max_bytes=128) or type(fv) is not bool:
            return None, {"code": "request_invalid", "detail": "ambient_feature_flags"}
    env = raw.get("env_boundary", {})
    if not isinstance(env, Mapping) or len(env := dict(env)) > 64:
        return None, {"code": "request_invalid", "detail": "ambient_env_boundary"}
    for ek, ev in env.items():
        if not _valid_utf8_str(ek, allow_empty=False, max_bytes=128) or not _valid_utf8_str(ev, allow_empty=True, max_bytes=4096):
            return None, {"code": "request_invalid", "detail": "ambient_env_boundary"}
    cons = raw.get("target_constraints", {})
    if not isinstance(cons, Mapping) or len(cons := dict(cons)) > 64:
        return None, {"code": "request_invalid", "detail": "ambient_target_constraints"}
    for ck, cv in cons.items():
        if not _valid_utf8_str(ck, allow_empty=False, max_bytes=128) or not _valid_utf8_str(cv, allow_empty=True, max_bytes=4096):
            return None, {"code": "request_invalid", "detail": "ambient_target_constraints"}
    return AmbientBoundary.create(
        permissions=tuple(perms),
        feature_flags=flags,
        env_boundary=env,
        target_constraints=cons,
    ), None


def _is_sensitive_key_or_value(key: str, value: str) -> bool:
    upper = key.upper()
    if any(tok in upper for tok in _SECRET_KEY_SUBSTRINGS):
        return True
    words = {w for w in re.split(r"[^A-Z0-9]+", upper) if w}
    if words & _SECRET_KEY_WORDS:
        return True
    if _URL_CRED_RE.search(value) is not None:
        return True
    if _BEARER_VALUE_RE.match(value) is not None:
        return True
    return False


def _redact_ambient(ambient: AmbientBoundary) -> AmbientBoundary:
    """Return a copy of ``ambient`` with sensitive env/constraint values replaced by ``<redacted>``."""
    base = ambient.to_dict(redact_env_secrets=True)
    redacted_env = {
        k: ("<redacted>" if _is_sensitive_key_or_value(k, v) else v)
        for k, v in base["env_boundary"].items()
    }
    redacted_cons = {
        k: ("<redacted>" if _is_sensitive_key_or_value(k, v) else v)
        for k, v in base["target_constraints"].items()
    }
    return AmbientBoundary.create(
        permissions=base["permissions"],
        feature_flags=base["feature_flags"],
        env_boundary=redacted_env,
        target_constraints=redacted_cons,
    )


def _bundle_cache_ram_bytes(bundle: FlightBundle) -> int:
    """Account for resident RAM of ``bundle`` including pinned ``t0_mount`` and provenance blobs."""
    total = bundle.approx_ram_bytes()
    seen = set(bundle.boundary.content_blobs.keys())
    mount = bundle.t0_mount
    if mount is not None:
        base = getattr(mount, "base", None)
        files = getattr(base, "files", None)
        if files is not None:
            for name, blob in files.items():
                total += len(name) + 64
                if blob.sha256 not in seen:
                    seen.add(blob.sha256)
                    total += blob.size
    prov = bundle.evidence_provenance
    if prov is not None:
        for path, _sha in prov.known_contents:
            total += len(path) + 96
        for sha, data in prov.known_blobs:
            if sha not in seen:
                seen.add(sha)
                total += len(data)
    return total


def _parse_base_files(raw: Any, max_total_bytes: int) -> tuple[dict[str, bytes] | None, dict[str, Any] | None]:
    if (type(max_total_bytes) is not int or max_total_bytes < 0
            or not isinstance(raw, Mapping) or len(raw) > MAX_BASE_FILES):
        return None, {"code": "request_invalid", "detail": "base_files"}
    out: dict[str, bytes] = {}
    total = 0
    for raw_path, val in raw.items():
        if len(out) >= MAX_BASE_FILES:
            return None, {"code": "request_invalid", "detail": "base_files"}
        if not _valid_utf8_str(raw_path, allow_empty=False, max_bytes=1024):
            return None, {"code": "request_invalid", "detail": "base_files_path"}
        try:
            canon = vfs_names.canonical(raw_path)
        except ValueError:
            return None, {"code": "request_invalid", "detail": "base_files_path"}
        if canon == vfs_names.ROOT or canon in out:
            return None, {"code": "request_invalid", "detail": "base_files_path"}
        if type(val) is str:
            if len(val) > MAX_BASE_FILE_BYTES:
                return None, {"code": "request_invalid", "detail": "base_file_too_large"}
            try:
                raw_bytes = val.encode("utf-8")
            except UnicodeEncodeError:
                return None, {"code": "request_invalid", "detail": "base_files_encoding"}
        elif isinstance(val, Mapping) and set(val := dict(val)) == {"b64"} and type(val["b64"]) is str:
            if len(val["b64"]) > 4 * ((MAX_BASE_FILE_BYTES + 2) // 3):
                return None, {"code": "request_invalid", "detail": "base_file_too_large"}
            try:
                raw_bytes = base64.b64decode(val["b64"].encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                return None, {"code": "request_invalid", "detail": "base_files_b64"}
        else:
            return None, {"code": "request_invalid", "detail": "base_files_value"}
        if len(raw_bytes) > MAX_BASE_FILE_BYTES:
            return None, {"code": "request_invalid", "detail": "base_file_too_large"}
        total += len(raw_bytes)
        if total > MAX_BASE_TOTAL_BYTES:
            return None, {"code": "request_invalid", "detail": "base_files_too_large"}
        if total > max_total_bytes:
            return None, {"code": "budget_exceeded", "detail": "bundle_exceeds_budget"}
        out[canon] = raw_bytes
    return out, None


def _default_rubric_for_bundle(bundle: FlightBundle) -> _schema.split_rubric.SplitRubric:
    from recursion_core.workspace import split_rubric

    checks: list[split_rubric.RubricCheck] = [
        split_rubric.RubricCheck("tools_clean", "all_tool_exits_ok", weight=1.0),
    ]
    if "/run/lifecycle.json" in bundle.boundary.write_post_values and bundle.boundary.write_post_values["/run/lifecycle.json"] is not None:
        checks.append(split_rubric.RubricCheck("lifecycle_recorded", "file_exists", path="/run/lifecycle.json", weight=1.0))
    return split_rubric.SplitRubric(tuple(checks), rubric_id="daemon_flight_default.v1")


def _summary_from_bundle(bundle_id: str, bundle: FlightBundle, meta: Mapping[str, Any]) -> dict[str, Any]:
    b = bundle.boundary
    return {
        "bundle_id": bundle_id,
        "run_id": bundle.run_id,
        "outcome": bundle.outcome,
        "hard_task": bundle.hard_task,
        "source": str(meta.get("source", "unknown")),
        "step_count": len(bundle.steps),
        "touched_paths": list(b.touched_paths),
        "pre_state_hash": b.pre_state_hash,
        "post_state_hash": b.post_state_hash,
        "boundary_pre_hash": b.boundary_pre_hash,
        "boundary_post_hash": b.boundary_post_hash,
        "size_bytes": int(meta.get("size_bytes", bundle.approx_ram_bytes())),
        "promoted": bool(meta.get("promoted", False)),
    }


def _extract_run_id(params: Any, answer: Mapping[str, Any]) -> str | None:
    run = answer.get("run")
    if isinstance(run, Mapping) and type(run.get("run_id")) is str and run["run_id"]:
        return run["run_id"]
    rid = answer.get("run_id")
    if type(rid) is str and rid:
        return rid
    if isinstance(params, Mapping) and type(params.get("run_id")) is str and params["run_id"]:
        return params["run_id"]
    return None


def _word(value: Any) -> str | None:
    """A state word, or None: a state that is a list or a dict cannot be looked up in a set."""
    return value if type(value) is str and len(value) <= 128 else None


def _run_terminal_state(method: str, answer: Mapping[str, Any]) -> tuple[str | None, bool]:
    code = answer.get("code")
    run = answer.get("run")
    observed = run.get("observed") if isinstance(run, Mapping) else None
    obs_detail = observed.get("detail") if isinstance(observed, Mapping) else None
    if obs_detail == "result_publish_failed":
        return "result_publish_failed", True
    if method == "run.start" and code == "start_failed":
        return "start_failed", True
    if method == "run.stop" and code == "stopped":
        return "stopped", False
    if isinstance(run, Mapping):
        state = _word(run.get("state"))
        obs_state = _word(observed.get("state")) if isinstance(observed, Mapping) else None
        result = run.get("result")
        result_error = isinstance(result, Mapping) and result.get("status") == "error"
        if state in _FAILED_STATES or obs_state == "lost_reboot" or result_error:
            return str(state or obs_state or "failed"), True
        if state in _TERMINAL_STATES or obs_state == "terminated":
            return str(state or "ended"), False
    return None, False
