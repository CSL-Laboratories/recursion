"""Bounded, symlink-safe workspace filesystem capture and t0->t1 diffing for live flight recording.

Captures deterministic pre-run (t0) and post-run (t1) workspace filesystem trees under a canonical
VFS prefix (default ``/workspace``) with strict security and resource bounds:
* Canonicalizes root via ``realpath`` and refuses symlink/reparse roots or path escapes;
* Uses ``dir_fd`` + ``O_NOFOLLOW`` on POSIX and ``vfs.guard.PathGuard`` handle pinning + reparse
  checks on Windows, never following symlinks, junctions, FIFOs, sockets, or devices;
* Excludes noisy/secret paths (``.git/``, ``__pycache__/``, ``node_modules/``, ``.venv/``,
  ``.env*``, private key/cert files) and enforces per-file, file-count, and total-byte caps
  with explicit ``truncated`` / ``skipped_files`` manifests;
* Computes deterministic binary-safe diffs with SHA-256 digests and serializes provenance.
"""

from __future__ import annotations

import base64, errno, hashlib, os, stat
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from recursion_core.vfs import capture as vfs_capture, guard as vfs_guard, names as vfs_names
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace._flight_schema import (
    _HEX64_RE, _MAX_INT_BITS, _is_link_or_reparse, _relative_parts_under, _valid_utf8_str, validate_contained_workspace_dir,
)
from recursion_core.workspace._types import EvidenceProvenance, canonical_json, utf8_safe

__all__ = [
    "DEFAULT_MAX_FILES", "DEFAULT_MAX_FILE_BYTES", "DEFAULT_MAX_TOTAL_BYTES",
    "EXCLUDED_DIR_NAMES", "MAX_DIR_DEPTH", "MAX_SCAN_ENTRIES", "MAX_SKIPPED_MANIFEST_ENTRIES",
    "WORKSPACE_VFS_PREFIX", "WorkspaceCaptureRefused", "WorkspaceDiff", "WorkspaceFileChange",
    "WorkspaceFileEntry", "WorkspaceTreeSnapshot", "apply_workspace_diff_to_session",
    "build_t0_provenance", "capture_contained_t0", "capture_contained_t1_diff",
    "capture_workspace_snapshot", "compute_workspace_diff", "deserialize_provenance_envelope",
    "effective_capture_max_bytes", "extract_workspace_dir_from_run", "is_excluded_dir_name",
    "is_secret_filename", "prepare_run_mount_and_provenance", "safe_extract_result_metadata",
    "serialize_provenance_envelope", "snapshot_ram_bytes",
]

WORKSPACE_VFS_PREFIX = "/workspace"
DEFAULT_MAX_FILE_BYTES = 256 * 1024
DEFAULT_MAX_FILES = 512
DEFAULT_MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_DIR_DEPTH = 64
MAX_SCAN_ENTRIES = 8192
MAX_SKIPPED_MANIFEST_ENTRIES = 256

EXCLUDED_DIR_NAMES = frozenset({
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox",
})
_SECRET_EXACT_NAMES = frozenset({
    ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".flight_hmac.key",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
})
_SECRET_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx")
_TREE_TAG = b"flight_workspace.tree.v1\n"
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class WorkspaceCaptureRefused(Exception):
    """Raised when a workspace root itself cannot be safely captured."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass(frozen=True, slots=True)
class WorkspaceFileEntry:
    """One captured regular workspace file with content-addressed digest and mode metadata."""

    vfs_path: str
    rel_path: str
    sha256: str
    size: int
    mode: int
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class WorkspaceTreeSnapshot:
    """Immutable bounded snapshot of a workspace directory at one point in time."""

    vfs_prefix: str
    files: MappingProxyType
    tree_sha256: str
    file_count: int
    total_bytes: int
    truncated: bool
    truncation_reason: str | None
    skipped_count: int
    skipped_files: tuple[Mapping[str, Any], ...]
    skipped_paths: frozenset[str] = frozenset()
    scan_stopped_early: bool = False

    def summary_dict(self) -> dict[str, Any]:
        return {
            "status": "captured", "prefix": self.vfs_prefix, "tree_sha256": self.tree_sha256,
            "file_count": self.file_count, "total_bytes": self.total_bytes, "truncated": self.truncated,
            "truncation_reason": self.truncation_reason, "skipped_count": self.skipped_count,
        }

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "prefix": self.vfs_prefix, "tree_sha256": self.tree_sha256,
            "file_count": self.file_count, "total_bytes": self.total_bytes,
            "truncated": self.truncated, "truncation_reason": self.truncation_reason,
            "skipped_count": self.skipped_count, "skipped_files": [dict(i) for i in self.skipped_files],
            "files": {
                vp: {"sha256": e.sha256, "size": e.size, "mode": e.mode}
                for vp, e in sorted(self.files.items())
            },
        }

    def to_base_file_map(self) -> dict[str, bytes]:
        return {vpath: e.data for vpath, e in sorted(self.files.items())}


@dataclass(frozen=True, slots=True)
class WorkspaceFileChange:
    """One deterministic file mutation between t0 and t1 workspace snapshots."""

    vfs_path: str
    rel_path: str
    kind: str  # "added" | "modified" | "deleted"
    pre_sha256: str | None
    post_sha256: str | None
    pre_size: int
    post_size: int
    post_mode: int | None
    post_data: bytes | None = field(repr=False)

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "path": self.vfs_path, "rel_path": self.rel_path, "kind": self.kind,
            "pre_sha256": self.pre_sha256, "post_sha256": self.post_sha256,
            "pre_size": self.pre_size, "post_size": self.post_size, "post_mode": self.post_mode,
        }


@dataclass(frozen=True)
class WorkspaceDiff:
    """Deterministic t0 -> t1 workspace filesystem diff."""

    t0_tree_sha256: str
    t1_tree_sha256: str
    changes: tuple[WorkspaceFileChange, ...]
    added_count: int
    modified_count: int
    deleted_count: int
    unchanged_count: int
    omitted_paths: tuple[str, ...]
    t1_truncated: bool
    t1_truncation_reason: str | None
    t1_skipped_count: int
    t1_skipped_files: tuple[Mapping[str, Any], ...]

    def to_manifest_dict(self) -> dict[str, Any]:
        return {
            "t0_tree_sha256": self.t0_tree_sha256, "t1_tree_sha256": self.t1_tree_sha256,
            "added_count": self.added_count, "modified_count": self.modified_count,
            "deleted_count": self.deleted_count, "unchanged_count": self.unchanged_count,
            "omitted_paths": list(self.omitted_paths), "t1_truncated": self.t1_truncated,
            "t1_truncation_reason": self.t1_truncation_reason, "t1_skipped_count": self.t1_skipped_count,
            "t1_skipped_files": [dict(item) for item in self.t1_skipped_files],
            "changes": [ch.to_manifest_dict() for ch in self.changes],
        }

    def to_tool_summary_dict(self) -> dict[str, Any]:
        return {
            "t0_tree_sha256": self.t0_tree_sha256, "t1_tree_sha256": self.t1_tree_sha256,
            "added": self.added_count, "modified": self.modified_count, "deleted": self.deleted_count,
            "unchanged": self.unchanged_count, "omitted": len(self.omitted_paths),
            "t1_truncated": self.t1_truncated, "changed_paths": [ch.vfs_path for ch in self.changes],
        }


def is_excluded_dir_name(name: str) -> bool:
    return name in EXCLUDED_DIR_NAMES or name.lower() in EXCLUDED_DIR_NAMES


def is_secret_filename(name: str) -> bool:
    low = name.lower()
    return low == ".env" or low.startswith(".env.") or low in _SECRET_EXACT_NAMES or any(low.endswith(ext) for ext in _SECRET_EXTENSIONS)


def _safe_ascii_rel(rel_path: str) -> str:
    text = rel_path[:256].encode("ascii", "backslashreplace").decode("ascii")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)[:256]


def _try_vpath(vdir: str, entry: str) -> str | None:
    try:
        vfs_names.check_component(entry)
        return vfs_names.join(vdir, entry)
    except ValueError:
        return None


def _is_link_stat(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT) or bool(getattr(info, "st_reparse_tag", 0))


def _same_identity(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and stat.S_IFMT(a.st_mode) == stat.S_IFMT(b.st_mode)


def _by_fd_supported() -> bool:
    return (os.name != "nt" and all(hasattr(os, f) for f in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))
            and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and os.scandir in os.supports_fd)


def _compute_ws_tree_sha256(entries: Mapping[str, WorkspaceFileEntry]) -> str:
    h = hashlib.sha256(_TREE_TAG)
    for vpath, e in sorted(entries.items()):
        h.update(f"{vpath}\0{e.sha256}\0{e.size}\0{e.mode}\n".encode("ascii"))
    return h.hexdigest()


class _ScanState:
    """Mutable bounded accumulator used during a single workspace scan."""

    def __init__(
        self, max_files: int, max_file_bytes: int, max_total_bytes: int,
        max_dir_depth: int = MAX_DIR_DEPTH, max_scan_entries: int = MAX_SCAN_ENTRIES,
    ) -> None:
        self.max_files, self.max_file_bytes, self.max_total_bytes = max_files, max_file_bytes, max_total_bytes
        self.max_dir_depth, self.max_scan_entries = max_dir_depth, max_scan_entries
        self.files: dict[str, WorkspaceFileEntry] = {}
        self.total_bytes = self.skipped_count = self.entries_enumerated = 0
        self.truncated = self.scan_stopped_early = False
        self.truncation_reason: str | None = None
        self.skipped_files: list[dict[str, Any]] = []
        self.skipped_paths: set[str] = set()
        self.seen_lower: dict[str, str] = {}

    def record_skip(
        self, rel_path: str, reason: str, *, vpath: str | None = None,
        size: int | None = None, mark_truncated: bool = False, trunc_reason: str | None = None,
    ) -> None:
        self.skipped_count += 1
        if vpath is not None:
            self.skipped_paths.add(vpath)
        if mark_truncated:
            self.truncated = True
            if trunc_reason is not None and self.truncation_reason is None:
                self.truncation_reason = trunc_reason
        if len(self.skipped_files) < MAX_SKIPPED_MANIFEST_ENTRIES:
            row: dict[str, Any] = {"path": _safe_ascii_rel(rel_path), "reason": reason}
            if size is not None:
                row["size"] = int(size)
            self.skipped_files.append(row)

    def reserve_name(self, vdir: str, entry: str, rel_posix: str) -> str | None:
        vname = _try_vpath(vdir, entry)
        if vname is None:
            self.record_skip(rel_posix, "name_excluded")
            return None
        key = vname.lower()
        prev = self.seen_lower.get(key)
        if prev is not None and prev != vname:
            self.record_skip(rel_posix, "case_conflict", vpath=vname)
            return None
        self.seen_lower[key] = vname
        return vname

    def check_dir_entry(self, vdir: str, entry: str, rel_posix: str, depth: int) -> str | None:
        if is_excluded_dir_name(entry):
            self.record_skip(rel_posix, "excluded_dir")
            return None
        vname = self.reserve_name(vdir, entry, rel_posix)
        if vname is None:
            return None
        if depth >= self.max_dir_depth:
            self.scan_stopped_early = True
            self.record_skip(rel_posix, "max_dir_depth_exceeded", vpath=vname, mark_truncated=True, trunc_reason="max_dir_depth_exceeded")
            return None
        if self.scan_stopped_early and self.entries_enumerated >= self.max_scan_entries:
            self.record_skip(rel_posix, "max_scan_entries_exceeded", vpath=vname, mark_truncated=True, trunc_reason="max_scan_entries_exceeded")
            return None
        return vname


def _read_fd_bounded(fd: int, limit: int) -> bytes | None:
    chunks, total = [], 0
    while True:
        chunk = os.read(fd, min(65536, limit - total + 1))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)


def _admit_regular_file(
    state: _ScanState, entry: str, vdir: str, rel_posix: str, info: os.stat_result,
    open_fd: Callable[[], int], verify_fd: Callable[[int], None] | None = None,
) -> bool:
    """Validate bounds, open without following links, verify identity, and record one file."""
    if is_secret_filename(entry):
        state.record_skip(rel_posix, "secret_excluded")
        return True
    vname = state.reserve_name(vdir, entry, rel_posix)
    if vname is None:
        return True
    if len(state.files) >= state.max_files:
        state.scan_stopped_early = True
        state.record_skip(rel_posix, "max_files_exceeded", vpath=vname, mark_truncated=True, trunc_reason="max_files_exceeded")
        return False
    if info.st_size > state.max_file_bytes:
        state.record_skip(rel_posix, "file_too_large", vpath=vname, size=info.st_size, mark_truncated=True, trunc_reason="file_too_large")
        return True
    if info.st_size > (state.max_total_bytes - state.total_bytes):
        state.record_skip(rel_posix, "total_bytes_cap_exceeded", vpath=vname, size=info.st_size, mark_truncated=True, trunc_reason="max_total_bytes_exceeded")
        return True
    try:
        fd = open_fd()
    except OSError as exc:
        state.record_skip(rel_posix, "symlink_refused" if exc.errno == getattr(errno, "ELOOP", -1) else "unreadable", vpath=vname)
        return True
    try:
        if verify_fd is not None:
            verify_fd(fd)
        now = os.fstat(fd)
        if not _same_identity(now, info) or not stat.S_ISREG(now.st_mode) or _is_link_stat(now):
            state.record_skip(rel_posix, "changed_during_capture", vpath=vname)
            return True
        limit = min(state.max_file_bytes, state.max_total_bytes - state.total_bytes)
        if now.st_size > limit:
            over_file = now.st_size > state.max_file_bytes
            state.record_skip(
                rel_posix, "file_too_large" if over_file else "total_bytes_cap_exceeded", vpath=vname,
                size=now.st_size, mark_truncated=True,
                trunc_reason="file_too_large" if over_file else "max_total_bytes_exceeded",
            )
            return True
        data = _read_fd_bounded(fd, limit)
        if data is None:
            state.record_skip(rel_posix, "file_too_large", vpath=vname, mark_truncated=True, trunc_reason="file_too_large")
            return True
        state.files[vname] = WorkspaceFileEntry(
            vname, rel_posix, hashlib.sha256(data).hexdigest(), len(data), stat.S_IMODE(now.st_mode), data,
        )
        state.total_bytes += len(data)
    except OSError:
        state.record_skip(rel_posix, "changed_during_capture", vpath=vname)
    finally:
        os.close(fd)
    return True


def _bounded_dir_names(source: int | str, state: _ScanState, rel_dir: str, vdir: str) -> list[str]:
    """Stream at most remaining scan budget from ``os.scandir`` before closing and sorting."""
    remaining, names = state.max_scan_entries - state.entries_enumerated, []
    with os.scandir(source) as it:
        for dent in it:
            if len(names) >= remaining:
                state.scan_stopped_early = True
                rel_over = f"{rel_dir}/{dent.name}" if rel_dir else dent.name
                state.record_skip(rel_over, "max_scan_entries_exceeded", vpath=vdir if rel_dir else None, mark_truncated=True, trunc_reason="max_scan_entries_exceeded")
                break
            names.append(dent.name)
    state.entries_enumerated += len(names)
    names.sort(reverse=True)
    return names


def _walk_by_fd(root_real: str, vfs_prefix: str, state: _ScanState) -> None:
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | cloexec
    looked = os.lstat(root_real)
    if _is_link_stat(looked):
        raise WorkspaceCaptureRefused("symlink_root", "workspace root is a symlink")
    if not stat.S_ISDIR(looked.st_mode):
        raise WorkspaceCaptureRefused("not_directory", "workspace root is not a directory")
    root_fd = os.open(root_real, dir_flags)
    stack: list[tuple[int, str, str, list[str]]] = [(root_fd, vfs_prefix, "", [])]
    try:
        if not _same_identity(os.fstat(root_fd), looked):
            raise WorkspaceCaptureRefused("changed_root", "workspace root changed while opened")
        stack[0] = (root_fd, vfs_prefix, "", _bounded_dir_names(root_fd, state, "", vfs_prefix))
        while stack:
            dir_fd, vdir, rel_dir, entries = stack[-1]
            if not entries:
                stack.pop()
                os.close(dir_fd)
                continue
            entry = entries.pop()
            rel_posix = f"{rel_dir}/{entry}" if rel_dir else entry
            try:
                info = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                state.record_skip(rel_posix, "unreadable", vpath=None if exc.errno == errno.ENOENT else _try_vpath(vdir, entry))
                continue
            if _is_link_stat(info):
                state.record_skip(rel_posix, "symlink_refused", vpath=_try_vpath(vdir, entry))
                continue
            if stat.S_ISDIR(info.st_mode):
                vname = state.check_dir_entry(vdir, entry, rel_posix, len(stack))
                if vname is None:
                    continue
                try:
                    child_fd = os.open(entry, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    state.record_skip(rel_posix, "symlink_refused" if exc.errno == errno.ELOOP else "unreadable", vpath=vname)
                    continue
                try:
                    if not _same_identity(os.fstat(child_fd), info):
                        state.record_skip(rel_posix, "changed_during_capture", vpath=vname)
                        continue
                    child_names = _bounded_dir_names(child_fd, state, rel_posix, vname)
                    if child_names:
                        stack.append((child_fd, vname, rel_posix, child_names))
                        child_fd = None  # the stack owns it now
                except OSError:
                    state.record_skip(rel_posix, "unreadable", vpath=vname)
                finally:
                    if child_fd is not None:
                        os.close(child_fd)
                continue
            if not stat.S_ISREG(info.st_mode):
                state.record_skip(rel_posix, "special_file", vpath=_try_vpath(vdir, entry))
                continue
            if not _admit_regular_file(
                state, entry, vdir, rel_posix, info,
                lambda e=entry, dfd=dir_fd: os.open(e, file_flags, dir_fd=dfd),
            ):
                break
    finally:
        for dir_fd, _, _, _ in reversed(stack):
            os.close(dir_fd)


def _walk_by_path(root_real: str, vfs_prefix: str, state: _ScanState) -> None:
    if _is_link_or_reparse(root_real):
        raise WorkspaceCaptureRefused("symlink_root", "workspace root is a symlink or reparse point")
    looked = os.lstat(root_real)
    if not stat.S_ISDIR(looked.st_mode):
        raise WorkspaceCaptureRefused("not_directory", "workspace root is not a directory")
    open_flags = (
        os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with vfs_guard.PathGuard(root_real) as guard:
        stack: list[tuple[str, str, str, os.stat_result, list[str]]] = [
            (root_real, vfs_prefix, "", looked, _bounded_dir_names(root_real, state, "", vfs_prefix))
        ]
        while stack:
            cur_path, vdir, rel_dir, seen_stat, entries = stack[-1]
            if not entries:
                stack.pop()
                continue
            entry = entries.pop()
            rel_posix = f"{rel_dir}/{entry}" if rel_dir else entry
            child = os.path.join(cur_path, entry)
            try:
                again = os.lstat(cur_path)
                if _is_link_or_reparse(cur_path) or not _same_identity(again, seen_stat):
                    raise WorkspaceCaptureRefused("changed_dir", f"directory changed during capture: {vdir}")
                info = os.lstat(child)
            except OSError as exc:
                state.record_skip(rel_posix, "unreadable", vpath=None if exc.errno == errno.ENOENT else _try_vpath(vdir, entry))
                continue
            if _is_link_stat(info) or _is_link_or_reparse(child):
                state.record_skip(rel_posix, "symlink_refused", vpath=_try_vpath(vdir, entry))
                continue
            try:
                child_real = os.path.realpath(child, strict=True)
            except OSError as exc:
                state.record_skip(rel_posix, "unreadable", vpath=None if exc.errno == errno.ENOENT else _try_vpath(vdir, entry))
                continue
            if _relative_parts_under(root_real, child_real) is None:
                state.record_skip(rel_posix, "path_escape_refused", vpath=_try_vpath(vdir, entry))
                continue
            if stat.S_ISDIR(info.st_mode):
                vname = state.check_dir_entry(vdir, entry, rel_posix, len(stack))
                if vname is None:
                    continue
                try:
                    guard.pin(child)
                    child_names = _bounded_dir_names(child, state, rel_posix, vname)
                except OSError:
                    state.record_skip(rel_posix, "unreadable", vpath=vname)
                    continue
                if child_names:
                    stack.append((child, vname, rel_posix, info, child_names))
                continue
            if not stat.S_ISREG(info.st_mode):
                state.record_skip(rel_posix, "special_file", vpath=_try_vpath(vdir, entry))
                continue
            if not _admit_regular_file(
                state, entry, vdir, rel_posix, info,
                lambda c=child: os.open(c, open_flags), verify_fd=guard.verify_fd,
            ):
                break


def capture_workspace_snapshot(
    root_dir: str | Path, *, vfs_prefix: str = WORKSPACE_VFS_PREFIX,
    max_files: int = DEFAULT_MAX_FILES, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES, max_dir_depth: int = MAX_DIR_DEPTH,
    max_scan_entries: int = MAX_SCAN_ENTRIES, by_fd: bool | None = None,
) -> WorkspaceTreeSnapshot:
    """Capture a bounded, symlink-safe snapshot of ``root_dir`` under ``vfs_prefix``."""
    for name, val in (("max_files", max_files), ("max_file_bytes", max_file_bytes), ("max_total_bytes", max_total_bytes)):
        if type(val) is not int or val < 0:
            raise ValueError(f"{name} must be a non-negative int")
    if type(max_dir_depth) is not int or max_dir_depth < 1:
        raise ValueError("max_dir_depth must be a positive int")
    if type(max_scan_entries) is not int or max_scan_entries < 1:
        raise ValueError("max_scan_entries must be a positive int")
    if by_fd is not None and type(by_fd) is not bool:
        raise ValueError("by_fd must be a bool or None")
    try:
        canon_prefix = vfs_names.canonical(vfs_prefix)
    except ValueError:
        raise WorkspaceCaptureRefused("invalid_prefix", "invalid vfs_prefix") from None
    root_str = os.fspath(root_dir)
    if type(root_str) is not str or not root_str or not os.path.isabs(root_str):
        raise WorkspaceCaptureRefused("not_directory", "workspace root must be an absolute path")
    try:
        root_str = os.path.abspath(root_str)
        if _is_link_or_reparse(root_str):
            raise WorkspaceCaptureRefused("symlink_root", "workspace root is a symlink or reparse point")
        root_real = os.path.realpath(root_str, strict=True)
    except (OSError, ValueError):  # embedded NUL or unencodable path
        raise WorkspaceCaptureRefused("unreadable_root", "workspace root does not exist or is unreadable") from None
    if _is_link_or_reparse(root_real):
        raise WorkspaceCaptureRefused("symlink_root", "resolved workspace root is a symlink or reparse point")
    state = _ScanState(max_files, max_file_bytes, max_total_bytes, max_dir_depth, max_scan_entries)
    walk_by_fd = _by_fd_supported() if by_fd is None else by_fd
    try:
        (_walk_by_fd if walk_by_fd else _walk_by_path)(root_real, canon_prefix, state)
    except OSError as exc:
        raise WorkspaceCaptureRefused("unreadable_root", f"workspace read failed: {errno.errorcode.get(exc.errno, 'io_error')}") from None
    frozen = MappingProxyType(dict(sorted(state.files.items())))
    return WorkspaceTreeSnapshot(
        canon_prefix, frozen, _compute_ws_tree_sha256(frozen), len(frozen), state.total_bytes,
        state.truncated, state.truncation_reason, state.skipped_count, tuple(map(MappingProxyType, state.skipped_files)),
        frozenset(state.skipped_paths), state.scan_stopped_early,
    )


def compute_workspace_diff(t0: WorkspaceTreeSnapshot, t1: WorkspaceTreeSnapshot) -> WorkspaceDiff:
    """Compute exact added, modified, and deleted workspace files between ``t0`` and ``t1``."""
    changes: list[WorkspaceFileChange] = []
    omitted: list[str] = []
    added = modified = deleted = unchanged = 0
    t1_ancestors: set[str] | None = None  # built on the first removal only
    deleted_set: set[str] = set()
    pending_added: list[tuple[str, WorkspaceFileEntry]] = []
    for vpath in sorted(set(t0.files) | set(t1.files)):
        old, new = t0.files.get(vpath), t1.files.get(vpath)
        if old is not None and new is not None:
            if old.sha256 == new.sha256:
                unchanged += 1
            else:
                modified += 1
                changes.append(WorkspaceFileChange(vpath, new.rel_path, "modified", old.sha256, new.sha256, old.size, new.size, new.mode, new.data))
        elif old is None and new is not None:
            pending_added.append((vpath, new))
        elif old is not None and new is None:
            if t1_ancestors is None:
                t1_ancestors = {a for tp in t1.files for a in vfs_names.ancestors(tp)}
            replaced_type = vpath in t1_ancestors or any(a in t1.files for a in vfs_names.ancestors(vpath))
            if not replaced_type and (
                vpath in t1.skipped_paths or any(a in t1.skipped_paths for a in vfs_names.ancestors(vpath)) or t1.scan_stopped_early
            ):
                omitted.append(vpath)
                continue
            deleted += 1
            deleted_set.add(vpath)
            changes.append(WorkspaceFileChange(vpath, old.rel_path, "deleted", old.sha256, None, old.size, 0, None, None))
    surviving_lower = {vp.lower() for vp in t0.files if vp not in deleted_set} if pending_added else set()
    for vpath, new in pending_added:
        if vpath.lower() in surviving_lower:
            omitted.append(vpath)
            continue
        added += 1
        changes.append(WorkspaceFileChange(vpath, new.rel_path, "added", None, new.sha256, 0, new.size, new.mode, new.data))
    changes.sort(key=lambda ch: ch.vfs_path)
    omitted.sort()
    return WorkspaceDiff(
        t0.tree_sha256, t1.tree_sha256, tuple(changes), added, modified, deleted, unchanged,
        tuple(omitted), t1.truncated, t1.truncation_reason, t1.skipped_count, t1.skipped_files,
    )


def build_t0_provenance(t0: WorkspaceTreeSnapshot) -> EvidenceProvenance | None:
    """Build ``EvidenceProvenance`` for captured ``t0`` workspace files so cold replay preserves t0."""
    if not t0.files:
        return None
    blob_map: dict[str, bytes] = {}
    dir_map: dict[str, dict[str, str]] = {}
    for vpath, entry in sorted(t0.files.items()):
        blob_map.setdefault(entry.sha256, entry.data)
        parts = vfs_names.components(vpath)
        for depth in range(1, len(parts)):
            dir_map.setdefault("/" + "/".join(parts[:depth]), {})[parts[depth]] = "file" if depth == len(parts) - 1 else "dir"
    return EvidenceProvenance(
        tuple((vp, e.sha256) for vp, e in sorted(t0.files.items())), (),
        tuple((d, tuple(sorted(ents.items()))) for d, ents in sorted(dir_map.items())),
        tuple(sorted(blob_map.items())),
    )


def snapshot_ram_bytes(snap: WorkspaceTreeSnapshot | None) -> int:
    """Estimate resident RAM bytes held by a live ``WorkspaceTreeSnapshot``."""
    if snap is None:
        return 0
    skipped = sum(len(path) + 96 for path in snap.skipped_paths) + sum(len(row["path"]) + 256 for row in snap.skipped_files)
    return snap.total_bytes + snap.file_count * 256 + skipped + 512


def effective_capture_max_bytes(*, budget_bytes: int, max_cache_ram_bytes: int, max_bundle_file_bytes: int) -> int:
    """Compute a per-snapshot byte cap so t0 + t1 + base64 + step args fit bundle and RAM limits."""
    limits = (budget_bytes, max_cache_ram_bytes, max_bundle_file_bytes)
    if any(type(v) is not int or v < 0 for v in limits):
        raise ValueError("capture budgets must be non-negative ints")
    ceil_bytes = min(limits)
    reserve = min(256 * 1024, max(0, ceil_bytes // 4))
    return min(DEFAULT_MAX_TOTAL_BYTES, ceil_bytes, max(1024, (ceil_bytes - reserve) // 5))


def extract_workspace_dir_from_run(params: Any) -> str | None:
    """Extract an explicit workspace directory hint from ``run.start`` ``params``."""
    if not isinstance(params, Mapping):
        return None
    for obj, keys in ((params, ("workspace_dir", "cwd")), (params.get("workspace"), ("workspace_dir", "worktree_path"))):
        if isinstance(obj, Mapping):
            for key in keys:
                val = obj.get(key)
                if type(val) is str and val:
                    return val
    return None


def capture_contained_t0(
    raw_ws: str, allowed_roots: tuple[Path, ...], *,
    state_dir: Path | None, flight_dir: Path | None, max_total_bytes: int,
) -> tuple[Path | None, WorkspaceTreeSnapshot | None, str | None]:
    """Validate containment and capture a bounded ``t0`` workspace snapshot under ``/workspace``."""
    ws_dir, ws_err = validate_contained_workspace_dir(raw_ws, allowed_roots, state_dir=state_dir, flight_dir=flight_dir)
    if ws_err is not None or ws_dir is None:
        return None, None, str((ws_err or {}).get("detail", "workspace_path_outside_root"))
    try:
        snap = capture_workspace_snapshot(os.fspath(ws_dir), max_total_bytes=max_total_bytes)
    except WorkspaceCaptureRefused as exc:
        return None, None, exc.code
    return ws_dir, snap, None


def capture_contained_t1_diff(
    ws_dir: Path, t0_snap: WorkspaceTreeSnapshot, allowed_roots: tuple[Path, ...], *,
    state_dir: Path | None, flight_dir: Path | None, max_total_bytes: int,
) -> tuple[WorkspaceDiff | None, str | None]:
    """Re-validate ``ws_dir`` containment, capture ``t1``, and compute the ``t0 -> t1`` diff."""
    verified_dir, ws_err = validate_contained_workspace_dir(
        os.fspath(ws_dir), allowed_roots, state_dir=state_dir, flight_dir=flight_dir,
    )
    if ws_err is not None or verified_dir is None:
        return None, str((ws_err or {}).get("detail", "workspace_t1_refused"))
    try:
        t1_snap = capture_workspace_snapshot(verified_dir, vfs_prefix=t0_snap.vfs_prefix, max_total_bytes=max_total_bytes)
    except WorkspaceCaptureRefused as exc:
        return None, exc.code
    return compute_workspace_diff(t0_snap, t1_snap), None


def safe_extract_result_metadata(result: Any, *, max_prose_bytes: int) -> tuple[bool, dict[str, Any] | None, str, str]:
    """Return ``(failed, safe_result_dict, bounded_claim, bounded_cot)`` from a run result."""
    if type(max_prose_bytes) is not int or max_prose_bytes < 0:
        raise ValueError("max_prose_bytes must be a non-negative int")
    if not isinstance(result, Mapping):
        return False, None, "", ""

    def _text(value: Any) -> str:
        try:
            return utf8_safe(str(value))
        except (ValueError, RecursionError):
            return ""

    def _bound(raw: Any) -> str:
        return utf8_safe(raw[:max_prose_bytes], max_prose_bytes) if type(raw) is str and "\x00" not in raw else ""

    raw_exit, status, code = result.get("exit_code"), result.get("status", ""), result.get("code")
    failed = status == "error" or code is not None or (type(raw_exit) is int and raw_exit != 0)
    safe_result: dict[str, Any] = {"status": _text(status), "code": _text(code) if code is not None else None}
    if type(raw_exit) is int and raw_exit.bit_length() <= _MAX_INT_BITS:
        safe_result["exit_code"] = raw_exit
    claim = result.get("assistant_claim")
    return failed, safe_result, _bound(claim if type(claim) is str else result.get("text")), _bound(result.get("cot_trace"))


def prepare_run_mount_and_provenance(state_record: Mapping[str, Any]) -> tuple[Mount, EvidenceProvenance | None, int]:
    """Build the ``t0`` ``Mount``, optional ``EvidenceProvenance``, and TBW1 reserve byte estimate."""
    manifest_bytes = (canonical_json(state_record["manifest"]) + "\n").encode("ascii")
    base_files: dict[str, bytes] = {"/run/manifest.json": manifest_bytes}
    t0_snap: WorkspaceTreeSnapshot | None = state_record.get("t0_snapshot")
    t0_prov: EvidenceProvenance | None = None
    est_bytes = 65536 + len(manifest_bytes)
    if t0_snap is not None:
        t0_manifest = (canonical_json(t0_snap.to_manifest_dict()) + "\n").encode("ascii")
        base_files["/run/workspace_t0.json"] = t0_manifest
        base_files.update(t0_snap.to_base_file_map())
        t0_prov = build_t0_provenance(t0_snap)
        est_bytes += len(t0_manifest) + t0_snap.total_bytes
    ws_diff: WorkspaceDiff | None = state_record.get("workspace_diff")
    if ws_diff is not None:
        est_bytes += sum(len(ch.post_data) * 2 + 256 for ch in ws_diff.changes if ch.post_data is not None)
    return Mount(vfs_capture.snapshot_from_files(base_files)), t0_prov, est_bytes


def apply_workspace_diff_to_session(session: Any, t0_snap: WorkspaceTreeSnapshot | None, ws_diff: WorkspaceDiff | None) -> None:
    """Replay real ``t0 -> t1`` workspace file mutations onto ``session`` (deletes before writes)."""
    if t0_snap is not None:
        session.read_file("/run/workspace_t0.json")
    if ws_diff is None:
        return
    for ch in ws_diff.changes:
        if ch.kind == "deleted":
            session.delete_file(ch.vfs_path, span_id="span-workspace-diff", parent_span_id="span-root")
    for ch in ws_diff.changes:
        if ch.kind in ("added", "modified") and ch.post_data is not None:
            session.write_file(ch.vfs_path, ch.post_data, span_id="span-workspace-diff", parent_span_id="span-root")
    session.write_file(
        "/run/workspace_diff.json", canonical_json(ws_diff.to_manifest_dict()) + "\n",
        span_id="span-workspace-diff", parent_span_id="span-root",
    )
    session.record_tool_output(
        "workspace.diff", canonical_json(ws_diff.to_tool_summary_dict()),
        path=t0_snap.vfs_prefix if t0_snap is not None else WORKSPACE_VFS_PREFIX,
        args={"t0_tree_sha256": ws_diff.t0_tree_sha256, "t1_tree_sha256": ws_diff.t1_tree_sha256},
        exit_code=0, span_id="span-workspace-diff", parent_span_id="span-root",
    )


def serialize_provenance_envelope(prov: EvidenceProvenance | None, existing_blobs: Mapping[str, bytes]) -> dict[str, Any] | None:
    """Serialize ``EvidenceProvenance`` for the HMAC-authenticated bundle envelope without duplicating blobs."""
    if prov is None:
        return None
    extra = {sha: base64.b64encode(raw).decode("ascii") for sha, raw in prov.known_blobs if sha not in existing_blobs}
    return {
        "known_contents": [[p, sha] for p, sha in prov.known_contents],
        "known_absent": list(prov.known_absent),
        "known_dirs": {d: [[n, k] for n, k in ents] for d, ents in prov.known_dirs},
        "blob_shas": sorted({sha for sha, _ in prov.known_blobs}),
        "extra_blobs_b64": extra,
    }


def deserialize_provenance_envelope(raw: Any, content_blobs: Mapping[str, bytes], boundary_shas: Iterable[str] = ()) -> EvidenceProvenance:
    """Validate and rebuild stored ``EvidenceProvenance``; ``boundary_shas`` may back ``known_contents`` too."""
    if not isinstance(raw, dict) or not isinstance(raw.get("extra_blobs_b64", {}), dict):
        raise ValueError("provenance_invalid")
    extra_blobs: dict[str, bytes] = {}
    for sha, b64_text in raw.get("extra_blobs_b64", {}).items():
        if type(sha) is not str or not _HEX64_RE.fullmatch(sha) or type(b64_text) is not str:
            raise ValueError("provenance_blob_entry_invalid")
        try:
            blob_data = base64.b64decode(b64_text.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            raise ValueError(f"provenance_blob_b64_invalid:{sha}") from None
        if hashlib.sha256(blob_data).hexdigest() != sha:
            raise ValueError(f"provenance_blob_digest_mismatch:{sha}")
        extra_blobs[sha] = blob_data
    kc_raw, ka_raw, kd_raw, shas_raw = raw.get("known_contents", []), raw.get("known_absent", []), raw.get("known_dirs", {}), raw.get("blob_shas", [])
    if not (isinstance(kc_raw, list) and isinstance(ka_raw, list) and isinstance(kd_raw, dict) and isinstance(shas_raw, list)):
        raise ValueError("provenance_fields_invalid")
    if any(not isinstance(p, list) or len(p) != 2 or type(p[0]) is not str or type(p[1]) is not str or not _HEX64_RE.fullmatch(p[1]) for p in kc_raw):
        raise ValueError("provenance_contents_invalid")
    known_contents = tuple((vfs_names.canonical(p[0]), p[1]) for p in kc_raw)
    known_absent = tuple(vfs_names.canonical(p) for p in ka_raw)
    if any(type(d) is not str for d in kd_raw):
        raise ValueError("provenance_dirs_invalid")
    known_dirs = []
    for d, ents in sorted(kd_raw.items()):
        if not isinstance(ents, list) or any(
            not isinstance(i, list) or len(i) != 2 or not _valid_utf8_str(i[0]) or type(i[1]) is not str or i[1] not in ("file", "dir") for i in ents
        ):
            raise ValueError("provenance_dirs_invalid")
        known_dirs.append((vfs_names.canonical(d), tuple((i[0], i[1]) for i in ents)))
    known_blobs: list[tuple[str, bytes]] = []
    if isinstance(boundary_shas, (str, bytes)) or any(type(s) is not str or not _HEX64_RE.fullmatch(s) for s in shas_raw):
        raise ValueError("provenance_blob_entry_invalid")
    for sha in sorted(set(shas_raw)):
        data = content_blobs.get(sha, extra_blobs.get(sha))
        if data is None:
            raise ValueError(f"provenance_blob_missing:{_safe_ascii_rel(sha)}")
        known_blobs.append((sha, data))
    blob_sha_set = {sha for sha, _ in known_blobs}.union(boundary_shas)
    if any(sha not in blob_sha_set for _, sha in known_contents):
        raise ValueError("provenance_content_blob_missing")
    return EvidenceProvenance(known_contents, known_absent, tuple(known_dirs), tuple(known_blobs)).checked()
