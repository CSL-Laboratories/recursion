"""In-RAM daemon-authoritative per-run caller capability grants for scoped engine MCP.

External engine CLIs receive only a path to an owner-only ephemeral ``lineage.grant`` file
via ``RECURSION_MCP_LINEAGE_FILE`` (or ``--lineage-file <path>``); the 256-bit CSPRNG grant
never appears in argv, env, or config JSON/TOML. The daemon retains only the SHA-256 digest
in RAM, binds each grant to its active ``run_id``, verifies digests in constant time, and
revokes on run completion or stop.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import threading

from . import RUN_ID

__all__ = [
    "ENV_MCP_LINEAGE_FILE",
    "GRANT_HEX_LEN",
    "LINEAGE_ARG_FLAG",
    "LINEAGE_GRANT_FILENAME",
    "RunCallerGrantStore",
    "is_valid_grant",
    "read_verified_lineage_grant",
    "validate_ephemeral_lineage_path",
]

ENV_MCP_LINEAGE_FILE = "RECURSION_MCP_LINEAGE_FILE"
LINEAGE_GRANT_FILENAME = "lineage.grant"
LINEAGE_ARG_FLAG = "--lineage-file"
GRANT_HEX_LEN = 64
_LOWER_HEX = frozenset("0123456789abcdef")
_MAX_ACTIVE_GRANTS = 4096  # Match the local process tracker. Never evict a running caller.


def is_valid_grant(value: object) -> bool:
    """Return True iff ``value`` is an exact 64-char lowercase hexadecimal capability grant."""
    return type(value) is str and len(value) == GRANT_HEX_LEN and all(c in _LOWER_HEX for c in value)


class RunCallerGrantStore:
    """Pure in-RAM daemon-authoritative mapping between SHA-256 grant digests and active run IDs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._digest_to_run: dict[bytes, str] = {}
        self._run_to_digest: dict[str, bytes] = {}

    def issue(self, run_id: str) -> str:
        """Mint a fresh 256-bit capability grant for ``run_id``, revoking any previous grant."""
        if type(run_id) is not str or not RUN_ID.fullmatch(run_id):
            raise ValueError("invalid_run_id")
        grant = os.urandom(32).hex()
        digest = hashlib.sha256(grant.encode("ascii")).digest()
        with self._lock:
            if run_id not in self._run_to_digest and len(self._run_to_digest) >= _MAX_ACTIVE_GRANTS:
                raise ValueError("active_grant_limit")
            if digest in self._digest_to_run:
                raise ValueError("duplicate_grant")
            previous = self._run_to_digest.pop(run_id, None)
            if previous is not None:
                self._digest_to_run.pop(previous, None)
            self._run_to_digest[run_id] = digest
            self._digest_to_run[digest] = run_id
        return grant

    def resolve(self, grant: object) -> str | None:
        """Resolve a presented grant to its active ``run_id`` in constant time, or ``None``."""
        if not is_valid_grant(grant):
            return None
        import hmac
        assert isinstance(grant, str)
        digest = hashlib.sha256(grant.encode("ascii")).digest()
        with self._lock:
            rid = self._digest_to_run.get(digest)
            if rid is None:
                return None
            stored = self._run_to_digest.get(rid)
            if stored is None or not hmac.compare_digest(stored, digest):
                return None
            return rid

    def is_active(self, run_id: str) -> bool:
        """Return True iff ``run_id`` currently holds an unrevoked capability grant."""
        with self._lock:
            return type(run_id) is str and run_id in self._run_to_digest

    def revoke(self, run_id: str) -> bool:
        """Revoke the active grant for ``run_id``; returns True if a grant was present."""
        if type(run_id) is not str:
            return False
        with self._lock:
            digest = self._run_to_digest.pop(run_id, None)
            if digest is None:
                return False
            self._digest_to_run.pop(digest, None)
            return True

    def revoke_result(self, run_id: str, _result: object = None) -> None:
        """Result-observer callback that revokes ``run_id`` when a run completes."""
        self.revoke(run_id)

    def clear(self) -> None:
        """Revoke all active grants."""
        with self._lock:
            self._run_to_digest.clear()
            self._digest_to_run.clear()


def _lineage_parts(raw: str) -> list[str]:
    from recursion_core.routes._mcp_inject import McpInjectionError

    body = raw.removeprefix("\\\\?\\")
    windows = not body.startswith("/")
    parts = body.replace("\\", "/").split("/")
    if (("\\" in body and "/" in body) or (body != raw and "/" in body)
            or any(p in ("", ".", "..") for p in parts[1:])):
        raise McpInjectionError("mcp_lineage_untrusted_path")
    if windows:
        parts[0] = parts[0].upper()
        if os.name == "nt" or sys.platform == "win32":
            parts = [part.lower() for part in parts]
    return parts


def _check_local_components(path: str) -> None:
    """Allow trusted POSIX aliases only above the ephemeral directory."""
    from recursion_core.routes._mcp_inject import McpInjectionError

    if path.startswith("/") != (os.sep == "/"):
        return  # Foreign path syntax is also checked when constructing launch plans.
    from pathlib import Path

    leaf = Path(path)
    bundle = leaf.parent
    try:
        for part in (*reversed(leaf.parents), leaf):
            try:
                info = part.lstat()
            except FileNotFoundError:
                return  # Launch plans can name paths that do not exist yet.
            if part == leaf or part == bundle or os.name == "nt":
                attributes = getattr(info, "st_file_attributes", 0) if os.name == "nt" else 0
                if getattr(info, "st_reparse_tag", 0) or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise McpInjectionError("mcp_lineage_untrusted_path")
                expected = stat.S_ISREG if part == leaf else stat.S_ISDIR
                if expected(info.st_mode):
                    continue
                # Simulated Windows still walks the POSIX host's /tmp and /var links.
                if not (os.name == "nt" and os.sep == "/" and not hasattr(info, "st_file_attributes")
                        and part not in (leaf, bundle) and str(part) in ("/tmp", "/var")):
                    raise McpInjectionError("mcp_lineage_untrusted_path")
                owners = (0,)
            elif stat.S_ISDIR(info.st_mode):
                continue
            else:
                owners = (0, os.geteuid())
            if not stat.S_ISLNK(info.st_mode) or info.st_uid not in owners:
                raise McpInjectionError("mcp_lineage_untrusted_path")
            if sys.platform == "darwin" and str(part) in ("/tmp", "/var") and info.st_uid != 0:
                raise McpInjectionError("mcp_lineage_untrusted_path")
            # Follow an already checked parent alias to inspect the directory holding this link.
            parent_info = part.parent.stat()
            if (parent_info.st_uid not in owners or parent_info.st_mode & 0o022
                    or not stat.S_ISDIR(part.stat().st_mode)):
                raise McpInjectionError("mcp_lineage_untrusted_path")
    except OSError:
        raise McpInjectionError("mcp_lineage_untrusted_path") from None


def validate_ephemeral_lineage_path(path: object, *, expected_dir: str | None = None) -> str:
    """Validate an ephemeral ``lineage.grant`` path inside a ``recursion-mcp-<24hex>`` directory."""
    from recursion_core.routes._mcp_inject import (
        McpInjectionError,
        _EPHEMERAL_DIR_NAME,
        validate_socket_path,
    )

    try:
        checked = validate_socket_path(path)
    except McpInjectionError:
        raise McpInjectionError("mcp_lineage_untrusted_path") from None
    if checked.startswith("\\\\.\\pipe\\"):
        raise McpInjectionError("mcp_lineage_untrusted_path")
    parts = _lineage_parts(checked)
    raw_parts = checked.replace("\\", "/").split("/")
    if len(parts) < 3 or raw_parts[-1] != LINEAGE_GRANT_FILENAME or not _EPHEMERAL_DIR_NAME.fullmatch(raw_parts[-2]):
        raise McpInjectionError("mcp_lineage_untrusted_path")
    if expected_dir is not None:
        if type(expected_dir) is not str or not expected_dir:
            raise McpInjectionError("mcp_lineage_untrusted_path")
        try:
            checked_dir = validate_socket_path(expected_dir)
        except McpInjectionError:
            raise McpInjectionError("mcp_lineage_untrusted_path") from None
        if checked_dir.startswith("\\\\.\\pipe\\"):
            raise McpInjectionError("mcp_lineage_untrusted_path")
        if parts[:-1] != _lineage_parts(checked_dir):
            raise McpInjectionError("mcp_lineage_untrusted_path")
    _check_local_components(checked)
    return checked


def read_verified_lineage_grant(path: object) -> str:
    """Verify path shape, owner-only ACLs/mode, and link count, then return the 64-hex grant."""
    from recursion_core.routes._mcp_fs import read_verified_ephemeral_file
    from recursion_core.routes._mcp_inject import McpInjectionError

    checked = validate_ephemeral_lineage_path(path)
    if checked.startswith("/") != (os.sep == "/"):
        raise McpInjectionError("mcp_lineage_untrusted_path")
    raw = read_verified_ephemeral_file(checked)
    if raw.endswith(b"\n"):
        raw = raw[:-1].removesuffix(b"\r")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise McpInjectionError("mcp_lineage_grant_invalid") from None
    if not is_valid_grant(text):
        raise McpInjectionError("mcp_lineage_grant_invalid")
    return text
