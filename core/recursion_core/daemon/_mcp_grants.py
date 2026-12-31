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
        if not isinstance(run_id, str):
            return False
        run_id = str.__str__(run_id)  # the text held: a grant must not outlive its run for how the id is typed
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


def _norm_compare_path(raw: str) -> str:
    body = raw[4:] if raw.startswith("\\\\?\\") else raw
    if (
        len(body) >= 3
        and body[0].isascii()
        and body[0].isalpha()
        and body[1] == ":"
        and body[2] in ("\\", "/")
    ):
        segs = [p for p in body[3:].replace("\\", "/").split("/") if p and p != "."]
        norm = f"{body[0].upper()}:/" + "/".join(segs)
    else:
        segs = [p for p in body.split("/") if p and p != "."]
        norm = "/" + "/".join(segs)
    return norm


def _same_path(left: str, right: str) -> bool:
    if left == right:
        return True
    if os.name != "nt" and sys.platform != "win32":
        return False
    # Not casefold: it makes one folder of ``ss`` and U+00DF, which are two on NTFS.
    from ._local_endpoint_win32 import _same_name
    return _same_name(left, right)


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
    parts = [p for p in checked.replace("\\", "/").split("/") if p]
    if len(parts) < 2 or parts[-1] != LINEAGE_GRANT_FILENAME or not _EPHEMERAL_DIR_NAME.fullmatch(parts[-2]):
        raise McpInjectionError("mcp_lineage_untrusted_path")
    if expected_dir is not None:
        if type(expected_dir) is not str or not expected_dir:
            raise McpInjectionError("mcp_lineage_untrusted_path")
        exp_clean = expected_dir.rstrip("/\\")
        try:
            checked_dir = validate_socket_path(exp_clean)
        except McpInjectionError:
            raise McpInjectionError("mcp_lineage_untrusted_path") from None
        if checked_dir.startswith("\\\\.\\pipe\\"):
            raise McpInjectionError("mcp_lineage_untrusted_path")
        parent_norm = _norm_compare_path(checked).rsplit("/", 1)[0]
        if not _same_path(parent_norm, _norm_compare_path(checked_dir)):
            raise McpInjectionError("mcp_lineage_untrusted_path")
    return checked


def read_verified_lineage_grant(path: object) -> str:
    """Verify path shape, owner-only ACLs/mode, and link count, then return the 64-hex grant."""
    from recursion_core.routes._mcp_fs import read_verified_ephemeral_file
    from recursion_core.routes._mcp_inject import McpInjectionError

    checked = validate_ephemeral_lineage_path(path)
    raw = read_verified_ephemeral_file(checked)
    try:
        text = raw.decode("ascii").rstrip("\r\n")
    except UnicodeDecodeError:
        raise McpInjectionError("mcp_lineage_grant_invalid") from None
    if not is_valid_grant(text):
        raise McpInjectionError("mcp_lineage_grant_invalid")
    return text
