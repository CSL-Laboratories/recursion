"""Thin Control API client over loopback HTTP. Used by the CLI, tests and recorder."""

from __future__ import annotations

import http.client
import json
import os
import stat
import threading
from typing import Any
from urllib.parse import urlsplit

from scripts.v3.control_api import errors as err
from scripts.v3.control_api.http_server import LOOPBACK_HOSTS

TOKEN_FILE_MODE_MASK = 0o077
_PLAIN_ERROR_CODES = {
    "body_too_large": err.TOO_LARGE,
    "too_many_connections": err.BUSY,
    "host_denied": err.FORBIDDEN,
    "origin_denied": err.FORBIDDEN,
    "unsupported_media_type": err.INVALID_REQUEST,
    "length_required": err.INVALID_REQUEST,
    "bad_length": err.INVALID_REQUEST,
    "bad_query": err.INVALID_PARAMS,
    "not_found": err.METHOD_NOT_FOUND,
    "method_not_allowed": err.INVALID_REQUEST,
}


class TokenFileRefused(ValueError):
    """The token file is missing, not a regular file, or readable by others."""


class ControlRpcError(Exception):
    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        self.code = code
        self.message = message
        self.data = data
        super().__init__(f"{code} {message}")


def read_token_file(path: str | os.PathLike[str]) -> str:
    """Read a bearer token. Refuses links and group- or world-accessible files.

    The file is opened with ``O_NOFOLLOW`` and ``O_NONBLOCK`` (when available)
    and checked via ``fstat`` on that descriptor so a swap after ``lstat``
    cannot redirect the read and a FIFO cannot hang the caller.
    """

    raw_path = os.fspath(path)
    try:
        preview = os.lstat(raw_path)
    except OSError:
        raise TokenFileRefused("token_file_missing") from None
    if stat.S_ISLNK(preview.st_mode) or not stat.S_ISREG(preview.st_mode):
        raise TokenFileRefused("token_file_not_regular")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(raw_path, flags)
    except OSError:
        raise TokenFileRefused("token_file_missing") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise TokenFileRefused("token_file_not_regular")
        if os.name != "nt" and info.st_mode & TOKEN_FILE_MODE_MASK:
            raise TokenFileRefused("token_file_mode")
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            descriptor = -1
            return handle.read().strip()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _close_held(descriptor: int | None) -> None:
    if descriptor is None:
        return
    try:
        os.close(descriptor)
    except OSError:
        pass


def _same_created_file(raw: str, identity: tuple[int, int] | None) -> bool:
    """True when path is the regular file recorded at exclusive create."""

    if identity is None:
        return False
    try:
        info = os.lstat(raw)
    except OSError:
        return False
    return (
        not stat.S_ISLNK(info.st_mode)
        and stat.S_ISREG(info.st_mode)
        and (info.st_dev, info.st_ino) == identity
    )


def unlink_created_token(
    path: str | os.PathLike[str],
    identity: tuple[int, int] | None,
    descriptor: int | None,
) -> None:
    """Unlink path when it still names the file recorded at exclusive create.

    ``descriptor`` stays open through the first identity check so a replacement
    cannot reuse that inode. Windows refuses to delete a file that still has an
    open descriptor, so the descriptor is closed after that check. The path is
    checked again immediately before unlink, and a replacement created after
    the close is left in place. A swap in the remaining gap between that second
    check and ``os.unlink`` can still remove the new file. POSIX unlinks first
    and closes afterwards, which keeps the inode pinned until the name is gone.
    """

    raw = os.fspath(path)
    # Windows cannot unlink a path whose descriptor is still open (WinError 32).
    # Close after the identity check, then check again immediately before
    # unlink. POSIX keeps the descriptor open across the unlink so the inode
    # cannot be reused.
    if os.name == "nt":
        matched = _same_created_file(raw, identity)
        _close_held(descriptor)
        if matched and _same_created_file(raw, identity):
            try:
                os.unlink(raw)
            except OSError:
                pass
        return
    if _same_created_file(raw, identity):
        try:
            os.unlink(raw)
        except OSError:
            pass
    _close_held(descriptor)


def create_token_file(path: str | os.PathLike[str], token: str) -> tuple[int, int, int]:
    """Create a new owner-only token file. An existing file is never overwritten.

    Returns ``(st_dev, st_ino, fd)`` from the exclusive-create descriptor.
    The caller keeps ``fd`` open through the identity check: that holds the
    inode, so a replacement at the same path cannot reuse the number. Windows
    refuses to delete a file that still has an open descriptor, so the caller
    closes ``fd`` after that check, checks the path again, and then unlinks.
    POSIX can unlink while ``fd`` stays open.

    If ``os.write`` raises or returns a short non-positive count, the file
    this call just created is removed with that same check and close order,
    and the write error is re-raised. A file that already existed is left
    alone because ``O_EXCL`` fails before this cleanup can run.
    """

    descriptor = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    identity: tuple[int, int] | None = None
    try:
        info = os.fstat(descriptor)
        identity = (info.st_dev, info.st_ino)
        payload = memoryview((token + "\n").encode("utf-8"))
        while payload:
            written = os.write(descriptor, payload)
            if written <= 0:
                raise OSError("token file write failed")
            payload = payload[written:]
        return identity[0], identity[1], descriptor
    except Exception:
        try:
            unlink_created_token(path, identity, descriptor)
        except Exception:
            _close_held(descriptor)
        raise


def write_token_file(path: str | os.PathLike[str], token: str) -> tuple[int, int]:
    """Create a new owner-only token file. An existing file is never overwritten.

    Returns ``(st_dev, st_ino)`` from the exclusive-create descriptor. The
    descriptor is closed before return; ``create_token_file`` keeps the inode pinned.
    """

    device, inode, descriptor = create_token_file(path, token)
    os.close(descriptor)
    return device, inode


class ControlClient:
    def __init__(self, url: str, token: str | None, *, timeout_s: float = 60.0) -> None:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS or parts.port is None:
            raise ValueError("the Control API client talks to loopback only")
        self._host, self._port = parts.hostname, parts.port
        self._token = token
        self._timeout_s = timeout_s
        self._next_id = 0
        self._id_lock = threading.Lock()

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout_s)
        try:
            sent = {"Host": f"{self._host}:{self._port}"}
            if self._token is not None:
                sent["Authorization"] = f"Bearer {self._token}"
            if body is not None:
                sent["Content-Type"] = "application/json"
            sent.update(headers or {})
            try:
                connection.request(method, path, body=body, headers=sent)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                # RFC 9112 section 9.6: a peer rejecting a request before
                # reading the body (such as 413 body_too_large) may write its
                # error response and close while the body write is still in
                # flight. Read a complete early response if one arrived;
                # otherwise re-raise the original write error.
                if connection.sock is None:
                    raise
                try:
                    response = connection.getresponse()
                    return response.status, dict(response.getheaders()), response.read()
                except (http.client.HTTPException, OSError):
                    pass
                raise
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def exchange(self, method: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        """One JSON-RPC call. Returns the HTTP status and the decoded response object."""

        with self._id_lock:
            self._next_id += 1
            request_id = self._next_id
        message = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}
        status, _, raw = self.request("POST", "/v1/rpc", json.dumps(message).encode("utf-8"))
        return status, json.loads(raw.decode("utf-8"))

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        status, response = self.exchange(method, params)
        error = response.get("error")
        if error is not None:
            raise _rpc_error(error)
        return response["result"]

    def poll(self, after: int = 0, *, limit: int = 100, wait_s: float = 0.0) -> dict[str, Any]:
        query = f"after={int(after)}&limit={int(limit)}&wait={float(wait_s)}"
        status, _, raw = self.request("GET", f"/v1/events?{query}")
        response = json.loads(raw.decode("utf-8"))
        if "error" in response:
            raise _rpc_error(response["error"])
        return response["result"]


def _rpc_error(error: Any) -> ControlRpcError:
    if isinstance(error, str):
        return ControlRpcError(_PLAIN_ERROR_CODES.get(error, err.INVALID_REQUEST), error, None)
    if not isinstance(error, dict):
        return ControlRpcError(err.INTERNAL_ERROR, "internal_error", None)
    message = error.get("message")
    if not isinstance(message, str):
        message = "internal_error"
    code = error.get("code")
    if not isinstance(code, int):
        code = _PLAIN_ERROR_CODES.get(message, err.INTERNAL_ERROR)
    data = error.get("data")
    return ControlRpcError(code, message, data if isinstance(data, dict) else None)
