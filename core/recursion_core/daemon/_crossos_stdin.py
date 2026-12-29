"""Non-consuming cross-OS stdin pipe EOF monitoring for local daemon CLI."""

from __future__ import annotations

import contextlib
import os
import stat
import sys
import threading
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.hostos.persistence import is_native_win32

STDIN_POLL_INTERVAL_S = 0.05
STDIN_JOIN_TIMEOUT_S = 2.0

_WIN32_FILE_TYPE_PIPE = 3
_WIN32_WAIT_OBJECT_0 = 0
_WIN32_WAIT_TIMEOUT = 258
_WIN32_FILE_PIPE_LOCAL_INFO = 24
_WIN32_PIPE_DISCONNECTED_STATE = 1
_WIN32_PIPE_CONNECTED_STATE = 3
_WIN32_PIPE_CLOSING_STATE = 4
_WIN32_TERMINAL_PIPE_STATES = frozenset({_WIN32_PIPE_DISCONNECTED_STATE, _WIN32_PIPE_CLOSING_STATE})
_WIN32_TERMINAL_NTSTATUS = frozenset({0xC000014B, 0xC00000B0, 0xC00000B1, 0xC0000011})
_WIN32_UNSUPPORTED_NTSTATUS = frozenset({0xC00000BB, 0xC0000003, 0xC0000010})
_WIN32_TERMINAL_PEEK_ERRORS = frozenset({109, 232, 233})


class StdinWatchError(Exception):
    """Monitoring failure that must not be reported as clean stdin EOF."""


def stdin_pipe_fd(stream: Any) -> int | None:
    if stream is None or getattr(stream, "closed", False):
        return None
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return None
    if not isinstance(fd, int) or isinstance(fd, bool) or fd < 0:
        return None
    try:
        return fd if stat.S_ISFIFO(os.fstat(fd).st_mode) else None
    except OSError:
        return None


def stdin_is_pipe(stream: Any) -> bool:
    return stdin_pipe_fd(stream) is not None


def classify_stdin(stream: Any) -> tuple[str, Any] | None:
    """Classify stdin once into ``("fd", stream)`` for OS pipes, ``("stream", stream)`` for non-fd substitutes, or ``None``."""
    if stream is None or getattr(stream, "closed", False):
        return None
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None
    if isinstance(fd, int) and not isinstance(fd, bool) and fd >= 0:
        try:
            return ("fd", stream) if stat.S_ISFIFO(os.fstat(fd).st_mode) else None
        except OSError:
            return None
    for attr, reject in (("isatty", True), ("seekable", True), ("readable", False)):
        fn = getattr(stream, attr, None)
        if callable(fn):
            with contextlib.suppress(OSError, ValueError):
                if bool(fn()) is reject:
                    return None
    return ("stream", stream) if callable(getattr(stream, "read", None)) else None


def start_clean_context_thread(target: Callable[[], None], *, name: str) -> threading.Thread:
    import contextvars

    ctx = contextvars.Context()
    thread: threading.Thread | None = None
    if sys.version_info >= (3, 14):
        with contextlib.suppress(TypeError):
            thread = threading.Thread(target=target, name=name, daemon=True, context=ctx)
    if thread is None:
        thread = threading.Thread(target=ctx.run, args=(target,), name=name, daemon=True)
    thread.start()
    return thread


def _watch_stdin_win32_fd(inp: Any, stop_event: Any, is_stopped: Callable[[], bool]) -> None:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _IoStatusUnion(ctypes.Union):
        _fields_ = [("Status", ctypes.c_long), ("Pointer", ctypes.c_void_p)]

    class _IoStatusBlock(ctypes.Structure):
        _anonymous_, _fields_ = ("_u",), [("_u", _IoStatusUnion), ("Information", ctypes.c_size_t)]

    class _FilePipeLocalInfo(ctypes.Structure):
        _fields_ = [(n, wintypes.ULONG) for n in (
            "NamedPipeType", "NamedPipeConfiguration", "MaximumInstances", "CurrentInstances",
            "InboundQuota", "ReadDataAvailable", "OutboundQuota", "WriteQuotaAvailable",
            "NamedPipeState", "NamedPipeEnd",
        )]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_type = k32.GetFileType
    get_type.argtypes, get_type.restype = (wintypes.HANDLE,), wintypes.DWORD
    wait_single = k32.WaitForSingleObject
    wait_single.argtypes, wait_single.restype = (wintypes.HANDLE, wintypes.DWORD), wintypes.DWORD
    peek = k32.PeekNamedPipe
    peek.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    peek.restype = wintypes.BOOL
    nt_qif = ctypes.WinDLL("ntdll").NtQueryInformationFile
    nt_qif.argtypes = (wintypes.HANDLE, ctypes.POINTER(_IoStatusBlock), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG)
    nt_qif.restype = ctypes.c_long

    iosb, info, available = _IoStatusBlock(), _FilePipeLocalInfo(), wintypes.DWORD()
    info_size = ctypes.sizeof(info)
    while not stop_event.is_set() and not is_stopped():
        if getattr(inp, "closed", False):
            return
        try:
            fd = inp.fileno()
        except ValueError:
            if getattr(inp, "closed", False):
                return
            raise StdinWatchError("stdin_watch_invalid_fd") from None
        try:
            handle = msvcrt.get_osfhandle(fd)
        except (OSError, ValueError) as exc:
            raise StdinWatchError("stdin_watch_invalid_handle") from exc
        if get_type(handle) != _WIN32_FILE_TYPE_PIPE:
            raise StdinWatchError("stdin_watch_not_a_pipe")
        # Synchronous pipe handles clear their kernel event while another thread holds FileObject->Lock.
        wait_rc = wait_single(handle, 0)
        if wait_rc == _WIN32_WAIT_TIMEOUT:
            stop_event.wait(STDIN_POLL_INTERVAL_S)
            continue
        if wait_rc != _WIN32_WAIT_OBJECT_0:
            raise StdinWatchError("stdin_watch_wait_failed")
        status = nt_qif(handle, ctypes.byref(iosb), ctypes.byref(info), info_size, _WIN32_FILE_PIPE_LOCAL_INFO)
        if status == 0:
            state = int(info.NamedPipeState)
            if state == _WIN32_PIPE_CONNECTED_STATE:
                stop_event.wait(STDIN_POLL_INTERVAL_S)
                continue
            if state in _WIN32_TERMINAL_PIPE_STATES:
                return
            raise StdinWatchError(f"stdin_watch_pipe_state_{state}")
        u_status = status & 0xFFFFFFFF
        if u_status in _WIN32_TERMINAL_NTSTATUS:
            return
        if u_status in _WIN32_UNSUPPORTED_NTSTATUS:
            available.value = 0
            if not peek(handle, None, 0, None, ctypes.byref(available), None):
                err = ctypes.get_last_error()
                if err in _WIN32_TERMINAL_PEEK_ERRORS:
                    return
                raise StdinWatchError(f"stdin_watch_win32_error_{err}")
            if available.value:
                raise StdinWatchError("stdin_watch_unsupported")
            stop_event.wait(STDIN_POLL_INTERVAL_S)
            continue
        raise StdinWatchError(f"stdin_watch_ntstatus_{u_status:#x}")


def _watch_stdin_posix_fd(inp: Any, stop_event: Any, is_stopped: Callable[[], bool]) -> None:
    import select

    poll_ms = max(1, int(STDIN_POLL_INTERVAL_S * 1000))
    kqueue_ctor = getattr(select, "kqueue", None)
    # XNU poll() registers no read filter for a zero event mask; require kqueue on Darwin.
    is_darwin = sys.platform == "darwin"
    poll_ctor = None if is_darwin else getattr(select, "poll", None)
    epoll_ctor = None if is_darwin else getattr(select, "epoll", None)
    if kqueue_ctor is None and poll_ctor is None and epoll_ctor is None:
        raise StdinWatchError("stdin_watch_unsupported")

    while not stop_event.is_set() and not is_stopped():
        if getattr(inp, "closed", False):
            return
        try:
            fd = inp.fileno()
        except ValueError:
            if getattr(inp, "closed", False):
                return
            raise StdinWatchError("stdin_watch_invalid_fd") from None
        except OSError as exc:
            raise StdinWatchError("stdin_watch_fileno_error") from exc

        if kqueue_ctor is not None:
            try:
                ev = select.kevent(fd, filter=select.KQ_FILTER_READ, flags=select.KQ_EV_ADD)
                with contextlib.closing(kqueue_ctor()) as kq:
                    try:
                        events = kq.control([ev], 1, STDIN_POLL_INTERVAL_S)
                    except InterruptedError:
                        continue
            except OSError as exc:
                raise StdinWatchError("stdin_watch_kqueue_error") from exc
            if events:
                flags = events[0].flags
                if flags & getattr(select, "KQ_EV_ERROR", 0):
                    raise StdinWatchError("stdin_watch_kqueue_error")
                if flags & select.KQ_EV_EOF:
                    return
                stop_event.wait(STDIN_POLL_INTERVAL_S)
            continue

        if poll_ctor is not None:
            try:
                poller = poll_ctor()
                poller.register(fd, 0)
                try:
                    events = poller.poll(poll_ms)
                except InterruptedError:
                    continue
            except OSError as exc:
                raise StdinWatchError("stdin_watch_poll_error") from exc
            if events:
                revents = events[0][1]
                if revents & (select.POLLERR | select.POLLNVAL):
                    raise StdinWatchError("stdin_watch_poll_error")
                if revents & select.POLLHUP:
                    return
            continue

        try:
            with contextlib.closing(epoll_ctor()) as ep:
                ep.register(fd, 0)
                try:
                    events = ep.poll(STDIN_POLL_INTERVAL_S)
                except InterruptedError:
                    continue
        except OSError as exc:
            raise StdinWatchError("stdin_watch_epoll_error") from exc
        if events:
            revents = events[0][1]
            if revents & select.EPOLLERR:
                raise StdinWatchError("stdin_watch_epoll_error")
            if revents & select.EPOLLHUP:
                return


def _watch_stdin_stream(inp: Any, stop_event: Any, is_stopped: Callable[[], bool]) -> None:
    while not stop_event.is_set() and not is_stopped():
        if getattr(inp, "closed", False):
            return
        try:
            chunk = inp.read(64)
        except BlockingIOError:
            stop_event.wait(STDIN_POLL_INTERVAL_S)
            continue
        if chunk is None:
            stop_event.wait(STDIN_POLL_INTERVAL_S)
            continue
        if not chunk:
            return


def watch_stdin_eof(
    plan: tuple[str, Any],
    stop_event: Any,
    is_stopped: Callable[[], bool],
    errors: list[str],
    *,
    native_win32: bool | None = None,
) -> None:
    mode, inp = plan
    use_win32 = is_native_win32() if native_win32 is None else native_win32
    try:
        if mode == "fd":
            if use_win32:
                _watch_stdin_win32_fd(inp, stop_event, is_stopped)
            else:
                _watch_stdin_posix_fd(inp, stop_event, is_stopped)
        else:
            try:
                _watch_stdin_stream(inp, stop_event, is_stopped)
            except (OSError, ValueError, UnicodeError, EOFError):
                pass
    except StdinWatchError as exc:
        errors.append(str(exc) or "stdin_watch_unsupported")
    except OSError as exc:
        errors.append(f"stdin_watch_{type(exc).__name__}")
    except ValueError:
        if not getattr(inp, "closed", False):
            errors.append("stdin_watch_value_error")
    finally:
        if not is_stopped():
            stop_event.set()
