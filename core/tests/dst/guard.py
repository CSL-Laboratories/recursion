"""The deterministic I/O guard: no real socket, wall clock, sleep, stray file or thread in a step.

``installed()`` patches the process once (reference counted, so nested and parallel campaigns share
one installation) and ``active(scratch)`` marks the calling thread as inside simulated steps. A
patched call made on a marked thread raises ``GuardViolation``; the same call on any other thread
goes straight to the original, so a worker pool, the test runner and the harness's own timing are
untouched. Every patch is undone when the last installation ends.

Refused on a marked thread: ``socket.socket`` construction, ``socket.create_connection``,
``socket.getaddrinfo``, the clocks in ``CLOCK_NAMES``, ``time.sleep``, ``threading.Thread.start``,
and ``open`` / ``io.open`` / ``os.open`` of any path outside the run's scratch folder (no scratch
folder: every open is refused). SQLite opens its files below Python, so the event store's own
connections are not seen here; the store is created before a run marks its thread.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import socket
import threading
import time

# The names in ``time`` the guard refuses on a marked thread.
CLOCK_NAMES = (
    "time",
    "time_ns",
    "monotonic",
    "monotonic_ns",
    "perf_counter",
    "perf_counter_ns",
    "sleep",
)


class GuardViolation(RuntimeError):
    """Real I/O, a real clock, a sleep or a thread start was attempted inside a simulated step."""


_state = threading.local()
_lock = threading.Lock()
_installs = 0
_saved: list = []


def is_active() -> bool:
    return getattr(_state, "depth", 0) > 0


def _scratch():
    return getattr(_state, "scratch", None)


def _refuse(what: str):
    raise GuardViolation(f"dst_guard:{what}")


def _clock(name, original):
    def guarded(*args, **kwargs):
        if getattr(_state, "depth", 0) > 0:
            _refuse(f"time.{name}")
        return original(*args, **kwargs)
    guarded.__name__ = getattr(original, "__name__", name)
    guarded.__wrapped__ = original
    return guarded


def _inside(path) -> bool:
    scratch = _scratch()
    if scratch is None or isinstance(path, int):
        return False
    try:
        target = os.path.realpath(os.fspath(path))
    except TypeError:
        return False
    if isinstance(target, bytes):
        target = os.fsdecode(target)
    root = os.path.realpath(scratch)
    return os.path.normcase(target) == os.path.normcase(root) or \
        os.path.normcase(target).startswith(os.path.normcase(root) + os.sep)


def _opener(name, original):
    def guarded(file, *args, **kwargs):
        if is_active() and name == "os.open" and kwargs.get("dir_fd") is not None:
            _refuse("os.open:dir_fd")
        if getattr(_state, "depth", 0) > 0 and not _inside(file):
            _refuse(f"{name}:outside_scratch")
        return original(file, *args, **kwargs)
    guarded.__name__ = getattr(original, "__name__", name)
    guarded.__wrapped__ = original
    return guarded


def _call(name, original):
    def guarded(*args, **kwargs):
        if getattr(_state, "depth", 0) > 0:
            _refuse(name)
        return original(*args, **kwargs)
    guarded.__name__ = getattr(original, "__name__", name)
    guarded.__wrapped__ = original
    return guarded


def _patch(owner, name, value) -> None:
    _saved.append((owner, name, owner.__dict__[name] if isinstance(owner, type) else getattr(owner, name)))
    setattr(owner, name, value)


def _install() -> None:
    for name in CLOCK_NAMES:
        _patch(time, name, _clock(name, getattr(time, name)))
    _patch(socket.socket, "__init__", _call("socket.socket", socket.socket.__init__))
    _patch(socket, "create_connection", _call("socket.create_connection", socket.create_connection))
    _patch(socket, "getaddrinfo", _call("socket.getaddrinfo", socket.getaddrinfo))
    _patch(threading.Thread, "start", _call("threading.Thread.start", threading.Thread.start))
    opened = builtins.open
    _patch(builtins, "open", _opener("open", opened))
    _patch(io, "open", _opener("io.open", io.open))
    _patch(os, "open", _opener("os.open", os.open))


def _uninstall() -> None:
    while _saved:
        owner, name, value = _saved.pop()
        setattr(owner, name, value)


@contextlib.contextmanager
def installed():
    """Patch the process for the life of the block (shared by every thread and nested block)."""
    global _installs
    with _lock:
        if _installs == 0:
            _install()
        _installs += 1
    try:
        yield
    finally:
        with _lock:
            _installs -= 1
            if _installs == 0:
                _uninstall()


@contextlib.contextmanager
def active(scratch=None):
    """Mark the calling thread as inside simulated steps; ``scratch`` is the one folder it may open in."""
    with installed():
        depth = getattr(_state, "depth", 0)
        previous = getattr(_state, "scratch", None)
        _state.depth = depth + 1
        if scratch is not None:
            _state.scratch = os.fspath(scratch)
        try:
            yield
        finally:
            _state.depth = depth
            _state.scratch = previous
