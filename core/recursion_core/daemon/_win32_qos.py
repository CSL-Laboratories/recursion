"""Win32 power, thread priority and timer tuning, plus daemon GC and GIL tuning.

Windows 11 may place background or unfocused processes into EcoQoS, which
lowers clock speed and scheduling priority. This module applies the
documented opt-out via ``SetProcessInformation`` with
``ProcessPowerThrottling`` so latency-sensitive local services keep normal
execution speed. On every other platform the call is a no-op.

The GC helpers raise collection thresholds while a daemon runtime is live so
hot RPC loops avoid frequent stop-the-world cyclic collections. They are
refcounted; the original thresholds return when the last user leaves.
Cyclic GC is never disabled.
"""

from __future__ import annotations

import gc
import os
import sys
import threading
from functools import cache

__all__ = [
    "enter_daemon_gil_tuning", "leave_daemon_gil_tuning",
    "enter_daemon_runtime_tuning", "leave_daemon_runtime_tuning",
    "enter_daemon_timer_tuning", "leave_daemon_timer_tuning",
    "apply_win32_background_qos", "apply_win32_worker_qos",
    "enter_daemon_gc_tuning", "leave_daemon_gc_tuning",
    "opt_out_win32_ecoqos", "process_qos_applied",
]

_PROCESS_POWER_THROTTLING = 4
_PROCESS_POWER_THROTTLING_CURRENT_VERSION = 1
_PROCESS_POWER_THROTTLING_EXECUTION_SPEED = 0x1
_THREAD_POWER_THROTTLING = 3
_THREAD_PRIORITY_ABOVE_NORMAL = 1
_THREAD_PRIORITY_BELOW_NORMAL = -1

_LOCK = threading.Lock()
_APPLIED: bool | None = None

_GC_LOCK = threading.Lock()
_GC_ACTIVE = 0
_GC_SAVED_THRESHOLD: tuple[int, int, int] | None = None
_GC_MODIFIED = False

_GIL_LOCK = threading.Lock()
_GIL_ACTIVE = 0
_GIL_SAVED_INTERVAL: float | None = None
_GIL_MODIFIED = False
_DAEMON_GIL_SWITCH_INTERVAL = 0.001

_TIMER_LOCK = threading.Lock()
_TIMER_ACTIVE = 0
_TIMER_WINMM = None
_DAEMON_TIMER_PERIOD_MS = 1


def _win32_ctypes():
    if sys.platform != "win32" or os.name != "nt":
        return None
    try:
        import ctypes
    except ImportError:
        return None
    if getattr(ctypes, "windll", None) is None or getattr(ctypes, "WinDLL", None) is None:
        return None
    return ctypes


@cache
def _power_throttling_state_type():
    import ctypes

    class _PowerThrottlingState(ctypes.Structure):
        _fields_ = (
            ("Version", ctypes.c_uint32),
            ("ControlMask", ctypes.c_uint32),
            ("StateMask", ctypes.c_uint32),
        )

    return _PowerThrottlingState


def opt_out_win32_ecoqos(*, force: bool = False) -> bool:
    """Disable execution-speed throttling for the current process.

    Returns ``True`` when the opt-out was applied. The result is cached;
    pass ``force=True`` to re-apply. Platform guards run before the cache
    is consulted so simulated environments never record a result.
    """
    global _APPLIED
    ctypes = _win32_ctypes()
    if ctypes is None:
        return False
    with _LOCK:
        if not force and _APPLIED is not None:
            return _APPLIED
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            get_current = kernel32.GetCurrentProcess
            get_current.argtypes = ()
            get_current.restype = ctypes.c_void_p
            set_info = kernel32.SetProcessInformation
            set_info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
            set_info.restype = ctypes.c_int
            state_type = _power_throttling_state_type()
            state = state_type(
                _PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                _PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                0,
            )
            ok = bool(set_info(get_current(), _PROCESS_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state)))
        except (OSError, AttributeError, ValueError):
            ok = False
        _APPLIED = ok
        return ok


def process_qos_applied() -> bool | None:
    """Return the last process opt-out outcome, or None before the first attempt."""
    with _LOCK:
        return _APPLIED


def apply_win32_worker_qos(*, elevate_priority: bool = True) -> bool:
    """Best-effort opt-out of EcoQoS (ThreadPowerThrottling) + optional THREAD_PRIORITY_ABOVE_NORMAL
    for a dedicated worker thread. No-op returning False on non-Windows or on API error; never raises."""
    ctypes = _win32_ctypes()
    if ctypes is None:
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_current = kernel32.GetCurrentThread
        get_current.argtypes = ()
        get_current.restype = ctypes.c_void_p
        handle = get_current()
        if not handle:
            return False
    except (OSError, AttributeError, ValueError):
        return False
    try:
        set_info = kernel32.SetThreadInformation
        set_info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
        set_info.restype = ctypes.c_int
        state_type = _power_throttling_state_type()
        state = state_type(1, 1, 0)
        qos_ok = bool(set_info(handle, _THREAD_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state)))
    except (OSError, AttributeError, ValueError):
        qos_ok = False
    if not elevate_priority:
        return qos_ok
    try:
        set_priority = kernel32.SetThreadPriority
        set_priority.argtypes = (ctypes.c_void_p, ctypes.c_int)
        set_priority.restype = ctypes.c_int
        prio_ok = bool(set_priority(handle, _THREAD_PRIORITY_ABOVE_NORMAL))
    except (OSError, AttributeError, ValueError):
        prio_ok = False
    return qos_ok and prio_ok


def apply_win32_background_qos() -> bool:
    """Yield CPU priority on a flusher thread but opt out of EcoQoS to keep lock holds short."""
    ctypes = _win32_ctypes()
    if ctypes is None:
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_current = kernel32.GetCurrentThread
        get_current.argtypes = ()
        get_current.restype = ctypes.c_void_p
        handle = get_current()
        if not handle:
            return False
    except (OSError, AttributeError, ValueError):
        return False
    try:
        set_info = kernel32.SetThreadInformation
        set_info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
        set_info.restype = ctypes.c_int
        state_type = _power_throttling_state_type()
        state = state_type(1, 1, 0)
        qos_ok = bool(set_info(handle, _THREAD_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state)))
    except (OSError, AttributeError, ValueError):
        qos_ok = False
    try:
        set_priority = kernel32.SetThreadPriority
        set_priority.argtypes = (ctypes.c_void_p, ctypes.c_int)
        set_priority.restype = ctypes.c_int
        prio_ok = bool(set_priority(handle, _THREAD_PRIORITY_BELOW_NORMAL))
    except (OSError, AttributeError, ValueError):
        prio_ok = False
    return qos_ok and prio_ok


def enter_daemon_timer_tuning() -> bool:
    """Share one 1 ms Win32 timer request across live daemon runtimes."""
    global _TIMER_ACTIVE, _TIMER_WINMM
    ctypes = _win32_ctypes()
    if ctypes is None:
        return False
    with _TIMER_LOCK:
        if _TIMER_ACTIVE == 0:
            try:
                winmm = ctypes.WinDLL("winmm")
                begin = winmm.timeBeginPeriod
                begin.argtypes = (ctypes.c_uint,)
                begin.restype = ctypes.c_uint
                if begin(_DAEMON_TIMER_PERIOD_MS) != 0:
                    return False
            except (OSError, AttributeError, ValueError):
                return False
            _TIMER_WINMM = winmm
        _TIMER_ACTIVE += 1
        return True


def leave_daemon_timer_tuning() -> None:
    """End the matching timer request when the last runtime releases it."""
    global _TIMER_ACTIVE, _TIMER_WINMM
    with _TIMER_LOCK:
        if _TIMER_ACTIVE <= 0:
            _TIMER_ACTIVE = 0
            return
        _TIMER_ACTIVE -= 1
        if _TIMER_ACTIVE == 0:
            winmm, _TIMER_WINMM = _TIMER_WINMM, None
            if winmm is not None:
                try:
                    end = winmm.timeEndPeriod
                    ctypes = _win32_ctypes()
                    if ctypes is not None:
                        end.argtypes = (ctypes.c_uint,)
                        end.restype = ctypes.c_uint
                    end(_DAEMON_TIMER_PERIOD_MS)
                except (OSError, AttributeError, ValueError):
                    pass


def enter_daemon_gc_tuning() -> bool:
    """Raise GC thresholds for a live daemon; refcounted, pair with ``leave``.

    A caller-set gen0 threshold of 0 is left untouched. Free-threaded builds and
    native Windows before 3.13 with three generations raise gen0 to at least 250000.
    """
    global _GC_ACTIVE, _GC_SAVED_THRESHOLD, _GC_MODIFIED
    with _GC_LOCK:
        if _GC_ACTIVE == 0:
            _GC_SAVED_THRESHOLD = gc.get_threshold()
            _GC_MODIFIED = False
            t0, t1, t2 = _GC_SAVED_THRESHOLD
            if t0 > 0:
                if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
                    target = (max(t0, 250000), t1, t2)
                elif sys.platform == "win32" and os.name == "nt" and sys.version_info[:2] < (3, 13) and t2 > 0:
                    target = (max(t0, 250000), max(t1, 20), max(t2, 20))
                else:
                    target = (max(t0, 10000), max(t1, 20), max(t2, 20))
                if target != _GC_SAVED_THRESHOLD:
                    gc.set_threshold(*target)
                    _GC_MODIFIED = True
        _GC_ACTIVE += 1
        return True


def leave_daemon_gc_tuning() -> None:
    """Release one tuning reference; restore saved thresholds on the last one."""
    global _GC_ACTIVE, _GC_SAVED_THRESHOLD, _GC_MODIFIED
    with _GC_LOCK:
        if _GC_ACTIVE <= 0:
            _GC_ACTIVE = 0
            return
        _GC_ACTIVE -= 1
        if _GC_ACTIVE == 0:
            if _GC_MODIFIED and _GC_SAVED_THRESHOLD is not None:
                gc.set_threshold(*_GC_SAVED_THRESHOLD)
            _GC_SAVED_THRESHOLD = None
            _GC_MODIFIED = False


def _gil_tuning_eligible() -> bool:
    return sys.platform == "win32" and os.name == "nt" and bool(getattr(sys, "_is_gil_enabled", lambda: True)())


def enter_daemon_gil_tuning() -> bool:
    """Reduce GIL handoff delays for native Windows runtimes sharing this interpreter."""
    global _GIL_ACTIVE, _GIL_SAVED_INTERVAL, _GIL_MODIFIED
    if not _gil_tuning_eligible():
        return False
    with _GIL_LOCK:
        if _GIL_ACTIVE == 0:
            prev = sys.getswitchinterval()
            _GIL_SAVED_INTERVAL = prev
            _GIL_MODIFIED = False
            if prev > _DAEMON_GIL_SWITCH_INTERVAL:
                sys.setswitchinterval(_DAEMON_GIL_SWITCH_INTERVAL)
                _GIL_MODIFIED = True
        _GIL_ACTIVE += 1
        return True


def leave_daemon_gil_tuning() -> None:
    """Restore the caller's switch interval after the last runtime exits."""
    global _GIL_ACTIVE, _GIL_SAVED_INTERVAL, _GIL_MODIFIED
    with _GIL_LOCK:
        if _GIL_ACTIVE <= 0:
            _GIL_ACTIVE = 0
            return
        _GIL_ACTIVE -= 1
        if _GIL_ACTIVE == 0:
            if _GIL_MODIFIED and _GIL_SAVED_INTERVAL is not None:
                sys.setswitchinterval(_GIL_SAVED_INTERVAL)
            _GIL_SAVED_INTERVAL = None
            _GIL_MODIFIED = False


def enter_daemon_runtime_tuning() -> tuple[bool, bool]:
    """Acquire daemon GC and GIL runtime settings as one lifetime token."""
    gc_tuned = enter_daemon_gc_tuning()
    try:
        gil_tuned = enter_daemon_gil_tuning()
    except BaseException:
        if gc_tuned:
            leave_daemon_gc_tuning()
        raise
    return (gc_tuned, gil_tuned)


def leave_daemon_runtime_tuning(token: tuple[bool, bool] | bool | None = None) -> None:
    """Release only the runtime tuning references acquired by ``token``."""
    if isinstance(token, tuple):
        gc_tuned, gil_tuned = bool(token[0]), bool(token[1])
    elif token is False or (isinstance(token, int) and not token):
        return
    else:
        # Legacy callers may own only GC tuning if the GIL changed between entries.
        with _GC_LOCK, _GIL_LOCK:
            gc_active, gil_active = _GC_ACTIVE, _GIL_ACTIVE
        if gc_active <= 0:
            return
        gc_tuned = True
        gil_tuned = _gil_tuning_eligible() and gil_active >= gc_active
    try:
        if gil_tuned:
            leave_daemon_gil_tuning()
    finally:
        if gc_tuned:
            leave_daemon_gc_tuning()
