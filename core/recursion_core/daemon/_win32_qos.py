"""Win32 process power-throttling (EcoQoS) opt-out and daemon GC tuning.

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

import ctypes
import gc
import os
import sys
import threading

__all__ = ["enter_daemon_gc_tuning", "leave_daemon_gc_tuning", "opt_out_win32_ecoqos"]

_PROCESS_POWER_THROTTLING = 4
_PROCESS_POWER_THROTTLING_CURRENT_VERSION = 1
_PROCESS_POWER_THROTTLING_EXECUTION_SPEED = 0x1

_LOCK = threading.Lock()
_APPLIED: bool | None = None

_GC_LOCK = threading.Lock()
_GC_ACTIVE = 0
_GC_SAVED_THRESHOLD: tuple[int, int, int] | None = None
_GC_MODIFIED = False


class _ProcessPowerThrottlingState(ctypes.Structure):
    _fields_ = (
        ("Version", ctypes.c_uint32),
        ("ControlMask", ctypes.c_uint32),
        ("StateMask", ctypes.c_uint32),
    )


def opt_out_win32_ecoqos(*, force: bool = False) -> bool:
    """Disable execution-speed throttling for the current process.

    Returns ``True`` when the opt-out was applied. The result is cached;
    pass ``force=True`` to re-apply. Platform guards run before the cache
    is consulted so simulated environments never record a result.
    """
    global _APPLIED
    if sys.platform != "win32" or os.name != "nt":
        return False
    if getattr(ctypes, "windll", None) is None or getattr(ctypes, "WinDLL", None) is None:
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
            state = _ProcessPowerThrottlingState(
                _PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                _PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                0,
            )
            ok = bool(set_info(get_current(), _PROCESS_POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state)))
        except (OSError, AttributeError, ValueError):
            ok = False
        _APPLIED = ok
        return ok


def enter_daemon_gc_tuning() -> bool:
    """Raise GC thresholds for a live daemon; refcounted, pair with ``leave``.

    A caller-set gen0 threshold of 0 is left untouched. Free-threaded builds
    raise gen0 to 250000 so stop-the-world cyclic passes stay out of RPC bursts.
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
