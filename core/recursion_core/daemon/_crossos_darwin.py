"""Zero-subprocess macOS (Darwin/XNU) process inspection via ``libSystem.B.dylib``.

* ``waitid(P_PID=1, pid, &siginfo, WEXITED | WNOHANG | WNOWAIT)`` (checking ``si_code``) for zero-reap exit probes.
* ``proc_pidinfo(pid, PROC_PIDTBSDINFO=3, 1, &proc_bsdinfo, 136)`` for creation-time identity & ``SZOMB`` detection.
* ``proc_listpids(PROC_PGRP_ONLY=2, pgid, ...)`` for verified process-group descendant discovery.
"""

from __future__ import annotations

import errno
import os
import sys
import threading
from typing import Any

from ._crossos_linux import is_pid, parse_ascii_uint

_WAITID_UNAVAILABLE = "unavailable"
_WAITID_ECHILD = "echild"

# XNU <sys/wait.h> & <sys/signal.h> constants (macOS arm64 & x86_64)
_DARWIN_P_PID = 1
_DARWIN_WNOHANG = 0x00000001
_DARWIN_WEXITED = 0x00000004
_DARWIN_WNOWAIT = 0x00000020
_DARWIN_CLD_EXITED_CODES = frozenset({1, 2, 3})   # CLD_EXITED, CLD_KILLED, CLD_DUMPED
_DARWIN_CLD_STOPPED_CODES = frozenset({4, 5, 6})  # CLD_TRAPPED, CLD_STOPPED, CLD_CONTINUED

# XNU <sys/proc_info.h> constants (macOS arm64 & x86_64)
_PROC_PGRP_ONLY = 2
_PROC_PIDTBSDINFO = 3
_PROC_PIDTBSDINFO_FINDZOMB = 1  # arg != 0 enables XNU proc_find_zombref() for zombies
_SZOMB = 5
_PROC_BSDINFO_SIZE = 136
_MAX_PGRP_PIDS = 4096


_LIB_LOCK = threading.RLock()
_CT_CACHE = None
_LIB_LOADED = False
_LIB_SYSTEM: Any = None


def _darwin_ctypes():
    """Bind the two XNU layouts once, only on demand."""
    global _CT_CACHE
    if _CT_CACHE is not None:
        return _CT_CACHE
    with _LIB_LOCK:
        if _CT_CACHE is not None:
            return _CT_CACHE
        import ctypes

        class _DarwinSigInfo(ctypes.Structure):
            """64-bit Darwin ``siginfo_t`` prefix (128 bytes total, ``si_pid`` at offset 12)."""

            _fields_ = [
                ("si_signo", ctypes.c_int),
                ("si_errno", ctypes.c_int),
                ("si_code", ctypes.c_int),
                ("si_pid", ctypes.c_int32),
                ("_pad", ctypes.c_byte * 112),
            ]

        class _DarwinProcBsdInfo(ctypes.Structure):
            """Exact XNU ``struct proc_bsdinfo`` (136 bytes on 64-bit Darwin arm64 & x86_64)."""

            _fields_ = [
                ("pbi_flags", ctypes.c_uint32), ("pbi_status", ctypes.c_uint32),
                ("pbi_xstatus", ctypes.c_uint32), ("pbi_pid", ctypes.c_uint32),
                ("pbi_ppid", ctypes.c_uint32), ("pbi_uid", ctypes.c_uint32),
                ("pbi_gid", ctypes.c_uint32), ("pbi_ruid", ctypes.c_uint32),
                ("pbi_rgid", ctypes.c_uint32), ("pbi_svuid", ctypes.c_uint32),
                ("pbi_svgid", ctypes.c_uint32), ("rfu_1", ctypes.c_uint32),
                ("pbi_comm", ctypes.c_char * 16), ("pbi_name", ctypes.c_char * 32),
                ("pbi_nfiles", ctypes.c_uint32), ("pbi_pgid", ctypes.c_uint32),
                ("pbi_pjobc", ctypes.c_uint32), ("e_tdev", ctypes.c_uint32),
                ("e_tpgid", ctypes.c_uint32), ("pbi_nice", ctypes.c_int32),
                ("pbi_start_tvsec", ctypes.c_uint64), ("pbi_start_tvusec", ctypes.c_uint64),
            ]

        assert ctypes.sizeof(_DarwinProcBsdInfo) == _PROC_BSDINFO_SIZE  # noqa: S101
        assert ctypes.sizeof(_DarwinSigInfo) == 128  # noqa: S101
        _CT_CACHE = ctypes, _DarwinSigInfo, _DarwinProcBsdInfo
        return _CT_CACHE


def __getattr__(name: str) -> Any:
    if name == "subprocess":  # Retain the patch point for the ps fallback.
        import subprocess
        return subprocess
    if name == "_DarwinSigInfo":
        return _darwin_ctypes()[1]
    if name == "_DarwinProcBsdInfo":
        return _darwin_ctypes()[2]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def _darwin_lib() -> Any:
    global _LIB_LOADED, _LIB_SYSTEM
    if _LIB_LOADED:
        return _LIB_SYSTEM
    with _LIB_LOCK:
        if _LIB_LOADED:
            return _LIB_SYSTEM
        if sys.platform != "darwin":
            _LIB_LOADED = True
            return None
        ctypes = _darwin_ctypes()[0]
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            lib.waitid.argtypes = (ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int)
            lib.waitid.restype = ctypes.c_int
            lib.proc_pidinfo.argtypes = (
                ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int,
            )
            lib.proc_pidinfo.restype = ctypes.c_int
            lib.proc_listpids.argtypes = (ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int)
            lib.proc_listpids.restype = ctypes.c_int
            _LIB_SYSTEM = lib
        except (OSError, AttributeError):
            _LIB_SYSTEM = None
        _LIB_LOADED = True
        return _LIB_SYSTEM


def darwin_proc_bsdinfo(pid: int) -> _DarwinProcBsdInfo | None:
    """Query XNU ``proc_pidinfo(PROC_PIDTBSDINFO, arg=1)`` for live or zombie ``pid``."""
    if not is_pid(pid):
        return None
    lib = _darwin_lib()
    if lib is None:
        return None
    ctypes, _, proc_info = _darwin_ctypes()
    info = proc_info()
    ret = int(lib.proc_pidinfo(pid, _PROC_PIDTBSDINFO, _PROC_PIDTBSDINFO_FINDZOMB, ctypes.byref(info), _PROC_BSDINFO_SIZE))
    if ret != _PROC_BSDINFO_SIZE or int(info.pbi_pid) != pid:
        return None
    return info


def darwin_waitid_exited_nowait(pid: int) -> bool | str:
    """Zero-reap zombie check on macOS via ``libSystem`` ``waitid(WNOWAIT)`` (rejecting ``CLD_STOPPED``)."""
    if not is_pid(pid):
        return _WAITID_UNAVAILABLE
    lib = _darwin_lib()
    if lib is None:
        return _WAITID_UNAVAILABLE
    flags = _DARWIN_WEXITED | _DARWIN_WNOHANG | _DARWIN_WNOWAIT
    ctypes, sig_info, _ = _darwin_ctypes()
    info = sig_info()
    for _ in range(3):
        ctypes.memset(ctypes.byref(info), 0, ctypes.sizeof(info))
        ctypes.set_errno(0)
        rc = int(lib.waitid(_DARWIN_P_PID, pid, ctypes.byref(info), flags))
        if rc == 0:
            if int(info.si_pid) != pid:
                return False
            code = int(info.si_code)
            if code in _DARWIN_CLD_EXITED_CODES:
                return True
            if code in _DARWIN_CLD_STOPPED_CODES:
                return False
            bsd = darwin_proc_bsdinfo(pid)
            return bool(bsd is not None and int(bsd.pbi_status) == _SZOMB)
        err = ctypes.get_errno()
        if err == errno.EINTR:
            continue
        if err == errno.ECHILD:
            return _WAITID_ECHILD
        break
    bsd = darwin_proc_bsdinfo(pid)
    return int(bsd.pbi_status) == _SZOMB if bsd is not None else _WAITID_UNAVAILABLE


def _darwin_ps_fallback(pid: int, *, zombie: bool) -> str | None:
    """Corrected BSD ``ps`` fallback (two separate ``-o`` flags) used ONLY if ``libSystem`` fails to load."""
    sub = globals().get("subprocess")
    if sub is None:
        import subprocess as sub

    try:
        env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
        done = sub.run(
            ["/bin/ps", "-p", str(pid), "-o", "state=", "-o", "lstart="],
            capture_output=True, text=True, errors="replace", timeout=2.0, env=env,
        )
        if done.returncode != 0 or not done.stdout.strip():
            return None
        parts = done.stdout.strip().split(None, 1)
        if len(parts) != 2 or not parts[1].isascii():  # Undecodable output is not an identity.
            return None
        is_z = parts[0].startswith("Z")
        return f"darwin:{parts[1].strip()}" if (is_z if zombie else not is_z) else None
    except (OSError, sub.SubprocessError):
        return None


def darwin_read_create_time(pid: int, *, zombie: bool = False) -> str | None:
    """Return ``darwin:<sec>.<usec:06d>`` via XNU ``proc_pidinfo`` (zero subprocesses)."""
    if not is_pid(pid):
        return None
    if _darwin_lib() is None:
        return _darwin_ps_fallback(pid, zombie=zombie)
    bsd = darwin_proc_bsdinfo(pid)
    if bsd is None:
        return None
    is_z = int(bsd.pbi_status) == _SZOMB
    if is_z != bool(zombie):
        return None
    sec, usec = int(bsd.pbi_start_tvsec), int(bsd.pbi_start_tvusec)
    if sec == 0 and usec == 0:
        return None
    return f"darwin:{sec}.{usec:06d}"


def parse_darwin_create_time(create_time: str | None) -> tuple[int, int] | None:
    """Parse ``darwin:<sec>.<usec>`` into ``(sec, usec)``, or None."""
    if not isinstance(create_time, str) or not create_time.startswith("darwin:"):
        return None
    body = create_time[7:]
    if "." not in body:
        return None
    sec_s, usec_s = body.split(".", 1)
    if len(usec_s) != 6:  # Written as ``%06d``: a shorter field would name another instant.
        return None
    sec, usec = parse_ascii_uint(sec_s), parse_ascii_uint(usec_s)
    return (sec, usec) if sec is not None and usec is not None and (sec or usec) else None


def darwin_pgroup_has_verified_descendant(
    pgid: int, create_time: str | None, *,
    member_pids: list[tuple[int, str]] | tuple[tuple[int, str], ...] | None = None,
) -> bool:
    """Verify a live member of the original session, using persisted identities when leaderless."""
    if sys.platform != "darwin" or not is_pid(pgid):
        return False
    leader_start = parse_darwin_create_time(create_time)
    if leader_start is None:
        return False
    lib = _darwin_lib()
    if lib is None:
        return False
    # FINDZOMB also sees a replacement leader that the live PID lookup skipped.
    leader = darwin_proc_bsdinfo(pgid)
    persisted_set: set[tuple[int, tuple[int, int]]] = set()
    if leader is not None:
        start = (int(leader.pbi_start_tvsec), int(leader.pbi_start_tvusec))
        if start != leader_start or int(leader.pbi_pgid) != pgid:
            return False
    else:
        non_leader = [(pid, ct) for pid, ct in (member_pids or ()) if pid != pgid]
        for pid, ct in non_leader:
            identity = parse_darwin_create_time(ct)
            if identity is not None:
                persisted_set.add((pid, identity))
        if non_leader and not persisted_set:
            return False
    for pid, bsd in _live_pgroup_members(lib, pgid):
        if leader is None and not _session_matches(pid, pgid):
            return False
        mstart = (int(bsd.pbi_start_tvsec), int(bsd.pbi_start_tvusec))
        if mstart < leader_start:
            continue
        if persisted_set and (pid, mstart) not in persisted_set:
            continue
        return True
    return False


def _live_pgroup_members(lib, pgid: int):
    ctypes = _darwin_ctypes()[0]
    buf = (ctypes.c_int32 * _MAX_PGRP_PIDS)()
    ret = int(lib.proc_listpids(_PROC_PGRP_ONLY, pgid, ctypes.byref(buf), ctypes.sizeof(buf)))
    if ret <= 0:
        return
    count = min(_MAX_PGRP_PIDS, ret // ctypes.sizeof(ctypes.c_int32))
    for i in range(count):
        pid = int(buf[i])
        if pid <= 0:
            continue
        bsd = darwin_proc_bsdinfo(pid)
        if bsd is None:
            continue
        if int(bsd.pbi_pgid) != pgid or int(bsd.pbi_status) == _SZOMB:
            continue
        yield pid, bsd


def _session_matches(pid: int, pgid: int) -> bool:
    getsid = getattr(os, "getsid", None)
    if getsid is None:
        return False
    try:
        return getsid(pid) == pgid
    except OSError:
        return False


def darwin_pgroup_session_matches(pgid: int) -> bool | None:
    """Check the session of every visible live member, or return None if none are visible."""
    if sys.platform != "darwin" or not is_pid(pgid):
        return None
    lib = _darwin_lib()
    if lib is None:
        return None
    saw_live = False
    for pid, _ in _live_pgroup_members(lib, pgid):
        if not _session_matches(pid, pgid):
            return False
        saw_live = True
    return True if saw_live else None


def darwin_pgroup_has_no_live_members(pgid: int, *, expected_uid: int | None = None) -> bool:
    """True ONLY when XNU proves ``pgid`` has same-UID ``SZOMB`` member(s) and zero live members."""
    if sys.platform != "darwin" or not is_pid(pgid):
        return False
    lib = _darwin_lib()
    if lib is None:
        return False
    ctypes = _darwin_ctypes()[0]
    buf = (ctypes.c_int32 * _MAX_PGRP_PIDS)()
    ret = int(lib.proc_listpids(_PROC_PGRP_ONLY, pgid, ctypes.byref(buf), ctypes.sizeof(buf)))
    if ret <= 0 or ret >= ctypes.sizeof(buf):
        return False
    count = ret // ctypes.sizeof(ctypes.c_int32)
    saw_zombie = False
    for i in range(count):
        pid = int(buf[i])
        if pid <= 0:
            continue
        bsd = darwin_proc_bsdinfo(pid)
        if bsd is None:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            except OSError:
                return False
            return False
        if int(bsd.pbi_pgid) != pgid:
            continue
        if expected_uid is not None and int(bsd.pbi_uid) != expected_uid:
            return False
        if int(bsd.pbi_status) != _SZOMB:
            return False
        saw_zombie = True
    return saw_zombie


__all__ = [
    "_DarwinProcBsdInfo", "_DarwinSigInfo", "_PROC_BSDINFO_SIZE",
    "_PROC_PGRP_ONLY", "_PROC_PIDTBSDINFO", "_PROC_PIDTBSDINFO_FINDZOMB", "_SZOMB",
    "darwin_pgroup_has_no_live_members", "darwin_pgroup_has_verified_descendant",
    "darwin_pgroup_session_matches",
    "darwin_proc_bsdinfo", "darwin_read_create_time", "darwin_waitid_exited_nowait",
    "parse_darwin_create_time",
]
