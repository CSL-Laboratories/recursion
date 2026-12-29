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
_MAX_PGRP_PIDS_CAP = 65536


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
    if type(pid) is not int or pid <= 0:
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
    if type(pid) is not int or pid <= 0:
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
            capture_output=True, text=True, timeout=2.0, env=env,
        )
        if done.returncode != 0 or not done.stdout.strip():
            return None
        parts = done.stdout.strip().split(None, 1)
        if len(parts) != 2:
            return None
        is_z = parts[0].startswith("Z")
        return f"darwin:{parts[1].strip()}" if (is_z if zombie else not is_z) else None
    except (OSError, sub.SubprocessError):
        return None


def darwin_read_create_time(pid: int, *, zombie: bool = False) -> str | None:
    """Return ``darwin:<sec>.<usec:06d>`` via XNU ``proc_pidinfo`` (zero subprocesses)."""
    if type(pid) is not int or pid <= 0:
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


_DARWIN_WDAYS = {"Mon": 0, "Tue": 1, "Wed": 2, "Thu": 3, "Fri": 4, "Sat": 5, "Sun": 6}
_DARWIN_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_darwin_create_time(create_time: str | None) -> tuple[int, int] | None:
    """Parse ``darwin:<sec>.<usec>`` or UTC ``ps lstart`` ``darwin:<lstart>`` into ``(sec, usec)``, or None."""
    if type(create_time) is not str or not create_time.startswith("darwin:"):
        return None
    body = create_time[7:]
    if not body or body != body.strip() or not body.isascii():
        return None
    if "." in body:
        sec_s, usec_s = body.split(".", 1)
        if not sec_s or len(usec_s) != 6 or not sec_s.isdigit() or not usec_s.isdigit():
            return None
        sec, usec = int(sec_s), int(usec_s)
        return (sec, usec) if (sec > 0 or usec > 0) and 0 <= usec < 1_000_000 else None
    if any(ch.isspace() and ch != " " for ch in body):
        return None
    parts = body.split()
    if len(parts) != 5 or parts[0] not in _DARWIN_WDAYS or parts[1] not in _DARWIN_MONTHS:
        return None
    day_s, hms, year_s = parts[2], parts[3], parts[4]
    hms_parts = hms.split(":")
    if (len(day_s) not in (1, 2) or not day_s.isdigit() or not year_s.isdigit() or len(year_s) != 4
            or len(hms_parts) != 3 or any(len(p) != 2 or not p.isdigit() for p in hms_parts)):
        return None
    import datetime

    try:
        dt = datetime.datetime(
            int(year_s), _DARWIN_MONTHS[parts[1]], int(day_s),
            int(hms_parts[0]), int(hms_parts[1]), int(hms_parts[2]),
            tzinfo=datetime.timezone.utc,
        )
    except ValueError:
        return None
    if dt.weekday() != _DARWIN_WDAYS[parts[0]]:
        return None
    sec = int(dt.timestamp())
    return (sec, 0) if sec > 0 else None


def darwin_pgroup_has_verified_descendant(
    pgid: int, create_time: str | None, *,
    member_pids: list[tuple[int, str]] | tuple[tuple[int, str], ...] | None = None,
) -> bool:
    """Verify a live member of the original session, using persisted identities when leaderless."""
    if sys.platform != "darwin" or type(pgid) is not int or pgid <= 0:
        return False
    leader_start = parse_darwin_create_time(create_time)
    if leader_start is None:
        return False
    lib = _darwin_lib()
    if lib is None:
        return False
    # FINDZOMB also sees a replacement leader that the live PID lookup skipped.
    leader = darwin_proc_bsdinfo(pgid)
    leader_lstart = "." not in create_time
    persisted_set: set[tuple[int, int, int | None]] = set()
    if leader is not None:
        start = (int(leader.pbi_start_tvsec), int(leader.pbi_start_tvusec))
        matched = (start[0] == leader_start[0]) if leader_lstart else (start == leader_start)
        if not matched or int(leader.pbi_pgid) != pgid:
            return False
    else:
        non_leader = [(pid, ct) for pid, ct in (member_pids or ()) if pid != pgid]
        for pid, ct in non_leader:
            identity = parse_darwin_create_time(ct)
            if identity is not None:
                persisted_set.add((pid, identity[0], identity[1] if "." in ct else None))
        if non_leader and not persisted_set:
            return False
    pids, complete = _list_pgroup_pids(lib, pgid)
    if not complete:
        return False
    for pid, bsd in _live_pgroup_members_from_pids(pids, pgid):
        if leader is None and not _session_matches(pid, pgid):
            return False
        mstart = (int(bsd.pbi_start_tvsec), int(bsd.pbi_start_tvusec))
        if mstart < leader_start:
            continue
        if persisted_set and (pid, mstart[0], mstart[1]) not in persisted_set and (pid, mstart[0], None) not in persisted_set:
            continue
        return True
    return False


def _list_pgroup_pids(lib, pgid: int) -> tuple[list[int], bool]:
    """List process-group PIDs via ``proc_listpids``, growing the buffer if saturated."""
    ctypes = _darwin_ctypes()[0]
    elem_size = ctypes.sizeof(ctypes.c_int32)
    cap = _MAX_PGRP_PIDS
    while True:
        buf = (ctypes.c_int32 * cap)()
        buf_bytes = ctypes.sizeof(buf)
        ret = int(lib.proc_listpids(_PROC_PGRP_ONLY, pgid, ctypes.byref(buf), buf_bytes))
        if ret <= 0 or ret % elem_size != 0:
            return [], False
        if ret >= buf_bytes:
            if cap >= _MAX_PGRP_PIDS_CAP:
                return [int(buf[i]) for i in range(cap) if int(buf[i]) > 0], False
            cap = min(_MAX_PGRP_PIDS_CAP, cap * 2)
            continue
        count = ret // elem_size
        return [int(buf[i]) for i in range(count) if int(buf[i]) > 0], True


def _live_pgroup_members_from_pids(pids: list[int], pgid: int):
    for pid in pids:
        bsd = darwin_proc_bsdinfo(pid)
        if bsd is None:
            continue
        if int(bsd.pbi_pgid) != pgid or int(bsd.pbi_status) == _SZOMB:
            continue
        yield pid, bsd


def _live_pgroup_members(lib, pgid: int):
    pids, complete = _list_pgroup_pids(lib, pgid)
    if not complete:
        return
    yield from _live_pgroup_members_from_pids(pids, pgid)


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
    if sys.platform != "darwin" or type(pgid) is not int or pgid <= 0:
        return None
    lib = _darwin_lib()
    if lib is None:
        return None
    pids, complete = _list_pgroup_pids(lib, pgid)
    if not complete:
        return False if pids else None
    saw_live = False
    for pid, _ in _live_pgroup_members_from_pids(pids, pgid):
        if not _session_matches(pid, pgid):
            return False
        saw_live = True
    return True if saw_live else None


def darwin_pgroup_has_no_live_members(pgid: int, *, expected_uid: int | None = None) -> bool:
    """True ONLY when XNU proves ``pgid`` has same-UID ``SZOMB`` member(s) and zero live members."""
    if sys.platform != "darwin" or type(pgid) is not int or pgid <= 0:
        return False
    lib = _darwin_lib()
    if lib is None:
        return False
    pids, complete = _list_pgroup_pids(lib, pgid)
    if not complete:
        return False
    saw_zombie = False
    for pid in pids:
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
