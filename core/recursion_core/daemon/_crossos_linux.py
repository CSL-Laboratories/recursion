"""Pure-stdlib zero-subprocess Linux ``/proc`` identity and process-group inspection helpers."""

from __future__ import annotations

import os
import sys
import threading

_BOOT_ID_LOCK = threading.Lock()
_LINUX_BOOT_ID: str | None = None
_ZOMBIE_OR_DEAD_STATES = frozenset({b"Z", b"X", b"x"})


def linux_boot_id() -> str | None:
    """Return Linux ``/proc/sys/kernel/random/boot_id`` cached for this kernel boot."""
    global _LINUX_BOOT_ID
    if not sys.platform.startswith("linux"):
        return None
    cached = _LINUX_BOOT_ID
    if cached is not None:
        return cached
    with _BOOT_ID_LOCK:
        if _LINUX_BOOT_ID is not None:
            return _LINUX_BOOT_ID
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
                val = fh.read().strip()
            if val:
                _LINUX_BOOT_ID = val
                return val
        except OSError:
            return None
    return None


def _parse_linux_stat_bytes(raw: bytes) -> tuple[bytes, int, int] | None:
    """Parse ``(state_bytes, pgrp, starttime)`` past the LAST ``)`` in ``/proc/<pid>/stat``."""
    idx = raw.rfind(b")")
    if idx < 0:
        return None
    fields = raw[idx + 2:].split()
    if len(fields) <= 19:
        return None
    try:
        return fields[0], int(fields[2]), int(fields[19])
    except ValueError:
        return None


def _linux_proc_stat(pid: int) -> tuple[str, int, int] | None:
    """Return ``(state, pgrp, starttime)`` from ``/proc/<pid>/stat``, or None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            parsed = _parse_linux_stat_bytes(fh.read())
    except OSError:
        return None
    if parsed is None:
        return None
    return parsed[0].decode("ascii", errors="replace"), parsed[1], parsed[2]


def parse_linux_create_time(create_time: str | None) -> tuple[str, int] | None:
    """Parse ``linux:<boot_id>:<starttime>`` into ``(boot_id, starttime)``, or None."""
    if not isinstance(create_time, str) or not create_time.startswith("linux:"):
        return None
    parts = create_time.split(":")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        return parts[1], int(parts[2])
    except ValueError:
        return None


def linux_pgroup_has_verified_descendant(pgid: int, create_time: str | None) -> bool:
    """On Linux, verify same ``boot_id`` and at least one live ``/proc/<p>/stat`` member with ``pgrp == pgid``."""
    parsed = parse_linux_create_time(create_time)
    if parsed is None:
        return False
    stored_boot, leader_start = parsed
    cur_boot = linux_boot_id()
    if cur_boot is None or cur_boot != stored_boot:
        return False
    try:
        entries = os.listdir("/proc")
    except OSError:
        return False
    for name in entries:
        if not name.isdigit():
            continue
        info = _linux_proc_stat(int(name))
        if info is None:
            continue
        st, pgrp, stime = info
        if pgrp == pgid and st not in ("Z", "X", "x") and stime >= leader_start:
            return True
    return False


def _linux_proc_mount_hides_pids() -> bool | None:
    """Return False ONLY when ``/proc/self/mountinfo`` proves ``/proc`` has no ``hidepid`` or ``subset=pid``."""
    try:
        with open("/proc/self/mountinfo", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    found_proc = False
    for line in raw.splitlines():
        pre, sep, post = line.partition(b" - ")
        if not sep:
            continue
        pre_fields = pre.split()
        post_fields = post.split()
        if len(pre_fields) < 6 or len(post_fields) < 3:
            continue
        if pre_fields[4] != b"/proc" or post_fields[0] != b"proc":
            continue
        found_proc = True
        opts = pre_fields[5].split(b",") + post_fields[2].split(b",")
        for opt in opts:
            if opt == b"subset=pid":
                return True
            if opt.startswith(b"hidepid=") and opt[8:] not in (b"0", b"off"):
                return True
    return False if found_proc else None


def linux_pgroup_has_live_members(pgid: int) -> bool | None:
    """Inspect ``/proc`` on Linux to distinguish zombie-only process groups from live trees.

    Returns ``True`` if any non-zombie member exists in ``pgid``, ``False`` ONLY when
    ``/proc/self/mountinfo`` proves ``/proc`` does not hide PIDs, ``/proc/self/stat`` is valid,
    every scanned ``/proc/<pid>/stat`` was readable and parsed cleanly (except processes that
    vanished with ENOENT/ESRCH), at least one zombie/dead member was positively observed in
    ``pgid``, and zero live members remain; otherwise returns ``None`` (fail closed).
    """
    if not sys.platform.startswith("linux") or type(pgid) is not int or pgid <= 0:
        return None
    if _linux_proc_mount_hides_pids() is not False:
        return None
    try:
        with open("/proc/self/stat", "rb") as fh:
            if _parse_linux_stat_bytes(fh.read()) is None:
                return None
    except OSError:
        return None
    saw_zombie = False
    try:
        with os.scandir("/proc") as it:
            for entry in it:
                name = entry.name
                if not name.isdigit():
                    continue
                try:
                    with open(f"/proc/{name}/stat", "rb") as fh:
                        raw = fh.read()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except OSError:
                    return None
                parsed = _parse_linux_stat_bytes(raw)
                if parsed is None:
                    return None
                if parsed[1] != pgid:
                    continue
                if parsed[0] not in _ZOMBIE_OR_DEAD_STATES:
                    return True
                saw_zombie = True
    except OSError:
        return None
    return False if saw_zombie else None


__all__ = [
    "_linux_proc_stat",
    "_parse_linux_stat_bytes",
    "linux_boot_id",
    "linux_pgroup_has_live_members",
    "linux_pgroup_has_verified_descendant",
    "parse_linux_create_time",
]
