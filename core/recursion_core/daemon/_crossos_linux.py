"""Pure-stdlib zero-subprocess Linux ``/proc`` identity and process-group inspection helpers."""

from __future__ import annotations

import os
import sys
import threading

_BOOT_ID_LOCK = threading.Lock()
_LINUX_BOOT_ID: str | None = None
_ZOMBIE_OR_DEAD_STATES = frozenset({b"Z", b"X", b"x"})
_MAX_PID = 0x7FFFFFFF


def is_pid(pid: object) -> bool:
    """True for an exact ``int`` a kernel can assign: never 0, negative, ``bool``, or past ``pid_t``.

    A wider value raises ``OverflowError`` in ``os`` calls, and ctypes cuts it to another process's ID.
    """
    return type(pid) is int and 0 < pid <= _MAX_PID


def parse_ascii_uint(text: str) -> int | None:
    """Parse 1 to 20 plain ASCII digits. ``int()`` also takes signs, spaces, underscores, and other scripts."""
    return int(text) if len(text) <= 20 and text.isascii() and text.isdigit() else None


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
        except (OSError, ValueError):
            return None
    return None


def _parse_linux_stat_bytes(raw: bytes) -> tuple[bytes, int, int, int] | None:
    """Parse ``(state_bytes, pgrp, starttime, session)`` past the LAST ``)`` in ``/proc/<pid>/stat``."""
    idx = raw.rfind(b")")
    if idx < 0:
        return None
    fields = raw[idx + 2:].split()
    if len(fields) <= 19:
        return None
    try:
        return fields[0], int(fields[2]), int(fields[19]), int(fields[3])
    except ValueError:
        return None


def _linux_proc_stat(pid: int) -> tuple[str, int, int, int] | None:
    """Return ``(state, pgrp, starttime, session)`` from ``/proc/<pid>/stat``, or None."""
    if not is_pid(pid):
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            parsed = _parse_linux_stat_bytes(fh.read())
    except OSError:
        return None
    if parsed is None:
        return None
    return parsed[0].decode("ascii", errors="replace"), parsed[1], parsed[2], parsed[3]


def parse_linux_create_time(create_time: str | None) -> tuple[str, int] | None:
    """Parse ``linux:<boot_id>:<starttime>`` into ``(boot_id, starttime)``, or None."""
    if not isinstance(create_time, str) or not create_time.startswith("linux:"):
        return None
    parts = create_time.split(":")
    start = parse_ascii_uint(parts[2]) if len(parts) == 3 and parts[1] else None
    return None if start is None else (parts[1], start)


def linux_pgroup_has_verified_descendant(
    pgid: int, create_time: str | None, *,
    member_pids: list[tuple[int, str]] | tuple[tuple[int, str], ...] | None = None,
) -> bool:
    """Verify a live member of the original session, using persisted identities when leaderless."""
    parsed = parse_linux_create_time(create_time)
    if parsed is None or not is_pid(pgid):  # Kernel threads share process group 0 and session 0.
        return False
    stored_boot, leader_start = parsed
    cur_boot = linux_boot_id()
    if cur_boot is None or cur_boot != stored_boot:
        return False
    # The live PID lookup excludes zombies. A newer group can have newer members too.
    leader = _linux_proc_stat(pgid)
    if leader is not None and (
        len(leader) < 4 or leader[2] != leader_start or leader[1] != pgid or leader[3] != pgid
    ):
        return False
    persisted_set: set[tuple[int, int]] = set()
    non_leader = [(pid, ct) for pid, ct in (member_pids or ()) if pid != pgid]
    if leader is None and non_leader:
        for pid, ct in non_leader:
            identity = parse_linux_create_time(ct)
            if identity is not None and identity[0] == stored_boot:
                persisted_set.add((pid, identity[1]))
        if not persisted_set:
            return False
    try:
        entries = os.listdir("/proc")
    except OSError:
        return False
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        info = _linux_proc_stat(pid)
        if info is None or info[1] != pgid:
            continue
        if len(info) < 4 or info[3] != pgid:
            return False
        if info[0] in ("Z", "X", "x") or info[2] < leader_start:
            continue
        if persisted_set and (pid, info[2]) not in persisted_set:
            continue
        return True
    return False


def linux_pgroup_session_matches(pgid: int) -> bool | None:
    """Reject a different session or a failed scan. No live member leaves the result unknown."""
    if not sys.platform.startswith("linux") or not is_pid(pgid):
        return None
    try:
        entries = os.listdir("/proc")
    except OSError:
        return False
    saw_live = False
    for name in entries:
        if not name.isdigit():
            continue
        info = _linux_proc_stat(int(name))
        if info is None or info[1] != pgid:
            continue
        if len(info) < 4 or info[3] != pgid:
            return False
        if info[0] not in ("Z", "X", "x"):
            saw_live = True
    return True if saw_live else None


def _linux_proc_mount_hides_pids() -> bool | None:
    """Return False ONLY when ``/proc/self/mounts`` proves ``/proc`` has no ``hidepid`` or ``subset=pid``."""
    try:
        with open("/proc/self/mounts", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    found_proc = False
    for line in raw.split(b"\n"):
        if not line:
            continue
        fields = line.split(b" ")
        if len(fields) < 4 or fields[1] != b"/proc":
            continue
        if fields[2] != b"proc":
            return None
        found_proc = True
        for opt in fields[3].split(b","):
            if opt == b"subset=pid" or opt == b"hidepid":
                return True
            if opt.startswith(b"hidepid=") and opt[8:] not in (b"0", b"off"):
                return True
    return False if found_proc else None


def linux_pgroup_has_live_members(pgid: int) -> bool | None:
    """Inspect ``/proc`` on Linux to distinguish zombie-only process groups from live trees.

    Returns ``True`` if any non-zombie member exists in ``pgid``, ``False`` ONLY when
    ``/proc/self/mounts`` proves ``/proc`` does not hide PIDs, ``/proc/self/stat`` is valid,
    every scanned ``/proc/<pid>/stat`` was readable and parsed cleanly (except processes that
    vanished with ENOENT/ESRCH), at least one zombie/dead member was positively observed in
    ``pgid``, and zero live members remain; otherwise returns ``None`` (fail closed).
    """
    if not sys.platform.startswith("linux") or not is_pid(pgid):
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
    "is_pid",
    "linux_boot_id",
    "linux_pgroup_has_live_members",
    "linux_pgroup_has_verified_descendant",
    "linux_pgroup_session_matches",
    "parse_ascii_uint",
    "parse_linux_create_time",
]
