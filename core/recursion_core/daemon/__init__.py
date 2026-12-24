"""Linux user daemon: durable intent and conservative reconciliation (CSL-738)."""
from __future__ import annotations

import os
import re
import sys

RUN_ID = re.compile(r'[a-zA-Z0-9_-]{1,64}')
UNIT = re.compile(r'recursion-run-[a-zA-Z0-9_-]{1,64}\.service')
# systemd-run --user with no Slice= property places the unit in app.slice.
_SUPERVISED_SLICE = 'app.slice'
# Terminal states are sticky: once recorded they are never re-observed or re-adopted.
# terminated: the run's process is attested gone in this boot. A scripted "ended"
# observation is not enough while a listener is still alive. Attested ends are: the
# cgroup subtree read empty and no listed pid, including a descendant cgroup,
# was alive; the loaded unit reached
# inactive/failed/exited with its cgroup pruned and its main pid gone; or a
# synchronous systemctl stop returned and the unit was then garbage-collected. A unit
# systemd no longer knows is never an attested end on systemd's word alone: when the
# run's control record carries a cgroup path, that path is walked, and only an absent
# or empty cgroup there is the end (ADV1-1).
# ENOENT and ESRCH are the only read errors that mean a pid or cgroup is gone.
# Any other error reading cgroup.procs or /proc/<pid>/stat is unknown, not death.
# lost_reboot: the run belongs to an earlier boot (boot_id changed). Its processes
# cannot exist in this kernel, but nothing saw them end, so it is not "terminated".
# Nothing is relaunched: workload restart after reboot needs an operator policy.
TERMINAL = frozenset({'terminated', 'lost_reboot'})
SCHEMA_VERSION = 1
# A delegated unit cgroup is shallow. Past either bound the walk is not a
# positive empty result: callers treat None as unknown, never as terminated.
# The control API's removal re-read imports these two names. They are the one bound.
CGROUP_WALK_MAX_DEPTH = 64
CGROUP_WALK_MAX_NODES = 4096
# How long to re-read a recorded cgroup after its processes were sent SIGKILL.
RECORDED_KILL_WAIT_S = 2.0
# A stop request that failed (systemctl hung, exited oddly or is missing) is sent again by
# the sweep only after a wait that doubles from the base to the cap (ADV1-6). A Stop the
# operator asks for is always sent.
STOP_RESEND_BASE_S = 30.0
STOP_RESEND_MAX_S = 600.0
# Why a gone unit with a recorded Stop is not ended: its cgroup could not be read, or the control
# record that should name the cgroup carries none.
CGROUP_UNREAD = 'unit gone; the recorded cgroup could not be read'
CGROUP_UNRECORDED = 'unit gone; the control record carries no cgroup to walk'
# The record of how a run ended, kept in the run's own directory: <state>/runs/<run_id>/end.json.
END_RECORD = 'end.json'
CGROUP2_MOUNTINFO = '/proc/self/mountinfo'


def _override(name, default):
    """Honor replacements on the package, even before a lazy export is cached."""
    package = sys.modules.get("recursion_core.daemon")
    return default if package is None else package.__dict__.get(name, default)


def _with_mount_table(check):
    """Keep the mount table reader and its optional path at the package boundary."""
    def held_cgroup2_mount(dir_fd, mountinfo=None):
        from recursion_core.daemon_install.mountinfo import mount_lines, read_mountinfo

        def read_lines():
            return mount_lines(read_mountinfo(CGROUP2_MOUNTINFO if mountinfo is None else mountinfo))

        return check(dir_fd, read_lines)

    held_cgroup2_mount.__doc__ = check.__doc__
    return held_cgroup2_mount


_STATE = (
    "end_words", "require_free_threaded", "read_boot_id", "PlatformUnsupported",
    "require_posix", "AlreadyRunning", "RegistryIntegrityError", "RegistryDurabilityError",
    "UserLock", "Run", "_require_private_dir", "_create_private_file", "_fsync_file",
    "_fsync_dir", "_sync_directory", "_pid_is_gone", "errno", "fcntl", "stat", "sysconfig",
    "dataclass", "Path", "log",
)
_REGISTRY = (
    "_TEMP_NAME", "_RUNS_TABLE", "_CONTROL_TABLE", "Registry", "sqlite3", "json",
    "threading", "time", "ExitStack", "closing", "contextmanager",
)
_DAEMON = ("UnitNotLoaded", "ServiceManager", "Daemon", "subprocess", "TYPE_CHECKING", "Callable", "Protocol")
_CGROUP = ("_read_held_file", "read_held_cgroup", "held_leaf_gone", "held_cgroup2_mount")
_SYSTEMD = ("_OBSERVED", "SystemdUserManager", "check_operator_linger", "refuse_engine_user", "signal")

__all__ = [
    "os", "re", "sys", "logging", "RUN_ID", "UNIT", "_SUPERVISED_SLICE", "TERMINAL", "SCHEMA_VERSION",
    "CGROUP_WALK_MAX_DEPTH", "CGROUP_WALK_MAX_NODES", "RECORDED_KILL_WAIT_S", "STOP_RESEND_BASE_S",
    "STOP_RESEND_MAX_S", "CGROUP_UNREAD", "CGROUP_UNRECORDED", "END_RECORD", "CGROUP2_MOUNTINFO",
    *_STATE, *_REGISTRY, *_DAEMON, *_CGROUP, *_SYSTEMD,
]


def __dir__():
    return sorted(set(globals()).union(__all__))


def __getattr__(name):
    if name in _STATE:
        from ._state import (
            end_words, require_free_threaded, read_boot_id, PlatformUnsupported,
            require_posix, AlreadyRunning, RegistryIntegrityError, RegistryDurabilityError,
            UserLock, Run, _require_private_dir, _create_private_file, _fsync_file,
            _fsync_dir, _sync_directory, _pid_is_gone, errno, fcntl, stat, sysconfig,
            dataclass, Path, log,
        )
    elif name in _REGISTRY:
        from ._registry import (
            _TEMP_NAME, _RUNS_TABLE, _CONTROL_TABLE, Registry, sqlite3, json,
            threading, time, ExitStack, closing, contextmanager,
        )
    elif name in _DAEMON:
        from ._daemon import UnitNotLoaded, ServiceManager, Daemon, subprocess, TYPE_CHECKING, Callable, Protocol
    elif name in _CGROUP:
        from ._cgroup import _read_held_file, read_held_cgroup, held_leaf_gone, held_cgroup2_mount
    elif name in _SYSTEMD:
        from ._systemd import _OBSERVED, SystemdUserManager, check_operator_linger, refuse_engine_user, signal
    elif name == "logging":
        import logging
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, locals()[name])
