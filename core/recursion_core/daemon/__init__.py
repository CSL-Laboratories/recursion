"""Linux user daemon: durable intent and conservative reconciliation (CSL-738)."""
from __future__ import annotations

import errno
try:
    import fcntl
except ImportError:  # Windows has no fcntl; require_posix() refuses before anything uses it
    fcntl = None
import json
import logging
import os
from pathlib import Path
import re
import select
import socket
import struct
import signal
import sqlite3
import stat
import subprocess
import sys
import sysconfig
import threading
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Protocol

from .engine_exec import ENDED_CLEAN, MARK_SOCKET, MARK_TAKEN

log = logging.getLogger(__name__)

RUN_ID = re.compile(r'[a-zA-Z0-9_-]{1,64}')
UNIT = re.compile(r'recursion-run-[a-zA-Z0-9_-]{1,64}\.service')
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
# Nothing is relaunched: workload restart after reboot needs a founder policy.
TERMINAL = frozenset({'terminated', 'lost_reboot'})
SCHEMA_VERSION = 1
# How much of an observation's detail a run's row keeps (Registry.state); words longer than this are cut there.
ROW_DETAIL_MAX = 500
# A delegated unit cgroup is shallow. Past either bound the walk is not a
# positive empty result: callers treat None as unknown, never as terminated.
CGROUP_WALK_MAX_DEPTH = 64
CGROUP_WALK_MAX_NODES = 4096
# How long to re-read a recorded cgroup after its processes were sent SIGKILL.
RECORDED_KILL_WAIT_S = 2.0
# How many rounds Stop walks a unit_only run's processes (stopping each one it finds outside the unit) before it
# gives up on knowing the whole run; past it Stop answers that it could not confirm, never that it stopped. The
# shipped default of the person's settings row stop.walk_rounds; the daemon's start hands the Daemon the value in force.
WALK_ROUNDS = 64
# How many members of one run Stop holds by a pidfd at once. Past it Stop opens no more, ends what it holds and
# answers that it could not confirm the run ended: the daemon's descriptors serve every other run and its socket
# too. The shipped default of the person's settings row stop.held_max; the Daemon is given the value in force.
HELD_MAX = 512
# How often the first process of a unit_only run sends its clean mark again while no daemon answers it (the daemon is
# being started again, or not yet bound), and for how long, in seconds: rows of the person's settings
# (stop.mark_resend_every_s, stop.mark_resend_for_s) with these defaults. A Daemon is given the values in force.
MARK_RESEND_EVERY_S = 0.5
MARK_RESEND_FOR_S = 30.0
# The typed code a refused clean mark, or a mark channel that could not be bound, is logged under, and the reasons.
MARK_REFUSED = 'stop_mark_refused'
MARK_ANOTHER_SENDER = 'another_sender'          # the kernel names a process other than the recorded first process
MARK_START_TIME = 'start_time'                  # that process id, but another start time (a number used again)
MARK_NO_START = 'no_start_time_on_record'       # nothing to prove the sender against
MARK_NO_CREDENTIALS = 'no_credentials'          # the kernel named no sender
MARK_NOT_CLEAN = 'not_the_mark'                 # a datagram that is not ENDED_CLEAN
MARK_FOLDER = 'folder_not_owner_only'           # the run's folder is a link, not this user's, or open to others
MARK_PATH = 'path_not_a_socket'                 # a link or another file sits at the channel's path
MARK_UNBOUND = 'not_bound'                      # the path could not be bound (too long for a socket, say)
# A stop request that failed (systemctl hung, exited oddly or is missing) is sent again by
# the sweep only after a wait that doubles from the base to the cap (ADV1-6). A Stop the
# operator asks for is always sent.
STOP_RESEND_BASE_S = 30.0
STOP_RESEND_MAX_S = 600.0
# Why a gone unit with a recorded Stop is not ended: its cgroup could not be read, or the control
# record that should name the cgroup carries none.
CGROUP_UNREAD = 'unit gone; the recorded cgroup could not be read'
CGROUP_UNRECORDED = 'unit gone; the control record carries no cgroup to walk'


def require_free_threaded():
    """Call at startup and after every plugin import (which may enable the GIL)."""
    check = getattr(sys, '_is_gil_enabled', None)
    if (sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 14)
            or not sysconfig.get_config_var('Py_GIL_DISABLED')
            or check is None or check()):
        raise RuntimeError('Requires free-threaded CPython 3.14t with -X gil=0')


def read_boot_id(path=Path('/proc/sys/kernel/random/boot_id')):
    """Return this kernel boot's id, or None when it cannot be read."""
    try:
        value = path.read_text().strip()
    except OSError:
        return None
    return value or None


class PlatformUnsupported(RuntimeError):
    """This platform lacks the POSIX calls the user daemon needs (Windows). Nothing was started."""


def require_posix():
    """Refuse where flock, uid ownership or the no-follow open flags are missing.

    The daemon is Linux-only. Windows gets this typed refusal, never an AttributeError
    or ImportError, and never an unchecked lock, registry or systemd call.
    """
    if (os.name == 'nt' or fcntl is None or not hasattr(os, 'getuid')
            or not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY')):
        raise PlatformUnsupported('platform_unsupported: the user daemon needs Linux '
                                  '(flock, uid ownership checks, O_NOFOLLOW, systemd user units)')


class AlreadyRunning(RuntimeError):
    pass


class RegistryIntegrityError(RuntimeError):
    """The registry file is torn or partial. It is not a fresh empty registry."""


class RegistryDurabilityError(OSError):
    """The new registry file is published, but the directory fsync did not finish.

    The rename can be visible to the next open without being crash-durable.
    The file stays in place. Callers must not start or stop a unit until a
    later directory fsync succeeds.
    """


class UserLock:
    """A kernel lease, not a stale PID/token-file check. Never unlink the inode."""
    def __init__(self, runtime: Path):
        self.path = runtime / 'recursion-daemon.lock'
        self.fd = None

    def __enter__(self):
        require_posix()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                raise PermissionError('Runtime lock must be owned by operator')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException as exc:
            os.close(fd)
            if isinstance(exc, BlockingIOError):
                raise AlreadyRunning('One daemon per user per machine') from exc
            raise
        self.fd = fd
        return self

    def __exit__(self, *args):
        os.close(self.fd)
        self.fd = None


@dataclass(frozen=True)
class Run:
    run_id: str
    unit: str
    stop_requested: bool
    state: str
    boot_id: str | None
    detail: str


def _require_private_dir(directory: Path):
    """Create ``directory`` at mode 0700, including any missing parents.

    ``Path.mkdir(parents=True)`` creates missing parents at 0777 masked by the
    process umask, so umask 000 leaves them world-writable. ``os.mkdir``'s mode
    is masked the same way; ``chmod`` is the explicit mode and ignores umask.
    An existing directory this process owns is tightened to 0700. A directory
    owned by someone else, or a symlink, is refused.
    """
    directory = Path(directory)
    missing = []
    current = directory
    while True:
        try:
            info = current.lstat()
        except FileNotFoundError:
            missing.append(current)
            parent = current.parent
            if parent == current:
                break
            current = parent
            continue
        if stat.S_ISLNK(info.st_mode):
            raise PermissionError('Registry directory must be operator-owned mode 0700')
        break
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            if path.is_symlink():
                raise PermissionError('Registry directory must be operator-owned mode 0700')
        else:
            os.chmod(path, 0o700)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise PermissionError('Registry directory must be operator-owned mode 0700') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise PermissionError('Registry directory must be operator-owned mode 0700')
        # Group/other bits on a directory we own are tightened, not refused.
        if info.st_mode & 0o077:
            os.fchmod(fd, 0o700)
            info = os.fstat(fd)
            if info.st_mode & 0o077 or info.st_uid != os.getuid():
                raise PermissionError('Registry directory must be operator-owned mode 0700')
    finally:
        os.close(fd)


def _create_private_file(path: Path):
    """Create a new regular file at mode 0600. umask is not the mode."""
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _fsync_file(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(directory: Path):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_directory(directory: Path):
    """Fsync a directory immediately after its new entry is renamed into place.

    Two attempts. The renamed file is already visible, so a lasting failure is
    not a rolled-back write and not an acknowledged commit: it raises
    RegistryDurabilityError. Callers must not take an external action until a
    later call gets a directory fsync to succeed.
    """
    last = None
    for _ in range(2):
        try:
            _fsync_dir(directory)
            return
        except OSError as exc:
            last = exc
    err = last.errno if last is not None and last.errno is not None else errno.EIO
    raise RegistryDurabilityError(
        err, 'registry directory fsync did not finish; commit is not durable') from last


def _pid_is_gone(pid):
    """True only when the kernel reports that ``pid`` does not exist."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError as exc:
        return exc.errno in (errno.ENOENT, errno.ESRCH)
    return False


_TEMP_NAME = re.compile(r'^\.runs\.sqlite3\.tmp-(\d+)-\d+(?:-wal|-shm|-journal)?$')


_RUNS_TABLE = (
    'CREATE TABLE runs (run_id TEXT PRIMARY KEY, '
    'unit TEXT UNIQUE NOT NULL, stop INTEGER NOT NULL, '
    'state TEXT NOT NULL, boot_id TEXT, detail TEXT NOT NULL, '
    'created REAL NOT NULL, updated REAL NOT NULL)')
_CONTROL_TABLE = ('CREATE TABLE IF NOT EXISTS control_runs '
                  '(run_id TEXT PRIMARY KEY, record TEXT NOT NULL)')
# The first process of a run: its pid as the daemon sees it, its start time (field 22 of /proc/<pid>/stat),
# so a reused number never matches, and its kind: 'pidns' (pid 1 of the run's own pid namespace) or
# 'subreaper' (the kernel's child subreaper of the run, no namespace). Additive, as control_runs.
# ``ended`` was the path of a file a subreaper first process wrote when it ended on its own; a run could write it
# too, so nothing reads it any more and it is written ''. Additive, as it was.
_INIT_TABLE = ('CREATE TABLE IF NOT EXISTS run_inits '
               '(run_id TEXT PRIMARY KEY, pid INTEGER NOT NULL, start TEXT NOT NULL, '
               "kind TEXT NOT NULL DEFAULT 'pidns', ended TEXT NOT NULL DEFAULT '')")
# What a person reads when Stop cannot know that every process of a run has ended. It is not 'stopped', and it is
# the run's row detail, which keeps ROW_DETAIL_MAX characters: unconfirmed_words keeps it whole within that, so the
# two sentences that say what the person can do always stand at its end. The row is the run's own, so the words
# name no run id (the log line does). The answer stays: no later look, also of a daemon started again, makes the
# run known (Daemon._carry_unconfirmed), so the words do not ask for another Stop.
UNCONFIRMED = ('Stop could not confirm that every process of this run ended: {why}. It ended the {seen} it saw; '
               'others may still run, and this answer stays. Find them with `ps -u "$USER" -o pid,ppid,lstart,args` '
               "and end them yourself. To keep a run's processes in its unit, set isolation = \"namespaces\" under "
               '[run] in your settings file and start the daemon again.')
UNCONFIRMED_HEAD = UNCONFIRMED.split('{why}')[0]
WHY_FIRST_GONE = ("the run's first process had ended before Stop walked what it adopted, ended by a process of the run "
                  'or another one with your rights')
WHY_BOUND = ("the walk of the run's processes still found new ones after {rounds} rounds (the setting "
             'stop.walk_rounds)')
WHY_UNREAD = "a walk of the run's processes could not be finished"
WHY_HELD = ("a walk of the run's processes could not be finished: the run had more of them than Stop holds at once "
            '({held}, the setting stop.held_max)')
WHY_UNENDED = '{left} of them could not be ended ({pids})'
WHY_UNFROZEN = ("the run's unit could not be frozen while Stop walked the run, so a process of the run could have "
                'left the unit unseen')
WHY_RESTART = ("the daemon was started again during this Stop and the run's first process ended while no daemon "
               'walked it; what the earlier daemon had found was ended')
WHY_UNHEARD = ("the run's first process ended before this daemon listened for its mark, which it sends for the setting "
               'stop.mark_resend_for_s')
WHY_UNCHASED = ("the unit's stop ended the run's first process before Stop could freeze the unit and walk what that "
                'process adopted')


def unconfirmed_words(why, seen):
    """The row's words for a Stop that could not be confirmed, whole within ROW_DETAIL_MAX characters: where they
    would be longer (a long list of processes that could not be ended), the reason is shortened, never the
    sentences that say what the person can do."""
    words = UNCONFIRMED.format(why=why, seen=seen)
    over = len(words) - ROW_DETAIL_MAX
    if over > 0:
        why = why[:max(0, len(why) - over - 3)] + '...'
        words = UNCONFIRMED.format(why=why, seen=seen)
    return words


def _duration_s(text):
    """Seconds in a systemd time span as ``systemctl show`` prints it ('2s', '1min 30s', '500ms'); 0 for
    'infinity' or what cannot be read (the unit's own stop then waits no grace either way)."""
    units = {'us': 1e-6, 'ms': 1e-3, 's': 1.0, 'min': 60.0, 'h': 3600.0}
    total = 0.0
    for number, unit in re.findall(r'(\d+(?:\.\d+)?)\s*(us|ms|min|s|h)', text):
        total += float(number) * units[unit]
    return total


def _ended(fd):
    """Whether the process behind the pidfd ``fd`` has ended (a pidfd reads ready then)."""
    return bool(select.select([fd], [], [], 0)[0])


def bind_mark(run_dir):
    """The daemon's end of a unit_only run's mark channel, at ``MARK_SOCKET`` in ``run_dir`` (the run's folder of the
    daemon's state folder): a datagram socket that passes credentials, so the kernel names each sender.

    None, with the refusal logged under ``MARK_REFUSED``, where the fence cannot stand: ``run_dir`` is a link, not a
    folder, not this user's, or open to group or others; or something other than a socket of this user's sits at the
    path (a link is refused, never followed). A socket left there by a daemon before this one is unlinked and bound
    again: that is how a daemon started again hears a first process that ends after it.
    """
    run_dir = Path(run_dir)
    path = run_dir / MARK_SOCKET
    try:
        info = os.lstat(run_dir)
    except OSError:
        info = None
    if info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_FOLDER, run_dir.name)
        return None
    try:
        old = os.lstat(path)
    except FileNotFoundError:
        old = None
    except OSError:
        log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_UNBOUND, run_dir.name)
        return None
    if old is not None:
        if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
            log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_PATH, run_dir.name)
            return None
        try:
            os.unlink(path)
        except OSError:
            log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_UNBOUND, run_dir.name)
            return None
    mark = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        mark.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        mark.bind(str(path))
        mark.setblocking(False)
    except OSError:
        mark.close()
        log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_UNBOUND, run_dir.name)
        return None
    return mark
INIT_KINDS = ('pidns', 'subreaper')
# Every member of a subreaper run's tree a Stop held (pid and start time, so a reused number never matches), and
# one row with pid 0 for each run whose tree a daemon walked under its Stop. A daemon started again during the Stop
# reads them. Additive, as run_inits.
_HELD_TABLE = ('CREATE TABLE IF NOT EXISTS run_held '
               '(run_id TEXT NOT NULL, pid INTEGER NOT NULL, start TEXT NOT NULL, PRIMARY KEY (run_id, pid))')


def proc_start(pid):
    """The start time /proc gives ``pid`` (a string), or None when no such process is alive.

    A zombie is not alive: the kernel makes a pid namespace's init a zombie only after every other
    process of that namespace has ended. Any read error other than ENOENT or ESRCH raises OSError.
    """
    try:
        text = Path(f'/proc/{pid}/stat').read_text()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise
    fields = text[text.rindex(')') + 2:].split()
    return None if fields[0] in ('Z', 'X') else fields[19]


def proc_children(pid):
    """The pids /proc gives as children of any thread of ``pid``; empty when it is gone. Other read
    errors raise OSError."""
    children = []
    try:
        tasks = os.listdir(f'/proc/{pid}/task')
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return children
        raise
    for task in tasks:
        try:
            text = Path(f'/proc/{pid}/task/{task}/children').read_text()
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                continue
            raise
        children.extend(int(word) for word in text.split())
    return children


def _proven_child(fd, pid, held, roots):
    """The start time of the process behind the pidfd ``fd``, opened by the number ``pid`` that a member's list of
    children gave, where it is proven a child of a live member of the run: /proc names as its parent a process held
    (``held``) or a root of the walk (``roots``; both pid -> pidfd), and it and that parent both still live after the
    read, so the number named each of them while it was read. None where it is not (it ended, or the number names
    another process now, one the run did not start): nothing is then done to that process. Read errors other than
    ENOENT or ESRCH raise OSError."""
    try:
        text = Path(f'/proc/{pid}/stat').read_text()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise
    fields = text[text.rindex(')') + 2:].split()
    if fields[0] in ('Z', 'X') or _ended(fd):
        return None
    parent = held.get(int(fields[1]), roots.get(int(fields[1])))
    if parent is None or _ended(parent):
        return None
    return fields[19]


def proc_cgroup(pid):
    """The cgroup v2 path /proc gives ``pid``, or None when it names none. Read errors raise OSError."""
    for line in Path(f'/proc/{pid}/cgroup').read_text().splitlines():
        if line.startswith('0::'):
            return line[3:]
    return None


class Registry:
    """Durable run records. A commit is a temp file, fsync, and rename.

    The live file's WAL, SHM, and rollback journal are checkpointed and removed
    before the rename. A crash after the rename must not leave the previous WAL
    beside the new file: SQLite would replay it onto the new bytes. A crash
    before the rename leaves the previous file, with its committed rows
    checkpointed into it.     A zero-length or truncated file is refused. The directory fsync is the
    barrier after the rename and before the file is reopened: if it fails the
    published file stays, and the error is RegistryDurabilityError. If the
    new file cannot be reopened, later calls raise RegistryIntegrityError until
    an open succeeds.
    """
    def __init__(self, directory: Path):
        require_posix()
        directory = Path(directory)
        _require_private_dir(directory)
        self.directory = directory
        self.path = directory / 'runs.sqlite3'
        self.lock = threading.RLock()
        self.closed = False
        self.db = None
        self._open_error = None
        self._dir_durable = False
        self._sweep_stale_temps()
        try:
            self.path.lstat()
        except FileNotFoundError:
            self._publish_new()
        else:
            self._assert_sound(self.path)
            # The name already on disk is not acknowledged until its directory
            # entry is durable.
            _sync_directory(self.directory)
        self._dir_durable = True
        try:
            self._reopen()
        except sqlite3.Error as exc:
            raise RegistryIntegrityError('registry is not open') from exc
        self._seal_files()

    def _temp_path(self):
        return self.directory / f'.runs.sqlite3.tmp-{os.getpid()}-{threading.get_ident()}'

    def _discard(self, tmp: Path):
        for suffix in ('', '-journal', '-wal', '-shm'):
            try:
                os.unlink(f'{tmp}{suffix}')
            except FileNotFoundError:
                pass

    def _sweep_stale_temps(self):
        """Remove temp copies left by a process that no longer exists.

        A live pid's temp file may belong to an in-flight write and is kept.
        """
        try:
            entries = list(self.directory.iterdir())
        except OSError:
            log.warning('could not list registry temps in %s', self.directory, exc_info=True)
            return
        own = os.getpid()
        for entry in entries:
            match = _TEMP_NAME.fullmatch(entry.name)
            if match is None:
                continue
            pid = int(match.group(1))
            if pid == own or not _pid_is_gone(pid):
                continue
            try:
                info = entry.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            try:
                os.unlink(entry)
            except FileNotFoundError:
                pass
            except OSError:
                log.warning('could not remove stale registry temp %s', entry, exc_info=True)

    def _seal_files(self):
        """Force 0600 on the registry and any sqlite sidecar. umask does not apply."""
        for entry in self.directory.iterdir():
            name = entry.name
            if name != 'runs.sqlite3' and not name.startswith('runs.sqlite3-'):
                continue
            info = entry.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise RegistryIntegrityError('torn or partial registry')
            if stat.S_ISREG(info.st_mode):
                os.chmod(entry, 0o600)

    def _open_temp(self):
        tmp = self._temp_path()
        self._discard(tmp)
        _create_private_file(tmp)
        dest = sqlite3.connect(tmp, check_same_thread=False, isolation_level=None)
        dest.execute('PRAGMA synchronous=FULL')
        # No rollback journal and no WAL sidecar. The temp file is discarded
        # unless the publish below renames it, so a crash cannot tear the live file.
        dest.execute('PRAGMA journal_mode=OFF')
        return tmp, dest

    def _require_intact(self, conn):
        verdict = conn.execute('PRAGMA integrity_check').fetchone()
        if not verdict or verdict[0] != 'ok':
            raise RegistryIntegrityError('refusing to publish a registry that failed integrity_check')

    def _publish(self, tmp: Path):
        """Fsync the temp file and rename it onto the live registry.

        The caller fsyncs the directory before it reopens the new file. A
        failure there must not discard bytes the rename already published.
        """
        _fsync_file(tmp)
        os.replace(tmp, self.path)

    def _require_dir_durable(self):
        """Retry a directory fsync that an earlier publish left unfinished.

        A read, a sweep, a start, and a stop all wait on this. None of them
        returns until the directory fsync succeeds.
        """
        if self._dir_durable:
            return
        _sync_directory(self.directory)
        self._dir_durable = True

    def _publish_new(self):
        tmp, dest = self._open_temp()
        published = False
        try:
            dest.execute('BEGIN IMMEDIATE')
            dest.execute(_RUNS_TABLE)
            dest.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            dest.execute('COMMIT')
            if dest.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
                dest.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
            self._require_intact(dest)
            dest.close()
            dest = None
            # Nothing is live at this name yet. Remove a journal that SQLite
            # would replay onto the file this rename is about to publish.
            self._drop_live_sidecars()
            if not self._journals_gone():
                raise RegistryIntegrityError('registry journal was not removed before publish')
            self._publish(tmp)
            published = True
            _sync_directory(self.directory)
        except BaseException:
            if dest is not None:
                dest.close()
            if not published:
                self._discard(tmp)
            raise

    def _assert_sound(self, path: Path):
        """Refuse a partial file. Never let sqlite treat one as a new database."""
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RegistryIntegrityError('torn or partial registry')
        if info.st_uid != os.getuid():
            raise PermissionError('Registry file must be operator-owned mode 0600')
        if info.st_size < 100:
            raise RegistryIntegrityError('torn or partial registry')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fchmod(fd, 0o600)
            header = os.read(fd, 16)
        finally:
            os.close(fd)
        if header != b'SQLite format 3\x00':
            raise RegistryIntegrityError('torn or partial registry')
        uri = 'file:' + urllib.parse.quote(path.resolve().as_posix(), safe='/') + '?mode=ro'
        try:
            conn = sqlite3.connect(uri, uri=True)
        except sqlite3.DatabaseError as exc:
            raise RegistryIntegrityError('torn or partial registry') from exc
        try:
            try:
                verdict = conn.execute('PRAGMA integrity_check').fetchone()
            except sqlite3.DatabaseError as exc:
                raise RegistryIntegrityError('torn or partial registry') from exc
            if not verdict or verdict[0] != 'ok':
                raise RegistryIntegrityError('torn or partial registry')
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            if version != SCHEMA_VERSION:
                if version == 0:
                    raise RegistryIntegrityError('torn or partial registry')
                raise RuntimeError(f'Unknown registry schema {version}; refusing to guess')
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'").fetchone()
            if table is None:
                raise RegistryIntegrityError('torn or partial registry')
        finally:
            conn.close()

    def _drop_live_sidecars(self):
        """Unlink journals beside the live name. A missing file is not an error."""
        for suffix in ('-journal', '-wal', '-shm'):
            try:
                os.unlink(self.directory / f'runs.sqlite3{suffix}')
            except FileNotFoundError:
                pass
            except OSError:
                # The caller checks the names are actually gone.
                pass

    def _journals_gone(self):
        for suffix in ('-journal', '-wal', '-shm'):
            if (self.directory / f'runs.sqlite3{suffix}').exists():
                return False
        return True

    def _restore_open(self):
        """Reopen the file that is still live. A failed reopen stays typed."""
        if self.closed or self.db is not None:
            return
        self._ensure_open()

    def _checkpoint_and_drop_journals(self):
        """Checkpoint the live database and remove its journals before rename.

        SQLite replays ``runs.sqlite3-wal`` onto whatever inode occupies that
        name. Checkpoint first so a crash after the journals are gone, and
        before the rename, still has every committed row in the old file.
        """
        conn = self.db
        if conn is not None:
            try:
                conn.execute('PRAGMA query_only=OFF')
                row = conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            except sqlite3.Error as exc:
                try:
                    conn.execute('PRAGMA query_only=ON')
                except sqlite3.Error:
                    pass
                raise RegistryIntegrityError('registry checkpoint failed') from exc
            if row is None or row[0]:
                try:
                    conn.execute('PRAGMA query_only=ON')
                except sqlite3.Error:
                    pass
                raise RegistryIntegrityError('registry checkpoint did not finish')
            try:
                conn.close()
            finally:
                self.db = None
        self._drop_live_sidecars()
        if not self._journals_gone():
            try:
                self._restore_open()
            except RegistryIntegrityError:
                pass
            raise RegistryIntegrityError('registry journal was not removed before publish')

    def _reopen(self, drop_sidecars=False):
        previous = self.db
        if previous is not None:
            previous.close()
            self.db = None
        if drop_sidecars:
            self._drop_live_sidecars()
        try:
            conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('PRAGMA query_only=ON')
        except sqlite3.Error as exc:
            self.db = None
            self._open_error = exc
            raise
        self.db = conn
        self._open_error = None

    def _ensure_open(self):
        """Return with a live connection, or raise RegistryIntegrityError.

        A publish whose directory fsync has not finished is not readable yet.
        Reopening the file without that fsync would let a sweep act on a Stop
        that is not crash-durable.
        """
        if self.closed:
            raise RuntimeError('Registry closed')
        if self.db is None:
            try:
                self._reopen()
            except sqlite3.Error as exc:
                raise RegistryIntegrityError('registry is not open') from exc
        self._require_dir_durable()

    @contextmanager
    def _write(self):
        """Apply one change on a copy, then publish it with fsync and rename."""
        with self.lock:
            self._ensure_open()
            self._require_dir_durable()
            tmp, dest = self._open_temp()
            published = False
            try:
                self.db.backup(dest)
                # backup copies the source journal mode (WAL on an older registry).
                # Switch the copy to a single file before the rename.
                dest.execute('PRAGMA journal_mode=OFF')
                dest.execute('PRAGMA synchronous=FULL')
                dest.execute('BEGIN IMMEDIATE')
                try:
                    yield dest
                    dest.execute('COMMIT')
                except BaseException:
                    try:
                        dest.execute('ROLLBACK')
                    except sqlite3.Error:
                        pass
                    raise
                if dest.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
                    dest.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
                self._require_intact(dest)
                dest.close()
                dest = None
                self._checkpoint_and_drop_journals()
                try:
                    self._publish(tmp)
                except BaseException:
                    self._restore_open()
                    raise
                published = True
                # Barrier: the rename is visible. Do not reopen, and do not
                # return, until the directory entry is durable.
                try:
                    _sync_directory(self.directory)
                except RegistryDurabilityError:
                    self._dir_durable = False
                    raise
                self._dir_durable = True
                try:
                    self._reopen()
                except sqlite3.Error as exc:
                    self.db = None
                    self._open_error = exc
                    raise RegistryIntegrityError('registry reopen failed') from exc
                self._seal_files()
            except BaseException:
                if dest is not None:
                    dest.close()
                if not published:
                    self._discard(tmp)
                raise

    def add(self, run_id, boot_id):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        now = time.time()
        with self._write() as db:
            db.execute('INSERT INTO runs VALUES (?, ?, 0, ?, ?, ?, ?, ?)',
                       (run_id, f'recursion-run-{run_id}.service', 'starting',
                        boot_id, '', now, now))
        return self.get(run_id)

    def all(self):
        with self.lock:
            self._ensure_open()
            rows = self.db.execute('SELECT run_id, unit, stop, state, boot_id, detail '
                                   'FROM runs ORDER BY run_id').fetchall()
        return [Run(a, b, bool(c), d, e, f) for a, b, c, d, e, f in rows]

    def get(self, run_id):
        with self.lock:
            self._ensure_open()
            row = self.db.execute('SELECT run_id, unit, stop, state, boot_id, detail '
                                  'FROM runs WHERE run_id=?', (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        a, b, c, d, e, f = row
        return Run(a, b, bool(c), d, e, f)

    def request_stop(self, run_id):
        """Durable Stop intent. Terminal runs keep their state; the intent is still recorded."""
        with self._write() as db:
            cursor = db.execute(
                "UPDATE runs SET stop=1, updated=?, state=CASE WHEN state IN "
                "('terminated', 'lost_reboot') THEN state ELSE 'stopping' END "
                "WHERE run_id=?", (time.time(), run_id))
            if cursor.rowcount != 1:
                raise KeyError(run_id)

    def state(self, run_id, value, detail=''):
        """Record an observation. A terminal state is never overwritten.

        B14: a run with a recorded Stop is never written as running, even by a caller
        holding a Run read before the Stop committed; a live unit becomes stopping.
        """
        with self._write() as db:
            db.execute("UPDATE runs SET state=CASE WHEN stop=1 AND ?='running' "
                       "THEN 'stopping' ELSE ? END, detail=?, updated=? WHERE run_id=? "
                       "AND state NOT IN ('terminated', 'lost_reboot')",
                       (value, value, detail[:ROW_DETAIL_MAX], time.time(), run_id))

    # Control-API run records (CSL-798 record shape), one JSON document per run. They share
    # this file and its publish discipline, so a control record and the run row it belongs
    # to are covered by the same fsync, rename and directory-fsync barrier. The table is
    # additive: SCHEMA_VERSION stays 1 and a daemon that predates it ignores the table.
    def control_put(self, run_id, document):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        if not isinstance(document, str):
            raise ValueError('control record must be a JSON string')
        with self._write() as db:
            db.execute(_CONTROL_TABLE)
            db.execute('INSERT OR REPLACE INTO control_runs VALUES (?, ?)', (run_id, document))

    def control_all(self):
        """Every stored control record as (run_id, JSON text). No table yet is no records."""
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='control_runs'").fetchone()
            if table is None:
                return []
            return self.db.execute('SELECT run_id, record FROM control_runs ORDER BY run_id').fetchall()

    def control_identity(self, run_id):
        """``(recorded, cgroup)`` for ``run_id``, from one read: whether a control record exists at
        all, and the cgroup path it carries (None when it records none).

        A record that cannot be read as one raises ValueError: that is not "no cgroup".
        """
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='control_runs'").fetchone()
            if table is None:
                return False, None
            row = self.db.execute('SELECT record FROM control_runs WHERE run_id=?', (run_id,)).fetchone()
        if row is None:
            return False, None
        record = json.loads(row[0])
        group = record.get('cgroup') if isinstance(record, dict) else False
        if group is None or group == '':
            return True, None
        if not isinstance(group, str):
            raise ValueError('control record carries no readable cgroup')
        return True, group

    def run_init_put(self, run_id, pid, start, kind='pidns', ended=''):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        if not isinstance(pid, int) or pid <= 0 or not isinstance(start, str) or not start.isdigit():
            raise ValueError('run init')
        if kind not in INIT_KINDS:
            raise ValueError('run init kind')
        if not isinstance(ended, str):
            raise ValueError('run init end')
        with self._write() as db:
            db.execute(_INIT_TABLE)
            db.execute('INSERT OR REPLACE INTO run_inits (run_id, pid, start, kind, ended) VALUES (?, ?, ?, ?, ?)',
                       (run_id, pid, start, kind, ended))

    def run_init(self, run_id):
        """``(pid, start, kind)`` of ``run_id``'s recorded first process, or None when it has none."""
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='run_inits'").fetchone()
            if table is None:
                return None
            row = self.db.execute('SELECT pid, start, kind FROM run_inits WHERE run_id=?', (run_id,)).fetchone()
        return None if row is None else (int(row[0]), str(row[1]), str(row[2]))

    def run_held_put(self, run_id, members):
        """Put ``members`` (pairs of pid and start time) on record as held under ``run_id``'s Stop."""
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        rows = [(run_id, pid, start) for pid, start in members]
        if not all(isinstance(pid, int) and pid >= 0 and isinstance(start, str) and start.isdigit()
                   for _, pid, start in rows):
            raise ValueError('run held')
        if not rows:
            return
        with self._write() as db:
            db.execute(_HELD_TABLE)
            db.executemany('INSERT OR IGNORE INTO run_held VALUES (?, ?, ?)', rows)

    def run_held(self, run_id):
        """The pairs of pid and start time on record as held under ``run_id``'s Stop (pid 0: a walk was made)."""
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='run_held'").fetchone()
            if table is None:
                return []
            rows = self.db.execute('SELECT pid, start FROM run_held WHERE run_id=? ORDER BY rowid',
                                   (run_id,)).fetchall()
        return [(int(pid), str(start)) for pid, start in rows]

    def run_init_ended(self, run_id):
        """The path of the file ``run_id``'s first process writes when it ends on its own, or ''."""
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='run_inits'").fetchone()
            if table is None:
                return ''
            row = self.db.execute('SELECT ended FROM run_inits WHERE run_id=?', (run_id,)).fetchone()
        return '' if row is None else str(row[0])

    def control_cgroup(self, run_id):
        """The cgroup path ``run_id``'s control record carries, or None when it records none.

        A record that cannot be read as one raises ValueError: that is not "no cgroup".
        """
        return self.control_identity(run_id)[1]

    def close(self):
        with self.lock:
            if not self.closed:
                self.closed = True
                if self.db is not None:
                    self.db.close()
                    self.db = None


class UnitNotLoaded(subprocess.SubprocessError):
    """systemctl stop reported the unit as not loaded (exit 5, "Unit <unit> not loaded.")."""
    def __init__(self, unit):
        super().__init__(f'Unit {unit} not loaded')
        self.unit = unit


class ServiceManager(Protocol):
    def start(self, unit: str, argv: list[str]) -> None: ...
    def stop(self, unit: str) -> None:
        """Stop and wait for inactive. Raises UnitNotLoaded only for systemd's not-loaded error."""
        ...
    def observe(self, unit: str) -> str:
        """Return running, empty (positively observed ended), gone (not loaded), or unknown."""
        ...
    def processes_gone(self, unit: str) -> bool:
        """True only when this manager attests that no process of the unit is still alive."""
        ...
    def owned_units(self) -> set[str]: ...


class Daemon:
    def __init__(self, registry: Registry, manager: ServiceManager,
                 boot_id: Callable[[], str | None] = read_boot_id,
                 clock: Callable[[], float] = time.monotonic, walk_rounds: int | None = None,
                 held_max: int | None = None, mark_resend_every_s: float | None = None,
                 mark_resend_for_s: float | None = None, run_isolation: str | None = None):
        """``walk_rounds``, ``held_max``, ``mark_resend_every_s`` and ``mark_resend_for_s`` are the person's settings
        rows of those names under ``stop.``; ``run_isolation`` is the row ``run.isolation``, which the launchers this
        daemon serves read here (None: their shipped default)."""
        require_posix()
        self.run_isolation = run_isolation
        self.walk_rounds = WALK_ROUNDS if walk_rounds is None else walk_rounds
        self.held_max = HELD_MAX if held_max is None else held_max
        self.mark_resend_every_s = MARK_RESEND_EVERY_S if mark_resend_every_s is None else mark_resend_every_s
        self.mark_resend_for_s = MARK_RESEND_FOR_S if mark_resend_for_s is None else mark_resend_for_s
        self.registry, self.manager, self.boot_id = registry, manager, boot_id
        self.lock = threading.RLock()
        self.closed = False
        self.clock = clock
        self._stop_resend = {}  # run_id -> (not before, wait) after a stop request that failed
        self._inits = {}  # run_id -> pidfd of the run's recorded init, held while it lives
        # run_id -> {pid: pidfd} of every member of a subreaper run's tree seen under its Stop, and the
        # runs whose walk could not be finished. Held until the confirm step sees each one gone.
        self._trees = {}
        self._tree_unread = set()
        self._tree_full = set()  # runs whose walk stopped at the held bound
        # Runs whose tree was walked to its end while their first process lived, under the Stop; runs whose walk
        # passed the bound instead; why a run's Stop cannot be confirmed; how many members Stop ended.
        self._walked = set()
        self._bound = set()
        self._unconfirmed = {}
        self._unknowable = set()  # runs whose whole tree no later look can know: the answer stays not confirmed
        self._marked = set()  # runs this daemon put on record as walked under their Stop
        self._loaded = {}  # run_id -> whether an earlier daemon put the run on record as walked (read once)
        self._ended_count = {}
        # Runs whose first process this daemon found gone when it first bound their mark channel (it ended before
        # this daemon listened), and runs whose chase could not run while their first process lived.
        self._unheard = set()
        self._unchased = set()
        # The mark channels: run_id -> the daemon's end, held while the run's first process lives, and the recorded
        # (pid, start) of that process, the one sender whose mark is taken. A thread of their own reads them, never
        # under the daemon's lock: a Stop holds it while the unit's stop waits for the first process, which waits
        # for the answer to its mark.
        self._mark_lock = threading.Lock()
        self._marks = {}
        self._mark_ids = {}
        self._clean = set()  # runs whose recorded first process the kernel named as the sender of the clean mark
        self._mark_looked = set()  # runs this daemon looked at to bind their channel again
        self._mark_thread = None
        self._mark_wake = None
        self._mark_stop = False

    def _open(self):
        if self.closed:
            raise RuntimeError('Daemon closed')

    def start(self, run_id, argv):
        with self.lock:
            self._open()
            boot = self.boot_id()
            if boot is None:
                raise RuntimeError('boot_id unreadable; refusing a run that reboot could not reconcile')
            run = self.registry.add(run_id, boot)
            try:
                self.manager.start(run.unit, argv)
            except BaseException as exc:
                # Keep the original launch error; the record says unknown, never terminated.
                try:
                    self._reconcile(self.registry.get(run_id), f'launch error: {type(exc).__name__}')
                except Exception:
                    log.exception('reconcile after launch failure of %s failed', run_id)
                raise
            self._reconcile(self.registry.get(run_id))
            return self.registry.get(run_id)

    def stop(self, run_id, *, cgroup=None):
        """Record the Stop, send it and return the run's record.

        ``cgroup`` is the path the caller will name in its receipt. It is walked beside the one on
        the control record, which a launch whose record was never written does not have.
        """
        with self.lock:
            self._open()
            self.registry.request_stop(run_id)
            self._rebind_mark(run_id)  # a daemon started again hears the first process that ends under this Stop
            # Before the unit is stopped: the stop ends the first process, and with it the knowledge of
            # what it adopted outside the unit. This first walk stops what it finds outside the unit and does not
            # count toward 'stopped': members inside the unit can still fork and move. The chase then freezes the
            # unit and walks again, and only that walk counts.
            self._hold_tree(run_id, cgroup)
            self._chase(run_id, cgroup)
            self._reconcile(self.registry.get(run_id), send_stop=True, cgroup=cgroup)
            return self.registry.get(run_id)

    def reconcile(self, run_id, *, cgroup=None):
        """Observe one run now and return its record. Raises KeyError for an unknown id.

        ``cgroup`` is walked as in ``stop``.
        """
        with self.lock:
            self._open()
            self._let_go_of_ended_inits()
            self._rebind_mark(run_id)
            if self.registry.get(run_id).stop_requested:
                self._hold_tree(run_id, cgroup, counted=True)  # while the first process lives, what it adopted since
            self._reconcile(self.registry.get(run_id), cgroup=cgroup)
            return self.registry.get(run_id)

    def cgroup_clear(self, run_id, cgroup):
        """Walk ``cgroup`` now, for a run with a recorded Stop. Raises KeyError for an unknown id.

        True: the path is absent or empty. False: a process is still alive in it. None: that
        cannot be told (no Stop is recorded for the run, the path does not name the run's unit,
        the manager cannot walk, or the walk could not be finished).

        The run's row says what was seen of its unit and of the cgroup on its control record. It
        can read ``terminated`` without this path ever having been looked at: a launch whose
        control record never got its cgroup has none recorded, and a sweep or a fence that replays
        its Stop on a unit systemd has forgotten finds no path to walk. A Stop receipt names a
        cgroup, so the kill tree asks here about that very path before it answers ``stopped``.
        What is alive there is killed, as in every walk under a recorded Stop.
        """
        with self.lock:
            self._open()
            run = self.registry.get(run_id)
            if not run.stop_requested:
                return None  # the walk kills what it finds: never without a recorded Stop
            clear = self._walk_cgroups(run, [cgroup])
            if clear is True:
                # A process the run started may be outside the unit: under 'namespaces' moved there by
                # something outside the run, and still in the run's pid namespace, which ends with its
                # first process; under 'unit_only' moved by the run itself, and held from that process's tree.
                clear = self.init_cleared(run_id, cgroup)
            return clear

    def _let_go_of_ended_inits(self):
        """Close the pidfd of every first process that has ended. Under the lock.

        A run that ends without a Stop never reaches the confirm step, so its handle is let go here, on
        the next launch or look. A later Stop reads the record again by pid and start time.
        """
        for run_id, fd in list(self._inits.items()):
            if select.select([fd], [], [], 0)[0]:
                self._take_mark(run_id)  # before the handle goes: the mark of the process it named
                os.close(self._inits.pop(run_id))

    def record_init(self, run_id, pid, start, cgroup, kind='pidns', mark=None):
        """Put the first process of a run on record and hold a pidfd of it.

        engine_exec reports it before the engine exists. It may already have ended (an engine that
        exits at once, with nothing left): it is put on record as gone. Refused (OSError) when a
        process alive under that number has another start time, and, for a 'pidns' first process
        (which cannot leave the unit), when it is not inside ``cgroup``.

        ``mark`` is the daemon's end of the run's mark channel (``bind_mark``); the daemon holds it from here on,
        takes from it only a mark the kernel names ``pid`` with ``start`` as the sender of, and closes it.
        """
        with self.lock:
            self._open()
            self._let_go_of_ended_inits()
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                fd = None
            try:
                now = None if fd is None else proc_start(pid)
                if now is not None and now != start:
                    raise OSError(errno.ESRCH, 'the reported init is not alive with that start time')
                if now is not None and kind == 'pidns':
                    group = proc_cgroup(pid)
                    if not group or not (group == cgroup or group.startswith(cgroup + '/')):
                        raise OSError(errno.ESRCH, 'the reported init is not inside the run unit')
                self.registry.run_init_put(run_id, pid, start, kind)
            except BaseException:
                if fd is not None:
                    os.close(fd)
                if mark is not None:
                    mark.close()
                raise
            self._mark_looked.add(run_id)
            self._hold_mark(run_id, mark, pid, start)
            if now is None and fd is not None:
                os.close(fd)
                fd = None
            if now is None:
                self._take_mark(run_id)
            old = self._inits.pop(run_id, None)
            if old is not None:
                os.close(old)
            if fd is not None:
                self._inits[run_id] = fd

    def _group_of(self, run_id, cgroup):
        """The run unit's cgroup: the path a Stop brought, else the one on the control record, else None."""
        if cgroup:
            return cgroup
        try:
            return self.registry.control_cgroup(run_id)
        except (KeyError, ValueError):
            return None

    @staticmethod
    def _outside(pid, groups):
        """Whether ``pid`` is under none of ``groups`` (the run unit's cgroup and the first process's own). False
        when none is known; True when the process's own cgroup cannot be read (it is held by its pidfd: it is the
        run's own)."""
        if not groups:
            return False
        try:
            mine = proc_cgroup(pid)
        except OSError:
            return True
        return not mine or not any(mine == group or mine.startswith(group + '/') for group in groups)

    def _walk(self, run_id, roots, groups, stop_all):
        """Walk a subreaper run's tree from ``roots`` (pid -> a pidfd the caller holds) and from every live member
        held, round after round, until a round finds no member that is not held yet. A number a member's list of
        children gives is held only once the process opened by it is proven that member's child, or a child of
        another live member or root (``_proven_child``): a number used again by a process the run did not start is
        let go, and nothing is done to that process. Each member is held by a pidfd as it is found; at the end of each
        round every live member outside the unit (with ``stop_all``, every live member) is stopped (SIGSTOP), so that
        it can start nothing more while it waits to be ended. True: a round found nothing new. False: the person's
        bound (``walk_rounds``) passed first. None: a walk could not be finished. Under the lock."""
        held = self._trees.setdefault(run_id, {})
        found = []
        try:
            return self._walk_rounds(run_id, roots, groups, stop_all, held, found)
        finally:
            self._keep_held(run_id, found)

    def _keep_held(self, run_id, found):
        """Put what a walk found on the durable record, so that a daemon started again can end it: each member with
        the start time read while it was proven (a number read again later can name another process)."""
        try:
            self.registry.run_held_put(run_id, list(found))
        except Exception:  # noqa: BLE001 - this daemon still holds them; only a restart would lose them
            log.exception('what Stop holds of run %s could not be put on record', run_id)

    def _walk_rounds(self, run_id, roots, groups, stop_all, held, found):
        for _ in range(self.walk_rounds):
            for pid, fd in list(held.items()):
                if _ended(fd):  # seen ended: its handle is let go at once
                    os.close(held.pop(pid))
            new = False
            todo = list(roots) + [pid for pid, fd in held.items() if not _ended(fd)]
            seen = set(todo)
            try:
                while todo:
                    for child in proc_children(todo.pop()):
                        if child in seen:
                            continue
                        if child in held:
                            seen.add(child)
                            todo.append(child)
                            continue
                        if len(held) >= self.held_max:
                            log.warning('the walk of run %s stopped at the held bound (%d)', run_id, self.held_max)
                            self._tree_full.add(run_id)
                            self._tree_unread.add(run_id)
                            return None
                        try:
                            fd = os.pidfd_open(child)
                        except ProcessLookupError:
                            continue
                        try:
                            start = _proven_child(fd, child, held, roots)
                        except BaseException:
                            os.close(fd)
                            raise
                        if start is None:  # ended, or the number names no child of the run now: nothing to hold
                            os.close(fd)
                            continue
                        seen.add(child)
                        todo.append(child)
                        held[child] = fd
                        found.append((child, start))
                        new = True
            except OSError:
                log.exception('the walk of the tree of run %s could not be finished', run_id)
                self._tree_unread.add(run_id)
                return None
            for pid, fd in held.items():
                if not _ended(fd) and (stop_all or self._outside(pid, groups)):
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGSTOP)
                    except OSError:
                        pass
            if not new:
                return True
        return False

    def _hold_tree(self, run_id, cgroup=None, counted=False):
        """While a subreaper run's first process lives, walk its tree to its end (``_walk``) and hold every member.
        Not ``counted``: members outside the unit are stopped; members inside it are left to the unit's own stop
        (its interrupt first), so they can still fork and move, and the walk does not count toward 'stopped'.
        ``counted``: every member is stopped (the unit is frozen by the chase, or its stop has already been sent),
        a first process outside the unit is stopped too, and a walk that finds nothing new counts. A walk that
        passes the bound takes back any walk that counted. Under the lock."""
        recorded = self.registry.run_init(run_id)
        if recorded is None or recorded[2] != 'subreaper':
            return
        pid, start, _ = recorded
        try:
            alive, first = self._init_alive(run_id, pid, start)
        except OSError:
            alive = None
        if alive is not True:
            return
        self._load_held(run_id)
        if run_id not in self._marked:
            try:
                self.registry.run_held_put(run_id, [(0, '0')])
                self._marked.add(run_id)
            except Exception:  # noqa: BLE001
                log.exception('the walk of run %s could not be put on record', run_id)
        # A walk that counts stops every member: nothing is inside for it, and a first process the run moved out of
        # the unit is stopped and walked like any member. The walk before the stop, which does not count, leaves
        # members in the unit and in the first process's own cgroup to the unit's interrupt.
        group = self._group_of(run_id, cgroup)
        try:
            own = proc_cgroup(pid)
        except OSError:
            own = None
        if _ended(first):
            own = None  # the number may name another process now: only what was read while it lived counts
        groups = tuple(g for g in (group, own) if g)
        if counted and group and self._outside(pid, (group,)):
            fd = self._inits.get(run_id)
            if fd is not None:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGSTOP)
                except OSError:
                    pass
        outcome = self._walk(run_id, {pid: first}, groups, stop_all=counted)
        if outcome is True and counted:
            self._walked.add(run_id)
            self._bound.discard(run_id)
        elif outcome is False:
            self._bound.add(run_id)
            self._walked.discard(run_id)

    def _chase(self, run_id, cgroup=None):
        """Before the unit's stop of a subreaper run whose first process lives: give the run the unit's one
        interrupt and its grace (the manager's ``interrupt``: the unit's own KillSignal and TimeoutStopSec), freeze
        the unit's cgroup so that nothing in it can fork or move, walk the first process's tree to its end with
        every member stopped (a walk that counts), end what is held from the leaves, and thaw the unit; only then
        does the unit's stop end the first process. Where the unit cannot be frozen, the answer is that Stop could
        not confirm the run ended, never 'stopped'. Under the lock."""
        recorded = self.registry.run_init(run_id)
        if recorded is None or recorded[2] != 'subreaper':
            return
        pid, start, _ = recorded
        try:
            alive, _ = self._init_alive(run_id, pid, start)
        except OSError:
            alive = None
        if alive is not True:
            return
        group = self._group_of(run_id, cgroup)
        interrupt, freeze, thaw = (getattr(self.manager, name, None) for name in ('interrupt', 'freeze', 'thaw'))
        if not (group and callable(interrupt) and callable(freeze) and callable(thaw)):
            self._unchased.add(run_id)
            return  # no unit to chase: no walk counts until the unit's stop was sent (Daemon.init_cleared)
        try:
            sent = interrupt(self.registry.get(run_id).unit, group, pid)
        except Exception:  # noqa: BLE001 - the unit's own stop still interrupts; no walk of this one counts
            log.exception('the interrupt of run %s could not be sent', run_id)
            self._unchased.add(run_id)
            return
        if sent is not True:
            self._unchased.add(run_id)
            return  # the unit has no cgroup on this host: nothing in it to interrupt or to freeze
        try:
            frozen = freeze(group)
        except Exception:  # noqa: BLE001
            log.exception('the unit of run %s could not be frozen', run_id)
            frozen = False
        try:
            if frozen is True:
                self._hold_tree(run_id, cgroup, counted=True)
                self._end_held(run_id)
            else:
                self._unconfirm(run_id, WHY_UNFROZEN, unknowable=True)
        finally:
            try:
                thaw(group)
            except Exception:  # noqa: BLE001 - the unit's stop still ends what is in it
                log.exception('the unit of run %s could not be thawed', run_id)

    def _end_held(self, run_id):
        """End every live member held for ``run_id`` from the leaves of what was seen (SIGKILL by pidfd) and wait
        the recorded kill wait for them. Under the lock."""
        held = self._trees.get(run_id, {})
        live = [pid for pid, fd in reversed(list(held.items())) if not _ended(fd)]
        for pid in live:
            try:
                signal.pidfd_send_signal(held[pid], signal.SIGKILL)
            except OSError:
                pass
        wait = getattr(self.manager, 'recorded_kill_wait_s', RECORDED_KILL_WAIT_S)
        deadline = time.monotonic() + wait
        while True:
            left_now = [pid for pid in live if not _ended(held[pid])]
            left = deadline - time.monotonic()
            if not left_now or left <= 0:
                break
            select.select([held[pid] for pid in left_now], [], [], left)
        self._ended_count[run_id] = self._ended_count.get(run_id, 0) + len(live) - len(left_now)
        return left_now

    def _unconfirm(self, run_id, why, unknowable=True):
        """Keep why ``run_id``'s Stop cannot be confirmed, log it, and answer None (not stopped). What Stop holds of
        the run is ended first and every handle of it let go. The answer stays: no later look of this daemon makes
        the whole run known (Daemon.stop_unconfirmed), and the first reason is the one kept, also the one a daemon
        before this one put on the run's row (``_carry_unconfirmed``)."""
        if run_id in self._trees:
            self._end_held(run_id)
            self._release(run_id)
        self._carry_unconfirmed(run_id)
        if run_id in self._unknowable:
            return None
        self._unknowable.add(run_id)
        words = unconfirmed_words(why, self._ended_count.get(run_id, 0))
        log.warning('run %s: %s', run_id, words)
        self._unconfirmed[run_id] = words
        return None

    def _carry_unconfirmed(self, run_id):
        """A Stop of ``run_id`` that a daemon before this one answered as not confirmed stays so, with its first
        reason: the words on the run's row are taken back as they are, so a daemon started again never re-words them
        or turns them into 'stopped'. Under the lock."""
        if run_id in self._unknowable:
            return
        try:
            detail = self.registry.get(run_id).detail
        except KeyError:
            return
        if detail.startswith(UNCONFIRMED_HEAD):
            self._unknowable.add(run_id)
            self._unconfirmed[run_id] = detail

    def _release(self, run_id):
        """Let go of every handle Stop holds of ``run_id``'s members. Under the lock."""
        for fd in self._trees.pop(run_id, {}).values():
            os.close(fd)

    def stop_unconfirmed(self, run_id):
        """Why Stop cannot confirm that every process of ``run_id`` has ended, or None. Once set, no later look
        makes the run known: the answer is not confirmed, never stopped, and these words say what the person can
        do."""
        with self.lock:
            return self._unconfirmed.get(run_id) if run_id in self._unknowable else None

    def _tree_cleared(self, run_id):
        """End every held member of a subreaper run's tree, once its first process is gone. True once a look finds
        nothing alive. Each round stops every live member and what it started since (``_walk``), ends them from the
        leaves of what is seen (SIGKILL by pidfd), waits the recorded kill wait and looks again, until a look
        finds nothing alive or the person's bound (``walk_rounds``) passes. Under the lock."""
        held = self._trees.get(run_id, {})
        wait = getattr(self.manager, 'recorded_kill_wait_s', RECORDED_KILL_WAIT_S)
        for _ in range(self.walk_rounds):
            outcome = self._walk(run_id, {}, (), stop_all=True) if held else True
            held = self._trees.get(run_id, {})  # the walk let go of what it saw ended
            if outcome is None:
                return self._unconfirm(run_id, self._why_unread(run_id))
            live = [pid for pid, fd in reversed(list(held.items())) if not _ended(fd)]
            if not live:
                if outcome is True:
                    break
                return self._unconfirm(run_id, WHY_BOUND.format(rounds=self.walk_rounds))
            for pid in live:
                try:
                    signal.pidfd_send_signal(held[pid], signal.SIGKILL)
                except OSError:
                    pass
            deadline = time.monotonic() + wait
            while True:
                left_now = [pid for pid in live if not _ended(held[pid])]
                left = deadline - time.monotonic()
                if not left_now or left <= 0:
                    break
                select.select([held[pid] for pid in left_now], [], [], left)
            self._ended_count[run_id] = self._ended_count.get(run_id, 0) + len(live) - len(left_now)
            if left_now:
                return self._unconfirm(run_id, WHY_UNENDED.format(
                    left=len(left_now), pids=', '.join('process %d' % pid for pid in left_now)))
        else:
            return self._unconfirm(run_id, WHY_BOUND.format(rounds=self.walk_rounds))
        if run_id in self._tree_unread:
            return self._unconfirm(run_id, self._why_unread(run_id))
        self._release(run_id)
        return True

    def _why_unread(self, run_id):
        return WHY_HELD.format(held=self.held_max) if run_id in self._tree_full else WHY_UNREAD

    def _ended_clean(self, run_id):
        """Whether the run's first process (now gone) said, through its mark channel, that it ended on its own.
        Nothing the run can write or send is taken: a mark counts only when the kernel names the run's recorded first
        process as its sender, by its process id and by that process's start time, read while it waited for the
        answer (``_mark_refusal``). Possession of a channel is not the fence: a daemon started again binds the
        channel again and holds the same fence."""
        self._take_mark(run_id)
        with self._mark_lock:
            return run_id in self._clean

    def _hold_mark(self, run_id, mark, pid, start):
        """Hold ``mark`` as the run's channel, with the identity of the one sender whose mark is taken."""
        with self._mark_lock:
            old = self._marks.pop(run_id, None)
            self._mark_ids.pop(run_id, None)
            self._clean.discard(run_id)
            if old is not None:
                old.close()
            if mark is None:
                return
            self._marks[run_id] = mark
            self._mark_ids[run_id] = (pid, start)
            if self._mark_thread is None:
                self._mark_wake = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
                self._mark_thread = threading.Thread(target=self._mark_loop, name='recursion-stop-marks',
                                                     daemon=True)
                self._mark_thread.start()
            self._wake_marks()

    def _wake_marks(self):
        """Make the mark thread look at the channels again. Under the mark lock."""
        if self._mark_wake is not None:
            try:
                os.write(self._mark_wake[1], b'w')
            except OSError:
                pass  # already woken: the pipe holds a byte

    def _take_mark(self, run_id):
        """Let go of the run's mark channel once its first process is gone, and unlink its path. What the first
        process sent was read as it came (it waited for the answer); nothing that comes now is from it."""
        with self._mark_lock:
            mark = self._marks.pop(run_id, None)
            self._mark_ids.pop(run_id, None)
            if mark is None:
                return
            try:
                name = mark.getsockname()
            except OSError:
                name = None
            mark.close()
            self._wake_marks()
        if isinstance(name, str) and name:
            try:
                if stat.S_ISSOCK(os.lstat(name).st_mode):
                    os.unlink(name)
            except OSError:
                pass

    def _mark_loop(self):
        """The mark thread: read each channel as a datagram comes, until the daemon closes."""
        wake = self._mark_wake[0]
        while True:
            with self._mark_lock:
                if self._mark_stop:
                    return
                held = {mark.fileno(): (run_id, mark) for run_id, mark in self._marks.items()}
            try:
                ready = select.select([wake, *held], [], [])[0]
            except (OSError, ValueError):
                continue  # a channel was let go meanwhile: look again
            for fd in ready:
                if fd == wake:
                    try:
                        os.read(wake, 4096)
                    except OSError:
                        pass
                    continue
                run_id, mark = held[fd]
                with self._mark_lock:
                    if self._marks.get(run_id) is mark:
                        self._read_marks(run_id, mark)

    def _read_marks(self, run_id, mark):
        """Read every datagram waiting on a run's channel; take the clean mark only from the proven sender and
        answer it MARK_TAKEN; log every other one under MARK_REFUSED. Under the mark lock."""
        size = socket.CMSG_SPACE(struct.calcsize('3i'))
        while True:
            try:
                data, ancillary, _, sender = mark.recvmsg(64, size)
            except BlockingIOError:
                return
            except OSError:
                log.exception('the mark channel of run %s could not be read', run_id)
                return
            creds = None
            for level, kind, value in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(value) >= 12:
                    creds = struct.unpack('3i', value[:12])
            why = self._mark_refusal(run_id, data, creds)
            if why is not None:
                log.warning('%s: %s (run %s, sender %s)', MARK_REFUSED, why, run_id,
                            creds[0] if creds is not None else '-')
                continue
            self._clean.add(run_id)
            if sender:
                try:
                    mark.sendto(MARK_TAKEN, sender)
                except OSError:
                    pass  # it sends again, and is answered again

    def _mark_refusal(self, run_id, data, creds):
        """None when ``data`` is the clean mark and the kernel names the run's recorded first process as its sender:
        that process id, this user, and that process's start time read now (the sender waits for the answer, so a
        number used again by another process fails here). Else the reason it is refused. Under the mark lock."""
        if data != ENDED_CLEAN:
            return MARK_NOT_CLEAN
        if creds is None:
            return MARK_NO_CREDENTIALS
        pid, uid, _ = creds
        recorded = self._mark_ids.get(run_id)
        if recorded is None or not recorded[1]:
            return MARK_NO_START
        if pid != recorded[0] or uid != os.getuid():
            return MARK_ANOTHER_SENDER
        try:
            now = proc_start(pid)
        except OSError:
            now = None
        if now is None or now != recorded[1]:
            return MARK_START_TIME
        return None

    def _rebind_mark(self, run_id):
        """Once per daemon, for a live unit_only run whose channel this daemon does not hold: bind the channel again
        at its path in the state folder, so that a first process that ends clean after this daemon started is heard,
        under the same fence (the recorded process id and start time). A run whose record holds no start time is not
        bound: its answer stays not confirmed. Under the lock."""
        if run_id in self._mark_looked:
            return
        self._mark_looked.add(run_id)
        with self._mark_lock:
            if run_id in self._marks:
                return
        try:
            recorded = self.registry.run_init(run_id)
        except Exception:  # noqa: BLE001
            log.exception('the first process of run %s could not be read', run_id)
            return
        if recorded is None or recorded[2] != 'subreaper':
            return
        pid, start, _ = recorded
        if not start:
            log.warning('%s: %s (run %s)', MARK_REFUSED, MARK_NO_START, run_id)
            return
        try:
            if proc_start(pid) != start:
                self._unheard.add(run_id)  # its first process ended before this daemon listened for its mark
        except OSError:
            pass  # not known: the reason stays the one of a first process this daemon listened for
        mark = bind_mark(self.registry.directory / 'runs' / run_id)
        if mark is not None:
            self._hold_mark(run_id, mark, pid, start)

    def _close_marks(self):
        """End the mark thread and close every channel; the paths stay for a daemon started next to bind again."""
        with self._mark_lock:
            self._mark_stop = True
            for mark in self._marks.values():
                mark.close()
            self._marks.clear()
            self._mark_ids.clear()
            self._wake_marks()
            thread, self._mark_thread = self._mark_thread, None
        if thread is not None:
            thread.join()
        with self._mark_lock:
            if self._mark_wake is not None:
                for fd in self._mark_wake:
                    os.close(fd)
                self._mark_wake = None

    def _load_held(self, run_id):
        """Once per daemon: hold again every member an earlier daemon put on record under this Stop, alive with
        its start time. True when an earlier daemon put the run on record as walked."""
        if run_id in self._loaded:
            return self._loaded[run_id]
        held = self._trees.setdefault(run_id, {})
        earlier = False
        try:
            rows = self.registry.run_held(run_id)
        except Exception:  # noqa: BLE001
            log.exception('what Stop held of run %s could not be read', run_id)
            self._tree_unread.add(run_id)
            rows = []
        for pid, start in rows:
            if pid == 0:
                earlier = earlier or run_id not in self._marked
                continue
            if pid in held:
                continue
            try:
                fd = os.pidfd_open(pid)
            except OSError:
                continue  # gone
            try:
                now = proc_start(pid)
            except OSError:
                now = None
            if now != start:
                os.close(fd)  # gone, or the number names another process now
                continue
            held[pid] = fd
        self._loaded[run_id] = earlier
        return earlier

    def _first_gone(self, run_id):
        """A subreaper run's first process is gone, under its Stop. True only when nothing the run started can
        still live: every member held is ended, and either the tree was walked to its end while the first process
        lived, or the first process ended on its own (with no child left). Else the third answer. Under the lock."""
        self._carry_unconfirmed(run_id)
        earlier = self._load_held(run_id)
        cleared = self._tree_cleared(run_id)
        if run_id in self._unknowable:
            return None  # what is held is still ended above; what was not seen stays unknown
        if cleared is not True:
            return cleared
        if run_id in self._walked or self._ended_clean(run_id):
            self._unconfirmed.pop(run_id, None)  # a passing state of an earlier look: the run is known now
            return True
        if run_id in self._bound:
            return self._unconfirm(run_id, WHY_BOUND.format(rounds=self.walk_rounds), unknowable=True)
        if earlier:
            return self._unconfirm(run_id, WHY_RESTART, unknowable=True)
        return self._unconfirm(run_id, self._why_gone(run_id), unknowable=True)

    def _why_gone(self, run_id):
        """Why a subreaper run's first process, gone with no proof that it ended on its own, leaves the run not
        known: it ended before this daemon listened for its mark; or the unit's stop ended it before Stop could
        freeze and walk the unit; else it was ended by a process of the run or another one with the person's rights."""
        if run_id in self._unheard:
            return WHY_UNHEARD
        if run_id in self._unchased:
            return WHY_UNCHASED
        return WHY_FIRST_GONE

    def _ended_alone(self, run_id):
        """A subreaper run's first process is gone and no Stop was asked: True only where it ended on its own (its
        proven clean mark, sent when it had no child left), else the third answer, whose words say why. So the row of
        such a run says 'terminated' on that proof alone, never while a process the run moved out may live, with ONE
        road left as it was: a first process that ended without this daemon having heard its mark (``_unheard``:
        it was gone when this daemon first bound the run's channel) is still taken as ended here, as the daemon's
        restart has always reported it. That road is as wide as this: no daemon ran when it ended, or the daemon
        that listened then went away before its next look; a daemon cannot leave a record of a look it never had,
        and one that dies leaves none. Nothing proves that what the run moved out ended; a Stop of it answers that
        it could not confirm (``_first_gone``). Under the lock."""
        self._carry_unconfirmed(run_id)
        if run_id in self._unknowable:
            return None
        if self._ended_clean(run_id) or run_id in self._unheard:
            return True
        return self._unconfirm(run_id, self._why_gone(run_id))

    def _init_alive(self, run_id, pid, start):
        """(alive, pidfd): True, False, or None when that cannot be told. The pidfd may be None."""
        fd = self._inits.get(run_id)
        if fd is not None:
            if select.select([fd], [], [], 0)[0]:
                return False, fd  # the pidfd says exited
            return True, fd
        try:
            fd = os.pidfd_open(pid)
        except OSError as exc:
            return (False, None) if exc.errno == errno.ESRCH else (None, None)
        try:
            now = proc_start(pid)
        except OSError:
            os.close(fd)
            return None, None
        if now != start:
            os.close(fd)
            return False, None  # gone, or the number now names another process
        self._inits[run_id] = fd  # opened while that very process lives: held from now on
        return True, fd

    def init_cleared(self, run_id, cgroup):
        """Is the run's recorded first process gone, with what it holds? KeyError for an unknown id.

        True: it has none on record (a run launched without a first process of the product's own),
        or it is gone, and for a 'pidns' first process every process of its pid namespace with it;
        for a 'subreaper' one, under a recorded Stop once every member of its tree held under that
        Stop is gone too, and with no Stop only where it ended on its own (``_ended_alone``). False:
        it is alive inside ``cgroup`` (a 'pidns' first process cannot leave the run's cgroup
        namespace), or a 'subreaper' one with no Stop is alive anywhere. None: that cannot be told (a 'subreaper' first
        process alive outside ``cgroup``, a member that could not be ended, an unreadable entry).

        Under a recorded Stop a live first process is the run's own: it is ended through its pidfd,
        and read again until it is gone or the recorded kill wait (``recorded_kill_wait_s``) runs out.
        """
        with self.lock:
            self._open()
            run = self.registry.get(run_id)
            recorded = self.registry.run_init(run_id)
            if recorded is None:
                return True
            pid, start, kind = recorded
            if kind == 'subreaper' and run.stop_requested:
                self._hold_tree(run_id, cgroup, counted=True)
            alive, fd = self._init_alive(run_id, pid, start)
            if alive is True and run.stop_requested:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except OSError:
                    pass
                wait = getattr(self.manager, 'recorded_kill_wait_s', RECORDED_KILL_WAIT_S)
                if select.select([fd], [], [], wait)[0]:
                    alive = False
            if alive is False:
                self._take_mark(run_id)
                fd = self._inits.pop(run_id, None)
                if fd is not None:
                    os.close(fd)
                if kind == 'subreaper':
                    # No pid namespace: the members of its tree outlive it and are ended one by one.
                    if run.stop_requested:
                        return self._first_gone(run_id)
                    return self._ended_alone(run_id)
                return True
            if alive is None:
                return None
            if kind == 'subreaper' and not run.stop_requested:
                return False  # the run's first process lives, wherever it is: the run has not ended
            try:
                group = proc_cgroup(pid)
            except OSError:
                return None
            if cgroup and group and (group == cgroup or group.startswith(cgroup + '/')):
                return False
            return None

    def _subreaper_row(self, run, cgroup):
        """For the row of a subreaper run whose unit ended, with or without a Stop: True when nothing the run
        started lives (``init_cleared``), False when its first process lives (under a Stop: inside the unit), None
        when that cannot be known. Any other run: True."""
        recorded = self.registry.run_init(run.run_id)
        if recorded is None or recorded[2] != 'subreaper':
            return True
        try:
            return self.init_cleared(run.run_id, self._group_of(run.run_id, cgroup))
        except Exception:  # noqa: BLE001 - a look that fails is not an answer
            log.exception('the processes of run %s could not be looked at', run.run_id)
            return None

    def _stop_send_due(self, run_id):
        held = self._stop_resend.get(run_id)
        return held is None or self.clock() >= held[0]

    def _stop_send_failed(self, run_id):
        held = self._stop_resend.get(run_id)
        wait = STOP_RESEND_BASE_S if held is None else min(held[1] * 2, STOP_RESEND_MAX_S)
        self._stop_resend[run_id] = (self.clock() + wait, wait)

    def _reconcile(self, run, detail='', send_stop=False, cgroup=None):
        if run.state in TERMINAL:
            self._stop_resend.pop(run.run_id, None)
            return
        boot = self.boot_id()
        if run.boot_id and boot and run.boot_id != boot:
            self.registry.state(run.run_id, 'lost_reboot',
                                f'started in boot {run.boot_id}; not relaunched')
            return
        try:
            if boot is None:
                raise OSError('boot_id unreadable')
            stopped = not_loaded = False
            if run.stop_requested and (send_stop or self._stop_send_due(run.run_id)):
                try:
                    self.manager.stop(run.unit)
                    stopped = True
                except UnitNotLoaded:
                    not_loaded = True
                except (OSError, subprocess.SubprocessError):
                    self._stop_send_failed(run.run_id)
                    raise
                self._stop_resend.pop(run.run_id, None)
            elif run.stop_requested:
                # The last request failed and its wait is not over: only look, and keep saying why.
                detail = detail or run.detail
            observation = self.manager.observe(run.unit)
            # A gone (not-found) unit is terminated only with a recorded Stop and either
            # this reconcile's stop returning (systemctl stop waits for inactive, then
            # systemd garbage-collects the unit) or systemd answering that stop with "not
            # loaded": a replayed Stop whose earlier stop already ended and collected the
            # unit, or a run that never launched. Either way nothing runs under the unit,
            # and a same-name unit that appears later is stopped by the orphan sweep. A unit
            # that is merely absent with no recorded Stop may never have launched: unknown.
            # systemd's word that the unit is gone says nothing about a process still sitting
            # in the cgroup the run was recorded with (a user manager that was killed and
            # restarted forgets its units; their processes stay). So the recorded cgroup is
            # walked, and what is still alive there is killed through the cgroup (ADV1-1).
            # A run the control API knows but has no cgroup for cannot be walked at all: its
            # row is not ended on systemd's word either (see ``_recorded_cgroup_clear``).
            if observation == 'gone' and (stopped or not_loaded):
                clear, unread = self._recorded_cgroup_clear(run, cgroup)
                if clear is True:
                    observation = 'empty'
                    if not_loaded and not detail:
                        detail = 'stop: unit not loaded, unit gone'
                elif clear is False:
                    observation = 'running'
                    detail = detail or 'unit gone; the recorded cgroup still holds a process'
                else:
                    detail = detail or unread
            state = {'running': 'stopping' if run.stop_requested else 'running',
                     'empty': 'terminated'}.get(observation, 'unknown')
        except (OSError, subprocess.SubprocessError) as exc:
            state, detail = 'unknown', detail or f'{type(exc).__name__}: {exc}'
        # The row says terminated only after a last look found nothing the run started alive, where the daemon
        # can know the whole run (a subreaper run: Daemon._first_gone under its Stop, Daemon._ended_alone without
        # one); where it cannot, it says unknown, with why.
        if state == 'terminated':
            verdict = self._subreaper_row(run, cgroup)
            if verdict is False:
                state = 'stopping' if run.stop_requested else 'running'
                detail = detail or 'a process the run started is still alive'
            elif verdict is None:
                state = 'unknown'
                detail = self._unconfirmed.get(run.run_id) or detail or WHY_UNREAD
        # 'empty' from a scripted observe(), or a unit name that is already gone,
        # is not termination while a listener is still attested alive.
        if state == 'terminated' and not self._termination_attested(run.unit):
            state = 'stopping' if run.stop_requested else 'unknown'
            detail = detail or 'process still alive; termination not attested'
        # An observation that changes nothing is not written: every write is a full publish
        # of the registry file (ADV1-6).
        if (state, detail[:ROW_DETAIL_MAX]) != (run.state, run.detail):
            self.registry.state(run.run_id, state, detail)

    def _recorded_cgroup_clear(self, run, cgroup=None):
        """``(clear, why)``. ``clear`` is True when every cgroup known for ``run`` is absent or
        empty, False when a process is still alive in one, None when that cannot be told; ``why``
        is the row's detail for None.

        The paths are the one on the run's control record and ``cgroup``, the one a Stop brought
        with it. With neither there is nothing to walk, and the answer turns on whether the
        control API knows the run:

        * no control record at all: the run is the daemon's alone (started through
          ``Daemon.start``). Its row ends on systemd's word, as it always did;
        * a control record that carries no cgroup: the API started a launch and never recorded
          where it ran. A process may be alive under a path this daemon was never told, so that
          cannot be told and the row is not ended. It stays that way until a Stop brings the
          path, or the record gains it. A launch that never started a unit waits there too:
          nothing durable tells the two apart yet.

        Either way the row is not a Stop receipt: the kill tree answers only after
        ``cgroup_clear`` walked the path the receipt names.
        """
        try:
            recorded, group = self.registry.control_identity(run.run_id)
        except ValueError:
            log.exception('control record of %s is unreadable; its cgroup was not walked', run.run_id)
            return None, CGROUP_UNREAD
        paths = [path for path in dict.fromkeys((group, cgroup)) if path is not None]
        if not paths:
            return (None, CGROUP_UNRECORDED) if recorded else (True, '')
        return self._walk_cgroups(run, paths), CGROUP_UNREAD

    def _walk_cgroups(self, run, paths):
        """The manager's walk over each of ``paths``: False if any holds a live process, else
        None if any could not be told, else True."""
        check = getattr(self.manager, 'recorded_cgroup_clear', None)
        if not callable(check):
            return None
        try:
            outcomes = [check(run.unit, path) for path in paths]
        except Exception:
            log.exception('walk of the recorded cgroup of %s failed', run.run_id)
            return None
        if False in outcomes:
            return False
        return None if None in outcomes else True

    def _termination_attested(self, unit):
        attest = getattr(self.manager, 'processes_gone', None)
        if not callable(attest):
            return False
        try:
            return attest(unit) is True
        except Exception:
            log.exception('termination attestation for %s failed', unit)
            return False

    def sweep(self):
        """Startup and periodic sweep: re-adopt, replay Stop, stop reserved-name orphans."""
        with self.lock:
            self._open()
            for run in self.registry.all():
                if run.state not in TERMINAL:
                    try:
                        self._rebind_mark(run.run_id)
                    except Exception:
                        log.exception('the mark channel of %s could not be bound again', run.run_id)
                try:
                    self._reconcile(run)
                except Exception:
                    log.exception('reconcile of %s failed', run.run_id)
            runs = self.registry.all()
            # Units of live (non-terminal) runs are left alone. Terminal runs' leftover
            # units and unknown units in the reserved namespace are stopped; unrelated
            # user services are never touched.
            live = {r.unit for r in runs if r.state not in TERMINAL}
            try:
                owned = self.manager.owned_units()
            except (OSError, subprocess.SubprocessError):
                log.exception('listing run units failed; orphans not swept this pass')
                owned = set()
            for unit in sorted(owned - live):
                if UNIT.fullmatch(unit):
                    try:
                        self.manager.stop(unit)
                    except (OSError, subprocess.SubprocessError):
                        log.exception('stopping orphan %s failed', unit)
            return runs

    def close(self):
        """Close the registry after in-flight calls finish. Never stops run units."""
        with self.lock:
            self.closed = True
            for fd in list(self._inits.values()) + [fd for held in self._trees.values() for fd in held.values()]:
                os.close(fd)
            self._inits.clear()
            self._trees.clear()
            self._close_marks()
            self._walked.clear()
            self._bound.clear()
            self.registry.close()


class SystemdUserManager:
    """Independent transient user services: no PartOf/BindsTo daemon relationship."""
    def __init__(self, cgroup_root=Path('/sys/fs/cgroup')):
        require_posix()
        self.cgroup_root = cgroup_root

    def _call(self, argv):
        return subprocess.run(argv, check=True, text=True, capture_output=True, timeout=15).stdout

    def start(self, unit, argv):
        if not argv:
            raise ValueError('Empty launch')
        self._call(['systemd-run', '--user', '--unit=' + unit, '--service-type=exec',
                    '--property=KillMode=control-group', '--property=Delegate=yes',
                    '--property=RemainAfterExit=yes', '--', *argv])

    def stop(self, unit):
        try:
            self._call(['systemctl', '--user', 'stop', '--', unit])
        except subprocess.CalledProcessError as exc:
            # systemctl exits 5 with "Failed to stop <unit>: Unit <unit> not loaded." for a
            # unit systemd has no record of. Anything else stays a plain stop failure.
            if exc.returncode == 5 and f'Unit {unit} not loaded' in (exc.stderr or ''):
                raise UnitNotLoaded(unit) from exc
            raise

    def _unit_pids(self, group):
        """Every pid in ``group``'s subtree now (an absent cgroup has none). Other read errors raise OSError."""
        pids = set()
        for directory, _, _ in os.walk(self.cgroup_root / group.lstrip('/')):
            try:
                pids.update(int(word) for word in Path(directory, 'cgroup.procs').read_text().split())
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENODEV):
                    raise
        return pids

    def interrupt(self, unit, group, keep):
        """Send the unit's own KillSignal to every process of ``unit`` (as its stop does, from the service manager,
        so the run's main forwards nothing more), then wait up to the unit's TimeoutStopSec until no process but
        ``keep`` (the run's first process) is left in ``group``. True when sent; False when ``group`` is absent (the
        unit holds nothing to interrupt). A failed call raises."""
        if not (self.cgroup_root / group.lstrip('/')).is_dir():
            return False
        props = dict(line.split('=', 1) for line in self._call(
            ['systemctl', '--user', 'show', '-p', 'KillSignal', '-p', 'TimeoutStopUSec', '--', unit]).splitlines()
            if '=' in line)
        self._call(['systemctl', '--user', 'kill', '--kill-whom=all', '--signal=' + props.get('KillSignal', '15'),
                    '--', unit])
        deadline = time.monotonic() + _duration_s(props.get('TimeoutStopUSec', ''))
        while True:
            left = deadline - time.monotonic()
            others = self._unit_pids(group) - {keep}
            if not others or left <= 0:
                return True
            fds = []
            try:
                for pid in others:
                    try:
                        fds.append(os.pidfd_open(pid))
                    except ProcessLookupError:
                        pass
                if fds:
                    select.select(fds, [], [], left)  # one of them ended (or the grace is over): look again
            except OSError:
                select.select([], [], [], max(0.0, deadline - time.monotonic()))  # no handle: the rest of the grace
            finally:
                for fd in fds:
                    os.close(fd)

    def freeze(self, group):
        """Freeze ``group`` (cgroup.freeze; the unit has Delegate=yes) and wait up to the recorded kill wait for
        the kernel to say it is frozen. True when frozen or absent (an absent cgroup holds nothing that could
        fork; ENODEV: the kernel is taking it away), else False."""
        directory = self.cgroup_root / group.lstrip('/')
        try:
            Path(directory, 'cgroup.freeze').write_text('1')
            events = os.open(directory / 'cgroup.events', os.O_RDONLY | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV):
                return True
            raise
        try:
            watch = select.poll()
            watch.register(events, select.POLLPRI | select.POLLERR)
            deadline = time.monotonic() + getattr(self, 'recorded_kill_wait_s', RECORDED_KILL_WAIT_S)
            while True:
                os.lseek(events, 0, os.SEEK_SET)
                try:
                    if b'frozen 1' in os.read(events, 4096).splitlines():
                        return True
                except OSError as exc:
                    if exc.errno in (errno.ENOENT, errno.ENODEV):
                        return True
                    raise
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                watch.poll(left * 1000)
        finally:
            os.close(events)

    def thaw(self, group):
        """Thaw ``group``; an absent cgroup is left as it is."""
        try:
            Path(self.cgroup_root / group.lstrip('/'), 'cgroup.freeze').write_text('0')
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENODEV):
                raise

    def pid_alive(self, pid):
        """True when alive, False when gone, None when the read did not say.

        Only ENOENT and ESRCH mean the process is gone. A zombie is gone. Any
        other error, including EACCES and EIO, is unknown and must not be treated
        as death.
        """
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return False
        try:
            text = Path(f'/proc/{pid}/stat').read_text()
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return False
            return None
        try:
            state = text[text.rindex(')') + 2:].split()[0]
        except (ValueError, IndexError):
            return True
        return state not in ('Z', 'X')

    def _read_level(self, directory: Path):
        """Return (pids, populated) for one cgroup directory, or None if unreadable.

        A missing ``cgroup.procs`` is an empty level, not an error. Any other
        read error is an incomplete look at this level. ``populated`` is True
        only when this directory's own ``cgroup.events`` says so.
        """
        try:
            text = (directory / 'cgroup.procs').read_text()
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ESRCH):
                return None
            text = ''
        pids = []
        for token in text.split():
            if not token.isdigit():
                return None
            pids.append(int(token))
        populated = False
        try:
            events = (directory / 'cgroup.events').read_text()
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ESRCH):
                return None
            events = ''
        try:
            fields = dict(line.split() for line in events.splitlines() if line.strip())
        except ValueError:
            return None
        if fields.get('populated') not in (None, '0', '1'):
            return None
        if fields.get('populated') == '1':
            populated = True
        return pids, populated

    def _cgroup_identity(self, directory: Path):
        """Return a stable identity for a real directory, or None if unusable.

        A symlink is not followed. The same identity seen twice is a cycle.
        """
        try:
            info = directory.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return None
        return (info.st_dev, info.st_ino)

    def _cgroup_children(self, directory: Path):
        """Return child directories, [] if this directory vanished, or None if unreadable.

        A symlink child fails the walk. Children are not descended into here.
        """
        try:
            entries = list(directory.iterdir())
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return []
            return None
        children = []
        for entry in entries:
            try:
                info = entry.lstat()
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                return None
            if stat.S_ISLNK(info.st_mode):
                return None
            if stat.S_ISDIR(info.st_mode) and entry.name not in ('.', '..'):
                children.append(entry)
        return children

    def _subtree(self, directory: Path):
        """Return (pids, any_populated) for this cgroup and its descendants.

        None means the walk could not be finished: a read error, a symlink, a
        cycle, or a tree past the depth or node bound. The walk is iterative.
        Delegate= lets a run create child cgroups, and a pid in one of those is
        still inside the unit.
        """
        stack = [(directory, 0)]
        seen = set()
        nodes = 0
        pids = []
        populated = False
        while stack:
            current, depth = stack.pop()
            nodes += 1
            if depth > CGROUP_WALK_MAX_DEPTH or nodes > CGROUP_WALK_MAX_NODES:
                return None
            identity = self._cgroup_identity(current)
            if identity is None or identity in seen:
                return None
            seen.add(identity)
            level = self._read_level(current)
            if level is None:
                return None
            level_pids, level_populated = level
            pids.extend(level_pids)
            populated = populated or level_populated
            children = self._cgroup_children(current)
            if children is None:
                return None
            for child in children:
                stack.append((child, depth + 1))
        return pids, populated

    def _process_still_live(self, props, group):
        """True when a listed pid is alive, False when all are gone, None if unknown.

        ``populated 0`` on the unit cgroup is not enough. Every descendant
        cgroup is walked, and each directory's populated bit is rechecked.
        An incomplete walk, a hierarchical populated bit with no confirmed
        death, or an unreadable /proc entry is None: not attested death.
        """
        pids = []
        subtree_populated = False
        if group:
            walked = self._subtree(self.cgroup_root / group.lstrip('/'))
            if walked is None:
                return None
            pids, subtree_populated = walked
        main = props.get('MainPID', '')
        if str(main).isdigit() and int(main) > 0:
            main_pid = int(main)
            if main_pid not in pids:
                pids.append(main_pid)
        unknown = False
        for pid in pids:
            alive = self.pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown or subtree_populated:
            return None
        return False

    recorded_kill_wait_s = RECORDED_KILL_WAIT_S

    def recorded_cgroup_clear(self, unit, group):
        """Read the cgroup a run was recorded with, for a unit systemd no longer knows.

        True: the directory is absent, or its whole subtree was walked with no populated
        bit and no listed pid alive. False: a process is still alive there. None: the path
        does not name this unit, or the walk could not be finished.

        The caller holds a recorded Stop and systemd has no unit left to stop, so processes
        found here are killed through the cgroup: ``cgroup.kill`` where the kernel has it,
        otherwise SIGKILL by pidfd to each pid of ``cgroup.procs`` that /proc still places
        in this cgroup. The subtree is then re-read until it is empty or the wait runs out.
        """
        if (not isinstance(group, str) or not group.startswith('/') or '..' in Path(group).parts
                or not UNIT.fullmatch(unit) or Path(group).name != unit):
            return None
        directory = self.cgroup_root / group.lstrip('/')
        live = self._recorded_cgroup_live(directory, group)
        if live is not True or not self._kill_recorded_cgroup(directory, group):
            return None if live is None else not live
        deadline = time.monotonic() + self.recorded_kill_wait_s
        while True:
            live = self._recorded_cgroup_live(directory, group)
            if live is False:
                return True
            if time.monotonic() >= deadline:
                return None if live is None else False
            time.sleep(0.05)

    def _recorded_cgroup_live(self, directory, group):
        try:
            directory.lstat()
        except OSError as exc:
            # The kernel removes a cgroup directory only once it holds no process.
            return False if exc.errno == errno.ENOENT else None
        return self._process_still_live({}, group)

    def _kill_recorded_cgroup(self, directory, group):
        """SIGKILL what is in the recorded cgroup. True when any kill was delivered."""
        try:
            fd = os.open(directory / 'cgroup.kill', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            fd = None
        if fd is not None:
            try:
                os.write(fd, b'1')
                return True
            except OSError:
                pass  # fall back to the pids
            finally:
                os.close(fd)
        walked = self._subtree(directory)
        delivered = False
        for pid in (walked[0] if walked else ()):
            delivered = self._kill_member(pid, group) or delivered
        return delivered

    def _kill_member(self, pid, group):
        """SIGKILL ``pid`` by pidfd, only while /proc still places it inside ``group``."""
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            return False
        try:
            lines = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
            paths = [line.split(':', 2)[-1] for line in lines if line.startswith('0::')]
            if not any(path == group or path.startswith(group + '/') for path in paths):
                return False  # the number was reused, or the cgroup file is not the kernel's
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def processes_gone(self, unit):
        """Attest the unit's processes are gone. A scripted observe() string is not this."""
        try:
            return self.observe(unit) in ('empty', 'gone')
        except (OSError, ValueError, subprocess.SubprocessError):
            return False

    def observe(self, unit):
        """Read systemd's view of the unit.

        systemd prunes a unit's cgroup once it is empty and the unit is inactive, failed
        or (RemainAfterExit) active/exited, so ControlGroup= is then blank: a loaded unit
        in one of those states with no cgroup is ended, but only with evidence that it
        ran (an InvocationID or a main-process start time), no queued job, and no live
        MainPID. A unit whose start job is still queued (systemd-run timed out, or the
        daemon died mid-launch) also reads loaded/inactive/dead with no cgroup; that is
        unknown. A cgroup that still exists is read directly, including every
        descendant cgroup (Delegate= child cgroups stay inside the unit).
        ``populated 0`` is ended only when the whole subtree was walked, no
        directory still says populated, and no listed pid was alive. Not-found
        is gone (garbage-collected or never launched).
        """
        try:
            text = self._call(['systemctl', '--user', 'show', '--property=LoadState,'
                               'ActiveState,SubState,ControlGroup,Job,InvocationID,'
                               'ExecMainStartTimestampMonotonic,MainPID', '--', unit])
            props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
            group = props.get('ControlGroup', '')
            if not group:
                load, active = props.get('LoadState'), props.get('ActiveState')
                if load == 'not-found' and active == 'inactive':
                    # Not-found is "gone" only when no MainPID is still alive. A
                    # scripted not-found line with a live listener is not an end.
                    if self._process_still_live(props, '') is not False:
                        return 'unknown'
                    return 'gone'
                ran = (props.get('InvocationID', '').strip('0')
                       or props.get('ExecMainStartTimestampMonotonic', '0') not in ('', '0'))
                if (load == 'loaded' and ran and props.get('Job', '') in ('', '0')
                        and (active in ('inactive', 'failed')
                             or (active == 'active' and props.get('SubState') == 'exited'))):
                    if self._process_still_live(props, '') is not False:
                        return 'unknown'
                    return 'empty'
                return 'unknown'
            if not group.startswith('/') or '..' in Path(group).parts:
                return 'unknown'
            events = (self.cgroup_root / group.lstrip('/') / 'cgroup.events').read_text()
            populated = dict(line.split() for line in events.splitlines()).get('populated')
            if populated == '0':
                if self._process_still_live(props, group) is not False:
                    return 'unknown'
                return 'empty'
            if populated == '1' and props.get('ActiveState') == 'active':
                return 'running'
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return 'unknown'

    def owned_units(self):
        text = self._call(['systemctl', '--user', 'list-units', '--all', '--plain',
                           '--no-legend', 'recursion-run-*.service'])
        return {line.split()[0] for line in text.splitlines() if line.split()}


def check_operator_linger(user, call=subprocess.run):
    """Read-only B9 check for the operator only; never enables or disables lingering.

    Operator Linger=yes keeps the operator's user manager, and so this daemon and its
    run units, alive after the last SSH session closes. It is never required of an
    engine user: a lingering engine user manager can start units outside an operator
    leaf (owner-reported host evidence on CSL-728/CSL-738, Nov 7), so the future
    cross-uid path requires the engine user to have no user manager during runs.
    """
    refusal = f'Linger=yes required for operator {user}; founder host setup needed'
    try:
        result = call(['loginctl', 'show-user', user, '--property=Linger', '--value'],
                      check=True, text=True, capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        # logind unknown user, logind not running, loginctl missing or hung: fail closed
        # with the named refusal, not a raw traceback.
        raise RuntimeError(f'{refusal} (linger probe failed: {type(exc).__name__}: {exc})') from exc
    if result.stdout.strip() != 'yes':
        raise RuntimeError(refusal)


def refuse_engine_user(environ):
    """Nov 11 is same-uid only (CSL-728 B6). A configured engine user is refused, not checked."""
    engine = environ.get('RECURSION_ENGINE_USER', '').strip()
    if engine:
        raise RuntimeError(
            f'RECURSION_ENGINE_USER={engine} is not supported: the cross-uid path is not '
            'implemented (B7, CSL-734 picks its spawn path), and it will require the engine '
            'user to have no user manager (Linger=no, user@<engine uid>.service inactive, '
            'no /run/user/<uid>/systemd/private) during runs; see engine_user.py')
