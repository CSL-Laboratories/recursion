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
import signal
import sqlite3
import stat
import subprocess
import sys
import sysconfig
import threading
import time
import urllib.parse
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Protocol

if TYPE_CHECKING:
    from .ports import DaemonPorts

log = logging.getLogger(__name__)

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


def end_words(end):
    """What a person reads of a run's end beside ``terminated``: '' for a plain end.

    A run in whose cgroup the kernel counted a memory kill is never a plain end: the words name the kill
    and the run's own exit. Where the count could not be read the words say so, and why; the end is then
    what the unit's Result says.
    """
    result = end.get('unit_result') or 'unknown'
    kills = end.get('memory_kills')
    if isinstance(kills, int) and kills > 0:
        return (f'a process of this run was ended by the system for lack of memory ({kills} processes); '
                f"the run's own exit was {end.get('exit') or 'unknown'} (systemd's result: {result})")
    if kills is None:
        return (f"the run ended (systemd's result: {result}); the memory kill count could not be read: "
                f"{end.get('memory_kills_unknown') or 'no reason was given'}")
    return ''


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


class RegistryWriteFailed(RegistryDurabilityError):
    """wal mode (D45): the write was rolled back and the WAL truncated past it, so nothing of it was written. A
    definite failure: the caller acts as on any refused write, and nothing was started or stopped for it."""


class PublishOutcomeUnknown(RegistryDurabilityError):
    """wal mode (D45): the write may or may not be durable. The registry is FAILED: every later read and write is
    refused, ``on_failed`` has run, and the daemon exits 75 so that systemd's Restart=on-failure opens it again."""


class UserLock:
    """A kernel lease, not a stale PID/token-file check. Never unlink the inode."""
    def __init__(self, runtime: Path):
        self.path = runtime / 'recursion-daemon.lock'
        self.fd = None

    def __enter__(self):
        require_posix()
        _require_private_dir(self.path.parent)  # parents 0700 whatever the umask; a link or another owner refused
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise PermissionError('Runtime lock must be owned by operator')
            if info.st_mode & 0o077:
                os.fchmod(fd, 0o600)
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
# D45: how the registry makes a write durable. copy_publish, the class default and the permanent fallback: a copy,
# fsync and rename per write. wal (Linux, a local file system, an SQLite that passes #718's WAL-reset rule): one
# BEGIN IMMEDIATE ... COMMIT in place under synchronous=FULL, so a write costs the same at 10 runs and at 100,000.
REGISTRY_MODES = ('copy_publish', 'wal')
EX_TEMPFAIL = 75                      # the daemon's exit status once the registry is FAILED; systemd restarts it
CHECKPOINT_RETRY_S = 1.0              # how long a wal_checkpoint(TRUNCATE) after a rollback waits out a busy reader
WAL_AUTOCHECKPOINT_PAGES = 1000       # SQLite's own default, set and read back: one writer, so it is deterministic
JOURNAL_SIZE_LIMIT = 4 * 1024 * 1024  # what a WAL is cut back to after a checkpoint
_SQLITE_IOERR, _SQLITE_FULL = 10, 13  # primary result codes (sqlite_errorcode & 0xFF)
_CONTROL_UPSERT = ('INSERT INTO control_runs (run_id, record) VALUES (?, ?) '
                   'ON CONFLICT(run_id) DO UPDATE SET record = excluded.record')
_REGISTRY_META = 'CREATE TABLE IF NOT EXISTS registry_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)'
_COMMIT_SEQ = "UPDATE registry_meta SET value = value + 1 WHERE key = 'commit_seq'"
# The registry's rules in the file itself: wal mode installs them, copy_publish keeps them as it copies the file, and
# an older daemon never fires one. A shipped trigger is never edited (a changed rule ships under a new name), so a
# trigger of a known name with other SQL is tampering or damage, and is refused.
_REGISTRY_TRIGGERS = (
    ('runs_no_delete', "CREATE TRIGGER runs_no_delete BEFORE DELETE ON runs "
                       "BEGIN SELECT RAISE(ABORT, 'registry_append_only'); END"),
    ('control_runs_no_delete', "CREATE TRIGGER control_runs_no_delete BEFORE DELETE ON control_runs "
                               "BEGIN SELECT RAISE(ABORT, 'registry_append_only'); END"),
    ('runs_stop_monotone', "CREATE TRIGGER runs_stop_monotone BEFORE UPDATE OF stop ON runs "
                           "WHEN OLD.stop = 1 AND NEW.stop != 1 BEGIN SELECT RAISE(ABORT, 'stop_intent_monotone'); END"),
    ('runs_terminal_sticky', "CREATE TRIGGER runs_terminal_sticky BEFORE UPDATE OF state ON runs "
                             "WHEN OLD.state IN ('terminated', 'lost_reboot') AND NEW.state IS NOT OLD.state "
                             "BEGIN SELECT RAISE(ABORT, 'terminal_sticky'); END"),
    ('runs_stop_never_running', "CREATE TRIGGER runs_stop_never_running BEFORE UPDATE ON runs "
                                "WHEN NEW.stop = 1 AND NEW.state = 'running' "
                                "BEGIN SELECT RAISE(ABORT, 'stop_never_running'); END"),
)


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
    def __init__(self, directory: Path, *, mode: str = 'copy_publish'):
        require_posix()
        if mode not in REGISTRY_MODES:
            raise ValueError(f'registry_mode: {mode!r} is not one of {", ".join(REGISTRY_MODES)}')
        directory = Path(directory)
        _require_private_dir(directory)
        self.directory = directory
        self.path = directory / 'runs.sqlite3'
        self.lock = threading.RLock()
        self.closed = False
        self.db = None
        self._open_error = None
        self._dir_durable = False
        self.mode = mode
        self.on_failed = None          # set by the composition: run once when the registry goes FAILED (D45)
        self._failed = None
        self._lock_fd = None           # wal mode: the sidecar flock, held from open to close
        self._wal_tail_dirty = False   # wal mode: a TRUNCATE after a rollback did not finish; retried at the next write
        if mode == 'wal':
            self._open_wal()
            return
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

    # -- wal mode (D45) ------------------------------------------------------------------------------------------
    def _open_wal(self):
        """Open the live file in place. Linux only (macOS fsync does not flush the drive, and the launcher refuses it);
        an SQLite that #718's WAL-reset rule passes; one writer process (the sidecar flock). Every check that can refuse
        runs before the first change to a file, and a refusal leaves no lock and no connection behind."""
        if not sys.platform.startswith('linux'):
            raise PlatformUnsupported('registry_mode_unsupported: registry.durability=wal is Linux only; copy_publish '
                                      'works here')
        from recursion_core.events import db as events_db   # here, not at import: the daemon's load closure is unchanged
        rule = getattr(events_db, 'sqlite_wal_refusal', None)   # #718's one WAL-reset rule (D49 Step 1)
        refusal = 'the WAL-reset rule of #718 is not in this build' if rule is None else rule()
        if refusal is not None:
            raise PlatformUnsupported(f'store_sqlite_wal_bug: {refusal}')
        fd = os.open(self.directory / 'runs.sqlite3.lock', os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        conn = None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise RegistryIntegrityError('store_sidecar: runs.sqlite3.lock is not a private file of this user')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise AlreadyRunning('store_in_use: another process holds the registry') from None
            self._sweep_stale_temps()
            self._check_sidecars()
            try:
                self.path.lstat()
            except FileNotFoundError:
                try:
                    orphan = (self.directory / 'runs.sqlite3-wal').lstat().st_size
                except FileNotFoundError:
                    orphan = 0
                if orphan:
                    raise RegistryIntegrityError('registry_orphan_wal: a WAL with frames and no registry beside it')
                self._publish_new()
            self._assert_sound(self.path)
            conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=0)
            self._wal_pragmas(conn)
            if conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:
                raise RegistryIntegrityError('registry_checkpoint_failed')
            self._install_invariants(conn)
            _sync_directory(self.directory)
            self._seal_files()
            self.db, self._lock_fd, self._dir_durable = conn, fd, True
            conn = fd = None
        finally:
            if conn is not None:
                conn.close()
            if fd is not None:
                os.close(fd)

    def _check_sidecars(self):
        """Before SQLite opens anything: each runs.sqlite3-* entry is a regular file of this user, sealed to 0600 as
        _seal_files does; a link, another kind of file or another user's file is refused."""
        for entry in self.directory.iterdir():
            if not entry.name.startswith('runs.sqlite3-'):
                continue
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise RegistryIntegrityError(f'store_sidecar: {entry.name} is not a regular file of this user')
            os.chmod(entry, 0o600)

    @staticmethod
    def _wal_pragmas(conn):
        """Set each wal-mode pragma and read it back, as the event store does. journal_mode=WAL is the first change to
        the file; it turns a copy_publish file into a WAL one atomically. recursive_triggers=ON makes a REPLACE fire the
        no-delete triggers, so the one writer never REPLACEs (control_put is an UPSERT here)."""
        for pragma, value, expect in (('journal_mode', 'WAL', 'wal'), ('synchronous', 'FULL', 2),
                                      ('recursive_triggers', 'ON', 1), ('foreign_keys', 'ON', 1),
                                      ('trusted_schema', 'OFF', 0), ('cell_size_check', 'ON', 1),
                                      ('busy_timeout', '0', 0),
                                      ('wal_autocheckpoint', str(WAL_AUTOCHECKPOINT_PAGES), WAL_AUTOCHECKPOINT_PAGES),
                                      ('journal_size_limit', str(JOURNAL_SIZE_LIMIT), JOURNAL_SIZE_LIMIT)):
            conn.execute(f'PRAGMA {pragma}={value}').fetchall()
            got = conn.execute(f'PRAGMA {pragma}').fetchone()[0]
            if (got.lower() if isinstance(got, str) else got) != expect:
                raise RegistryIntegrityError(f'registry_pragma: {pragma} is {got!r}, not {expect!r}')

    @staticmethod
    def _install_invariants(conn):
        """One transaction, safe to run on every open: control_runs, registry_meta (epoch raised by one, commit_seq
        seeded once) and the five triggers. A known trigger with other SQL, or a registry_meta of another shape, is
        refused; tables and triggers of names this release does not know (a later release's) are left alone."""
        conn.execute('BEGIN IMMEDIATE')
        try:
            conn.execute(_CONTROL_TABLE)
            conn.execute(_REGISTRY_META)
            shape = [row[1:4] + row[5:6] for row in conn.execute('PRAGMA table_info(registry_meta)')]
            if shape != [('key', 'TEXT', 0, 1), ('value', 'INTEGER', 1, 0)]:
                raise RegistryIntegrityError('registry_meta_changed')
            conn.execute("INSERT INTO registry_meta (key, value) VALUES ('epoch', 1) "
                         "ON CONFLICT(key) DO UPDATE SET value = value + 1")
            conn.execute("INSERT INTO registry_meta (key, value) VALUES ('commit_seq', 0) ON CONFLICT(key) DO NOTHING")
            held = dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'").fetchall())
            for name, sql in _REGISTRY_TRIGGERS:
                if name not in held:
                    conn.execute(sql)
                elif held[name] != sql:
                    raise RegistryIntegrityError(f'registry_trigger_changed: {name}')
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise

    @contextmanager
    def _write_in_place(self):
        """One BEGIN IMMEDIATE ... COMMIT on the one writer connection, under REG: the caller's change, then commit_seq.
        No copy, no rename and no integrity_check per write. A failed change is rolled back and the WAL truncated past
        it (``_after_rollback``); a COMMIT that raises is ``_commit_failed``."""
        with self.lock:
            self._ensure_open()
            db = self.db
            if self._wal_tail_dirty and self._truncate_wal():
                self._wal_tail_dirty = False
            try:
                db.execute('BEGIN IMMEDIATE')
                yield db
                if db.execute(_COMMIT_SEQ).rowcount != 1:
                    raise RegistryIntegrityError('registry_meta_changed')
            except BaseException as exc:
                raised = self._after_rollback(exc)
                if raised is exc:
                    raise
                raise raised from exc
            try:
                db.execute('COMMIT')
            except sqlite3.Error as exc:
                raise self._commit_failed(exc) from exc
            except BaseException:
                self._latch()                   # an interrupted COMMIT has an unknown outcome: FAILED, and it stays itself
                raise

    def _after_rollback(self, exc):
        """ROLLBACK, then wal_checkpoint(TRUNCATE), so that no frame of the failed transaction outlives it: the
        truncation is what makes a failure definite. Returns what the caller raises: ``exc``; RegistryWriteFailed (disk
        full, WAL truncated); or PublishOutcomeUnknown with the latch set (an I/O error, a rollback that failed, or disk
        full with no truncation)."""
        code = getattr(exc, 'sqlite_errorcode', 0) & 0xFF if isinstance(exc, sqlite3.Error) else 0
        try:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
        except sqlite3.Error:
            return self._latch()
        truncated = self._truncate_wal()
        if code == _SQLITE_IOERR or (code == _SQLITE_FULL and not truncated):
            return self._latch()
        if code == _SQLITE_FULL:
            return RegistryWriteFailed(errno.ENOSPC, 'registry_write_failed: the disk is full; nothing was written')
        if not truncated:
            self._wal_tail_dirty = True
            log.warning('registry: the WAL was not truncated after a rollback; the next write tries again')
        return exc

    def _commit_failed(self, exc):
        """COMMIT raised. Disk full, rolled back and the WAL truncated: nothing was written (RegistryWriteFailed).
        Anything else may or may not be durable: the FAILED latch (PublishOutcomeUnknown)."""
        if getattr(exc, 'sqlite_errorcode', 0) & 0xFF == _SQLITE_FULL:
            try:
                if self.db.in_transaction:
                    self.db.execute('ROLLBACK')
            except sqlite3.Error:
                return self._latch()
            if self._truncate_wal():
                return RegistryWriteFailed(errno.ENOSPC, 'registry_write_failed: the disk is full; nothing was written')
        return self._latch()

    def _truncate_wal(self):
        """wal_checkpoint(TRUNCATE) until it is not busy, for at most CHECKPOINT_RETRY_S; True once it ran whole."""
        deadline = time.monotonic() + CHECKPOINT_RETRY_S
        while True:
            try:
                busy = self.db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]
            except sqlite3.Error:
                return False
            if not busy:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)

    def _latch(self):
        self.fail('registry_failed')
        return PublishOutcomeUnknown(errno.EIO, 'publish_outcome_unknown: the registry is FAILED until the daemon '
                                                'restarts')

    def fail(self, reason='registry_failed'):
        """The FAILED latch: every later read and write raises RegistryDurabilityError(reason), and ``on_failed`` runs
        once (the composition then makes the daemon exit 75, and systemd's Restart=on-failure opens the registry again:
        the only reload of memory from the file). wal mode calls it, and so does the control registry's poison."""
        with self.lock:
            if self._failed is not None:
                return
            self._failed = reason
        log.error('registry FAILED (%s): every read and write is refused until the daemon restarts', reason)
        callback = self.on_failed
        if callback is not None:
            try:
                callback()
            except Exception:  # noqa: BLE001 - the latch holds whatever the callback does
                log.exception('the registry FAILED callback raised')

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
        with ExitStack() as cleanup:
            cleanup.callback(self._discard, tmp)
            dest = sqlite3.connect(tmp, check_same_thread=False, isolation_level=None)
            cleanup.enter_context(closing(dest))
            dest.execute('PRAGMA synchronous=FULL')
            # No rollback journal and no WAL sidecar. The temp file is discarded
            # unless the publish below renames it, so a crash cannot tear the live file.
            dest.execute('PRAGMA journal_mode=OFF')
            cleanup.pop_all()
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
            except BaseException as exc:
                try:
                    conn.execute('PRAGMA query_only=ON')
                except sqlite3.Error:
                    pass
                if not isinstance(exc, sqlite3.Error):
                    raise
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
            with ExitStack() as cleanup:
                conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
                cleanup.enter_context(closing(conn))
                conn.execute('PRAGMA synchronous=FULL')
                conn.execute('PRAGMA query_only=ON')
                cleanup.pop_all()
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
        if self._failed is not None:
            raise RegistryDurabilityError(errno.EIO, f'{self._failed}: the registry refuses every read and write until '
                                                     'the daemon restarts')
        if self.mode == 'wal':
            if self.closed:
                raise RuntimeError('Registry closed')
            if self.db is None:
                raise RegistryIntegrityError('registry is not open')
            return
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
        if self.mode == 'wal':
            with self._write_in_place() as db:
                yield db
            return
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
                self._dir_durable = False
                try:
                    self._publish(tmp)
                except BaseException:
                    self._restore_open()
                    raise
                published = True
                # Barrier: the rename is visible. Do not reopen, and do not
                # return, until the directory entry is durable.
                self._require_dir_durable()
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
                       (value, value, detail[:500], time.time(), run_id))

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
            if self.mode == 'wal':
                db.execute(_CONTROL_UPSERT, (run_id, document))   # a REPLACE would fire the no-delete trigger
            else:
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

    def control_cgroup(self, run_id):
        """The cgroup path ``run_id``'s control record carries, or None when it records none.

        A record that cannot be read as one raises ValueError: that is not "no cgroup".
        """
        return self.control_identity(run_id)[1]

    def control_document(self, run_id):
        """The stored control record as a dict, or None when this run has none.

        A value that is not a JSON object raises ValueError. That is not "no record".
        """
        with self.lock:
            self._ensure_open()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='control_runs'").fetchone()
            if table is None:
                return None
            row = self.db.execute('SELECT record FROM control_runs WHERE run_id=?', (run_id,)).fetchone()
        if row is None:
            return None
        record = json.loads(row[0])
        if not isinstance(record, dict):
            raise ValueError('control record is not an object')
        return record

    def close(self):
        with self.lock:
            if not self.closed:
                self.closed = True
                if self.db is not None:
                    self.db.close()
                    self.db = None
                if self._lock_fd is not None:   # wal mode: the sidecar flock goes with the writer
                    os.close(self._lock_fd)
                    self._lock_fd = None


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
                 clock: Callable[[], float] = time.monotonic, *, ports: DaemonPorts | None = None):
        require_posix()
        if ports is not None:
            # PR-W2.1b (ports.py): injected ports carry the clock. With no ports nothing here runs.
            from .ports import PortError, validate_ports
            validate_ports(ports)
            if clock is not time.monotonic:
                raise PortError('pass a clock or ports, not both: the ports carry the clock')
            clock = ports.clock.monotonic
        self.registry, self.manager, self.boot_id = registry, manager, boot_id
        self.lock = threading.RLock()
        self.closed = False
        self.clock = clock
        self._ports = ports
        self._stop_resend = {}  # run_id -> (not before, wait) after a stop request that failed

    @property
    def ports(self):
        """The injected ``DaemonPorts``, or None when the daemon runs on its own defaults."""
        return self._ports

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
            self._reconcile(self.registry.get(run_id), send_stop=True, cgroup=cgroup)
            return self.registry.get(run_id)

    def reconcile(self, run_id, *, cgroup=None):
        """Observe one run now and return its record. Raises KeyError for an unknown id.

        ``cgroup`` is walked as in ``stop``.
        """
        with self.lock:
            self._open()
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
            return self._walk_cgroups(run, [cgroup])

    def remove_cleared_cgroup(self, run_id, cgroup):
        """Remove the cgroup directory a Stop has already walked empty.

        ``removed`` when this call removed it. ``populated`` when the kernel says the
        directory is in use. ``absent`` when there is no directory, or this manager
        does not remove cgroups. ``empty`` when the directory is still there.
        A symlink is not removed.
        """
        remove = getattr(self.manager, 'remove_cleared_cgroup', None)
        if not callable(remove):
            return 'absent'
        with self.lock:
            self._open()
            run = self.registry.get(run_id)
            if not run.stop_requested:
                return 'empty'
            try:
                document = self.registry.control_document(run_id)
            except (OSError, ValueError, TypeError):
                log.exception('control record of %s could not be read; its cgroup stays', run_id)
                return 'empty'
            if not isinstance(document, dict) or document.get('cgroup') != cgroup:
                return 'empty'
            marker = document.get('cgroup_marker')
            if not isinstance(marker, str) or not marker:
                return 'empty'
            try:
                return remove(run.unit, cgroup, marker=marker,
                              identity=document.get('cgroup_identity'))
            except Exception:
                log.exception('removal of the cgroup of %s failed', run_id)
                return 'empty'

    def _stop_send_due(self, run_id):
        held = self._stop_resend.get(run_id)
        return held is None or self.clock() >= held[0]

    def _stop_send_failed(self, run_id):
        held = self._stop_resend.get(run_id)
        wait = STOP_RESEND_BASE_S if held is None else min(held[1] * 2, STOP_RESEND_MAX_S)
        self._stop_resend[run_id] = (self.clock() + wait, wait)

    def _reconcile(self, run, detail='', send_stop=False, cgroup=None, observed=None):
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
            stopped = not_loaded = ended_itself = False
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
            # The sweep's one read of every unit (``observed``) stands in only for a run with no recorded Stop,
            # whose reconcile only looks; an answer that read did not decide is read here, as before.
            observation = None if observed is None or run.stop_requested else observed.get(run.unit)
            if observation not in ('running', 'empty', 'gone'):
                observation = self.manager.observe(run.unit)
            ended_itself = observation == 'empty' and not stopped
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
        # 'empty' from a scripted observe(), or a unit name that is already gone,
        # is not termination while a listener is still attested alive.
        if state == 'terminated' and not self._termination_attested(run.unit):
            state = 'stopping' if run.stop_requested else 'unknown'
            detail = detail or 'process still alive; termination not attested'
        if state == 'terminated' and ended_itself:
            detail = self._read_end(run, detail)
        # An observation that changes nothing is not written: every write is a full publish
        # of the registry file (ADV1-6).
        if (state, detail[:500]) != (run.state, run.detail):
            self.registry.state(run.run_id, state, detail)

    def _read_end(self, run, detail):
        """The end of ``run`` as its manager reads it: said in the row's detail, kept in ``END_RECORD``.

        Called once, when the run is first recorded ``terminated`` because its unit was seen ended on its
        own. A run ended through a Stop reads as stopped, never as a plain end, and keeps its end as before.
        A manager that reads no end (a stand-in) changes nothing. An end that cannot be read is said as a
        count that could not be read, never taken as a plain end.
        """
        read = getattr(self.manager, 'read_end', None)
        if not callable(read):
            return detail
        try:
            end = dict(read(run.unit))
        except Exception as exc:  # noqa: BLE001
            log.exception('reading the end of %s failed', run.run_id)
            end = {'unit_result': None, 'exit': None, 'memory_kills': None,
                   'memory_kills_unknown': f'the end could not be read ({type(exc).__name__})'}
        kills = end.get('memory_kills')
        end['end_cause'] = 'memory_kill' if isinstance(kills, int) and kills > 0 else 'ended'
        self._write_end_record(run.run_id, end)
        said = end_words(end)
        return f'{said}; {detail}' if said and detail else (said or detail)

    def _write_end_record(self, run_id, end):
        """Write ``END_RECORD`` into the run's own directory where the launcher made one.

        A run with no directory of its own keeps its end in the row's detail only. A link is never
        followed, and a write that fails is logged, never raised.
        """
        if not RUN_ID.fullmatch(run_id):
            return
        run_dir = Path(self.registry.directory) / 'runs' / run_id
        try:
            info = os.lstat(run_dir)
        except OSError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            return
        tmp = run_dir / (END_RECORD + '.tmp')
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                json.dump(end, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, run_dir / END_RECORD)
            _fsync_dir(run_dir)  # the rename is durable only once the run's folder is
        except (OSError, TypeError, ValueError) as exc:
            log.error('the end record of %s was not written (%s)', run_id, type(exc).__name__)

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

    def _observe_many(self, runs):
        """One read of the units the sweep will only look at, from a manager that offers ``observe_many``; {} from
        any other (every stand-in) or when that read fails. A terminal run is not looked at, and a run with a
        recorded Stop is left out: its reconcile sends the stop first and must look after it."""
        many = getattr(self.manager, 'observe_many', None)
        units = [run.unit for run in runs if run.state not in TERMINAL and not run.stop_requested]
        if not callable(many) or not units:
            return {}
        try:
            seen = many(units)
        except Exception:  # noqa: BLE001 - each unit is then read on its own, as before
            log.exception('reading the run units at once failed; each is read on its own')
            return {}
        return seen if isinstance(seen, dict) else {}

    def sweep(self):
        """Startup and periodic sweep: re-adopt, replay Stop, stop reserved-name orphans."""
        with self.lock:
            self._open()
            swept = self.registry.all()
            observed = self._observe_many(swept)
            for run in swept:
                try:
                    self._reconcile(run, observed=observed)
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
            self.registry.close()


def _read_held_file(dir_fd, name):
    """The text of ``name`` in the directory ``dir_fd`` holds, '' when it is not there.

    Opened relative to ``dir_fd`` with ``O_NOFOLLOW``. Anything but a regular file raises.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return ''
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, 'not a regular file')
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return b''.join(chunks).decode()
            chunks.append(chunk)
    finally:
        os.close(fd)


def read_held_cgroup(parent_fd, name, identity):
    """Read a cgroup leaf through the parent descriptor a removal used, never by a path.

    The leaf ``name`` is opened relative to ``parent_fd``. Its ``cgroup.procs``, its
    ``cgroup.events`` and each child directory are opened relative to their own directory's
    descriptor, each with ``O_NOFOLLOW``, so a path changed after the parent was opened is
    not read. The walk is depth first and opens a child directory only when it descends
    into it. Each level it stands in keeps one descriptor and the names it has not visited
    yet, so at most ``CGROUP_WALK_MAX_DEPTH + 1`` of its directory descriptors are open at
    once, however many child directories a level holds, and one more only while a level's
    file is read. Both walk bounds are checked before a child is opened, and every
    descriptor the walk opened is shut before it answers.
    Returns ``(pids, populated)`` for the leaf and its descendants, ``'absent'`` when the
    held parent no longer holds ``name``, or None when the read cannot be made: a link, a
    leaf that is not ``identity`` ``(st_dev, st_ino)``, a read error, a cycle, or a tree
    past the walk bounds.
    """
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    directory_flag = getattr(os, 'O_DIRECTORY', 0)
    if not nofollow or not directory_flag:
        return None
    flags = os.O_RDONLY | directory_flag | nofollow | getattr(os, 'O_CLOEXEC', 0)
    try:
        entered = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        return 'absent' if exc.errno == errno.ENOENT else None
    except (ValueError, TypeError, NotImplementedError):
        return None
    # One frame per level the walk stands in: its descriptor, its depth, and the names of
    # the level not visited yet. ``entered`` is a directory opened but not yet read.
    frames = []
    depth = 0
    seen = set()
    nodes = 0
    pids = []
    populated = False
    try:
        info = os.fstat(entered)
        if (info.st_dev, info.st_ino) != identity:
            return None
        while True:
            if entered is not None:
                nodes += 1
                if depth > CGROUP_WALK_MAX_DEPTH or nodes > CGROUP_WALK_MAX_NODES:
                    return None
                current = os.fstat(entered)
                ident = (current.st_dev, current.st_ino)
                if not stat.S_ISDIR(current.st_mode) or ident in seen:
                    return None
                seen.add(ident)
                for token in _read_held_file(entered, 'cgroup.procs').split():
                    if not token.isdigit():
                        return None
                    pids.append(int(token))
                events = _read_held_file(entered, 'cgroup.events')
                fields = dict(line.split() for line in events.splitlines() if line.strip())
                if fields.get('populated') not in (None, '0', '1'):
                    return None
                populated = populated or fields.get('populated') == '1'
                frames.append((entered, depth, os.listdir(entered)))
                entered = None
            if not frames:
                return pids, populated
            fd, level, names = frames[-1]
            if not names:
                frames.pop()
                os.close(fd)
                continue
            entry = names.pop()
            try:
                child = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                return None
            if stat.S_ISLNK(child.st_mode):
                return None
            if not stat.S_ISDIR(child.st_mode):
                continue
            if level + 1 > CGROUP_WALK_MAX_DEPTH or nodes + 1 > CGROUP_WALK_MAX_NODES:
                return None
            depth = level + 1
            entered = os.open(entry, flags, dir_fd=fd)
    except (OSError, ValueError, TypeError, NotImplementedError):
        return None
    finally:
        if entered is not None:
            os.close(entered)
        for fd, _, _ in frames:
            os.close(fd)


def held_leaf_gone(parent_fd, name):
    """True only when the held parent descriptor no longer holds ``name``. Any other answer is False."""
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        return exc.errno == errno.ENOENT
    except (ValueError, TypeError, NotImplementedError):
        return False
    return False


CGROUP2_MOUNTINFO = '/proc/self/mountinfo'


def held_cgroup2_mount(dir_fd, mountinfo=None):
    """True only when the directory ``dir_fd`` holds lies on a cgroup2 file system.

    The descriptor's ``st_dev`` must equal the major:minor of a line of ``mountinfo`` (this
    process's ``/proc/self/mountinfo`` by default) whose file system type is ``cgroup2``.
    Only that kernel removes a cgroup directory once it holds no process and refuses to move
    one out of its parent. A folder that merely holds a ``cgroup.procs`` file is not proof.
    A check that cannot be made (an unreadable mountinfo, no line for the device, a
    descriptor that is not a directory, any error) answers False: not proven.

    The file is read as bytes and split only where the kernel splits it: a line ends at a
    newline and a field ends at an ASCII space. The kernel writes a space, tab, newline or
    backslash inside a name as an octal escape and every other byte as it is, so a mount
    point that holds a carriage return, a Unicode line break or a no-break space can start
    no line and add no field. The table is read and split by the one shared reader
    (``daemon_install.mountinfo``, CSL-973); no other product module parses it.
    """
    from recursion_core.daemon_install.mountinfo import mount_lines, read_mountinfo

    major_of = getattr(os, 'major', None)
    minor_of = getattr(os, 'minor', None)
    if major_of is None or minor_of is None:
        return False
    try:
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            return False
        wanted = f'{major_of(info.st_dev)}:{minor_of(info.st_dev)}'.encode('ascii')
        raw = read_mountinfo(CGROUP2_MOUNTINFO if mountinfo is None else mountinfo)
    except (OSError, ValueError, TypeError, OverflowError):
        return False
    return any(line.device == wanted and line.fstype == b'cgroup2' for line in mount_lines(raw))


# What ``observe`` reads of a unit, in the order its command line names them.
_OBSERVED = ('LoadState', 'ActiveState', 'SubState', 'ControlGroup', 'Job', 'InvocationID',
             'ExecMainStartTimestampMonotonic', 'MainPID')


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

    def _identity_matches(self, info, identity):
        """True when no inode was recorded, or ``info`` is that inode. A bad identity is doubt."""
        if identity is None:
            return True
        if not isinstance(identity, dict):
            return False
        dev, ino = identity.get('st_dev'), identity.get('st_ino')
        if type(dev) is not int or type(ino) is not int or dev < 0 or ino < 0:
            return False
        return info.st_dev == dev and info.st_ino == ino

    def _removal_directory(self, unit, group):
        """The leaf Path, ``absent`` when a proved parent is already gone, or None on doubt.

        The path must sit under this cgroup root, inside the supervised slice, and be this
        unit. A symlink at any component is doubt. ``..`` is doubt. The leaf itself is
        stat'd by the caller so a missing leaf can be told from a refused path.
        """
        root = self.cgroup_root
        if not isinstance(root, Path):
            try:
                root = Path(root)
            except TypeError:
                return None
        if not root.is_absolute():
            return None
        try:
            root_info = root.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return None
        if (not isinstance(group, str) or not group.startswith('/') or '\x00' in group
                or '..' in Path(group).parts or not UNIT.fullmatch(unit)
                or Path(group).name != unit):
            return None
        parts = [part for part in group.split('/') if part]
        if not parts or any(part in ('.', '..') for part in parts):
            return None
        if _SUPERVISED_SLICE not in parts[:-1]:
            return None
        directory = root
        try:
            for part in parts[:-1]:
                directory = directory / part
                info = directory.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    return None
            directory = directory / parts[-1]
            directory.relative_to(root)
        except OSError as exc:
            return 'absent' if exc.errno == errno.ENOENT else None
        except ValueError:
            return None
        return directory

    def _open_nofollow(self, root, parts):
        """An fd for ``root / parts``. Each component is opened with ``O_DIRECTORY|O_NOFOLLOW``.

        The caller releases the fd. A symlink at any component raises ``OSError`` and every fd
        opened on the way is released here.
        """
        nofollow = getattr(os, 'O_NOFOLLOW', 0)
        directory_flag = getattr(os, 'O_DIRECTORY', 0)
        if not nofollow or not directory_flag:
            raise OSError(errno.ELOOP, 'directory open would follow a link')
        flags = os.O_RDONLY | directory_flag | nofollow | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(root, flags)
        try:
            for part in parts:
                nxt = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
            held = fd
            fd = -1
            return held
        finally:
            if fd >= 0:
                os.close(fd)

    def _opened_parent_matches(self, root, parts, parent_fd):
        """True when the path still names the directory the fd has open."""
        try:
            info = root.lstat() if not parts else root.joinpath(*parts).lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return False
        opened = os.fstat(parent_fd)
        return info.st_dev == opened.st_dev and info.st_ino == opened.st_ino

    def _held_cgroup_live(self, parent_fd, name, info):
        """The re-read after a refused rmdir, through the held parent fd, never by a path.

        True when a listed pid is alive, False when the leaf's subtree reads clear, None when
        the leaf is gone from the held parent, the read cannot be made, a populated bit has no
        confirmed death, or a pid's read did not say.
        """
        walked = read_held_cgroup(parent_fd, name, (info.st_dev, info.st_ino))
        if walked is None or walked == 'absent':
            # A leaf gone under its name after a refused rmdir may have been renamed with a
            # live process still in it, so its absence is doubt, never a clear read.
            return None
        pids, populated = walked
        unknown = False
        for pid in pids:
            alive = self.pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown or populated:
            return None
        return False

    def remove_cleared_cgroup(self, unit, group, *, marker=None, identity=None):
        """Remove the recorded cgroup directory after a walk found it empty.

        ``removed`` only when this call's ``rmdir`` of the leaf name relative to the held
        parent succeeded, the held parent no longer holds the leaf name, and the recorded path
        still names that parent. The rmdir removes the name, not the checked inode: a leaf
        renamed in its parent and replaced by an empty folder between the identity stat and
        the rmdir is not told apart.
        ``absent`` when the proved directory was already gone. This call did not remove it.
        ``populated`` when a re-read shows a live process, the leaf is gone from the held
        parent at the re-read, the re-read could not be made, or after the removal call the
        held parent still holds the leaf name or the recorded path no longer names the held
        parent. Also when the leaf is gone at the removal call or was removed but the held
        parent is not shown to lie on a cgroup2 mount: only that kernel keeps a cgroup from
        being moved out of its parent, so without it nothing is proved.
        ``empty`` when the directory stays, including every doubt and a clear re-read after
        ``rmdir`` answers anything other than ``ENOENT``.
        The parent is opened with ``O_DIRECTORY|O_NOFOLLOW`` and the leaf name is removed
        relative to that fd, so a symlink swapped in for a parent is not followed. The re-read
        after a refused rmdir and the check after a done one go through that same fd.
        A symlink is not removed. Entries inside the directory are not unlinked.
        """
        if not isinstance(marker, str) or not marker:
            return 'empty'
        found = self._removal_directory(unit, group)
        if found is None:
            return 'empty'
        if found == 'absent':
            return 'absent'
        directory = found
        root = self.cgroup_root
        if not isinstance(root, Path):
            try:
                root = Path(root)
            except TypeError:
                return 'empty'
        try:
            parents = directory.relative_to(root).parts[:-1]
        except ValueError:
            return 'empty'
        parent_fd = None
        try:
            try:
                parent_fd = self._open_nofollow(root, parents)
            except OSError as exc:
                return 'absent' if exc.errno == errno.ENOENT else 'empty'
            if not self._opened_parent_matches(root, parents, parent_fd):
                return 'empty'
            try:
                info = os.stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError as exc:
                return 'absent' if exc.errno == errno.ENOENT else 'empty'
            except (ValueError, TypeError):
                return 'empty'
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return 'empty'
            if not self._identity_matches(info, identity):
                return 'empty'
            try:
                os.rmdir(directory.name, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return 'absent' if held_cgroup2_mount(parent_fd) else 'populated'
                # ENOENT is the only rmdir error that means the directory is gone.
                # Every other error is re-read through the held parent fd, never by a path
                # built again. Only a finished clear re-read is empty.
                live = self._held_cgroup_live(parent_fd, directory.name, info)
                if live is False:
                    return 'empty'
                return 'populated'
            except (ValueError, TypeError):
                return 'empty'
            if not held_leaf_gone(parent_fd, directory.name):
                return 'populated'
            if not self._opened_parent_matches(root, parents, parent_fd):
                return 'populated'  # the removed leaf's parent is no longer at the recorded path
            if not held_cgroup2_mount(parent_fd):
                return 'populated'  # a removed folder that is not shown to be a cgroup proves nothing
            return 'removed'
        finally:
            if parent_fd is not None:
                os.close(parent_fd)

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
            text = self._call(['systemctl', '--user', 'show', '--property=' + ','.join(_OBSERVED), '--', unit])
            props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        except (OSError, ValueError, subprocess.SubprocessError):
            return 'unknown'
        return self._observed(props)

    def _observed(self, props):
        """What ``observe`` decides from systemd's view of one unit, read by it or by ``observe_many``."""
        try:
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

    def observe_many(self, units):
        """``observe`` of each of ``units`` from ONE ``systemctl show``: a dict by unit of running, empty, gone or
        unknown, each decided by ``observe``'s own code from the same eight properties.

        Optional (``ServiceManager`` does not name it): the sweep asks for it by name. Only what the read showed
        whole is answered. A unit missing from it, shown twice, or shown without one of the eight is left out,
        and so is every unit when the read fails; the caller observes those one at a time, so one missing or
        transient unit never turns the others unknown. A stand-in that scripts ``_call``, ``observe`` or
        ``_observed`` (by subclass or on the instance) answers nothing here and is observed per unit, as before.
        """
        units = list(dict.fromkeys(units))
        if not units or not self._reads_systemd_itself():
            return {}
        try:
            text = self._call(['systemctl', '--user', 'show', '--property=Id,' + ','.join(_OBSERVED), '--', *units])
        except (OSError, ValueError, subprocess.SubprocessError):
            return {}
        wanted, shown, twice = set(units), {}, set()
        for block in text.split('\n\n'):
            props = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            unit = props.pop('Id', '')
            if unit in shown:
                twice.add(unit)
            elif unit in wanted and all(name in props for name in _OBSERVED):
                shown[unit] = props
        return {unit: self._observed(props) for unit, props in shown.items() if unit not in twice}

    def _reads_systemd_itself(self):
        cls = type(self)
        return (cls._call is SystemdUserManager._call and cls.observe is SystemdUserManager.observe
                and cls._observed is SystemdUserManager._observed
                and not {'_call', 'observe', '_observed'} & set(vars(self)))

    def owned_units(self):
        text = self._call(['systemctl', '--user', 'list-units', '--all', '--plain',
                           '--no-legend', 'recursion-run-*.service'])
        return {line.split()[0] for line in text.splitlines() if line.split()}


def check_operator_linger(user, call=None):
    """Read-only B9 check for the operator only; never enables or disables lingering.

    Operator Linger=yes keeps the operator's user manager, and so this daemon and its
    run units, alive after the last SSH session closes. It is never required of an
    engine user: a lingering engine user manager can start units outside an operator
    leaf (owner-reported host evidence on CSL-728/CSL-738, Nov 7), so the future
    cross-uid path requires the engine user to have no user manager during runs.

    A caller that passes ``call`` passes the loginctl read, and gets that read on
    every host. With no ``call``, Darwin runs the LaunchAgent read and every other
    platform the loginctl read. On win32, main refuses in require_posix before it
    calls this, with the same text as before.
    """
    from recursion_core.hostos import select

    # main and the doctor pass no call. The daemon tests pass a loginctl stand in and
    # run on the macOS jobs too, so an injected read is never swapped for launchctl.
    if call is None and sys.platform == 'darwin':
        return select('darwin').check_operator(user)
    return select('linux').check_operator(user, call)


def refuse_engine_user(environ):
    """Nov 11 is same-uid only (CSL-728 B6). A configured engine user is refused, not checked."""
    engine = environ.get('RECURSION_ENGINE_USER', '').strip()
    if engine:
        raise RuntimeError(
            f'RECURSION_ENGINE_USER={engine} is not supported: the cross-uid path is not '
            'implemented (B7, CSL-734 picks its spawn path), and it will require the engine '
            'user to have no user manager (Linger=no, user@<engine uid>.service inactive, '
            'no /run/user/<uid>/systemd/private) during runs; see engine_user.py')
