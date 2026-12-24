"""Crash-safe SQLite run registry and control records."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import threading
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from recursion_core import daemon
from . import _override
from ._state import (
    RegistryIntegrityError, Run, _create_private_file, _fsync_file, _pid_is_gone,
    _require_private_dir, _sync_directory, log, require_posix,
)


_TEMP_NAME = re.compile(r'^\.runs\.sqlite3\.tmp-(\d+)-\d+(?:-wal|-shm|-journal)?$')


_RUNS_TABLE = (
    'CREATE TABLE runs (run_id TEXT PRIMARY KEY, '
    'unit TEXT UNIQUE NOT NULL, stop INTEGER NOT NULL, '
    'state TEXT NOT NULL, boot_id TEXT, detail TEXT NOT NULL, '
    'created REAL NOT NULL, updated REAL NOT NULL)')
_CONTROL_TABLE = ('CREATE TABLE IF NOT EXISTS control_runs '
                  '(run_id TEXT PRIMARY KEY, record TEXT NOT NULL)')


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
        _override("require_posix", require_posix)()
        directory = Path(directory)
        _override("_require_private_dir", _require_private_dir)(directory)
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
            _override("_sync_directory", _sync_directory)(self.directory)
        self._dir_durable = True
        try:
            self._reopen()
        except _override("sqlite3", sqlite3).Error as exc:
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
            _override("log", log).warning('could not list registry temps in %s', self.directory, exc_info=True)
            return
        own = os.getpid()
        for entry in entries:
            match = _TEMP_NAME.fullmatch(entry.name)
            if match is None:
                continue
            pid = int(match.group(1))
            if pid == own or not _override("_pid_is_gone", _pid_is_gone)(pid):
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
                _override("log", log).warning('could not remove stale registry temp %s', entry, exc_info=True)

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
        _override("_create_private_file", _create_private_file)(tmp)
        with ExitStack() as cleanup:
            cleanup.callback(self._discard, tmp)
            dest = _override("sqlite3", sqlite3).connect(tmp, check_same_thread=False, isolation_level=None)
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
        _override("_fsync_file", _fsync_file)(tmp)
        os.replace(tmp, self.path)

    def _require_dir_durable(self):
        """Retry a directory fsync that an earlier publish left unfinished.

        A read, a sweep, a start, and a stop all wait on this. None of them
        returns until the directory fsync succeeds.
        """
        if self._dir_durable:
            return
        _override("_sync_directory", _sync_directory)(self.directory)
        self._dir_durable = True

    def _publish_new(self):
        tmp, dest = self._open_temp()
        published = False
        try:
            dest.execute('BEGIN IMMEDIATE')
            dest.execute(_RUNS_TABLE)
            dest.execute(f'PRAGMA user_version={daemon.SCHEMA_VERSION}')
            dest.execute('COMMIT')
            if dest.execute('PRAGMA user_version').fetchone()[0] != daemon.SCHEMA_VERSION:
                dest.execute(f'PRAGMA user_version={daemon.SCHEMA_VERSION}')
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
            _override("_sync_directory", _sync_directory)(self.directory)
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
        import urllib.parse
        uri = 'file:' + urllib.parse.quote(path.resolve().as_posix(), safe='/') + '?mode=ro'
        sql = _override("sqlite3", sqlite3)
        try:
            conn = sql.connect(uri, uri=True)
        except sql.DatabaseError as exc:
            raise RegistryIntegrityError('torn or partial registry') from exc
        try:
            try:
                verdict = conn.execute('PRAGMA integrity_check').fetchone()
            except sql.DatabaseError as exc:
                raise RegistryIntegrityError('torn or partial registry') from exc
            if not verdict or verdict[0] != 'ok':
                raise RegistryIntegrityError('torn or partial registry')
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            if version != daemon.SCHEMA_VERSION:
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
            sql = _override("sqlite3", sqlite3)
            try:
                conn.execute('PRAGMA query_only=OFF')
                row = conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            except BaseException as exc:
                try:
                    conn.execute('PRAGMA query_only=ON')
                except sql.Error:
                    pass
                if not isinstance(exc, sql.Error):
                    raise
                raise RegistryIntegrityError('registry checkpoint failed') from exc
            if row is None or row[0]:
                try:
                    conn.execute('PRAGMA query_only=ON')
                except sql.Error:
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
        sql = _override("sqlite3", sqlite3)
        try:
            with ExitStack() as cleanup:
                conn = sql.connect(self.path, check_same_thread=False, isolation_level=None)
                cleanup.enter_context(closing(conn))
                conn.execute('PRAGMA synchronous=FULL')
                conn.execute('PRAGMA query_only=ON')
                cleanup.pop_all()
        except sql.Error as exc:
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
            except _override("sqlite3", sqlite3).Error as exc:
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
                    except _override("sqlite3", sqlite3).Error:
                        pass
                    raise
                if dest.execute('PRAGMA user_version').fetchone()[0] != daemon.SCHEMA_VERSION:
                    dest.execute(f'PRAGMA user_version={daemon.SCHEMA_VERSION}')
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
                except _override("sqlite3", sqlite3).Error as exc:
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
        if not isinstance(run_id, str) or not daemon.RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        now = _override("time", time).time()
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
                "WHERE run_id=?", (_override("time", time).time(), run_id))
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
                       (value, value, detail[:500], _override("time", time).time(), run_id))

    # Control-API run records (CSL-798 record shape), one JSON document per run. They share
    # this file and its publish discipline, so a control record and the run row it belongs
    # to are covered by the same fsync, rename and directory-fsync barrier. The table is
    # additive: SCHEMA_VERSION stays 1 and a daemon that predates it ignores the table.
    def control_put(self, run_id, document):
        if not isinstance(run_id, str) or not daemon.RUN_ID.fullmatch(run_id):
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
        record = _override("json", json).loads(row[0])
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
        record = _override("json", json).loads(row[0])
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
