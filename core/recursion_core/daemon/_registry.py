"""Crash-safe SQLite run registry and control records."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import threading
import time
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path

from recursion_core import daemon
from . import _override
from ._state import (
    RegistryIntegrityError, Run, _create_private_file, _fsync_file, _pid_is_gone,
    _require_private_dir, _sync_directory, log, require_posix,
)


_TEMP_NAME = re.compile(r'\.runs\.sqlite3\.tmp-([1-9][0-9]*)-[0-9]+(?:-wal|-shm|-journal)?')
# Leave room for escaped non-ASCII text from a 1 MiB control frame plus registry fields.
_MAX_RECORD_BYTES = 8 * 1024 * 1024
_BOUNDED_RECORD = (f"CASE WHEN typeof(record)='text' AND length(CAST(record AS BLOB)) "
                   f"<= {_MAX_RECORD_BYTES} THEN record END")


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate control record field")
    return obj


def _finite_number(text):
    number = float(text)
    if not -float("inf") < number < float("inf"):
        raise ValueError("non-finite control record number")
    return number


def _decode_record(text):
    if type(text) is not str or len(text) > _MAX_RECORD_BYTES:
        raise ValueError("invalid or oversized control record")
    codec = _override("json", json)
    try:
        if codec is not json:  # Alternate package codecs have only the loads(text) contract.
            return codec.loads(text)
        value = json.loads(text, object_pairs_hook=_unique_object,
                           parse_float=_finite_number, parse_constant=_finite_number)
        # Decoder recursion limits differ across Python builds. Use the same depth
        # bound everywhere and never put all children of a wide array on the stack.
        stack = [iter((value,))]
        while stack:
            for child in stack[-1]:
                if isinstance(child, (list, dict)):
                    if len(stack) > 64:
                        raise ValueError("control record nesting too deep")
                    stack.append(iter(child.values() if isinstance(child, dict) else child))
                    break
            else:
                stack.pop()
        return value
    except RecursionError as exc:
        raise ValueError("control record nesting too deep") from exc


_RUNS_TABLE = (
    'CREATE TABLE runs (run_id TEXT PRIMARY KEY, '
    'unit TEXT UNIQUE NOT NULL, stop INTEGER NOT NULL, '
    'state TEXT NOT NULL, boot_id TEXT, detail TEXT NOT NULL, '
    'created REAL NOT NULL, updated REAL NOT NULL)')
_CONTROL_TABLE = ('CREATE TABLE IF NOT EXISTS control_runs '
                  '(run_id TEXT PRIMARY KEY, record TEXT NOT NULL)')


class Registry:
    """Publish a private copy on each write, or opt into a FULL-sync WAL.

    The lock covers the connection, its caches and the directory barrier.
    Readers cannot act on a rename or a new WAL until its name is durable.
    """
    _wal_mode = False

    def __init__(self, directory: Path, *, wal_mode: bool = False):
        if type(wal_mode) is not bool:
            raise TypeError('wal_mode must be a bool')
        _override("require_posix", require_posix)()
        if wal_mode:
            from recursion_core.events import db as events_db
            events_db._refuse_sqlite_wal_bug()

        self.directory = Path(directory)
        _override("_require_private_dir", _require_private_dir)(self.directory)
        self.path = self.directory / 'runs.sqlite3'
        self._wal_path = self.directory / 'runs.sqlite3-wal'
        self._wal_mode = wal_mode
        self.lock = threading.RLock()
        with self.lock:
            self.closed = False
            self.db = None
            self._open_error = None
            self._dir_durable = False
            self._wal_synced_inode = None
            self._control_table_ready = False
            self._initialize()

    def _initialize(self):
        self._sweep_stale_temps()
        try:
            self.path.lstat()
        except FileNotFoundError:
            if self._wal_mode:
                self._seal_sidecars(self.path, strict=True)
            self._publish_new()
        else:
            self._assert_sound(self.path)
        self._require_dir_durable()
        self._open_reader()

    def _temp_path(self):
        return self.directory / f'.runs.sqlite3.tmp-{os.getpid()}-{threading.get_ident()}'

    def _discard(self, tmp: Path):
        error = None
        for suffix in ('', '-journal', '-wal', '-shm'):
            try:
                os.unlink(f'{tmp}{suffix}')
            except FileNotFoundError:
                pass
            except OSError as exc:
                error = exc
        if error is not None:
            raise error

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
            try:
                if pid == own or not _override("_pid_is_gone", _pid_is_gone)(pid):
                    continue
                info = entry.lstat()
            except (OSError, OverflowError):
                # A malformed temp name may not fit in the OS pid type.
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            try:
                os.unlink(entry)
            except FileNotFoundError:
                pass
            except OSError:
                _override("log", log).warning('could not remove stale registry temp %s', entry, exc_info=True)

    def _check_file(self, info, *, sidecar=False):
        # A hard link could make sealing or recovery modify another private file.
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise RegistryIntegrityError('torn or partial registry')

    def _seal_file(self, entry, info, *, strict=False, sidecar=False):
        self._check_file(info, sidecar=sidecar)
        if stat.S_IMODE(info.st_mode) == 0o600:
            return
        if strict:
            raise RegistryIntegrityError('registry sidecar must be private mode 0600')
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            current = os.fstat(fd)
            self._check_file(current, sidecar=sidecar)
            if not os.path.samestat(info, current):
                raise RegistryIntegrityError('registry file changed while sealing')
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def _seal_sidecars(self, path, *, strict=False):
        """Validate even a lone SHM. Return the WAL identity from the same pass."""
        inode = None
        for entry in (self._wal_path, path.with_name(path.name + '-shm'),
                      path.with_name(path.name + '-journal')):
            try:
                info = os.lstat(entry)
            except FileNotFoundError:
                continue
            self._seal_file(entry, info, strict=strict, sidecar=True)
            if entry == self._wal_path:
                inode = info.st_dev, info.st_ino
        return inode

    def _seal_files(self):
        """Seal the registry and SQLite sidecars without scanning the directory."""
        self._seal_file(self.path, self.path.lstat())
        return self._seal_sidecars(self.path)

    def _sync_wal(self):
        """Pay the directory fsync once per WAL inode, including after recovery."""
        try:
            inode = self._seal_files()
            if inode != self._wal_synced_inode:
                self._dir_durable = False
            self._require_dir_durable()
            self._wal_synced_inode = inode
        except BaseException:
            self._dir_durable = False
            self._wal_synced_inode = None
            raise

    def _open_temp(self):
        tmp = self._temp_path()
        self._discard(tmp)
        with ExitStack() as cleanup:
            cleanup.callback(self._discard, tmp)
            _override("_create_private_file", _create_private_file)(tmp)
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
        self._wal_synced_inode = None
        _override("_sync_directory", _sync_directory)(self.directory)
        self._dir_durable = True

    def _publish_new(self):
        tmp, dest = self._open_temp()
        try:
            with closing(dest):
                dest.execute('BEGIN IMMEDIATE')
                dest.execute(_RUNS_TABLE)
                dest.execute(f'PRAGMA user_version={daemon.SCHEMA_VERSION}')
                dest.execute('COMMIT')
                if dest.execute('PRAGMA user_version').fetchone()[0] != daemon.SCHEMA_VERSION:
                    dest.execute(f'PRAGMA user_version={daemon.SCHEMA_VERSION}')
                self._require_intact(dest)
            # Nothing is live at this name yet. Remove a journal that SQLite
            # would replay onto the file this rename is about to publish.
            self._drop_live_sidecars()
            if not self._journals_gone():
                raise RegistryIntegrityError('registry journal was not removed before publish')
            self._publish(tmp)
        except BaseException:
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
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            current = os.fstat(fd)
            self._check_file(current)
            if not os.path.samestat(info, current):
                raise RegistryIntegrityError('registry changed while opening')
            os.fchmod(fd, 0o600)
            header = os.read(fd, 16)
        finally:
            os.close(fd)
        if header != b'SQLite format 3\x00':
            raise RegistryIntegrityError('torn or partial registry')
        self._seal_sidecars(path, strict=self._wal_mode)
        # SQLite can rebuild the WAL index in our private directory. A hot
        # rollback journal also needs write access to restore database pages.
        # Neither mode may create a missing database.
        mode = 'rw' if path.with_name(path.name + '-journal').exists() else 'ro'
        target = path.absolute().as_uri() + '?mode=' + mode
        sql = _override("sqlite3", sqlite3)
        try:
            with closing(sql.connect(target, uri=True)) as conn:
                if mode == 'rw':
                    conn.execute('PRAGMA synchronous=FULL')
                verdict = conn.execute('PRAGMA integrity_check').fetchone()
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
        except sql.DatabaseError as exc:
            raise RegistryIntegrityError('torn or partial registry') from exc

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
            try:
                (self.directory / f'runs.sqlite3{suffix}').lstat()
            except FileNotFoundError:
                continue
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
                if row is None or row[0]:
                    raise RegistryIntegrityError('registry checkpoint did not finish')
            except BaseException as exc:
                self._restore_query_only(conn)
                if not isinstance(exc, sql.Error):
                    raise
                raise RegistryIntegrityError('registry checkpoint failed') from exc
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
            self.db = None
            previous.close()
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
        self._control_table_ready = False
        self._open_error = None

    def _reopen_wal(self):
        """Install a reader only after WAL setup and the directory barrier succeed."""
        if self.db is not None:
            previous, self.db = self.db, None
            previous.close()
        # A close can free a WAL inode for immediate reuse.
        self._wal_synced_inode = None
        self._check_file(self.path.lstat())
        self._seal_sidecars(self.path, strict=True)
        sql = _override("sqlite3", sqlite3)
        # The initial file was already published. Never recreate it on reopen.
        target = self.path.absolute().as_uri() + '?mode=rw'
        with ExitStack() as cleanup:
            conn = sql.connect(target, uri=True, check_same_thread=False, isolation_level=None)
            cleanup.enter_context(closing(conn))
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('PRAGMA busy_timeout=5000')
            mode = conn.execute('PRAGMA journal_mode=WAL').fetchone()
            if not mode or len(mode) != 1 or str(mode[0]).lower() != 'wal':
                raise RegistryIntegrityError('registry failed to enable WAL mode')
            conn.execute('PRAGMA wal_autocheckpoint=1000')
            conn.execute('PRAGMA query_only=ON')
            self._sync_wal()
            cleanup.pop_all()
        self.db = conn
        self._control_table_ready = False
        self._open_error = None

    def _open_reader(self):
        try:
            if self._wal_mode:
                self._reopen_wal()
            else:
                self._check_file(self.path.lstat())
                self._seal_sidecars(self.path)
                self._reopen()
                self._seal_files()
        except BaseException as exc:
            self._discard_connection(exc)
            if isinstance(exc, _override("sqlite3", sqlite3).Error):
                raise RegistryIntegrityError('registry is not open') from exc
            raise

    def _ensure_open(self):
        """All public reads and writes cross this barrier under the registry lock."""
        if self.closed:
            raise RuntimeError('Registry closed')
        if self.db is None:
            self._require_dir_durable()
            self._assert_sound(self.path)
            self._open_reader()
        elif self._wal_mode:
            self._sync_wal()
        else:
            self._require_dir_durable()

    def _discard_connection(self, exc):
        with self.lock:
            conn, self.db = self.db, None
            self._open_error = exc
            self._control_table_ready = False
            if self._wal_mode:
                self._dir_durable = False
                self._wal_synced_inode = None
            if conn is not None:
                with suppress(sqlite3.Error, OSError):
                    conn.close()

    def _restore_query_only(self, conn):
        try:
            conn.execute('PRAGMA query_only=ON')
        except BaseException as exc:
            self._discard_connection(exc)
            raise

    @contextmanager
    def _write_wal(self):
        """Roll back caller errors. A failed COMMIT has an uncertain outcome."""
        conn = self.db
        try:
            try:
                conn.execute('PRAGMA query_only=OFF')
                conn.execute('BEGIN IMMEDIATE')
                yield conn
            except BaseException:
                try:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                except BaseException as exc:
                    # Never expose a transaction whose rollback failed to readers.
                    self._discard_connection(exc)
                raise
            try:
                conn.execute('COMMIT')
            except BaseException as exc:
                self._discard_connection(exc)
                raise
            self._sync_wal()
        finally:
            if self.db is conn:
                self._restore_query_only(conn)

    @contextmanager
    def _write(self):
        """Serialize the entire transaction and its durability barrier with readers."""
        with self.lock:
            self._ensure_open()
            if self._wal_mode:
                with self._write_wal() as conn:
                    yield conn
                return

            # Legacy copy-and-publish path for registries without WAL setup.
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
                self._open_reader()
            except BaseException:
                try:
                    if dest is not None:
                        dest.close()
                finally:
                    if not published:
                        self._discard(tmp)
                raise

    def add(self, run_id, boot_id):
        if not isinstance(run_id, str) or not daemon.RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        now = _override("time", time).time()
        with self.lock:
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

    # Control records share the run registry's commit and directory barriers.
    # The table is additive, so SCHEMA_VERSION stays 1.
    def _has_control_table(self):
        if not self._control_table_ready:
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='control_runs'").fetchone()
            self._control_table_ready = table is not None
        return self._control_table_ready

    def control_put(self, run_id, document):
        if not isinstance(run_id, str) or not daemon.RUN_ID.fullmatch(run_id):
            raise ValueError('Invalid run id')
        if (type(document) is not str or len(document) > _MAX_RECORD_BYTES
                or len(document.encode("utf-8")) > _MAX_RECORD_BYTES):
            raise ValueError('control record must be a bounded JSON string')
        with self.lock:
            with self._write() as db:
                if not self._control_table_ready:
                    db.execute(_CONTROL_TABLE)
                db.execute('INSERT OR REPLACE INTO control_runs VALUES (?, ?)', (run_id, document))
            # Table creation is transactional too. Cache only after COMMIT.
            self._control_table_ready = True

    def control_all(self):
        """Every stored control record as (run_id, JSON text). No table yet is no records."""
        with self.lock:
            self._ensure_open()
            if not self._has_control_table():
                return []
            rows = self.db.execute(f'SELECT run_id, {_BOUNDED_RECORD} FROM control_runs ORDER BY run_id').fetchall()
        for _, text in rows:
            _decode_record(text)  # The adapter checks row identity and Stop attestation.
        return rows

    def control_identity(self, run_id):
        """``(recorded, cgroup)`` for ``run_id``, from one read: whether a control record exists at
        all, and the cgroup path it carries (None when it records none).

        A record that cannot be read as one raises ValueError: that is not "no cgroup".
        """
        record = self.control_document(run_id)
        if record is None:
            return False, None
        group = record.get('cgroup')
        if group is None or group == '':
            return True, None
        if not isinstance(group, str) or not group.isprintable() or '..' in group.replace('\\', '/').split('/'):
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
            if not self._has_control_table():
                return None
            row = self.db.execute(f'SELECT {_BOUNDED_RECORD} FROM control_runs WHERE run_id=?', (run_id,)).fetchone()
        if row is None:
            return None
        record = _decode_record(row[0])
        if not isinstance(record, dict):
            raise ValueError('control record is not an object')
        return record

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            conn, self.db = self.db, None
            if conn is None:
                return
            try:
                if self._wal_mode:
                    with suppress(sqlite3.Error):
                        conn.execute('PRAGMA query_only=OFF')
                        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            finally:
                conn.close()
