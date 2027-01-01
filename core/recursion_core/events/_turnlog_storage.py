"""File ownership, tracked SQLite handles, reader transactions and WAL lifecycle for TurnLog."""

from __future__ import annotations

from recursion_core import events


class _Handle:
    """One tracked SQLite connection. ``close()`` unregisters it from ``_OPEN`` and closes it; a second close
    does nothing."""

    __module__ = __package__ + '.turnlog'
    __slots__ = ('_raw', 'path', 'readonly', '_lock', '__weakref__')

    def __init__(self, raw, path: str, readonly: bool) -> None:
        self._raw, self.path, self.readonly = raw, path, readonly
        self._lock = events.turnlog.threading.Lock()

    @property
    def closed(self) -> bool:
        return self._raw is None

    @property
    def in_transaction(self) -> bool:
        return self._raw is not None and self._raw.in_transaction

    def _conn(self):
        raw = self._raw
        if raw is None:
            raise events.turnlog.TurnLogRefusal('connection_closed')
        return raw

    def execute(self, sql: str, params=()):
        return self._conn().execute(sql, params)

    def set_trace_callback(self, fn) -> None:
        self._conn().set_trace_callback(fn)

    def close(self) -> None:
        with self._lock:
            raw, self._raw = self._raw, None
        with events.turnlog._OPEN_LOCK:
            events.turnlog._OPEN.discard(self)
        if raw is not None:
            raw.close()


def _reader_uri(path: str) -> str:
    T = events.turnlog
    text = T.os.path.abspath(path).replace(T.os.sep, '/')
    if T.re.match(r'[A-Za-z]:', text):
        text = '/' + text
    quoted = ''.join(char if char in T._URI_KEPT else ''.join(f'%{byte:02X}' for byte in char.encode('utf-8'))
                     for char in text)
    return 'file://' + quoted + '?mode=ro'


def _make_parents(folder: str) -> None:
    """Make each missing parent folder on its own, top-down (BS-14: no ``parents=True`` with a mode, which
    would leave the intermediate folders to the umask while seeming to set them)."""
    T = events.turnlog
    missing = []
    while folder and not T.os.path.isdir(folder):
        missing.append(folder)
        parent = T.os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    for item in reversed(missing):
        try:
            T.os.mkdir(item, 0o700)
        except FileExistsError:
            if not T.os.path.isdir(item):
                raise


def _header_application_id(path: str):
    """None for a missing or empty file; else the application_id in the SQLite header (read only)."""
    try:
        with open(path, 'rb') as handle:
            head = handle.read(100)
    except FileNotFoundError:
        return None
    if not head:
        return None
    if len(head) < 100 or not head.startswith(b'SQLite format 3\x00'):
        raise events.turnlog.TurnLogRefusal('not_a_turn_log')
    return int.from_bytes(head[68:72], 'big')


def _take_lock(path: str) -> int:
    T = events.turnlog
    if T.fcntl is None and T.msvcrt is None:
        raise T.TurnLogRefusal('file_lock_unsupported')
    try:
        st = T.os.lstat(path)
        if T.os.path.islink(path) or (getattr(st, 'st_file_attributes', 0) & 0x400):
            raise T.TurnLogRefusal('not_a_turn_log')
    except FileNotFoundError:
        pass
    flags = (T.os.O_RDWR | T.os.O_CREAT | getattr(T.os, 'O_NOFOLLOW', 0)
             | getattr(T.os, 'O_CLOEXEC', 0) | getattr(T.os, 'O_NOINHERIT', 0))
    try:
        fd = T.os.open(path, flags, 0o600)
    except OSError as exc:
        if T._S._is_nofollow_errno(exc.errno):
            raise T.TurnLogRefusal('not_a_turn_log') from None
        raise
    try:
        if T.fcntl is not None:
            T.fcntl.flock(fd, T.fcntl.LOCK_EX | T.fcntl.LOCK_NB)
        else:
            T.os.lseek(fd, 0, T.os.SEEK_SET)
            T.msvcrt.locking(fd, T.msvcrt.LK_NBLCK, 1)
    except OSError:
        T.os.close(fd)
        raise T.TurnLogRefusal('turnlog_in_use') from None
    except BaseException:
        T.os.close(fd)
        raise
    return fd


def _drop_lock(fd: int) -> None:
    T = events.turnlog
    try:
        if T.fcntl is None and T.msvcrt is not None:
            T.os.lseek(fd, 0, T.os.SEEK_SET)
            T.msvcrt.locking(fd, T.msvcrt.LK_UNLCK, 1)
    finally:
        T.os.close(fd)


class Storage:
    """Database and file lock lifetime for a single TurnLog."""

    def _open_writer(self) -> _Handle:
        T = events.turnlog
        if not T.os.path.exists(self._path):
            fd = T.os.open(self._path, T.os.O_RDWR | T.os.O_CREAT | T.os.O_EXCL | getattr(T.os, 'O_BINARY', 0), 0o600)
            T.os.close(fd)
        conn = T._open_conn(self._path)
        try:
            application = conn.execute('PRAGMA application_id').fetchone()[0]
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            names = conn.execute('SELECT count(*) FROM sqlite_master').fetchone()[0]
            fresh = application == 0 and version == 0 and names == 0
            if not fresh:
                if application != T.APPLICATION_ID:
                    raise T.TurnLogRefusal('not_a_turn_log')
                if version != T.SCHEMA_VERSION:
                    raise T.TurnLogRefusal('turnlog_schema_unexpected')
            else:
                conn.execute(f'PRAGMA page_size={T._PAGE_SIZE}')
            if conn.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
                raise T.TurnLogRefusal('wal_not_available')
            conn.execute('PRAGMA trusted_schema=OFF')
            conn.execute('PRAGMA recursive_triggers=ON')
            self._set_level(conn, self._default_level)
            if fresh:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    for statement in T._DDL:
                        conn.execute(statement)
                    config = (('format', 'TBW1'), ('k', str(self._k)), ('inline_threshold', str(self._threshold)))
                    for key, value in config:
                        conn.execute('INSERT INTO config (key, value) VALUES (?, ?)', (key, value))
                    conn.execute(f'PRAGMA application_id={T.APPLICATION_ID}')
                    conn.execute(f'PRAGMA user_version={T.SCHEMA_VERSION}')
                    conn.execute('COMMIT')
                except BaseException:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                    raise
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _set_level(conn: _Handle, level: int) -> int:
        conn.execute(f'PRAGMA synchronous={level}')
        read = conn.execute('PRAGMA synchronous').fetchone()[0]
        if read != level:
            raise events.turnlog.TurnLogRefusal('synchronous_not_set')
        return read

    def _set_level_quietly(self, conn, level: int) -> None:
        T = events.turnlog
        try:
            self._set_level(conn, level)
        except (T.sqlite3.Error, T.TurnLogRefusal):
            self._trip('synchronous_not_set')

    def _reader_enter(self) -> _Handle:
        T = events.turnlog
        with self._cond:
            if self._closing:
                raise T.TurnLogRefusal('turnlog_closed')
            self._active_readers += 1
        try:
            conn = T._open_conn(self._path, readonly=True)
        except BaseException:
            self._reader_exit(None)
            raise
        with self._cond:
            self._readers.add(conn)
        return conn

    def _reader_exit(self, conn) -> None:
        try:
            if conn is not None:
                conn.close()
        finally:
            with self._cond:
                self._readers.discard(conn)
                self._active_readers -= 1
                self._cond.notify_all()

    def _reading(self, work):
        """Run ``work(conn, counter)`` on a fresh read-only connection, closed in this thread in ``finally``; a
        refusal of the file's content trips the fault latch."""
        T = events.turnlog
        conn = self._reader_enter()
        counter = T._Counter()
        try:
            conn.set_trace_callback(counter.trace)
            conn.execute('BEGIN')              # one read transaction: every statement sees the same commit
            try:
                return work(conn, counter)
            except T.TurnLogRefusal as exc:
                if exc.reason not in ('turnlog_closed', 'config_mismatch', 'turn_not_found', 'blob_collected'):
                    self._trip('reader:' + exc.reason)
                raise
            except T.sqlite3.Error as exc:
                if T._fatal(exc):
                    self._trip('reader:store_fault')
                raise
        finally:
            try:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')   # a read transaction: nothing to keep
            except T.sqlite3.Error:
                pass
            finally:
                self._reader_exit(conn)

    def close(self) -> None:
        """Refuse new work, join the writer, wait for readers in flight, checkpoint (TRUNCATE, FULL) on a clean
        shutdown, close every reader, close the writer, release the file lock last. A second close does
        nothing."""
        T = events.turnlog
        if self._writer is not None and T.threading.current_thread() is self._writer:
            raise T.TurnLogRefusal('close_from_writer_thread')
        with self._close_lock:
            if self._closed:
                return
            with self._cond:
                self._closing = True
                self._cond.notify_all()
            if self._writer is not None:
                self._writer.join()
            with self._cond:
                while self._active_readers:
                    self._cond.wait()
                readers = list(self._readers)
                self._readers.clear()
            try:
                if self._fault is None and self._conn is not None:
                    try:
                        read = self._set_level(self._conn, T._SYNC['FULL'])
                        busy = self._conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]
                        self._record('close', None, None, read)
                        if busy:
                            self._trip('checkpoint_busy')
                    except (T.sqlite3.Error, T.TurnLogRefusal):
                        self._trip('checkpoint_failed')
            finally:
                try:
                    for reader in readers:
                        reader.close()
                finally:
                    try:
                        if self._conn is not None:
                            self._conn.close()
                            self._conn = None
                    finally:
                        if self._lock_fd is not None:
                            fd, self._lock_fd = self._lock_fd, None
                            T._drop_lock(fd)
                        self._closed = True
