"""Writer admission, transaction boundaries, ready groups and ordered publication."""

from __future__ import annotations

import collections
import contextlib
import json
import sqlite3
import threading
import time

from ._db_values import _DIGEST, _TOKEN, _receipt_key

PRIORITIES = ('stop', 'state', 'log')    # admission order to the one writer: a Stop never queues behind a log write
_GROUP_MAX = 8                   # ready-only writes committed together at most
_INSERT_EVENT = 'INSERT INTO event_log (log_id, seq, event) VALUES (?, ?, ?)'


class StoreError(RuntimeError):
    """A refusal of the helper. ``str(exc)`` is its code; ``detail`` says more where there is more to say."""

    __module__ = __package__ + ".db"

    def __init__(self, code: str, detail: str = '') -> None:
        super().__init__(code)
        self.code, self.detail = code, detail


class LockOrderError(StoreError):
    """The helper's lock was asked for by a thread that holds a lock which must come after it, or a lock that
    must come after it was asked for inside a transaction."""

    __module__ = __package__ + ".db"


class CommitUnknown(StoreError):
    """COMMIT raised: the transaction may or may not be durable. The store is failed until it is reopened."""

    __module__ = __package__ + ".db"


class ReceiptExists(sqlite3.IntegrityError):
    """A receipt with this (tenant, method, command_id) is kept already; a receipt is never replaced."""

    __module__ = __package__ + ".db"


Receipt = collections.namedtuple('Receipt', ('payload_digest', 'answer'), module=__package__ + '.db')


def _fatal(exc: BaseException) -> bool:
    """An error after which the connection's view of the file cannot be trusted: I/O, corruption, a file that
    is not a database or cannot be opened, a broken lock protocol, a file that became read-only."""
    code = getattr(exc, 'sqlite_errorcode', None)
    return isinstance(exc, sqlite3.Error) and code is not None and (code & 0xFF) in (8, 10, 11, 14, 15, 26)


def _timestamp(seconds: float) -> str:
    return _format_timestamp(int(seconds * 1000))


def _format_timestamp(whole: int) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(whole // 1000)) + '.%03dZ' % (whole % 1000)


def _highest_seq(run, log):
    (highest,), = run('SELECT COALESCE(MAX(seq), 0) FROM event_log WHERE log_id = ?', (log,))
    return highest


def _insert(run, clock, kept: list, log: str, before_seq: str, before_time: str, tail: str) -> int:
    """Add one ``_row`` to its log with ``run`` (a store's or a transaction's) and its text to ``kept``; its seq."""
    seq = _highest_seq(run, log) + 1
    return _write_row(run, kept, log, seq, _timestamp(clock()), before_seq, before_time, tail)


def _write_row(run, kept, log, seq, stamp, before_seq, before_time, tail):
    text = f'{before_seq}{seq}{before_time}{stamp}{tail}'
    run(_INSERT_EVENT, (log, seq, text))
    kept.append(text)
    return seq


class Transaction:
    """One open transaction. Only the thread that opened it may use it, and only until it exits."""

    __module__ = __package__ + ".db"

    __slots__ = ('_store', '_owner', '_active', '_events', '_highest', '_changes',
                 '_db', '_cursor', '_timestamp_cache')

    def __init__(self, store: 'EventStore') -> None:
        from . import db
        self._db = db
        self._store = store
        self._owner = threading.get_ident()
        self._active = True
        self._events: list = []
        self._highest = {}
        self._changes = None
        self._cursor = None
        self._timestamp_cache = (None, None)

    def _use(self) -> None:
        if not self._active or threading.get_ident() != self._owner:
            raise StoreError('transaction_not_active_for_caller')
        if self._store._failed is not None:
            raise StoreError('store_failed')

    def _run(self, sql: str, params=()) -> list:
        """Run one statement and fetch ALL its rows inside the same handler: SQLite can find corruption or an I/O
        error while it steps through rows, after the statement began, and that must fail the store too."""
        conn = self._store._conn
        if not conn.in_transaction:          # SQLite ended it on its own: nothing more may be written
            raise StoreError('transaction_aborted')
        try:
            if sql is _INSERT_EVENT and type(conn) is sqlite3.Connection:
                cursor = self._cursor
                if cursor is None or cursor.connection is not conn:
                    cursor = self._cursor = conn.cursor()
                return cursor.execute(sql, params).fetchall()
            return conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            if _fatal(exc):
                self._store._fail(exc)
            raise

    def append(self, event) -> int:
        """One event.v1 without ``seq`` and ``time``; returns its seq, which is gapless in its log. The seq is
        read from the log itself and the event is ONE insert, so an append that fails writes nothing: a caller
        that catches the failure and goes on leaves no hole."""
        self._use()
        return self._append_row(self._db._row(event))

    def _append_row(self, row) -> int:
        # BEGIN IMMEDIATE excludes other writers. Reuse only this transaction's
        # successful inserts. An intervening write, ignored insert or trigger
        # changes the expected count and forces a fresh lookup.
        conn = getattr(self._store, '_conn', None)
        clock = self._store._clock
        if type(conn) is not sqlite3.Connection:
            return _insert(self._run, clock, self._events, *row)
        if not conn.in_transaction:  # refuse before calling the clock, even on a hit
            raise StoreError('transaction_aborted')
        changes = conn.total_changes
        if changes != self._changes:
            self._highest.clear()
        log, before_seq, before_time, tail = row
        highest = self._highest.get(log)
        if highest is None:
            highest = _highest_seq(self._run, log)
        # Sample every event. Adjacent records often share the same UTC millisecond.
        millis = int(clock() * 1000)
        previous, stamp = self._timestamp_cache
        if millis != previous:
            stamp = _format_timestamp(millis)
            self._timestamp_cache = (millis, stamp)
        seq = _write_row(self._run, self._events, log, highest + 1, stamp, before_seq, before_time, tail)
        self._highest[log] = seq
        self._changes = changes + 1
        return seq

    def receipt_get(self, tenant, method, command_id):
        """None, or ``Receipt(payload_digest, answer)``; the answer is the caller's own copy."""
        self._use()
        _receipt_key(tenant, method, command_id)
        rows = self._run('SELECT payload_digest, answer FROM receipts WHERE tenant = ? AND method = ? AND command_id = ?',
                         (tenant, method, command_id))
        return None if not rows else Receipt(rows[0][0], json.loads(rows[0][1]))

    def receipt_put(self, tenant, method, command_id, payload_digest, answer) -> None:
        """Keep the receipt in this transaction. One that exists is never replaced: ``ReceiptExists``."""
        self._use()
        _receipt_key(tenant, method, command_id)
        if not isinstance(payload_digest, str) or not _DIGEST.fullmatch(payload_digest):
            raise TypeError('a payload digest is SHA-256 as 64 lower-case hex digits')
        text = self._db._wire(answer)
        try:
            self._run('INSERT INTO receipts (tenant, method, command_id, payload_digest, answer) VALUES (?, ?, ?, ?, ?)',
                      (tenant, method, command_id, payload_digest, text))
        except sqlite3.IntegrityError as exc:
            raise ReceiptExists('receipt_exists') from exc

    def execute(self, sql, params=()) -> list:
        """One statement on tables a lane declared: rows read, inserted, updated or deleted, and nothing else
        (no helper table, no schema change, no pragma, no attach, no transaction control). Returns the rows."""
        self._use()
        if not isinstance(sql, str):
            raise TypeError('sql is text')
        conn = self._store._conn
        conn.set_authorizer(self._store._lane_tables_only)
        try:
            return self._run(sql, params)
        finally:
            conn.set_authorizer(None)


class _Opening:
    """What ``transaction()`` returns: the transaction begins on ``__enter__`` and ends on ``__exit__``."""

    __module__ = __package__ + ".db"

    __slots__ = ('_store', '_tx', '_rank')

    def __init__(self, store: 'EventStore', rank: int = 1) -> None:
        self._store, self._tx, self._rank = store, None, rank

    def __enter__(self) -> Transaction:
        self._tx = self._store._begin(self._rank)
        return self._tx

    def __exit__(self, kind, exc, tb) -> bool:
        tx = self._tx
        if tx is not None and threading.get_ident() != tx._owner:
            # Only the opening thread ends it (Transaction's own rule); the transaction stays its owner's.
            raise StoreError('transaction_not_active_for_caller')
        self._tx = None
        if tx is not None:
            self._store._end(tx, exc)
        return False


class _Ready:
    """One caller's ready-only write: its records, and once a holder committed or failed them, the outcome."""

    __module__ = __package__ + ".db"

    __slots__ = ('records', 'done', 'seqs', 'error')

    def __init__(self, records: list) -> None:
        self.records, self.done, self.seqs, self.error = records, False, (), None


class Writer:
    """One owner at a time. Resolve the facade's transaction and thread state at entry."""

    # -- lock order

    def add_lock_probe(self, name: str, probe: Callable[[], bool]) -> None:
        """Name a lock that must never be held when the helper's lock is taken, and a function that says whether
        the calling thread holds it. Made at composition, before the store is used."""
        if not isinstance(name, str) or not _TOKEN.fullmatch(name):
            raise TypeError('a lock probe has a name: a token')
        if not callable(probe):
            raise TypeError('a lock probe is a function of no arguments')
        with self._guard:
            self._probes.append((name, probe))

    def _check_lock_order(self) -> None:
        with self._guard:
            probes = tuple(self._probes)
        for name, probe in probes:
            try:
                held = probe()
            except Exception as exc:
                raise LockOrderError(f'lock_order:{name}') from exc
            if held:
                raise LockOrderError(f'lock_order:{name}')

    # -- the transaction

    def transaction(self, priority: str = 'state') -> _Opening:
        """``with store.transaction() as tx``; see the module's text. ``priority`` is one of PRIORITIES."""
        return _Opening(self, self._rank(priority))

    @staticmethod
    def _rank(priority) -> int:
        if type(priority) is not str or priority not in PRIORITIES:
            raise TypeError('priority')
        return PRIORITIES.index(priority)

    def _admit(self, rank: int) -> None:
        """Take the helper's lock in priority order: a caller waits while any caller of a higher rank waits, and a
        caller that got the lock while a higher one arrived gives it back first. With one rank in use (every
        caller that names none is 'state') this is exactly one self._lock.acquire()."""
        with self._turns:
            self._waiting[rank] += 1
        counted = True
        try:
            while True:
                with self._turns:
                    self._turns.wait_for(lambda: not any(self._waiting[:rank]))
                self._lock.acquire()
                try:
                    with self._turns:
                        if not any(self._waiting[:rank]):
                            self._waiting[rank] -= 1
                            counted = False
                            self._turns.notify_all()
                            return
                except BaseException:
                    self._lock.release()
                    raise
                self._lock.release()          # a higher rank arrived while this one waited for the lock
        except BaseException:
            if counted:
                with self._turns:
                    self._waiting[rank] -= 1
                    self._turns.notify_all()
            raise

    def _begin(self, rank: int = 1) -> Transaction:
        from . import db
        if db.in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        self._admit(rank)
        try:
            with self._guard:
                self._refuse_closed_or_failed()
                self._open_count += 1
            try:
                self._statement('BEGIN IMMEDIATE')
                tx = db.Transaction(self)
                db._HELD.store = self
                return tx
            except BaseException:
                # Whatever ended the opening after BEGIN, an interruption included: roll back what the connection
                # holds open, so that the next owner does not find this transaction still in it.
                db._HELD.store = None
                try:
                    self._rollback(counted=False)
                finally:
                    with self._guard:           # given back even when the rollback itself is interrupted
                        self._open_count -= 1
                raise
        except BaseException:
            self._lock.release()
            raise

    def _end(self, tx: Transaction, error) -> None:
        from . import db
        committed = False
        try:
            if error is None:
                self._commit(tx)
                committed = True
            else:
                self._rollback()
        finally:
            tx._active = False
            tx._cursor = None
            db._HELD.store = None
            with self._guard:
                self._open_count -= 1
            self._lock.release()
        if committed:
            self._publish()

    def _before_commit(self) -> None:
        """Where the fake can be told to fail a commit before anything is published."""

    def _commit(self, tx: Transaction) -> None:
        try:
            if self._failed is not None:
                raise StoreError('store_failed')
            if not self._conn.in_transaction:   # SQLite ended it on its own: there is nothing to commit
                raise StoreError('transaction_aborted')
            self._before_commit()
        except BaseException:
            self._rollback()
            raise
        self._commit_once()
        self._commits += 1
        if tx._events:
            with self._publish_guard:
                self._pending.append(tuple(tx._events))

    def _commit_once(self) -> None:
        try:
            self._conn.execute('COMMIT')
        except BaseException as exc:
            self._fail(exc, 'commit_outcome_unknown')
            with contextlib.suppress(Exception):
                if self._conn.in_transaction:
                    self._conn.execute('ROLLBACK')
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself; the store is failed all the same
            raise CommitUnknown('commit_outcome_unknown') from exc

    def _rollback(self, counted: bool = True) -> None:
        if counted:
            self._rollbacks += 1
        try:
            if self._conn.in_transaction:
                self._conn.execute('ROLLBACK')
        except sqlite3.Error as exc:
            self._fail(exc, 'rollback_failed')
        except BaseException as exc:            # an interruption during the rollback: it may not have run
            fatal_retry = False
            try:
                if self._conn.in_transaction:
                    self._conn.execute('ROLLBACK')
            except BaseException as retry:      # noqa: BLE001 - the first interruption is the one raised
                fatal_retry = _fatal(retry)
            # A fatal error can arrive after SQLite has already ended the transaction. The page cache is then
            # not to be trusted, so the store fails even though in_transaction is already false.
            if self._conn.in_transaction or fatal_retry:
                self._fail(exc, 'rollback_failed')
            raise

    def _statement(self, sql: str) -> None:
        self._query(sql)

    def _query(self, sql: str, params=()) -> list:
        """The helper's own statement, outside a lane's transaction: every row fetched under the fatal rule."""
        try:
            return self._conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            if _fatal(exc):
                self._fail(exc)
            raise

    def _fail(self, exc: BaseException, why: str | None = None) -> None:
        with self._guard:
            if self._failed is None:
                self._failed = why or getattr(exc, 'sqlite_errorname', None) or type(exc).__name__
        from . import db
        db.LOG.error('event store failed (%s): %s', self._failed, exc)

    # -- ready-only writes

    def commit_ready(self, events, *, priority: str = 'stop') -> tuple:
        """Append ``events`` (event.v1 without seq and time) durably and return their seqs, in priority order.

        For writes that need no read first (a Stop record). Up to _GROUP_MAX ready callers of one rank share one
        BEGIN IMMEDIATE ... COMMIT; each caller returns only after that COMMIT returned (``synchronous`` as the
        store sets it), so a returned seq is durable before the caller acknowledges anything. A group is atomic:
        one failure fails every member, and a COMMIT that raises is ``CommitUnknown`` for all of them. An
        interruption of a caller that waits withdraws its write unless a holder already took it, in which case
        the write is that holder's to finish, as a COMMIT that was interrupted is."""
        rank = self._rank(priority)
        if isinstance(events, (str, bytes, dict)):
            raise TypeError('events is a list of events')
        from . import db
        records = [db._row(event) for event in events]          # checked here: a malformed event never fails a group
        if not records:
            return ()
        if db.in_transaction():
            raise StoreError('nested_transaction')
        self._check_lock_order()
        item = _Ready(records)
        queue = self._ready[rank]
        with self._turns:
            queue.append(item)
        try:
            while True:
                self._admit(rank)
                done = False
                try:
                    with self._guard:
                        refusal = None if item.done else ('store_closed' if self._closed else
                                                          'store_failed' if self._failed is not None else None)
                        if refusal is None and not item.done:
                            self._open_count += 1
                    if refusal is not None:
                        self._withdraw(queue, item)
                        raise StoreError(refusal)
                    if not item.done:
                        try:
                            with self._turns:
                                group = [queue.popleft() for _ in range(min(_GROUP_MAX, len(queue)))]
                            if not group:
                                # Taken by a holder that was interrupted before it marked the outcome: the write may
                                # or may not be in the log, and no one is left to say which.
                                item.error, item.done = StoreError('ready_outcome_unknown'), True
                            else:
                                self._commit_group(group)
                        finally:
                            with self._guard:
                                self._open_count -= 1
                    done = item.done
                finally:
                    self._lock.release()
                self._publish()
                if done:
                    break
        except BaseException:
            self._withdraw(queue, item)  # an interruption while waiting or between groups leaves no stale write
            raise
        if item.error is not None:
            raise item.error
        return item.seqs

    def _withdraw(self, queue: collections.deque, item: _Ready) -> None:
        with self._turns:
            with contextlib.suppress(ValueError):
                queue.remove(item)

    def _commit_group(self, group: list) -> None:
        """One BEGIN IMMEDIATE ... COMMIT for every write of ``group``, under the helper's lock; each item is marked
        done only after the COMMIT returned, or with the failure that ended the group."""
        from . import db
        tx = db.Transaction(self)
        with self._guard:
            failed = self._failed
        if failed is not None:
            self._settle(group, StoreError('store_failed'))
            return
        db._HELD.store = self
        try:
            began = False
            try:
                self._statement('BEGIN IMMEDIATE')
                began = True
                outcomes = []
                for item in group:
                    # Each ready caller owns a private list of prepared rows. Release
                    # each fragment as its final text is retained for publication.
                    records = item.records
                    for index, row in enumerate(records):
                        records[index] = tx._append_row(row)
                    outcomes.append(tuple(records))
            except BaseException:
                self._rollback(counted=began)
                raise
            self._commit(tx)
        except BaseException as exc:
            self._settle(group, exc)
            if not isinstance(exc, Exception):
                raise                           # an interruption stays itself in the thread that holds the lock
            return
        finally:
            tx._active = False
            tx._cursor = None
            db._HELD.store = None
        for item, seqs in zip(group, outcomes):
            item.seqs, item.done = seqs, True

    def _settle(self, group: list, exc: BaseException) -> None:
        """Fail every member of a group. Each gets an exception of its own, chained to the one that ended the group;
        an interruption of the holder is ``CommitUnknown`` for the others when it came at the COMMIT."""
        with self._guard:
            failed = self._failed
        for item in group:
            at_commit = not isinstance(exc, Exception) and failed == 'commit_outcome_unknown'
            if isinstance(exc, CommitUnknown) or at_commit:
                own = CommitUnknown('commit_outcome_unknown')
            elif isinstance(exc, StoreError):
                own = StoreError(str(exc))
            elif not isinstance(exc, Exception):
                own = StoreError('ready_group_interrupted')
            else:
                try:
                    own = type(exc)(*exc.args)
                except Exception:               # noqa: BLE001 - a class that cannot be made again
                    own = StoreError('ready_group_failed')
            own.__cause__ = exc
            item.error, item.done = own, True

    # -- after the commit

    def subscribe(self, fn: Callable[[tuple], object]) -> Callable[[], None]:
        """Call ``fn(events)`` with the events of each commit that appended any, after the commit, outside every
        lock of the helper, in commit order, one commit at a time. Each call gets its own copies. A subscriber
        that raises is logged and does not affect the commit, the caller or another subscriber, whatever it
        raises (``asyncio.CancelledError`` included) except an interruption (KeyboardInterrupt, SystemExit). An
        interruption is raised to the thread that delivers; the rest of that batch is not delivered, and the
        batches still queued go out with the next commit. Returns a function that unsubscribes."""
        if not callable(fn):
            raise TypeError('a subscriber is a function of one argument')
        entry = (object(), fn)       # a registration of its own: the same function may subscribe twice
        with self._publish_guard:
            self._subscribers.append(entry)

        def unsubscribe() -> None:
            """Remove THIS registration (by identity, not by equality); a second call does nothing."""
            with self._publish_guard:
                self._subscribers = [other for other in self._subscribers if other is not entry]
        return unsubscribe

    def _publish(self) -> None:
        """Deliver what is queued. One thread delivers at a time, in commit order; a commit made while another
        thread is delivering is delivered by that thread, so the caller of a commit may return before its
        subscribers have run. A subscriber may open a transaction of its own: no lock of the helper is held."""
        with self._publish_guard:
            if self._publishing:
                return
            self._publishing = True
        try:
            while True:
                with self._publish_guard:
                    if not self._pending:
                        self._publishing = False
                        return
                    batch = self._pending.popleft()
                    subscribers = [entry[1] for entry in self._subscribers]
                for fn in subscribers:
                    try:
                        fn(tuple(json.loads(text) for text in batch))
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except BaseException:    # noqa: BLE001 - a subscriber's failure is its own, CancelledError too
                        from . import db
                        with contextlib.suppress(Exception):
                            db.LOG.exception('an event-store subscriber failed')
        except BaseException:
            with self._publish_guard:
                self._publishing = False
            raise
