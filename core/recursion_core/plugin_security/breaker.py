"""Engine breaker keyed by connection (CSL-608, grill Q8) and the faulted-run register.

The breaker trips on the connection a route is billed through (an API key or a
subscription login), never on an engine or model name. Only a typed limit event
trips it; the core's own timeouts and deadlines never do (S3, S4). A tripped
connection resets only through a successful leased probe: ``begin_probe`` hands out
one lease per tripped connection, and ``reset_after_probe`` clears the trip only for
that lease. A lease is one use and expires after ``probe_lease_seconds``.

A run that ended in a fault is recorded here too, so an effect proposed by that run,
or by any run on a tripped connection, is refused at the approval gate (4.2, B15).
The host binds each run to its connection, the plugin that owns it, and the provider
and model version it runs on. An effect may cite only a run its own plugin owns, so a
plugin whose run faulted cannot borrow another healthy run's id.

Runs outlive a daemon restart (grill Q38), so bindings, faults and trips are kept in a
SQLite store (WAL, ``synchronous=FULL``) and survive a restart; losing them would remove
a refusal. Probe tokens stay in memory. A separate table coordinates their owners and trip
revisions across handles. Closing a handle releases its claims, and an abandoned claim expires.
This class refuses a missing store; ``create_breaker_store`` is the installer's step.
The daemon itself still makes a missing one at start (``daemon/breaker.py``,
``open_breaker_store``) until PLUGIN-HOST's half of the handoff lands. The store is opened through
``stores.open_store``, which also refuses a store, a folder or a ``-wal``, ``-shm`` or
``-journal`` beside it that is a link, is not ours, or can be written by group or world
(``breaker_store_untrusted``), and opens with SQLite's ``mode=rw``, so a store removed after
those checks is refused, never created empty. The same-uid limit in ``authority.py``
applies: in-process plugin code can rewrite this file (B17).
This is the domain-neutral half; any consumer's own breakers stay with the consumer.
"""

from __future__ import annotations

import errno
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from typing import Callable

from .errors import Refused, refuse_sqlite_wal_bug
from .stores import open_store

__all__ = ["ConnectionBreaker", "TYPED_LIMITS", "create_breaker_store"]

TYPED_LIMITS = frozenset({"plan_limit", "rate_limit", "usage_window_exhausted"})
_NOT_ENGINE_FAULTS = frozenset({"core_timeout", "core_deadline", "caller_cancelled"})
_ID = re.compile(r"[A-Za-z0-9_.:@/-]{1,128}")
# A model version is recorded as the route gives it: 1 to 128 printable ASCII characters with no
# space in it (0x21 to 0x7E). It is a field of a run's row, never a key, and it is written and read
# as a bound parameter, so it does not need the id grammar; a vendor's own spelling such as
# "opus[1m]" does not fit that grammar. This is the one statement of the rule in this package.
# ``subscription_routes.own_loop`` states the same rule for the model of its own routes. Neither
# package imports the other, and ``tests/test_model_rule.py`` holds the two rules together.
_MODEL = re.compile(r"[\x21-\x7e]{1,128}")
_STORE_MAGIC = "csl-breaker-store/v0"
_PROBES = ("CREATE TABLE IF NOT EXISTS probes (connection TEXT PRIMARY KEY,"
           " revision INTEGER NOT NULL, owner TEXT, issued REAL, expires REAL)")


def _check_id(value: object, code: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise Refused(code)
    return value


def _check_model(value: object) -> str:
    if type(value) is not str or not _MODEL.fullmatch(value):
        raise Refused("invalid_model_version")
    return value


def _link_exclusive(src: str, dst: str) -> None:
    if os.link in os.supports_follow_symlinks:
        os.link(src, dst, follow_symlinks=False)
    else:
        os.link(src, dst)


def _unlink_file(target: str) -> None:
    for attempt in range(8 if os.name == "nt" else 1):
        try:
            os.unlink(target)
            return
        except FileNotFoundError:
            return
        except PermissionError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 7:
                raise
            time.sleep(0.005 * (attempt + 1))


def _unlink_store_files(base: str, *, include_base: bool = True) -> None:
    suffixes = ("", "-wal", "-shm", "-journal") if include_base else ("-wal", "-shm", "-journal")
    for suffix in suffixes:
        _unlink_file(base + suffix)


def create_breaker_store(path: str) -> None:
    """Installer step: create the breaker store. Refuses if it exists."""
    refuse_sqlite_wal_bug()  # before the file is made
    target = os.fspath(path)
    if not target:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), target)
    if os.path.lexists(target):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), target)
    folder = os.path.dirname(target) or "."
    leaf = (os.path.basename(target).lstrip(".") or "breaker")[:32]
    tmp = os.path.join(folder, f".{leaf}.{os.getpid()}.{secrets.token_hex(8)}.init")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        db = sqlite3.connect(tmp, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
                db.execute("CREATE TABLE runs (run_id TEXT PRIMARY KEY, connection TEXT NOT NULL,"
                           " plugin_id TEXT NOT NULL, provider TEXT NOT NULL, model_version TEXT NOT NULL)")
                db.execute("CREATE TABLE faulted (run_id TEXT PRIMARY KEY)")
                db.execute("CREATE TABLE tripped (connection TEXT PRIMARY KEY, event_type TEXT NOT NULL)")
                db.execute(_PROBES)
                db.execute("INSERT INTO meta VALUES ('magic', ?)", (_STORE_MAGIC,))
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.close()
        _unlink_store_files(tmp, include_base=False)
        _link_exclusive(tmp, target)
    finally:
        _unlink_store_files(tmp)


class ConnectionBreaker:
    def __init__(self, store_path: str, *, clock: Callable[[], float] = time.monotonic,
                 probe_lease_seconds: float = 300.0) -> None:
        if (isinstance(probe_lease_seconds, bool) or not isinstance(probe_lease_seconds, (int, float))
                or not 0 < probe_lease_seconds <= sys.float_info.max):
            raise ValueError("probe_lease_seconds must be a finite positive number")
        # ``open_store`` checks the store, opens it (WAL as created, ``synchronous=FULL``, a 30 s busy
        # timeout) and checks its magic, refusing with this store's codes. The two codes this class has
        # always raised are raised again here, unchanged, because the frozen contract test
        # (tests/test_breaker_contract.py) finds this class's codes in this file's source (lane
        # INSTALL's question 11). Every other code passes through as raised.
        try:
            self._db = open_store(store_path, _STORE_MAGIC)
        except Refused as refusal:
            if refusal.code == "breaker_store_missing":
                raise Refused("breaker_store_missing", refusal.detail) from None
            if refusal.code == "breaker_store_invalid":
                raise Refused("breaker_store_invalid", refusal.detail) from None
            raise
        self._lock = threading.Lock()
        self._clock = clock
        self._lease_seconds = probe_lease_seconds
        self._owner = secrets.token_hex(16)
        self._leases: dict[str, tuple[str, int]] = {}
        self._reported_revisions: dict[str, int] = {}
        try:
            if not self._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='probes'").fetchone():
                with self._db:
                    self._db.execute("BEGIN IMMEDIATE")
                    self._db.execute(_PROBES)  # Legacy store. Another opener may have created it meanwhile.
        except BaseException as exc:
            self._db.close()
            if isinstance(exc, sqlite3.Error):
                raise Refused("breaker_store_invalid") from None
            raise

    @staticmethod
    def model_recordable(model_version: object) -> bool:
        """Whether ``bind_run`` would record this model version. Needs no store and writes nothing."""
        try:
            _check_model(model_version)
        except Refused:
            return False
        return True

    def bind_run(self, run_id: str, connection: str, plugin_id: str, provider: str,
                 model_version: str) -> None:
        """Record a run's connection, owner, provider and model; a run cannot move any of them."""
        row = (_check_id(run_id, "invalid_run_id"), _check_id(connection, "invalid_connection"),
               _check_id(plugin_id, "invalid_plugin_id"), _check_id(provider, "invalid_provider"),
               _check_model(model_version))
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                bound = self._db.execute("SELECT run_id, connection, plugin_id, provider, model_version"
                                         " FROM runs WHERE run_id=?", (row[0],)).fetchone()
                if bound is None:
                    self._db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?)", row)
                self._db.execute("COMMIT")
            except BaseException:
                # Only while a transaction is open (a connection that cannot say is rolled back as before).
                if getattr(self._db, "in_transaction", True):
                    try:
                        self._db.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass  # the error that ended the binding is the one raised
                raise
        if bound is not None and tuple(bound) != row:
            raise Refused("run_connection_mismatch" if bound[1] != row[1] else "run_binding_mismatch")

    def report(self, connection: str, event_type: str) -> bool:
        """Report a typed event. Returns True when it tripped the connection."""
        connection = _check_id(connection, "invalid_connection")
        if type(event_type) is not str:
            raise Refused("untyped_breaker_event")
        if event_type in _NOT_ENGINE_FAULTS:
            return False
        if event_type not in TYPED_LIMITS:
            raise Refused("untyped_breaker_event")
        with self._lock:
            with self._db:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute("INSERT OR REPLACE INTO tripped VALUES (?, ?)", (connection, event_type))
                self._db.execute("INSERT INTO probes (connection, revision) VALUES (?, 1)"
                                 " ON CONFLICT(connection) DO UPDATE SET revision=revision+1, owner=NULL",
                                 (connection,))
                row = self._db.execute("SELECT revision FROM probes WHERE connection=?", (connection,)).fetchone()
            self._leases.pop(connection, None)
            if row is not None:
                self._reported_revisions[connection] = int(row[0])
        return True

    def fault_run(self, run_id: str) -> None:
        run_id = _check_id(run_id, "invalid_run_id")
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO faulted VALUES (?)", (run_id,))

    def _now(self) -> float:
        now = self._clock()
        if isinstance(now, (int, float)) and not isinstance(now, bool):
            try:
                now = float(now)
            except OverflowError:
                pass
            else:
                if math.isfinite(now):
                    return now
        raise ValueError("probe clock must return a finite number")

    def trip_revision(self, connection: str) -> int | None:
        """Current durable trip revision for a tripped connection, or None when not tripped."""
        connection = _check_id(connection, "invalid_connection")
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(p.revision, 0) FROM tripped t"
                " LEFT JOIN probes p ON p.connection = t.connection"
                " WHERE t.connection = ?",
                (connection,),
            ).fetchone()
            return None if row is None else int(row[0])

    def lease_revision(self, connection: str, lease: object) -> int | None:
        """Durable trip revision bound to this handle's active probe lease, or None."""
        connection = _check_id(connection, "invalid_connection")
        if type(lease) is not str or not lease.isascii():
            return None
        with self._lock:
            held = self._leases.get(connection)
            if held is None or not secrets.compare_digest(held[0], lease):
                return None
            return held[1]

    def last_reported_revision(self, connection: str) -> int | None:
        """Durable trip revision committed by this handle's most recent ``report()``, or None."""
        connection = _check_id(connection, "invalid_connection")
        with self._lock:
            return self._reported_revisions.get(connection)

    def begin_probe(self, connection: str, *, expected_revision: int | None = None) -> str:
        """Lease the one probe allowed on a tripped connection. Returns the lease id.

        When ``expected_revision`` is provided, the lease is granted only if the connection's
        durable trip revision still matches it (otherwise refuses ``trip_revision_mismatch``).
        """
        connection = _check_id(connection, "invalid_connection")
        if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 0):
            raise ValueError("expected_revision must be a non-negative integer")
        with self._lock:
            with self._db:
                self._db.execute("BEGIN IMMEDIATE")
                if not self._is_tripped(connection):
                    raise Refused("connection_not_tripped")
                now = self._now()
                deadline = now + self._lease_seconds
                if not math.isfinite(deadline):
                    raise ValueError("probe deadline must be finite")
                # A trip written before the probes table existed starts at revision zero.
                self._db.execute("INSERT OR IGNORE INTO probes (connection, revision) VALUES (?, 0)", (connection,))
                revision, owner, issued, expires = self._db.execute(
                    "SELECT revision, owner, issued, expires FROM probes WHERE connection=?", (connection,)).fetchone()
                if expected_revision is not None and revision != expected_revision:
                    raise Refused("trip_revision_mismatch")
                if owner is not None and issued is not None and expires is not None and issued <= now < expires:
                    raise Refused("probe_lease_held")
                lease = secrets.token_hex(16)
                updated = self._db.execute(
                    "UPDATE probes SET owner=?, issued=?, expires=? WHERE connection=? AND revision=?",
                    (self._owner, now, deadline, connection, revision),
                ).rowcount
                if updated != 1:
                    raise Refused("trip_revision_mismatch")
            self._leases[connection] = (lease, revision)
            return lease

    def reset_after_probe(self, connection: str, lease: object, probe_ok: bool) -> bool:
        """Spend the probe lease. The trip clears only for a live lease and ``probe_ok is True``."""
        connection = _check_id(connection, "invalid_connection")
        if type(lease) is not str or not lease.isascii():
            return False
        with self._lock:
            held = self._leases.get(connection)
            if held is None or not secrets.compare_digest(held[0], lease):
                return False
            with self._db:
                self._db.execute("BEGIN IMMEDIATE")
                now = self._now()
                row = self._db.execute("SELECT issued, expires FROM probes"
                                       " WHERE connection=? AND revision=? AND owner=?",
                                       (connection, held[1], self._owner)).fetchone()
                reset = False
                if row is not None:
                    issued, expires = row
                    self._db.execute(
                        "UPDATE probes SET owner=NULL WHERE connection=? AND revision=? AND owner=?",
                        (connection, held[1], self._owner),
                    )
                    reset = probe_ok is True and issued is not None and expires is not None and issued <= now < expires
                    if reset:
                        reset = self._db.execute(
                            "DELETE FROM tripped WHERE connection=?", (connection,)
                        ).rowcount > 0
            del self._leases[connection]
            return reset

    def _is_tripped(self, connection: str) -> bool:
        return self._db.execute("SELECT 1 FROM tripped WHERE connection=?", (connection,)).fetchone() is not None

    def tripped(self, connection: str) -> bool:
        with self._lock:
            return self._is_tripped(connection)

    def check(self, run_id: str, connection: str, plugin_id: str) -> dict:
        """Refuse an effect from a faulted, mismatched or unowned run, or a tripped connection.

        Returns the run's bound provider and model version for the authority profile.
        """
        with self._lock:
            bound = self._db.execute("SELECT connection, plugin_id, provider, model_version FROM runs"
                                     " WHERE run_id=?", (run_id,)).fetchone()
            if bound is None:
                raise Refused("run_unknown")
            if bound[1] != plugin_id:
                raise Refused("run_not_owned")
            if bound[0] != connection:
                raise Refused("run_connection_mismatch")
            if self._db.execute("SELECT 1 FROM faulted WHERE run_id=?", (run_id,)).fetchone():
                raise Refused("run_faulted")
            if self._is_tripped(connection):
                raise Refused("connection_tripped")
            return {"provider": bound[2], "model_version": bound[3]}

    def close(self) -> None:
        with self._lock:
            try:
                self._db.execute("UPDATE probes SET owner=NULL WHERE owner=?", (self._owner,))
            except sqlite3.Error:
                pass  # Already closed or unable to write. Abandoned claims expire.
            finally:
                self._leases.clear()
                self._reported_revisions.clear()
                self._db.close()
