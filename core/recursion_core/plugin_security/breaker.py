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
a refusal. Probe leases stay in memory: a restart only means probing again. This class never
creates the store and refuses a missing one; ``create_breaker_store`` is the installer's step.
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

import os
import re
import secrets
import sqlite3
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


def _check_id(value: object, code: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise Refused(code)
    return value


def _check_model(value: object) -> str:
    if type(value) is not str or not _MODEL.fullmatch(value):
        raise Refused("invalid_model_version")
    return value


def create_breaker_store(path: str) -> None:
    """Installer step: create the breaker store. Refuses if it exists."""
    refuse_sqlite_wal_bug()  # before the file is made
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        db.execute("CREATE TABLE runs (run_id TEXT PRIMARY KEY, connection TEXT NOT NULL,"
                   " plugin_id TEXT NOT NULL, provider TEXT NOT NULL, model_version TEXT NOT NULL)")
        db.execute("CREATE TABLE faulted (run_id TEXT PRIMARY KEY)")
        db.execute("CREATE TABLE tripped (connection TEXT PRIMARY KEY, event_type TEXT NOT NULL)")
        db.execute("INSERT INTO meta VALUES ('magic', ?)", (_STORE_MAGIC,))
    finally:
        db.close()


class ConnectionBreaker:
    def __init__(self, store_path: str, *, clock: Callable[[], float] = time.monotonic,
                 probe_lease_seconds: float = 300.0) -> None:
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
        self._leases: dict[str, tuple[str, float]] = {}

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
        if event_type in _NOT_ENGINE_FAULTS:
            return False
        if event_type not in TYPED_LIMITS:
            raise Refused("untyped_breaker_event")
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO tripped VALUES (?, ?)", (connection, event_type))
            self._leases.pop(connection, None)
        return True

    def fault_run(self, run_id: str) -> None:
        run_id = _check_id(run_id, "invalid_run_id")
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO faulted VALUES (?)", (run_id,))

    def begin_probe(self, connection: str) -> str:
        """Lease the one probe allowed on a tripped connection. Returns the lease id."""
        connection = _check_id(connection, "invalid_connection")
        with self._lock:
            if not self._is_tripped(connection):
                raise Refused("connection_not_tripped")
            now = self._clock()
            held = self._leases.get(connection)
            if held is not None and held[1] > now:
                raise Refused("probe_lease_held")
            lease = secrets.token_hex(16)
            self._leases[connection] = (lease, now + self._lease_seconds)
            return lease

    def reset_after_probe(self, connection: str, lease: object, probe_ok: bool) -> bool:
        """Spend the probe lease. The trip clears only for a live lease and ``probe_ok is True``."""
        connection = _check_id(connection, "invalid_connection")
        with self._lock:
            held = self._leases.get(connection)
            if held is None or type(lease) is not str or not secrets.compare_digest(held[0], lease):
                return False
            del self._leases[connection]
            if held[1] <= self._clock() or probe_ok is not True:
                return False
            self._db.execute("DELETE FROM tripped WHERE connection=?", (connection,))
            return True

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
            self._db.close()
