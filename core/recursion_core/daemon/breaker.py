"""The daemon's route breaker with its trips, run bindings and faults in a durable store (CSL-738).

``routes.ConnectionBreaker`` decides admission (cooldown, the one leased probe, short faults) and
lives in memory. ``plugin_security.ConnectionBreaker`` is the durable register the approval path
reads (PRODUCT.md d84cdd26, CSLR-D-012, section 4.2 "Two breakers": an intent from a run on a
tripped route, or from a run that ended in a fault, is refused; section 3.1 lines 459-461: runs
outlive the daemon, so losing this state at a restart would remove a refusal). ``DurableRouteBreaker``
is the route breaker ``RouteService`` calls, and writes what must survive into that store. The
store's module is only called here, never changed.

* A connection-scoped typed limit that opens the route breaker is reported to the store
  (``report(connection, "plan_limit")``). A model-bucket limit is not: the store is keyed by
  connection only, and tripping it would fence every model on that login.
* After a restart the in-memory breaker is empty. The first request on a connection the store
  still calls tripped reopens it in memory with the breaker's own cooldown (the vendor's reset
  time is not stored), so that request is refused ``breaker_open``. A request whose store read
  fails is refused ``breaker_open`` too, and the next request reads the store again. After the cooldown one
  leased probe is admitted; the trip clears in the store only through that probe's lease
  (``begin_probe`` / ``reset_after_probe``), and only when the probe run succeeded. The store's
  lease is as long as the longest route deadline plus the route breaker's grace; a trip the store
  still holds after a successful probe is logged and fenced again, never shown closed.
* Every run the daemon launches is bound in the store to its connection, engine and model, owned
  by ``host``: a reserved plugin id, so no plugin's effect can cite an operator's run. A run whose
  route result is an error is recorded as faulted.

The store is ``<state dir>/plugin-security/breaker.sqlite3`` (0600 in a 0700 directory; the file, its
WAL and shm files and the directory must not be symlinks: ``breaker_store_untrusted``). There is
no installer yet, so the daemon creates it on first start; a store deleted later is created empty
again and that is logged, not hidden. A store that exists and cannot be read is not replaced: the
daemon keeps serving reads and Stop, and refuses every start (``breaker_store_unavailable``).
"""
from __future__ import annotations

import contextlib
import logging
import os
from pathlib import Path
import sqlite3
import stat
import threading

from recursion_core.plugin_security import ConnectionBreaker as StoredBreaker
from recursion_core.plugin_security import Refused, create_breaker_store
from recursion_core.routes import contract as c

from .launcher import _current, private_dir, require_launcher_platform

log = logging.getLogger(__name__)

STORE_DIR = 'plugin-security'
STORE_FILE = 'breaker.sqlite3'
HOST = 'host'  # plugin_security.protocol.HOST: reserved, so no plugin manifest can carry it
RESTORED_SOURCE = 'recursion.breaker_store'
STORE_PROBE_LEASE_S = 300.0  # plugin_security.ConnectionBreaker's default probe_lease_seconds
# What the store raises: its refusals, SQLite's errors, and ValueError for a clock it cannot lease on.
STORE_ERRORS = (Refused, sqlite3.Error, ValueError)


def store_path(state_dir):
    return Path(state_dir) / STORE_DIR / STORE_FILE


def store_probe_lease_s(routes, route_breaker):
    """The store's probe lease: at least as long as the longest probe the route breaker can lease.

    The route breaker leases a probe for the run's deadline plus its grace; the store's lease is one
    length per store, so it is the longest of those over every configured route (ADV2-2), and never
    shorter than the store's own default.
    """
    deadlines = [entry['deadline_s'] for entry in (routes or {}).values()]
    return max([STORE_PROBE_LEASE_S, route_breaker.probe_lease_s()]
               + [route_breaker.probe_lease_s(deadline) for deadline in deadlines])


def open_breaker_store(state_dir, *, clock, probe_lease_seconds=None):
    """Open the daemon's breaker store, creating it when there is none. Returns ``(store, created)``.

    A new store is built under a temporary name and renamed, so a daemon killed part-way never
    leaves a half-made file that a later start would have to refuse. ``probe_lease_seconds`` is
    ``store_probe_lease_s`` of the loaded routes (the store's default when None).
    """
    require_launcher_platform()  # Windows: typed PlatformUnsupported before any directory or file
    path = store_path(state_dir)
    private_dir(path.parent)
    created = False
    if not os.path.lexists(path):
        tmp = path.with_name(f'{STORE_FILE}.{os.getpid()}.tmp')
        _remove_store_files(tmp)
        try:
            create_breaker_store(str(tmp))
            os.replace(tmp, path)
        except BaseException:
            # Named by this pid, so no later start would remove it.
            with contextlib.suppress(OSError):
                _remove_store_files(tmp)
            raise
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        created = True
    for item in (path, Path(f'{path}-wal'), Path(f'{path}-shm')):
        _require_own_file(item, required=item == path)
    lease_s = STORE_PROBE_LEASE_S if probe_lease_seconds is None else probe_lease_seconds
    return StoredBreaker(str(path), clock=clock, probe_lease_seconds=lease_s), created


def _remove_store_files(path):
    for item in (path, Path(f'{path}-wal'), Path(f'{path}-shm')):
        try:
            os.unlink(item)
        except FileNotFoundError:
            pass


def _require_own_file(path, *, required):
    """Refuse a store file that is a symlink, not a regular file, or not ours (ADV2-8).

    SQLite opens by path, so a symlink here would silently read another store. ``private_dir``
    already refuses a symlinked directory. Same-uid code can still swap the file after this check
    (B17).
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if required:
            raise Refused('breaker_store_missing') from None
        return
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise Refused('breaker_store_untrusted', f'{path.name} must be an operator-owned regular file, not a symlink')


class DurableRouteBreaker:
    """``admit`` / ``record`` for ``RouteService``, over the in-memory breaker and the durable store."""

    def __init__(self, inner, stored):
        self._inner, self._stored = inner, stored
        # A transition includes both the route decision and its store update. Admission
        # also takes this lock in _restore, before asking the route breaker for a probe.
        self._lock = threading.RLock()
        self._restored = set()  # connections whose stored trip this process has already taken over
        self._generations = {}  # connection -> current trip generation
        self._probes = {}       # (connection, route token) -> (scope, generation, optional store lease, route key)

    # -- the store, with its refusals and errors kept out of a route request -------------------
    def tripped(self, connection):
        """True, False, or None when the store could not be read."""
        try:
            return self._stored.tripped(connection)
        except (Refused, sqlite3.Error) as exc:
            log.error('breaker store could not be read for a connection: %s', _code(exc))
            return None

    def representable(self, connection):
        """Whether the store can key this connection at all. An id it refuses could never be durable.

        ``core_timeout`` is an event the store checks the connection id for and then ignores by
        contract (the core's own timeouts never trip), so this asks without writing anything.
        """
        try:
            self._stored.report(connection, 'core_timeout')
        except Refused:
            return False
        except sqlite3.Error:
            pass
        return True

    def model_representable(self, model):
        """Whether the store can record this model with a run's binding (``bind_run`` would take it).

        The rule is the store's own (``ConnectionBreaker.model_recordable``); nothing is read or written.
        """
        return StoredBreaker.model_recordable(model)

    def state(self, connection):
        return self._inner.state(connection)

    # -- runs -----------------------------------------------------------------------------------
    def bind_run(self, run_id, connection, provider, model_version):
        """Record the run's connection, engine and model for the approval path. Returns a refusal code or None."""
        try:
            self._stored.bind_run(run_id, connection, HOST, provider, model_version)
        except (Refused, sqlite3.Error) as exc:
            # Not bound: an effect citing this run is refused ``run_unknown``, which fails closed.
            log.error('run %s was not bound in the breaker store: %s', run_id, _code(exc))
            return _code(exc)
        return None

    def fault_run(self, run_id):
        try:
            self._stored.fault_run(run_id)
        except (Refused, sqlite3.Error) as exc:
            log.error('fault of run %s was not recorded in the breaker store: %s', run_id, _code(exc))

    # -- routes.ConnectionBreaker interface ---------------------------------------------------------
    def admit(self, connection, model, tenant, *, deadline_s=None):
        with self._lock:
            return self._admit_locked(connection, model, tenant, deadline_s)

    def _admit_locked(self, connection, model, tenant, deadline_s):
        if not self._restore(connection, model, tenant):
            # The store could not say whether an earlier daemon tripped this connection. Fail closed
            # as tripped; the next request reads the store again (ADV2-1).
            return {'admitted': False, 'code': c.BREAKER_OPEN, 'probe': None, 'retry_at': None, 'key': connection}
        answer = self._inner.admit(connection, model, tenant, deadline_s=deadline_s)
        probe = answer.get('probe')
        if answer.get('admitted') and probe is not None:
            key = answer.get('key')
            scope = 'connection' if key == connection else 'model'
            generation = self._generations.get(connection, 0)
            # The route breaker leases one probe per key, so an earlier one on this key is over: it can no
            # longer close anything, and a store lease it kept would refuse this probe its own.
            for old in [held for held, entry in self._probes.items() if held[0] == connection and entry[3] == key]:
                self._spend(connection, self._probes.pop(old)[2])
            lease = None
            if scope == 'connection' and self.tripped(connection):
                try:
                    lease = self._stored.begin_probe(connection)
                except ValueError as exc:
                    # No finite time to lease on, so no cooldown can be known to be over either: fail closed.
                    log.error('no probe lease from the breaker store: %s', _code(exc))
                    self._inner.record(connection, model, tenant, {'code': c.ENGINE_ERROR}, probe)
                    return {'admitted': False, 'code': c.BREAKER_OPEN, 'probe': None, 'retry_at': None, 'key': connection}
                except (Refused, sqlite3.Error) as exc:
                    log.error('no probe lease from the breaker store: %s', _code(exc))
            self._probes[connection, probe] = scope, generation, lease, key
        if answer.get('admitted'):
            ctx = getattr(_current, 'ctx', None)
            if ctx is not None:
                ctx.admitted = (connection, str(model))
        return answer

    def _spend(self, connection, lease):
        """Give back the store lease of a probe that proved nothing. The trip stays."""
        if lease is None:
            return
        try:
            self._stored.reset_after_probe(connection, lease, False)
        except STORE_ERRORS as exc:
            log.error('a probe lease was not returned to the breaker store: %s', _code(exc))

    def record(self, connection, model, tenant, outcome, probe=None):
        with self._lock:
            return self._record_locked(connection, model, tenant, outcome, probe)

    def _record_locked(self, connection, model, tenant, outcome, probe):
        scope, generation, lease, _key = self._probes.pop((connection, probe), (None, None, None, None))
        effect = self._inner.record(connection, model, tenant, outcome, probe)
        try:
            if effect == 'opened':
                limit = outcome.get('limit')
                if isinstance(limit, dict) and limit.get('scope') == 'connection':
                    self._generations[connection] = self._generations.get(connection, 0) + 1
                    self._stored.report(connection, c.PLAN_LIMIT)  # also drops any lease the store held
                else:
                    self._spend(connection, lease)  # a model's own limit says nothing about the connection
            elif effect == 'closed' and scope == 'connection':
                if self._stored.tripped(connection) and not self._clear_stored_trip(connection, generation, lease):
                    if generation != self._generations.get(connection, 0):
                        return 'none'  # a newer trip already owns the cooldown and any new probe
                    # The store still calls the connection tripped: do not show it closed (ADV2-2).
                    log.error('a successful probe could not clear the trip in the breaker store; the '
                              'connection is fenced again for the cooldown')
                    self._inner.record(connection, model, tenant, {
                        'code': c.PLAN_LIMIT, 'limit': c.limit_signal('connection', RESTORED_SOURCE)})
                    return 'none'
            elif lease is not None:
                self._stored.reset_after_probe(connection, lease, False)  # the probe proved nothing: spend it
        except STORE_ERRORS as exc:
            # The in-memory breaker already holds the outcome; what did not reach the store is said.
            log.error('breaker store was not updated (%s after %s): the change is not durable', _code(exc), effect)
            if effect == 'closed':
                self._restored.discard(connection)  # the next request reads the store again first
        return effect

    def _clear_stored_trip(self, connection, generation, lease):
        """Clear the stored trip after the route breaker closed on a successful probe. True when cleared.

        The route breaker closes only for its own live probe (leased for the run's deadline plus
        grace). The store's lease is one length for every probe; when it ran out first, or was never
        taken, a fresh lease is valid only for the trip this probe was admitted against.
        """
        if generation != self._generations.get(connection, 0):
            return False
        try:
            if lease is not None and self._stored.reset_after_probe(connection, lease, True):
                return True
            if generation != self._generations.get(connection, 0):
                return False
            if lease is not None:
                log.warning("the breaker store's probe lease ended before the probe did; leasing again to clear the trip")
            return self._stored.reset_after_probe(connection, self._stored.begin_probe(connection), True)
        except STORE_ERRORS as exc:  # e.g. probe_lease_held: the trip stays in the store
            log.error('breaker store trip not cleared: %s', _code(exc))
            return False

    def _restore(self, connection, model, tenant):
        """Take over a trip an earlier daemon stored. False when the store could not be read.

        The connection counts as taken over only once the store was read: a failed read is
        retried at the next request, never treated as "not tripped" (ADV2-1).
        """
        with self._lock:
            if connection in self._restored:
                return True
            # Under the lock: a second request on this connection must not be admitted in between.
            tripped = self.tripped(connection)
            if tripped is None:
                log.error('breaker store unreadable at the first request on a connection: refused as '
                          'tripped (breaker_open); the store is read again at the next request')
                return False
            self._restored.add(connection)
            if tripped and self._inner.state(connection) == 'closed':
                self._generations[connection] = self._generations.get(connection, 0) + 1
                log.warning('connection is tripped in the breaker store from an earlier daemon; it stays '
                            'fenced for the cooldown, then one probe is admitted')
                self._inner.record(connection, model, tenant, {
                    'code': c.PLAN_LIMIT, 'limit': c.limit_signal('connection', RESTORED_SOURCE)})
            return True

    def close(self):
        self._stored.close()


def _code(exc):
    return exc.code if isinstance(exc, Refused) else f'store_error:{type(exc).__name__}'
