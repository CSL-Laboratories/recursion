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

import logging
import math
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
_MAX_PROBES = 64
_SIDE_SUFFIXES = ('-wal', '-shm', '-journal')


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
        for leftover in (tmp, *(Path(f'{tmp}{s}') for s in _SIDE_SUFFIXES)):
            try:
                os.unlink(leftover)
            except FileNotFoundError:
                pass
        for orphan in (Path(f'{path}{s}') for s in _SIDE_SUFFIXES):
            _require_own_file(orphan, required=False, mode_mask=0o022)
        try:
            create_breaker_store(str(tmp))
            for orphan in (Path(f'{path}{s}') for s in _SIDE_SUFFIXES):
                try:
                    os.unlink(orphan)
                except FileNotFoundError:
                    pass
            os.replace(tmp, path)
        except BaseException:
            for leftover in (tmp, *(Path(f'{tmp}{s}') for s in _SIDE_SUFFIXES)):
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
            raise
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        created = True
    for item in (path, *(Path(f'{path}{s}') for s in _SIDE_SUFFIXES)):
        _require_own_file(item, required=item == path, mode_mask=0o022)
    lease_s = STORE_PROBE_LEASE_S if probe_lease_seconds is None else float(probe_lease_seconds)
    store = StoredBreaker(str(path), clock=clock, probe_lease_seconds=lease_s)
    try:
        for item in (path, *(Path(f'{path}{s}') for s in _SIDE_SUFFIXES)):
            _require_own_file(item, required=item == path)
    except BaseException:
        store.close()
        raise
    return store, created


def _require_own_file(path, *, required, mode_mask=0o077):
    """Refuse a store file that is a symlink, not a regular file, not ours, or accessible by others (ADV2-8).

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
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or (info.st_mode & mode_mask):
        raise Refused('breaker_store_untrusted',
                      f'{path.name} must be an operator-only regular file (0600), not a symlink or shared file')


class DurableRouteBreaker:
    """``admit`` / ``record`` for ``RouteService``, over the in-memory breaker and the durable store."""

    def __init__(self, inner, stored):
        self._inner, self._stored = inner, stored
        # A transition includes both the route decision and its store update. Admission
        # also takes this lock in _restore, before asking the route breaker for a probe.
        self._lock = threading.RLock()
        self._restored = set()  # connections whose stored trip this process has already taken over
        self._generations = {}  # connection -> current trip generation
        self._probes = {}       # (connection, route token) -> (scope, generation, lease, route_exp, store_exp)

    # -- the store, with its refusals and errors kept out of a route request -------------------
    def tripped(self, connection):
        """True, False, or None when the store could not be read."""
        with self._lock:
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
        with self._lock:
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
        with self._lock:
            try:
                self._stored.bind_run(run_id, connection, HOST, provider, model_version)
            except (Refused, sqlite3.Error) as exc:
                # Not bound: an effect citing this run is refused ``run_unknown``, which fails closed.
                log.error('run %s was not bound in the breaker store: %s', run_id, _code(exc))
                return _code(exc)
            return None

    def fault_run(self, run_id):
        with self._lock:
            try:
                self._stored.fault_run(run_id)
            except (Refused, sqlite3.Error) as exc:
                log.error('fault of run %s was not recorded in the breaker store: %s', run_id, _code(exc))

    def _inner_now(self):
        clock_fn = getattr(self._inner, '_clock', None)
        if not callable(clock_fn):
            return None
        try:
            return float(clock_fn())
        except Exception:
            return None

    def _store_now(self, fallback=None):
        clock_fn = getattr(self._stored, '_clock', None)
        if callable(clock_fn):
            try:
                val = float(clock_fn())
                if math.isfinite(val):
                    return val
            except Exception:
                pass
        return fallback

    def _store_lease_expiry(self, store_now):
        if store_now is None:
            return None
        lease_s = getattr(self._stored, '_lease_seconds', None)
        if isinstance(lease_s, bool) or not isinstance(lease_s, (int, float)):
            return None
        try:
            val = float(lease_s)
        except OverflowError:
            return None
        if not (math.isfinite(val) and val > 0.0):
            return None
        exp = store_now + val
        return exp if math.isfinite(exp) else None

    @staticmethod
    def _probe_expired(route_exp, store_exp, now, store_now):
        if route_exp is None and store_exp is None:
            return False
        route_done = route_exp is None or (now is not None and now >= route_exp)
        store_done = store_exp is None or (store_now is not None and store_now >= store_exp)
        return route_done and store_done

    def _retire_lease_locked(self, connection, lease):
        try:
            self._stored.reset_after_probe(connection, lease, False)
        except (Refused, sqlite3.Error) as exc:
            log.error('abandoned probe lease was not retired in the breaker store: %s', _code(exc))

    def _prune_probes_locked(self, *, connection=None, scope=None, now=None, store_now=None):
        if now is None:
            now = self._inner_now()
        if store_now is None:
            store_now = self._store_now(now)
        stale = []
        for key, (p_scope, p_gen, p_lease, p_route_exp, p_store_exp) in self._probes.items():
            stale_gen = p_gen < self._generations.get(key[0], 0)
            superseded = (connection is not None and key[0] == connection
                          and scope == 'connection' and p_scope == 'connection')
            expired = self._probe_expired(p_route_exp, p_store_exp, now, store_now)
            if stale_gen or superseded or expired:
                retire = p_lease is not None and not stale_gen and (superseded or p_store_exp is None)
                stale.append((key, p_lease if retire else None))
        for key, lease_to_retire in stale:
            self._probes.pop(key, None)
            if lease_to_retire is not None:
                self._retire_lease_locked(key[0], lease_to_retire)
        if len(self._probes) > _MAX_PROBES:
            # Evict only non-connection probes under cap; never drop a live current-generation connection probe.
            model_keys = [key for key, (p_scope, *_rest) in self._probes.items() if p_scope != 'connection']
            for key in model_keys:
                if len(self._probes) <= _MAX_PROBES:
                    break
                self._probes.pop(key, None)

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
        if answer.get('admitted'):
            ctx = getattr(_current, 'ctx', None)
            if ctx is not None:
                ctx.admitted = (connection, str(model))
        probe = answer.get('probe')
        if answer.get('admitted') and probe is not None:
            scope = 'connection' if answer.get('key') == connection else 'model'
            generation = self._generations.get(connection, 0)
            now = self._inner_now()
            store_now = self._store_now(now)
            self._prune_probes_locked(connection=connection, scope=scope, now=now, store_now=store_now)
            lease = None
            if scope == 'connection' and self.tripped(connection):
                try:
                    lease = self._stored.begin_probe(connection)
                except (Refused, sqlite3.Error) as exc:
                    log.error('no probe lease from the breaker store: %s', _code(exc))
            lease_fn = getattr(self._inner, 'probe_lease_s', None)
            route_exp = (now + float(lease_fn(deadline_s))) if (now is not None and callable(lease_fn)) else None
            store_exp = self._store_lease_expiry(self._store_now(now)) if lease is not None else None
            self._probes[connection, probe] = scope, generation, lease, route_exp, store_exp
            if len(self._probes) > _MAX_PROBES:
                self._prune_probes_locked(now=now, store_now=store_now)
        return answer

    def record(self, connection, model, tenant, outcome, probe=None):
        with self._lock:
            return self._record_locked(connection, model, tenant, outcome, probe)

    def _record_locked(self, connection, model, tenant, outcome, probe):
        scope, generation, lease, _rexp, _sexp = self._probes.pop((connection, probe), (None, None, None, None, None))
        effect = self._inner.record(connection, model, tenant, outcome, probe)
        try:
            if effect == 'opened':
                limit = outcome.get('limit')
                if isinstance(limit, dict) and limit.get('scope') == 'connection':
                    self._generations[connection] = self._generations.get(connection, 0) + 1
                    self._prune_probes_locked(connection=connection)
                    self._stored.report(connection, c.PLAN_LIMIT)  # also drops any lease the store held
            elif effect == 'closed' and (
                scope == 'connection' or (scope is None and self._inner.state(connection) == 'closed')
            ):
                active_gen = self._generations.get(connection, 0) if generation is None else generation
                if self._stored.tripped(connection) and not self._clear_stored_trip(connection, active_gen, lease):
                    if active_gen != self._generations.get(connection, 0):
                        return 'none'  # a newer trip already owns the cooldown and any new probe
                    # The store still calls the connection tripped: do not show it closed (ADV2-2).
                    log.error('a successful probe could not clear the trip in the breaker store; the '
                              'connection is fenced again for the cooldown')
                    self._generations[connection] = self._generations.get(connection, 0) + 1
                    self._prune_probes_locked(connection=connection)
                    self._inner.record(connection, model, tenant, {
                        'code': c.PLAN_LIMIT, 'limit': c.limit_signal('connection', RESTORED_SOURCE)})
                    return 'none'
            elif lease is not None:
                self._stored.reset_after_probe(connection, lease, False)  # the probe proved nothing: spend it
        except (Refused, sqlite3.Error) as exc:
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
        except (Refused, sqlite3.Error) as exc:  # e.g. probe_lease_held: the trip stays in the store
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
                self._prune_probes_locked(connection=connection)
                log.warning('connection is tripped in the breaker store from an earlier daemon; it stays '
                            'fenced for the cooldown, then one probe is admitted')
                self._inner.record(connection, model, tenant, {
                    'code': c.PLAN_LIMIT, 'limit': c.limit_signal('connection', RESTORED_SOURCE)})
            return True

    def close(self):
        with self._lock:
            self._stored.close()


def _code(exc):
    return exc.code if isinstance(exc, Refused) else f'store_error:{type(exc).__name__}'
