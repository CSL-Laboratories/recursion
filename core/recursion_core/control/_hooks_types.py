"""Typed seam values, constants, exceptions, and state markers for ``control.hooks``.

Leaf module in the acyclic ``control.hooks`` dependency graph:
``_hooks_types`` -> ``_hooks_core`` -> ``hooks``.

Every public symbol defined here is re-exported on ``recursion_core.control.hooks``.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control._lazy_record import lazy_dataclass
from recursion_core.control.methods import Signal

log = lazy_logger('recursion_core.control.hooks')

SINGLE = (
    'authorize',
    'working_directory',
    'credentials',
    'read_result',
    'drive_owner',
    'launch_check',
    'page_methods',
    'event_store',
)
# The launch snapshot: the keys of the stored ``launch`` object, and the ones a start registrant may set.
# ``owner`` is not among them: the server derives it from the principal.
LAUNCH_KEYS = (
    'route_entry',
    'route_decision',
    'workspace',
    'containment_level',
    'session_id',
    'turn_id',
    'owner',
    'budget',
)
SETTABLE_KEYS = (
    'route_entry',
    'route_decision',
    'workspace',
    'containment_level',
    'session_id',
    'turn_id',
    'budget',
)
INTENT_VERSION = 1
PRINCIPAL_KINDS = ('owner', 'device', 'internal', 'plugin', 'session')


class HookError(Exception):
    """Composition cannot go on: a registrant failed, or two of them claim one thing. The daemon does not start."""


class HookRefused(Exception):
    """A hook refused a launch, or failed while deciding. ``code`` is a typed word for the refusal."""

    def __init__(self, code: str, detail: str = '') -> None:
        super().__init__(f'{code}: {detail}' if detail else code)
        self.code, self.detail = code, detail


@lazy_dataclass(frozen=True)
class Refusal:
    """What a start registrant returns to refuse a start before any record exists: the method's own code."""
    code: str
    detail: str = ''

    def answer(self) -> dict:
        return {'code': self.code, 'detail': self.detail} if self.detail else {'code': self.code}


@lazy_dataclass(frozen=True)
class Principal:
    """Who is calling, made by the server from the way the request came in and never read from params.

    ``owner``: the owner-only socket. ``device``: the page, for any request that passed its token and
    origin checks. ``internal``: the daemon's own components, by name. ``plugin``: a loaded plugin, by its
    id, set by the plugin host. ``session``: a delegated session, by its id. A socket principal also
    carries today's predicate, ``in_run_unit``: true when the peer is inside a run's unit, or its cgroup
    cannot be read.
    """
    kind: str
    id: str | None = None
    in_run_unit: bool = False

    def __post_init__(self) -> None:
        if self.kind not in PRINCIPAL_KINDS:
            raise ValueError(f'principal kind {self.kind!r}')

    def public(self) -> dict:
        """The principal as a record carries it: a kind and a label, nothing else."""
        return {'kind': self.kind, 'id': self.id}


OWNER = Principal('owner', 'local')      # the owner-only socket, and an in-process call made for the owner
DEVICE = Principal('device', 'page')     # the page; a principal per paired device is a later lane's


@lazy_dataclass(frozen=True)
class LaunchContext:
    """The launch snapshot of one run at run time (S4): the fields of the stored record's ``launch``
    object, their values unchanged, and the principal, copied from the record's own ``principal``.

    The starter builds it from the stored record with ``from_record``, never from the client's params,
    and carries it as ``ctx.launch`` to the working-directory provider, the drive owner, the launch
    check and the launcher. With the versioned start path off, ``ctx.launch`` is None.

    ``launch`` and ``principal`` are stored together or not at all. A record with one and not the other
    is refused; a record with neither is a legacy record and has no launch context.
    """
    route_entry: dict | None
    route_decision: dict | None
    workspace: dict | None
    containment_level: str | None
    session_id: str | None
    turn_id: str | None
    owner: str
    budget: dict
    principal: Principal

    @classmethod
    def from_record(cls, record: dict) -> 'LaunchContext | None':
        has_launch, has_principal = 'launch' in record, 'principal' in record
        if has_launch != has_principal:
            raise ValueError('launch and principal must be stored together')
        if not has_launch:
            return None
        launch, kept = record['launch'], record['principal']
        if not isinstance(launch, dict) or set(launch) != set(LAUNCH_KEYS):
            raise ValueError('invalid launch object')
        if not isinstance(kept, dict) or set(kept) != {'kind', 'id'}:
            raise ValueError('invalid principal object')
        principal = Principal(kept['kind'], kept['id'])
        return cls(principal=principal, **{key: launch[key] for key in LAUNCH_KEYS})


def no_custody(connection_id, env_name):
    """Today's credential source: there is none, so an API-key route refuses to launch."""
    raise KeyError(connection_id)


# ------------------------------------------------------------------------------- S12, the change marker
class ChangeMarker:
    """Which runs may have changed, for the lane that logs state changes. Advisory.

    Losing a mark is allowed: a scan of the registry finds what a mark missed, and that lane scans at
    startup and periodically whatever this says. It carries run ids and nothing else.

    THE PRODUCER'S COST, exactly. The daemon registry calls ``mark(run_id)`` when ``add``,
    ``request_stop``, ``state`` or ``control_put`` returns normally, and that return path can run while
    the daemon's lock is held, before a Stop is sent. So ``mark`` never waits: ONE NON-BLOCKING attempt
    on this marker's lock. With the lock: one insertion into a set that holds at most ``CAP`` ids (past
    the cap the ``dropped`` flag is set instead), and the lock is released. Without the lock: the
    ``dropped`` flag is set with a plain attribute store. No event is set and nobody is notified, so
    there is no second lock to wait on. No I/O, no lane code, and nothing it does can raise into the
    writer. That is the whole cost: one lock attempt that cannot block and at most one set insertion.
    It is not "no cost". A writer that RAISES marks nothing: a publish that failed keeps the answer it
    has today. Nothing is written inside the registry's transaction and no table is added; the
    registry file is byte for byte what it is without the marker.

    THE CONSUMER, one thread of the lane that logs changes:

    ``take() -> (ids, dropped)``
        Swaps the set for an empty one and clears the flag under the marker's lock, O(1), then
        releases. It never iterates, reads a source or commits while holding that lock.
    ``poll_interval_s``
        How long the consumer sleeps between takes (0.1 by default). It is not a promise of freshness.

    THE SOURCE the consumer reads is the daemon registry itself, through two read-only methods on the
    registry's own connection, under its own lock and behind the same guard that refuses a read while a
    publish's directory sync is unfinished:

    ``Registry.snapshot(run_id) -> (row or None, control_text or None)``
        One run, both tables, in one hold of the lock, by two point lookups. A run with only a control
        record has row None; a run with only a daemon row has control_text None.
    ``Registry.run_ids(after, limit) -> [run_id, ...]``
        The ids present in EITHER table, in order, strictly after ``after``, at most ``limit``: a seek on
        each table's primary key for at most ``limit`` ids, merged. No OFFSET, no unbounded union, no
        walk of the whole registry. A missing control table contributes nothing.

    They are authoritative where the in-memory copies are not: a control record published by a write
    that then raised (the rename happened; the directory sync or the reopen failed) is in the file and
    in neither the daemon's rows nor the control registry's copy. Only a reader of the file's control
    table finds it. The consumer never reads the control registry's in-memory copy, never lists every
    run in a loop, never opens the file itself and keeps no connection of its own. While the registry
    refuses reads it waits and tries again. It parses, canonicalises and hashes what it read AFTER the
    registry's lock is released; no source lock spans a page and its snapshots, or a transaction of
    the event store.

    WHAT THIS COSTS A STOP. The bounds above are on rows and work, not on milliseconds or bytes: reading
    a control document costs its size, and the guard may reopen the file or retry the directory sync. A
    scan therefore contends with Stop on the registry's lock. A paused reader can delay a Stop, and an
    ordinary reentrant lock promises nobody that Stop gets it before the consumer's next read. No
    one-page, one-read or wall-clock bound on that delay is promised. The PRODUCER waits for no
    consumer lock at all.

    THE PROTOCOL the consumer follows:

    - An image is ``(row, control_text)`` as ``snapshot`` returned it; its digest is over the canonical
      JSON of the typed post-image of ``state.changed``.
    - Dedupe means "equal to the LAST image logged for this run", kept per run. It is not a unique
      (run, digest) for all time: a run OBSERVED as A, then B, then A logs all three.
    - One transaction of the event store holds the ``state.changed`` event and the run's new last
      digest. There is no separate checkpoint write and nothing to acknowledge to the source.
    - One consumer owns the order from snapshot to commit. It finishes or retries an image's
      transaction before it commits a later image of that run. There is no queue of old control texts.
    - A taken batch stays pending until its commits succeed. It is worked in bounded slices, with scan
      progress in between; new marks never put off a scan that is due. A drop asks for a scan and does
      not send a scan in progress back to its first page. Unconditional periodic scans are required:
      the ``dropped`` flag is advisory and can race with ``take`` clearing it.
    - At startup, and no later than the configured interval after a pass completed, a scan begins from
      the first id and advances by the last id returned until an empty page ends the pass. Startup
      readiness waits for one complete pass. A record inserted behind the cursor may wait for the next
      pass.
    - ``coalesced`` is null for this marker, for marked images and for scanned ones: a set keeps
      membership, not the number of calls or transitions.

    WHAT IT GIVES. Once the source can be read and the event store commits again, and scans make
    progress and complete, every retained run's latest post-image is reconciled without a restart,
    records published by a write that raised included. There is no time bound during an outage, under
    lock starvation, or for a scan that grows without end. With a scan bounded by T and an interval I
    measured from a pass's end, a lasting change a pass missed is seen within the rest of that pass,
    I, and the next pass: at most 2T + I, plus any outage or retry. Changes that come and go between
    two reads are not kept: an observed A, B, A gives three events; a B nobody observed need not give one.
    """

    CAP = 4096

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ids: set = set()
        self._dropped = False
        self.poll_interval_s = 0.1

    def mark(self, run_id) -> None:
        if not self._lock.acquire(blocking=False):
            self._dropped = True
            return
        try:
            if run_id in self._ids or len(self._ids) < self.CAP:
                self._ids.add(run_id)
            else:
                self._dropped = True
        finally:
            self._lock.release()

    def take(self) -> tuple:
        with self._lock:
            ids, self._ids = self._ids, set()
            dropped, self._dropped = self._dropped, False
        return ids, dropped


# ------------------------------------------------------------------------- S13, services and admission
@lazy_dataclass()
class ServiceContext:
    """What a service is started and stopped with (S13). A service uses these declared fields, not
    attributes it discovers on them.

    ``daemon``: the daemon. ``registry``: the daemon's registry (the file). ``control_registry``: the
    control API's run records. ``control``: the object every surface calls. ``store``: the event
    store's transaction helper, or None when no event store is composed; its tables are registered
    and it is initialised before any handler can use it, and its first reconciliation may still be
    running. ``state_dir``: the daemon's state directory. ``clock``: the composition's clock.
    ``closing``: the closing signal, set when the daemon begins to close and never cleared. It is read as a
    ``threading.Event`` is, with ``is_set()`` and ``wait(timeout)``; it is a ``control.methods.Signal``.

    A SERVICE is an object with a ``name``, ``start(context)``, ``stop(context)`` and ``ready``.
    ``start`` returns promptly, after starting its thread; ``ready`` becomes true only when the
    initialisation the service needs has succeeded. ``stop`` joins its workers, leaves pending durable
    work recoverable and leaves ambiguous attempts marked for reconciliation.

    ``stop`` RETURNS only when every worker of the service has joined: its return is what tells the
    teardown that nothing of the service still uses the store. It is safe after a ``start`` that raised
    part way (the service is tracked before its start is attempted, and is stopped if the start
    fails), and it is idempotent: after a ``stop`` that raised, the teardown keeps the service and
    everything it may use alive and calls ``stop`` again.
    """
    daemon: object = None
    registry: object = None
    control_registry: object = None
    control: object = None
    store: object = None
    state_dir: Path | None = None
    clock: Callable[[], float] = time.monotonic
    closing: Signal | None = None


__all__ = (
    'ChangeMarker',
    'DEVICE',
    'HookError',
    'HookRefused',
    'INTENT_VERSION',
    'LAUNCH_KEYS',
    'LaunchContext',
    'OWNER',
    'PRINCIPAL_KINDS',
    'Principal',
    'Refusal',
    'SETTABLE_KEYS',
    'SINGLE',
    'ServiceContext',
    'log',
    'no_custody',
)
