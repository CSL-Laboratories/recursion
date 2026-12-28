"""Core hook registration, dispatch (S1-S12), start-snapshot building (S6), and startup lifecycle.

Middle module in the acyclic ``control.hooks`` dependency graph:
``_hooks_types`` -> ``_hooks_core`` -> ``hooks``.

THE HOOKS, with the exact arguments and return of each, the thread that calls it, and what a failure does.

S1  ``hooks.methods``: the method table (``control.methods.MethodTable``).
    ``handler(ctx, params) -> answer``. Called on the thread that serves the request (a socket worker,
    the page's request thread, or the caller's own thread for an in-process call), inside that
    request's admission. No daemon lock is held. See ``control/methods/__init__.py`` for ``ctx``, for
    who owns the transaction and for what an after-commit callback is. Raises: the command is rolled
    back, no callback runs, and the caller is answered ``unavailable``.
S2  ``hooks.commands``: the command table (``control.commands.CommandTable``).
    ``parser(subparsers)`` and ``dispatch(args, client) -> exit status``, on the CLI's main thread. A
    parser that adds a name it did not register, or changes another family's command, stops the CLI
    before any command runs.
S3  ``hooks.engines``: the engine table (``routes.engines.EngineTable``).
    ``factory(launcher, clock, credentials, environ, **options) -> adapter``, on the composing thread,
    once per composition. Raises: composition fails.
S4  ``working_directory(ctx) -> path or None``. ``ctx`` is the run's ``RunContext``; the provider reads
    ``ctx.launch.workspace`` (mode, source_path, base_ref) and makes no registry lookup of its own.
    Called by the launcher on the run's own thread, after the executable is resolved and before
    anything of the unit is prepared. None means today's folder. The launcher applies to whatever
    comes back the same unit-path check that guards today's folder. HOME does not change. A failed
    start is relaunched under its run id, so the provider can be asked twice for one run: it returns
    the folder it made before, or makes it if the first attempt never got that far, never a second.
    Default: None. Raises: the launch is refused, ``working_directory_failed``.
S5  ``authorize(principal, method, params) -> None, or a refusal code``. Called for EVERY client call
    (the socket, the page's Stop, the page's two reads, an in-process call, and each ``ctx.call``),
    on the serving thread, before the method runs. A refusal code is a word such as ``scope_refused``;
    a pair ``(code, detail)`` is taken too. Default: a principal with ``in_run_unit`` is refused
    ``scope_refused``; everything else is allowed; no scope policy is enforced. A registered
    authorizer takes over the WHOLE decision, that one included. Raises, or returns anything else:
    refused ``scope_refused``, detail ``authorizer_failed``. The daemon's own recovery Stop is not a
    client's call and never passes here.
S6  ``hooks.start_registrant(name, fields, keys, normalize)``: a lane's part of the launch snapshot.
    ``normalize(principal, request) -> {key: value}``, or a ``Refusal``. Called for a NEW start only,
    on the serving thread, outside every lock, before any record exists; it has no side effect (no
    folder, worktree, reservation or event). ``fields`` are the request fields the lane honours;
    ``keys`` the snapshot keys it sets. Registering one turns the versioned start path ON for the
    composition; with none the start path is today's, byte for byte. Raises: the start is refused
    ``unavailable``, detail ``start_registrant_failed``, and nothing is launched.
S7  ``credentials(connection_id, env_name) -> the secret``, or raises ``KeyError(connection_id)``.
    Called by an engine adapter on the run's thread. Default: today's, which always raises
    ``KeyError(connection_id)``. A source that raises anything else, or returns None, an empty string
    or anything that is not a string, is treated as having no credential: ``KeyError(connection_id)``.
S8  ``read_result(run_id) -> a typed result (a dict), or None``. Asked by ``run.status`` ONLY, and only
    when the run has no result in memory and none in ``result.json``; never by ``run.list``. On the
    serving thread. It is the RUN's result; a turn's result is in the session record. Default: None.
    Raises, or returns anything that is not a dict: logged, None.
S9  ``drive_owner(ctx, request) -> None, or an owner``. Asked at the top of the starter's drive, on the
    run's own thread. None, the default: the run is driven exactly as today. An owner accepts the run:
    ``owner.run(ctx, request, service, record_result, fault_run, settle, release)`` is then called and
    the starter returns; the run stays active until the owner calls ``release()``, exactly once. The
    owner learns the session and the turn from ``ctx.launch``. Raises before it accepts: logged, and
    the run is driven on today's path. That holds for a typed refusal too: a chooser that raises has
    not accepted, the ordinary path runs, and so a chooser cannot cancel a run by raising.
    ``owner.run`` is a hand-over: it returns promptly, and closing waits for it. What outlives it is a
    worker of a registered service of the owner's lane, joined by that service's ``stop`` before the
    store closes. ``owner.run`` does not wait for that ``stop``, for the end of the engine's stream or
    for its worker: closing waits for ``owner.run`` first and stops the services only afterwards. A
    hand-over entered while closing has begun must notice the closing signal and start no new work.
    The seam binds the run to the thread it calls ``owner.run`` on. An owner that calls the route
    service from another thread binds that thread itself, with ``bound_run(ctx)`` (``daemon.launcher``).
    If ``owner.run`` raises, the seam gives the run an engine-error result when it has none, settles
    what was launched unless the daemon is closing, and releases; an owner that wants another end does
    not raise. While the daemon or its composition is closing nothing is settled: the run's
    descriptors are closed, nothing is fenced, and the unit is left alive for the next daemon. That
    holds for a settling that is already under way when closing begins, too.
    That fallback is for an ordinary exception out of ``owner.run`` itself. A failure after
    the hand-over, in the owner's own worker, is the driver's own try/finally, and the fallback is no
    promise to record a final result or to call ``fault_run``.
    A hand-over is all or nothing. ``owner.run`` either raises with no worker holding the run, or
    returns with the worker holding it: a hand-over that raises leaves no worker behind that still
    owns the run. It never raises once the worker has the run: the fallback would settle a run that
    a worker is still driving. The finish step runs on the worker, never inside ``owner.run``. After
    a hand-over that returned, the worker is the registered service's. The lane that drives Claude
    Code registers that service under the name ``routes.driver_cc``.
    On today's path (no owner, or one that declined) no lifetime reference is held for the whole of
    an engine's stream: closing the daemon leaves the run alive.
S10 ``launch_check(ctx, executable) -> None, or a refusal code``. Called by the launcher on the run's
    thread, after the executable is resolved and before the run directory's FIFOs and files are made,
    so a refusal leaves nothing in the way of a relaunch. It reads the route and the containment level
    from ``ctx.launch``. Parent side only: nothing is added to the child's environment. Default: None.
    A refusal code refuses the launch ``launch_check:<code>``. Raises: refused ``launch_check_failed``.
S11 ``page_methods() -> a frozen set of method names``: the methods the page may call through
    ``POST /v1/control``. On the page's request thread. Default: the empty set, so the path answers
    404 as today. Raises: logged, the empty set.
S12 ``hooks.mark_changed(run_id)`` and ``hooks.changes``: the change marker. See ``ChangeMarker``.
S13 ``hooks.service(service)``, ``hooks.start_services(context)``, ``hooks.stop_services(context)``.
    See ``ServiceContext`` and ``Admission``. The event store itself is brought by one more
    single-valued hook, ``hooks.set("event_store", factory)``: ``factory(state_dir) -> the store's
    transaction helper``, called once by composition, on the composing thread, before any service
    starts; what the dispatcher needs of that helper is in ``control/methods/__init__.py``. Raises:
    composition fails. A service whose ``start`` raises: it and the services already started are
    stopped in reverse and composition fails.
    What is called on a run's own thread (S4, S7, S9, S10) is not covered by the admission of the start
    that made the thread, which may have answered already. Each holds a lifetime reference of its own:
    closing waits for it with the services and the store alive, and once closing has begun the run or
    the launch is refused ``launch_refused``, ``daemon_closing`` before the hook is asked. A launch that
    was inside one of its two hooks when closing began is refused the same way when the hook returns.

The after-commit subscription to events is not a hook: it is the event store's own interface, which
other lanes call from their services.
"""
from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from pathlib import Path

from recursion_core.control._hooks_types import (
    SETTABLE_KEYS,
    SINGLE,
    ChangeMarker,
    HookError,
    HookRefused,
    Principal,
    Refusal,
    ServiceContext,
    log,
    no_custody,
)
from recursion_core.control.commands import CommandTable
from recursion_core.control.methods import MethodTable, canonical_text


class _HooksCore:
    """Registration, hook dispatch (S1-S12), start snapshots (S6), and startup lifecycle.

    The concrete ``Hooks`` subclass in ``control.hooks`` pairs this core with the protected
    teardown/ownership regions (``Admission``, ``stop_services``, ``finish_close``) and the
    guarded static registrant loaders.
    """

    def __init__(self) -> None:
        self.methods, self.commands = MethodTable(), CommandTable()
        self._engines, self._engines_lock = None, threading.Lock()
        self._single: dict[str, Callable] = {}
        self._start: dict[str, tuple] = {}       # lane name -> (fields, keys, normalize, chooses_engine)
        self._services, self._started, self._first_service = [], [], None
        self._frozen = self._store_decided = self._closed = self._start_failed = False
        self.changes: ChangeMarker | None = None
        self.closing, self.gate = self.methods.closing, self._make_gate()
        self.store = self._store_dir = None
        # The lifecycle has one owner at a time: starting, stopping and closing are serialised by this lock.
        self._lifecycle = threading.RLock()   # re-entrant only so that its owner can be told: see own_teardown
        self.stop_retry_s = 1.0      # between two tries of a service's stop that raised

    def _make_gate(self):
        raise NotImplementedError('subclasses provide Admission gate')

    def _raise_kept(self, errors: list) -> None:
        raise NotImplementedError('subclasses provide _raise_kept')

    def _stop_all(self, context, errors: list, *, keep_first: bool = False) -> None:
        raise NotImplementedError('subclasses provide _stop_all')

    # -- registration -----------------------------------------------------------------------------
    def _open(self, what: str) -> None:
        if self._frozen:
            raise HookError(f'{what}: the hooks are frozen; register from register(hooks), at composition')

    @property
    def engines(self):
        """The engine table (S3). Made on first use, so a process that builds no adapter imports none.

        A frozen composition publishes the table only after ``freeze`` has returned, and a second reader
        waits for that. It never observes a table that is still open. A table that already exists when
        ``freeze`` runs is frozen under the same lock, before a reader can take it from a frozen composition.
        """
        with self._engines_lock:
            if self._engines is None:
                from recursion_core.routes.engines import EngineTable
                table = EngineTable()
                if self._frozen:
                    table.freeze()
                self._engines = table
            elif self._frozen and not self._engines._frozen:
                self._engines.freeze()
            return self._engines

    def set(self, name: str, function: Callable) -> None:
        """Register a single-valued hook: one of ``SINGLE``. A second registration fails composition.

        ``event_store`` is the event store's factory, ``factory(state_dir) -> transaction helper``:
        composition calls it once, before any service is started.
        """
        self._open(name)
        if name not in SINGLE:
            raise HookError(f'no hook named {name!r}')
        if name in self._single:
            raise HookError(f'hook {name!r} already has a registrant')
        if not callable(function):
            raise HookError(f'hook {name!r}: not callable')
        self._single[name] = function

    def start_registrant(self, name: str, fields, keys, normalize: Callable, *, chooses_engine: bool = False) -> None:
        """Register a lane's part of a start (S6), and so turn the versioned start path on.

        ``fields``: the request fields the lane honours. A field no registrant declared is ignored, as
        today, and is not part of the request's identity. ``keys``: the launch-snapshot keys it sets,
        from ``SETTABLE_KEYS``; two registrants declaring one key fail composition. ``chooses_engine``:
        the lane (routing) also honours a request that names NO engine and chooses one.
        """
        self._open(f'start registrant {name!r}')
        fields, keys = tuple(fields), tuple(keys)
        if not isinstance(name, str) or not name or name in self._start:
            raise HookError(f'start registrant {name!r}: a name, used once')
        if not callable(normalize):
            raise HookError(f'start registrant {name!r}: not callable')
        if not all(isinstance(field, str) and field for field in fields):
            raise HookError(f'start registrant {name!r}: fields are names')
        reserved = {
            'tenant', 'engine', 'prompt', 'prompt_sha256', 'client_key',
            'run_id', 'principal', 'owner', 'intent_version', 'intent_sha256',
        }
        if reserved & set(fields):
            raise HookError(f'start registrant {name!r}: {sorted(reserved & set(fields))!r} are not extension fields')
        for key in keys:
            if key not in SETTABLE_KEYS:
                raise HookError(f'start registrant {name!r}: {key!r} is not a key a registrant sets')
            taken = next((other for other, entry in self._start.items() if key in entry[1]), None)
            if taken is not None:
                raise HookError(f'start registrant {name!r}: {taken!r} already sets {key!r}')
        if chooses_engine and any(entry[3] for entry in self._start.values()):
            raise HookError(f'start registrant {name!r}: another already chooses the engine')
        self._start[name] = (fields, keys, normalize, bool(chooses_engine))

    def service(self, service, *, first: bool = False) -> None:
        """Register a service (S13). Services start in order (or first when ``first=True``) and stop in reverse."""
        self._open('service')
        name = getattr(service, 'name', None)
        if not isinstance(name, str) or not name:
            raise HookError('a service has a name')
        if any(other.name == name for other in self._services):
            raise HookError(f'service {name!r} is already registered')
        for part in ('start', 'stop'):
            if not callable(getattr(service, part, None)):
                raise HookError(f'service {name!r} has no {part}(context)')
        if not hasattr(service, 'ready'):
            raise HookError(f'service {name!r} has no ready')
        if first:
            if self._first_service is not None:
                raise HookError(f'first service {self._first_service.name!r} is already registered')
            self._first_service = service
            self._services.insert(0, service)
        else:
            self._services.append(service)

    def enable_changes(self) -> ChangeMarker:
        """Turn the change marker on (S12) and return it. For the one lane that consumes it."""
        self._open('the change marker')
        if self.changes is not None:
            raise HookError('the change marker already has its consumer')
        self.changes = ChangeMarker()
        return self.changes

    def freeze(self) -> None:
        """Close every table. Called by ``compose()`` after the last registrant."""
        if self._frozen:
            return
        names = {service.name for service in self._services}
        for method, needs in self.methods.services_needed().items():
            if needs not in names:
                raise HookError(f'method {method!r} needs the service {needs!r}, which nobody registered')
        # The flag and the table change together. A reader takes this same lock, so it cannot
        # observe a frozen composition whose table is still open, including a table made earlier.
        with self._engines_lock:
            self._frozen = True
            if self._engines is not None:
                self._engines.freeze()
        self.methods.freeze()
        self.commands.freeze()
        self.methods.service_ready = self.service_ready
        # The gate guards what a lane brought: a handler, a service, a store. With none of them it stays off.
        self.gate.enabled = bool(self._services or self.methods.registered() or 'event_store' in self._single)

    # -- S5 ---------------------------------------------------------------------------------------
    def authorize(self, principal: Principal, method, params) -> dict | None:
        """None when the call may go on, else the refusal: ``{"code", "detail"}``."""
        authorizer = self._single.get('authorize')
        if authorizer is None:
            if principal.in_run_unit:
                return {'code': 'scope_refused', 'detail': 'peer is inside a run unit'}
            return None
        try:
            verdict = authorizer(principal, method, params)
        except Exception:  # noqa: BLE001 - an authorizer that fails refuses
            log.exception('the authorizer failed on %s; the call is refused', method)
            return {'code': 'scope_refused', 'detail': 'authorizer_failed'}
        if verdict is None:
            return None
        if isinstance(verdict, str) and verdict:
            return {'code': verdict, 'detail': ''}
        if (isinstance(verdict, tuple) and len(verdict) == 2 and isinstance(verdict[0], str) and verdict[0]
                and isinstance(verdict[1], str)):
            return {'code': verdict[0], 'detail': verdict[1]}
        log.error('the authorizer answered %r on %s; the call is refused', type(verdict).__name__, method)
        return {'code': 'scope_refused', 'detail': 'authorizer_failed'}

    # -- S4, S10 ----------------------------------------------------------------------------------
    def working_directory(self, ctx):
        """The folder the run's unit works in, or None for today's. Raises ``HookRefused``."""
        provider = self._single.get('working_directory')
        if provider is None:
            return None
        try:
            folder = provider(ctx)
        except Exception:  # noqa: BLE001
            log.exception('the working-directory provider failed for %s; the launch is refused',
                          getattr(ctx, 'run_id', '?'))
            raise HookRefused('working_directory_failed') from None
        if folder is None:
            return None
        if not isinstance(folder, (str, Path)) or not str(folder):
            log.error('the working-directory provider answered %r; the launch is refused', type(folder).__name__)
            raise HookRefused('working_directory_failed')
        return Path(folder)

    def launch_check(self, ctx, executable) -> None:
        """Returns when the launch may go on. Raises ``HookRefused`` when the check refuses it, or fails."""
        check = self._single.get('launch_check')
        if check is None:
            return
        try:
            verdict = check(ctx, executable)
        except Exception:  # noqa: BLE001
            log.exception('the launch check failed for %s; the launch is refused', getattr(ctx, 'run_id', '?'))
            raise HookRefused('launch_check_failed') from None
        if verdict is None:
            return
        if isinstance(verdict, str) and verdict:
            raise HookRefused('launch_check', verdict)
        log.error('the launch check answered %r; the launch is refused', type(verdict).__name__)
        raise HookRefused('launch_check_failed')

    # -- S7 ---------------------------------------------------------------------------------------
    def credentials(self, connection_id, env_name):
        """The secret for a connection, or ``KeyError(connection_id)``. Never None and never empty."""
        source = self._single.get('credentials')
        if source is None:
            return no_custody(connection_id, env_name)
        try:
            secret = source(connection_id, env_name)
        except KeyError:
            raise KeyError(connection_id) from None
        except Exception as exc:  # noqa: BLE001 - never log the source's message or traceback
            log.warning('the credential source failed for a connection: %s', type(exc).__name__)
            raise KeyError(connection_id) from None
        if not isinstance(secret, str) or not secret:
            raise KeyError(connection_id)
        return secret

    # -- S8, S9, S11 ------------------------------------------------------------------------------
    def read_result(self, run_id):
        reader = self._single.get('read_result')
        if reader is None:
            return None
        try:
            result = reader(run_id)
        except Exception:  # noqa: BLE001
            log.exception('the result reader failed for %s; treated as no result', run_id)
            return None
        return result if isinstance(result, dict) else None

    def drive_owner(self, ctx, request):
        chooser = self._single.get('drive_owner')
        if chooser is None:
            return None
        try:
            owner = chooser(ctx, request)
        except Exception:  # noqa: BLE001
            log.exception("the drive owner failed before accepting %s; today's path drives it",
                          getattr(ctx, 'run_id', '?'))
            return None
        if owner is not None and not callable(getattr(owner, 'run', None)):
            log.error("the drive owner answered something with no run(); today's path drives %s",
                      getattr(ctx, 'run_id', '?'))
            return None
        return owner

    def page_methods(self) -> frozenset:
        names = self._single.get('page_methods')
        if names is None:
            return frozenset()
        try:
            listed = names()
        except Exception:  # noqa: BLE001
            log.exception('page_methods failed; the page may call nothing')
            return frozenset()
        if not isinstance(listed, (set, frozenset)) or not all(isinstance(name, str) for name in listed):
            log.error('page_methods answered %r; the page may call nothing', type(listed).__name__)
            return frozenset()
        return frozenset(listed)

    # -- S12 --------------------------------------------------------------------------------------
    def mark_changed(self, run_id) -> None:
        """What the daemon registry calls after a write returned normally. Nothing, unless a lane turned
        the marker on. It cannot raise into the writer and it never waits."""
        marker = self.changes
        if marker is not None:
            try:
                marker.mark(run_id)
            except Exception:  # noqa: BLE001 - a mark that is lost is found by the next scan
                pass

    # -- S6 ---------------------------------------------------------------------------------------
    @property
    def start_on(self) -> bool:
        """Whether the versioned start path runs: true once any lane registered a start registrant."""
        return bool(self._start)

    def start_order(self) -> tuple:
        """The registrants' names in the order they run: routing, workspace, then the others by name."""
        first = [name for name in ('routing', 'workspace') if name in self._start]
        return tuple(first + sorted(name for name in self._start if name not in first))

    def declared_fields(self) -> frozenset:
        return frozenset(field for fields, _, _, _ in self._start.values() for field in fields)

    @property
    def engine_may_be_chosen(self) -> bool:
        return any(entry[3] for entry in self._start.values())

    def declared_present(self, params: dict) -> dict:
        """The declared extension fields that the request carries with a value. A missing field, a null
        one and one no registrant declared are the same: not here."""
        return {field: params[field] for field in sorted(self.declared_fields()) if params.get(field) is not None}

    def start_intent(self, params: dict, prompt_sha256: str) -> str:
        """The identity of a keyed start request, version 1: the SHA-256 of the UTF-8 bytes of the canonical
        JSON (RFC 8785: keys sorted, no insignificant space) of one object: ``engine`` as supplied, or
        null when the request names none; ``prompt_sha256``; and each DECLARED extension that is present
        and not null in the validated request. Undeclared, absent and null extensions are omitted. It is
        computed by the daemon from what the client sent, BEFORE any registrant normalizes or routes the
        request, and never from a registrant's output. ``ValueError`` when a declared field has no such
        text. With no registrant (the versioned path off) there is no intent at all: the identity is the
        legacy three members, exactly."""
        return hashlib.sha256(self.start_intent_text(params, prompt_sha256).encode('utf-8')).hexdigest()

    def start_intent_text(self, params: dict, prompt_sha256: str) -> str:
        """The exact preimage of ``start_intent``."""
        intent = {
            **self.declared_present(params),
            'engine': params.get('engine'),
            'prompt_sha256': prompt_sha256,
        }
        return canonical_text(intent)

    def launch_snapshot(self, principal: Principal, request: dict):
        """Run the start registrants for a NEW start: ``(launch, None)``, or ``(None, refusal answer)``.

        ``request`` is the client's params, which a registrant validates and never copies through. The
        snapshot starts from what the server alone knows: no route entry, decision, workspace, level,
        session or turn; ``owner`` is ``host``, or the plugin's id only when the principal IS that
        plugin; ``budget`` is a cap of 0. Each registrant may set the keys it declared and no other.
        """
        launch = {
            'route_entry': None,
            'route_decision': None,
            'workspace': None,
            'containment_level': None,
            'session_id': None,
            'turn_id': None,
            'owner': principal.id if principal.kind == 'plugin' and principal.id else 'host',
            'budget': {'cap_usd': 0},
        }
        for name in self.start_order():
            _, keys, normalize, _ = self._start[name]
            try:
                part = normalize(principal, dict(request))
            except Exception:  # noqa: BLE001 - a registrant that fails refuses the start
                log.exception('start registrant %s failed; the start is refused', name)
                return None, {'code': 'unavailable', 'detail': 'start_registrant_failed'}
            if isinstance(part, Refusal):
                return None, part.answer()
            if not isinstance(part, dict) or not set(part) <= set(keys):
                log.error('start registrant %s answered keys it did not declare; the start is refused', name)
                return None, {'code': 'unavailable', 'detail': 'start_registrant_failed'}
            launch.update(part)
        return launch, None

    # -- S13 --------------------------------------------------------------------------------------
    # Lifecycle operations have one owner. A concurrent or repeated close waits for the owner's completed
    # teardown; it never independently closes resources. Once closing begins, no store or service can be
    # opened or started. A service is tracked before its start is attempted. Its stop is safe after partial
    # startup and is idempotent. A stop failure is retained as an error, not interpreted as proof that its
    # workers joined. Keep the service and all resources it may use alive until stop confirms quiescence. Log
    # a stalled cleanup and keep waiting. Propagate retained teardown errors only after all resource users
    # have left.
    #
    # Interruption while acquiring lifecycle ownership, closing admission, acquiring the drain condition, or
    # waiting for admitted calls is retained. No close caller returns or raises until the teardown owner has
    # finished and every resource user has left. An exception from a drain attempt is never itself evidence
    # that admission is empty.
    #
    # Lifecycle methods are called only by the composition owner, never from an admitted handler or callback,
    # a service's start/stop, or a worker that teardown must join. A shutdown request is handed to that owner;
    # it does not recursively execute teardown. (A lifecycle method entered from inside another one, on the
    # same thread, raises HookError.)
    def open_store(self, state_dir):
        """Call the event store's factory, once, before any service starts. None when no lane registered one."""
        if self._lifecycle._is_owned():
            raise HookError('a lifecycle method was called from inside another one; only the composition owner calls them')
        with self._lifecycle:
            if self.closing.is_set() or self._closed:
                raise HookError('closing has begun: no store is opened')
            if self._store_decided:
                if state_dir != self._store_dir:
                    raise HookError('the store is already open at another directory')
                return self.store
            factory = self._single.get('event_store')
            if factory is None:
                return None
            self.store = factory(state_dir)
            self.methods.store = self.store
            self._store_dir = state_dir
            self._store_decided = True
            return self.store

    def start_services(self, context: ServiceContext) -> None:
        """Start the registered services in order. Each is tracked BEFORE its start is attempted, so one that
        started a worker and then raised is stopped like the others: it and the ones already started are
        stopped in reverse, and the start's own error is raised. No thread is left with a closed store. An
        interruption of that stopping is kept and raised before the start's own error, once nothing is tracked."""
        if self._lifecycle._is_owned():
            raise HookError('a lifecycle method was called from inside another one; only the composition owner calls them')
        with self._lifecycle:
            if self.closing.is_set() or self._closed:
                raise HookError('closing has begun: no service is started')
            if self._started:
                if self._start_failed:
                    raise HookError('previous start_services failed while store remained open; call finish_close')
                return
            for service in self._services:
                if self.closing.is_set() or self._closed:
                    log.error('closing began while services were starting; stopping the ones that did')
                    errors: list = [HookError('closing has begun: no service is started')]
                    self._start_failed = True
                    self._stop_all(context, errors, keep_first=(self.store is not None))
                    self._raise_kept(errors)
                self._started.append(service)
                try:
                    service.start(context)
                except BaseException as exc:
                    log.exception('service %s did not start; stopping it and the ones that did', service.name)
                    errors = [exc]
                    self._start_failed = True
                    self._stop_all(context, errors, keep_first=(self.store is not None and service is not self._first_service))
                    self._raise_kept(errors)

    def service_ready(self, name: str) -> bool:
        return any(service.name == name and bool(service.ready) for service in self._started)


__all__ = ('_HooksCore',)
