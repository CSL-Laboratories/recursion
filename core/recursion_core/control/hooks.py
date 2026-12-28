"""The hooks: every place where another lane's code enters the daemon, the control API and the CLI.

A HOOK is a call from one of the daemon's own files into this module. Its DEFAULT is exactly what the
daemon does today, so with nothing registered every answer, record and file is what it was. A lane that
wants behaviour registers into a hook from a file of its own, and that change is read in that lane.
The daemon's files only call this module; they hold no lane's logic.

Public facade, protected ownership regions (``Admission`` and ``Hooks`` teardown), and guarded
static registrant loaders. Typed seam values live in ``_hooks_types`` and core hook registration,
dispatch, and the S1-S13 hook table live in ``_hooks_core``; every public symbol is re-exported
here so callers import solely from ``recursion_core.control.hooks``.

REGISTRATION. ``compose()`` makes one ``Hooks`` object for one composition (a daemon, or one run of the
CLI). It goes through a fixed list of registrant modules, ``REGISTRANTS``: one per lane, named here and
nowhere else. Adding a name is a request to the lane that keeps this file. The imports are GUARDED STATIC
IMPORTS: each registrant has a function of its own below, with its names written out, a literal
``find_spec`` for each package above it that is not part of the core and for the module itself, and a
literal ``import`` statement. Nothing in this module imports a module by a computed name, and
``compose()`` takes no list of names: what can be loaded is what is written here. For each name:

1. ``importlib.util.find_spec`` of its parent package returns None: that lane is not installed. Skipped.
   The ancestors are looked for one at a time, outermost first, so a name whose parent's own parent is
   absent is skipped the same way and is not mistaken for a broken install.
2. ``find_spec`` of the registrant itself returns None: the package is there and has no hooks module. Skipped.
3. Otherwise the module is imported and ``module.register(hooks)`` is called. ANY exception, from the
   import or from ``register``, a ``ModuleNotFoundError`` for something the module imports included,
   fails composition (``HookError``) and the daemon does not start. So does an exception an existing
   parent package raises while step 2 imports it. There is no blanket ``except ImportError``: absent is
   decided by ``find_spec``, before the import, and a registrant that is present and broken is never
   treated as absent.

``register(hooks)`` runs once, before the socket and the page are served, and registers EVERYTHING the
lane adds: its hooks, its method handlers (S1), its command modules (S2, by importing its own
``control/commands/<family>.py``), its engine factory (S3), its start registrant (S6), its services
(S13). It only registers: it opens nothing, starts no thread and reads no state. The same function runs
in the CLI's process, where only the commands are used. After the last registrant the tables are frozen:
on the free-threaded runtime nothing mutates them while calls are served. Two registrants for one
single-valued hook, for one method, command, engine, service or launch-snapshot key, fail composition.

A HOOK THAT RAISES NEVER FAILS OPEN. The row for each hook is in its own description below; in short:
``authorize``, a start registrant, ``launch_check``, ``working_directory`` and ``credentials``: the call
or the launch is refused with a typed code, and the failure is logged. ``read_result``: logged, and
treated as no result. ``drive_owner`` raising before it accepts: logged, and the run is driven on
today's one-turn path, which is the stricter one. ``mark_changed``: swallowed; the next scan covers it.
``start_services``: composition fails.

LOCKS. No hook is called while the registry's lock, the daemon's lock or a run's lock is held, with one
exception: the change marker (S12), which does no I/O, calls no lane code and cannot wait.

S9 hand-over summary (full S1-S13 hook contract lives in ``_hooks_core``): A hand-over is all or nothing.
``owner.run`` either raises with no worker holding the run, or returns with the worker holding it: a
hand-over that raises leaves no worker behind that still owns the run. After a hand-over that returned,
the worker is the registered service's. The lane that drives Claude Code registers that service under the
name ``routes.driver_cc``.

BUILDING AGAINST THIS FILE before the calls from the daemon's files have landed. A lane needs no daemon
to test what it registers: make ``Hooks()``, call the lane's own ``register(hooks)`` on it, ``freeze()``
it, and call the hook, or ``hooks.methods.dispatch(method, params, principal, call)`` for a handler.
That object IS the shared fake: every lane's tests go through these same defaults and these same checks,
not through a guess of them. The one fake of the event store's transaction helper is ``FakeStore`` in
``control/tests/test_seams.py``. Until the daemon's files call a hook, registering into it changes
nothing in a running daemon.

Direct MethodTable.dispatch is an already-authorized, already-admitted primitive, not an entry point.
Entry points must preserve the supplied principal, authorize before receipt access, hold the one
admission through all callbacks, and release it in finally. Services, table registration and store
initialization precede serving. Lifecycle APIs are called by the one composition owner; lanes do not
invoke them from admitted handlers.
"""
from __future__ import annotations

import importlib.util
import threading
import time

from recursion_core.control._hooks_core import _HooksCore
from recursion_core.control._hooks_types import (
    DEVICE,
    INTENT_VERSION,
    LAUNCH_KEYS,
    OWNER,
    PRINCIPAL_KINDS,
    SETTABLE_KEYS,
    SINGLE,
    ChangeMarker,
    HookError,
    HookRefused,
    LaunchContext,
    Principal,
    Refusal,
    ServiceContext,
    log,
    no_custody,
)

# One registrant module per lane. Each exposes ``register(hooks)``. A lane with no module in this list has
# nothing registered.
REGISTRANTS = (
    'recursion_core.keys.hooks',
    'recursion_core.events.hooks',
    'recursion_core.workspace.hooks',
    'recursion_core.routing.hooks',
    'recursion_core.quota.hooks',
    'recursion_core.approvals.hooks',
    'recursion_core.sessions.hooks',
    'recursion_core.launch_check.hooks',
    'recursion_core.setup.hooks',
    'recursion_core.gui.hooks',
    'recursion_core.remote.hooks',
    'recursion_core.control.mcp.hooks',
    'recursion_core.control.scopes',
    'recursion_core.routes.driver_hooks',
    'recursion_core.plugin_security.host_hooks',
    'recursion_core.plugin_security.sign_hooks',
)


# OWNERSHIP. Four methods below take a lock for a piece of work that has to be finished and must not leave the lock
# held, whatever interrupts them: Admission.close and Admission.drain, Hooks.stop_services and Hooks.finish_close.
# (The composition's own close, in the daemon, has the same form; so have the gate's enter and leave, whose work is
# the count of admitted calls.) Each is ONE protected region, written out in each:
#
#     done = False
#     while True:
#         try:
#             if not done:
#                 if not lock._is_owned():
#                     take the lock        (take_once, own_teardown)
#                 the work
#                 done = True
#             if lock._is_owned():
#                 lock.release()
#             break
#         except BaseException as exc:
#             keep it
#     raise what was kept
#
# The taking, the work and the RELEASE are all inside the try, and the loop is left only when the work is done and
# what this thread held has been released. An interruption at any instruction of the region is kept and the region is gone round
# again: it takes the lock where it does not have it, does what is not done, and releases what it holds. Each of the
# four pieces of work can be gone into again (it asks what is left to do).
#
# THE WORK IS STRAIGHT-LINE: no loop and no try of its own is written between the try and its except, only calls and
# plain statements. The interpreter leaves two kinds of instruction inside a try outside that try's handler: the first
# instruction of a try nested in it, and the jump back of a loop nested in it (CPython 3.12 and 3.14, read from the
# exception tables). A loop's jump back is also one of the few places where a real signal is delivered. So a piece of
# work that loops or has a try of its own is a function, called from the region: the call is covered. A test holds
# that the four regions are written so.
#
# NO LOCK IS TAKEN IN PYTHON CODE on these paths: not with ``threading.Event`` or ``threading.Condition`` (their
# ``set``, ``__enter__`` and ``__exit__`` are Python functions around a lock), and not with a ``with`` statement on
# the lock. One real SIGINT, with no tracing, leaves such a lock held: it is delivered as the Python function returns
# with the lock taken, or as the function that would release it is entered. Measured on Nov 14, 2026 with an outside
# process sending SIGINT to a loop of each form, 4,000 deliveries each: a ``with`` on a Condition was left held 1,712
# times on 3.12.3 and 1,570 on free-threaded 3.14.8, ``Event.set`` 1,056 and 1,059 times; a ``with`` on the lock
# itself never on 3.12.3 and 1,793 times on 3.14.8. A close that was interrupted so and asked again waited for ever
# on the closing signal's lock. So the closing signal is ``control.methods.Signal``, whose ``set`` holds nothing, and
# the gate's ``enter`` and ``leave`` are regions of this form too: a lock is taken by ``take_once``, which asks who
# owns it, and released inside the region. (The gate's drain still WAITS on its condition: ``Condition.wait`` gives
# the lock up and takes it back, and the region asks who owns it each time round, so either way is right.)
# STARTING is not one of these paths: ``open_store`` and ``start_services`` take the lifecycle with a ``with``
# statement, which an interruption can leave owned on 3.14; a close on that thread is then refused as a call from
# inside a lifecycle method. The daemon's own main thread is not interrupted so: its SIGINT and SIGTERM set a flag.
#
# What this form cannot cover, and does not claim:
# (1) the instructions before the region is entered and after it is left. An interruption there is raised at once and
#     is not kept. Nothing is owned either time. Before, nothing has been done and the call can be made again; after,
#     everything has;
# (2) a second interruption that lands while the first is being put away, inside the except clause. Pure Python has
#     no way to make those instructions uninterruptible;
# (3) what the lock's own acquire and release do inside themselves (with threading.RLock, single calls into C);
# (4) on 3.14, the marker instruction the interpreter puts after a conditional jump that is not taken. It is outside
#     every handler too; no signal is delivered at it.
# A test walks every instruction of each region and interrupts it there (OwnershipRegionTest).
def take_once(lock, errors: list) -> None:
    """Acquire ``lock`` and return holding it EXACTLY ONCE, however the acquiring is interrupted. ``lock`` is a
    ``threading.RLock`` that the calling thread does not hold yet; it is re-entrant only so that its owner can be
    told. An interruption is kept in ``errors`` and the acquiring goes on. One that lands after the lock was
    taken, on the way back from taking it, is told apart by asking who owns the lock: the lock is then held
    once, and it is not taken a second time. The caller releases it, once."""
    while True:
        try:
            lock.acquire()
            return
        except BaseException as exc:  # noqa: BLE001 - kept; the lock is still needed
            errors.append(exc)
            if lock._is_owned():     # taken, and interrupted on the way back from taking it
                return


def own_teardown(lock, errors: list) -> None:
    """Take the ownership of a teardown and return holding it (``take_once``). An interruption while it is
    waited for is kept in ``errors`` and the wait goes on: a caller that left here would run its own clean-up
    while the owner is still tearing down. The thread that already owns it is refused: a teardown does not wait
    for itself. The caller releases the lock."""
    if lock._is_owned():
        raise HookError('a lifecycle method was called from inside another one; only the composition owner calls them')
    take_once(lock, errors)


def raise_kept(errors: list) -> None:
    """What a teardown kept, raised once it is over: an interruption before an ordinary failure, the first of each."""
    for exc in errors:
        if not isinstance(exc, Exception):
            raise exc
    if errors:
        raise errors[0]


class Admission:
    """The composition-wide gate every client call passes: the socket, the page and an in-process call.

    ``enter()`` admits a call, or returns False once the gate is closed. An admitted call holds one
    reference until ``leave()``: through its handler, its transaction and ALL its after-commit
    callbacks. A ``ctx.call`` made inside a handler belongs to that admitted call and takes no new
    admission. ``close()`` stops new admissions; ``drain()`` waits until every admitted call has left.

    ``drain`` has no timeout, on purpose. The daemon's main closes its registry after the composition
    closes, even when closing raises, so closing must not return while a handler, a callback or a
    worker can still use a service or a store: a stalled drain is logged and the wait goes on with
    their resources alive. A timeout is never taken as permission to tear them down. Neither is an
    interruption of the wait: it is kept, the wait goes on, and it is raised once every call has left.

    The gate does nothing until it is ``enabled``, which composition does when a lane has registered a
    handler, a service or an event store. With nothing registered a call is never refused and closing
    waits for nothing, as today.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()       # the condition's own lock, kept so that close and drain can take it once
        self._changed = threading.Condition(self._lock)
        self._admitted = 0
        self._closed = False
        self.enabled = False
        self.stall_log_s = 30.0

    def enter(self) -> bool:
        """Admit the calling thread's call: True, and it is in the count until ``leave()``; or False, once the
        gate is closed. If this RAISES (whatever interrupted it, once the condition is free again), the call is
        NOT in the count: the caller never learned that it was admitted, so it would never leave.

        One protected region, in the form of ``close`` (OWNERSHIP). It is not ``with self._changed``: that takes
        the condition in Python code, and one interruption on the way into it or out of it leaves the condition
        owned by this thread, with the count as it happened to stand (measured with real signals on 3.12 and on
        free-threaded 3.14; on 3.14 a plain ``with`` on the lock itself is left held too). The count is written
        from what was read when the condition was taken, so going round again changes nothing twice."""
        if not self.enabled:
            return True
        kept: list = []
        found = back = None     # the count as this call found it; and as it found it again to step back out
        inside = None           # None until it is decided; then whether this call is in the count
        while True:
            try:
                if inside is None or (inside and kept):         # to decide; or admitted, and about to raise
                    if not self._lock._is_owned():
                        take_once(self._lock, kept)
                    if inside is None:
                        if found is None:
                            found = self._admitted
                        self._admitted = found if self._closed else found + 1
                        inside = self._admitted != found
                    if inside and kept:
                        if back is None:
                            back = self._admitted
                        self._admitted = back - 1
                        if back <= 1:
                            self._changed.notify_all()
                        inside = False
                if self._lock._is_owned():
                    self._lock.release()
                if not kept:
                    return inside           # the answer leaves from INSIDE the region: nothing comes after it
                if not inside:
                    break
            except BaseException as exc:  # noqa: BLE001 - kept; the region is gone round again
                kept.append(exc)
        raise_kept(kept)

    def leave(self) -> None:
        """Take the calling thread's admitted call out of the count, exactly once, and wake a drain when none is
        left. Like ``close`` it is complete before it raises what interrupted it: a call that was admitted has
        left when this returns OR raises. One protected region (OWNERSHIP), for the reason given in ``enter``."""
        if not self.enabled:
            return
        kept: list = []
        found = None            # the count as this call found it, once it owns the condition
        done = False
        while True:
            try:
                if not done:
                    if not self._lock._is_owned():
                        take_once(self._lock, kept)
                    if found is None:
                        found = self._admitted
                    self._admitted = found - 1
                    if found <= 1:
                        self._changed.notify_all()
                    done = True
                if self._lock._is_owned():
                    self._lock.release()
                break
            except BaseException as exc:  # noqa: BLE001 - kept; the region is gone round again
                kept.append(exc)
        if kept:
            raise_kept(kept)

    def close(self) -> None:
        """No call is admitted from here on. An interruption while the condition is being taken is kept: the gate
        is closed all the same, the condition is released, and only then is the interruption raised.

        The taking, the closing AND THE RELEASE are one protected region (see the comment OWNERSHIP above
        ``take_once`` for the form and for what it cannot cover): an interruption anywhere in it is kept and the
        region is gone round again, and it is left only when the gate is closed and this thread owns nothing.
        The calling thread does not hold the condition when it calls this."""
        kept: list = []
        done = False
        while True:
            try:
                if not done:
                    if not self._lock._is_owned():
                        take_once(self._lock, kept)
                    self._closed = True
                    done = True
                if self._lock._is_owned():
                    self._lock.release()
                break
            except BaseException as exc:  # noqa: BLE001 - kept; the region is gone round again
                kept.append(exc)
        raise_kept(kept)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def admitted(self) -> int:
        return self._admitted

    def drain(self) -> None:
        """Return when no admitted call is left, and not before. An interruption while the condition is being
        taken, or while it is waited on, is kept and the drain goes on; the first one is raised once every call
        has left. A caller that needs the drain calls it until it RETURNS: it can raise with a call still inside
        only when the interruption lands on its first instructions, before its protected region is entered.

        As in ``close``, the taking of the condition, the wait and the release are one protected region
        (``OWNERSHIP``): an interruption anywhere in it is kept and the region is gone round again, and it is
        left only when every call has left and this thread owns nothing."""
        if not self.enabled:
            return
        kept: list = []
        done = False
        while True:
            try:
                if not done:
                    if not self._lock._is_owned():
                        take_once(self._lock, kept)     # held once; the taking and its return are inside the region
                    self._until_none_is_inside()
                    done = True
                if self._lock._is_owned():
                    self._lock.release()
                break
            except BaseException as exc:  # noqa: BLE001 - calls may still be inside: the region is gone round again
                kept.append(exc)
                log.warning('the wait for admitted calls was interrupted (%s); it goes on', type(exc).__name__)
        raise_kept(kept)

    def _until_none_is_inside(self) -> None:
        """The wait of ``drain``, whose caller holds the condition. It is a method of its own because a protected
        region has no loop written in it (the comment OWNERSHIP says why): an interruption anywhere in here
        reaches the region as one out of this call, which the region covers, and the wait is gone into again."""
        while self._admitted > 0:
            if not self._changed.wait(self.stall_log_s):
                log.warning('closing waits for %d admitted call(s); services and stores stay alive', self._admitted)


# ------------------------------------------------------------------------------------------ the hooks
class Hooks(_HooksCore):
    """Every hook of one composition, with its default. Made by ``compose()``; see the module's text."""

    def _make_gate(self) -> Admission:
        return Admission()

    def _raise_kept(self, errors: list) -> None:
        raise_kept(errors)

    def stop_services(self, context: ServiceContext) -> None:
        """Stop every started service, in reverse order, each until its stop has returned. The first failure
        is raised after the last service has stopped. As in ``finish_close``, the taking of the lifecycle, the
        stopping and the release are one protected region (``OWNERSHIP``)."""
        errors: list = []
        if self._lifecycle._is_owned():
            raise HookError('a lifecycle method was called from inside another one; only the composition owner calls them')
        done = False
        while True:
            try:
                if not done:
                    if not self._lifecycle._is_owned():
                        own_teardown(self._lifecycle, errors)
                    self._stop_all(context, errors)
                    done = True
                if self._lifecycle._is_owned():
                    self._lifecycle.release()
                break
            except BaseException as exc:  # noqa: BLE001 - kept; the region is gone round again
                errors.append(exc)
        raise_kept(errors)

    def _stop_all(self, context, errors: list, *, keep_first: bool = False) -> None:
        """Stop tracked services; keep interruptions until done and optionally retain ``_first_service`` for store close."""
        floor = (1 if (keep_first and self._first_service is not None
                       and self._started and self._started[0] is self._first_service) else 0)
        while len(self._started) > floor:
            try:
                self._stop_started(context, errors, floor=floor)
            except BaseException as exc:  # noqa: BLE001 - services are still tracked: the teardown is not over
                errors.append(exc)
        if not self._started:
            self._start_failed = False

    def _stop_started(self, context, errors: list, *, floor: int = 0) -> None:
        """Stop tracked services newest-first down to ``floor``; a service leaves ``_started`` only when ``stop`` returns."""
        while len(self._started) > floor:
            service = self._started[-1]
            failed = False
            while True:
                try:
                    service.stop(context)       # a normal return confirms all of its resource users joined
                    break
                except Exception as exc:        # noqa: BLE001 - not proof that anything stopped
                    if not failed:
                        failed = True
                        errors.append(exc)
                        log.exception('service %s did not stop; it and what it uses stay alive, and its stop '
                                      'is tried again', service.name)
                    else:
                        log.warning('service %s has still not stopped (%s); waiting', service.name, type(exc).__name__)
                time.sleep(self.stop_retry_s)
            self._started.pop()                 # only after that confirmation

    def begin_close(self) -> None:
        """First step of closing: no new client call is admitted, and everyone who waits is told. From here on
        no store is opened and no service is started."""
        self.gate.close()
        self.closing.set()

    def finish_close(self, context: ServiceContext) -> None:
        """After the transports stopped admitting: wait for every admitted call to leave, with its services
        and stores alive; then stop the services in reverse, each until its stop has returned; then close the
        store. A teardown error, or an interruption, is raised only after all of that.

        One caller owns the teardown. Another that calls while it runs, or after it, waits for the owner to
        finish and then returns: it closes nothing itself. A caller that is interrupted while it waits for the
        owner goes on waiting and raises its interruption only once the owner has finished.

        The taking of the lifecycle, the teardown AND THE RELEASE are one protected region (``OWNERSHIP``): an
        interruption anywhere in it is kept and the region is gone round again, and it is left only when the
        teardown is complete and this thread owns nothing. A call from inside a lifecycle method is refused
        before any of it."""
        errors: list = []
        if self._lifecycle._is_owned():
            raise HookError('a lifecycle method was called from inside another one; only the composition owner calls them')
        done = False
        while True:
            try:
                if not done:
                    if not self._lifecycle._is_owned():
                        own_teardown(self._lifecycle, errors)
                    self._teardown(context, errors)
                    done = True
                if self._lifecycle._is_owned():
                    self._lifecycle.release()
                break
            except BaseException as exc:  # noqa: BLE001 - kept; the region is gone round again
                errors.append(exc)
        raise_kept(errors)

    def _teardown(self, context: ServiceContext, errors: list) -> None:
        """The owned teardown; the caller holds the lifecycle. Whatever interrupts a step of it is kept and the
        teardown goes on from that step: closing admission again changes nothing, the drain is asked again until
        it RETURNS, the services still tracked are stopped, and the store is closed while it is still the store."""
        while not self._closed:
            try:
                self.begin_close()
                self.gate.drain()               # returns only when every admitted call has left
                self._stop_all(context, errors, keep_first=(self.store is not None))
                store = self.store
                close = getattr(store, 'close', None)
                if callable(close):
                    try:
                        close()
                    except Exception as exc:  # noqa: BLE001
                        log.exception('the event store did not close cleanly')
                        errors.append(exc)
                self.store = None
                self.methods.store = None
                self._stop_all(context, errors)
                self._closed = True
            except BaseException as exc:  # noqa: BLE001 - proves no quiescence: the owned teardown goes on
                errors.append(exc)


# ---- the registrants, one guarded static import each -----------------------------------------------------------
# Each function looks for its registrant with literal names and imports it with a literal statement. None when
# the lane is not installed, or its package has no such module. An installed package that fails while it is
# imported raises here: it is never read as absence. The order is REGISTRANTS'.
def _load_keys_hooks():
    if (importlib.util.find_spec('recursion_core.keys') is None
            or importlib.util.find_spec('recursion_core.keys.hooks') is None):
        return None
    import recursion_core.keys.hooks as module
    return module


def _load_events_hooks():
    if (importlib.util.find_spec('recursion_core.events') is None
            or importlib.util.find_spec('recursion_core.events.hooks') is None):
        return None
    import recursion_core.events.hooks as module
    return module


def _load_workspace_hooks():
    if (importlib.util.find_spec('recursion_core.workspace') is None
            or importlib.util.find_spec('recursion_core.workspace.hooks') is None):
        return None
    import recursion_core.workspace.hooks as module
    return module


def _load_routing_hooks():
    if (importlib.util.find_spec('recursion_core.routing') is None
            or importlib.util.find_spec('recursion_core.routing.hooks') is None):
        return None
    import recursion_core.routing.hooks as module
    return module


def _load_quota_hooks():
    if (importlib.util.find_spec('recursion_core.quota') is None
            or importlib.util.find_spec('recursion_core.quota.hooks') is None):
        return None
    import recursion_core.quota.hooks as module
    return module


def _load_approvals_hooks():
    if (importlib.util.find_spec('recursion_core.approvals') is None
            or importlib.util.find_spec('recursion_core.approvals.hooks') is None):
        return None
    import recursion_core.approvals.hooks as module
    return module


def _load_sessions_hooks():
    if (importlib.util.find_spec('recursion_core.sessions') is None
            or importlib.util.find_spec('recursion_core.sessions.hooks') is None):
        return None
    import recursion_core.sessions.hooks as module
    return module


def _load_launch_check_hooks():
    if (importlib.util.find_spec('recursion_core.launch_check') is None
            or importlib.util.find_spec('recursion_core.launch_check.hooks') is None):
        return None
    import recursion_core.launch_check.hooks as module
    return module


def _load_setup_hooks():
    if (importlib.util.find_spec('recursion_core.setup') is None
            or importlib.util.find_spec('recursion_core.setup.hooks') is None):
        return None
    import recursion_core.setup.hooks as module
    return module


def _load_gui_hooks():
    if (importlib.util.find_spec('recursion_core.gui') is None
            or importlib.util.find_spec('recursion_core.gui.hooks') is None):
        return None
    import recursion_core.gui.hooks as module
    return module


def _load_remote_hooks():
    if (importlib.util.find_spec('recursion_core.remote') is None
            or importlib.util.find_spec('recursion_core.remote.hooks') is None):
        return None
    import recursion_core.remote.hooks as module
    return module


def _load_control_mcp_hooks():
    if (importlib.util.find_spec('recursion_core.control.mcp') is None
            or importlib.util.find_spec('recursion_core.control.mcp.hooks') is None):
        return None
    import recursion_core.control.mcp.hooks as module
    return module


def _load_control_scopes():
    if importlib.util.find_spec('recursion_core.control.scopes') is None:
        return None
    import recursion_core.control.scopes as module
    return module


def _load_routes_driver_hooks():
    if importlib.util.find_spec('recursion_core.routes.driver_hooks') is None:
        return None
    import recursion_core.routes.driver_hooks as module
    return module


def _load_plugin_security_host_hooks():
    if importlib.util.find_spec('recursion_core.plugin_security.host_hooks') is None:
        return None
    import recursion_core.plugin_security.host_hooks as module
    return module


def _load_plugin_security_sign_hooks():
    if importlib.util.find_spec('recursion_core.plugin_security.sign_hooks') is None:
        return None
    import recursion_core.plugin_security.sign_hooks as module
    return module


_LOADERS = (
    ('recursion_core.keys.hooks', _load_keys_hooks),
    ('recursion_core.events.hooks', _load_events_hooks),
    ('recursion_core.workspace.hooks', _load_workspace_hooks),
    ('recursion_core.routing.hooks', _load_routing_hooks),
    ('recursion_core.quota.hooks', _load_quota_hooks),
    ('recursion_core.approvals.hooks', _load_approvals_hooks),
    ('recursion_core.sessions.hooks', _load_sessions_hooks),
    ('recursion_core.launch_check.hooks', _load_launch_check_hooks),
    ('recursion_core.setup.hooks', _load_setup_hooks),
    ('recursion_core.gui.hooks', _load_gui_hooks),
    ('recursion_core.remote.hooks', _load_remote_hooks),
    ('recursion_core.control.mcp.hooks', _load_control_mcp_hooks),
    ('recursion_core.control.scopes', _load_control_scopes),
    ('recursion_core.routes.driver_hooks', _load_routes_driver_hooks),
    ('recursion_core.plugin_security.host_hooks', _load_plugin_security_host_hooks),
    ('recursion_core.plugin_security.sign_hooks', _load_plugin_security_sign_hooks),
)


def bare() -> Hooks:
    """The hooks with nothing registered: every default, and the tables closed. What a composition that is
    given no hooks uses, and what a test builds on."""
    hooks = Hooks()
    hooks.freeze()
    return hooks


def compose() -> Hooks:
    """The hooks of one composition: every registrant that is installed has registered, and the tables are frozen."""
    hooks = Hooks()
    for name, load in _LOADERS:
        try:
            # Absence is decided by find_spec before the import. An installed ancestor that fails to import
            # raises inside the loader and fails composition, and so does anything the registrant raises.
            module = load()
            if module is None:
                continue        # the lane is not installed, or its package has no such module
            module.register(hooks)
        except HookError:
            raise
        except Exception as exc:
            raise HookError(f'registrant {name}: {type(exc).__name__}: {exc}') from exc
    hooks.freeze()
    return hooks


__all__ = (
    'Admission',
    'ChangeMarker',
    'DEVICE',
    'HookError',
    'HookRefused',
    'Hooks',
    'INTENT_VERSION',
    'LAUNCH_KEYS',
    'LaunchContext',
    'OWNER',
    'PRINCIPAL_KINDS',
    'Principal',
    'REGISTRANTS',
    'Refusal',
    'SETTABLE_KEYS',
    'SINGLE',
    'ServiceContext',
    'bare',
    'compose',
    'log',
    'no_custody',
    'own_teardown',
    'raise_kept',
    'take_once',
)
