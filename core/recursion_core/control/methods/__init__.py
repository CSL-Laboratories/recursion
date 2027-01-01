"""Control method table and dispatcher (seam S1).

``METHODS`` mirrors schemas/control/v1/methods.table.v1.json in published order.
The daemon answers the six ``BUILT_IN`` methods and this table answers
``methods.list``. None of those can be replaced. Unknown names give
``method_unknown``. Published methods without a handler give
``unsupported/not_implemented``. Register once at composition, before freeze()::

    hooks.methods.register("session.turn", handler, service=None, tenant=tenant_of)

The service must agree with the published row (S13). Admission, authorization
and service readiness precede dispatch to a handler or replay of a receipt.

Handler contract
----------------
``handler(ctx, params)`` receives a mapping and returns a dict with a string
``code``. ``ctx.principal`` comes from the server. ``ctx.closing`` is the daemon's
one-way Signal. Reads get ``ctx.tx=None``. A command handler writes and appends
events through ``ctx.tx``, the dispatcher's open transaction. It must never
open a second helper transaction, even through a nested read.

``ctx.call(method, params)`` calls as the same principal, rechecking authorization
under the original admission. It refuses nested commands and, throughout a
command transaction, mutating built-ins. This also applies through other reads
and across threads. Join any such threads before returning from the handler
or callback. Calls after the outermost dispatch ends are refused.

Commands and receipts
---------------------
For command_id methods the dispatcher checks store presence, mapping shape
and the whole common.v1 id before snapshotting the params. The payload digest
is SHA-256 over UTF-8 RFC 8785 text of the supplied fields except command_id,
without defaults. The control profile rejects nonfinite numbers, surrogates
and whole numbers outside the exact range, including integral floats.

``tenant_of(principal, params)`` derives the tenant from the authorized target
before opening a transaction. Use INSTALL_TENANT for install-wide targets.
The receipt key is (tenant, method, command_id). A per-key slot serializes
commands in this process. Within ``store.transaction() as tx`` the dispatcher
calls ``tx.receipt_get(*key)``. A matching (digest, answer) replays a copy
without handler checks or callbacks. A different digest gives
``conflict/command_id_reused``. On a miss the handler's returned answer accepts
the command. The dispatcher snapshots it and calls
``tx.receipt_put(*key, digest, answer)`` in that same transaction.

Raise ``NotAccepted(answer)`` for a transient refusal. This rolls back without
a receipt and allows a retry. A tenant resolver may also refuse before the
transaction. The caller gets a deep copy of dict(answer) if its code is
nonempty text. Invalid refusals, handler failures and store errors give
``unavailable`` with the stage and error type. Logs omit exception values.

After commit
------------
``ctx.after_commit(fn)`` accepts registrations through an active handler frame.
Nested reads join the enclosing command's callback list. A registration runs
only if its dispatch and every enclosing dispatch up to the owner succeeded.
After confirmed commit and release of all locks, callbacks run once in
registration order. A failed callback is logged and later callbacks still run.
Outside a command a successful read runs its callbacks on return.

A callback is local to this process and can be lost. Record durable work
intents, stable operation ids and recovery state through ctx.tx alongside the
receipt. The lane's service claims the work in a transaction before attempting
an external effect. An unresolved attempt is outcome_unknown unless the lane
has a documented safe retry rule. A callback may wake the service.
"""
from __future__ import annotations

import collections
import copy
import hashlib
import json
import re
import threading
from collections.abc import Callable, Mapping

from recursion_core.control._lazy_log import lazy_logger
log = lazy_logger(__name__)

BUILT_IN = ('run.start', 'run.status', 'run.list', 'run.stop', 'route.list', 'plugin.list')
MANDATORY = (*BUILT_IN, 'methods.list')    # every daemon answers these; none can answer 'unsupported'
TABLE_VERSION = '1.0-draft.10'              # of the published table these rows are
INSTALL_TENANT = 'install'                 # the receipt namespace of a method whose target is the whole install
MAX_INT = 2**53 - 1   # the largest whole number every reader of JSON numbers keeps exact
MAX_DEPTH = 64        # of params, for the payload digest


Row = collections.namedtuple('Row', ('scope', 'mutating', 'idempotency', 'beta', 'service'),
                             defaults=(True, None))


def _rows() -> dict:
    read = lambda: Row('read', False, 'none')                 # noqa: E731
    keyed = lambda scope='run': Row(scope, True, 'command_id')  # noqa: E731
    today = lambda: Row('read', False, 'none', False)         # noqa: E731
    return {
        'run.start': Row('run', True, 'client_key', False), 'run.status': today(), 'run.list': today(),
        'run.stop': Row('run', True, 'none', False), 'route.list': today(), 'plugin.list': today(),
        'session.start': keyed(), 'session.turn': keyed(), 'session.steer': keyed(), 'session.queue': keyed(),
        'session.interrupt': keyed(), 'session.resume': keyed(), 'session.fork': keyed(),
        'session.export': read(), 'session.list': read(), 'session.status': read(), 'session.stop': keyed(),
        'queue.update': keyed(), 'queue.cancel': keyed(),
        'approval.list': read(), 'approval.open': keyed('approve'), 'approval.answer': keyed('approve'),
        # The two reads of a log wait for the event lane's service, as their published rows say (draft 9).
        'events.read': Row('read', False, 'none', True, 'events'), 'events.follow': Row('read', False, 'none', True, 'events'),
        'route.explain': read(), 'operator.read': read(), 'budget.show': read(),
        'workspace.diff': read(), 'workspace.checkpoint': keyed(), 'workspace.restore': keyed(),
        'workspace.publish': keyed('manage'),
        'plugin.status': read(), 'plugin.call': keyed(), 'key.list': read(),
        'surface.prefs.get': read(), 'surface.prefs.set': keyed(), 'doctor': read(), 'methods.list': read(),
    }


METHODS: dict = _rows()   # every method of the published table, in its order


class MethodTableError(Exception):
    """A registration the table refuses. Raised at composition; the daemon does not start."""


class NotAccepted(Exception):
    """Raised by a handler to answer WITHOUT accepting the command: rolled back, no receipt, no callback."""

    def __init__(self, answer) -> None:
        super().__init__(str(answer.get('code')) if isinstance(answer, dict) else 'not accepted')
        self.answer = dict(answer)


def _typed_answer(answer):
    """An answer the caller may see: a dict whose ``code`` is non-empty text. Anything else is not one."""
    code = answer.get('code') if isinstance(answer, dict) else None
    if not isinstance(code, str) or not code:
        return None
    try:
        return copy.deepcopy(answer)
    except Exception:  # noqa: BLE001 - a refusal that cannot be copied is not an answer
        return None


class NoCanonicalText(ValueError):
    """The value has no RFC 8785 text."""


class _Dispatch:
    """One dispatch that is running. ``command`` is the enclosing dispatch whose command transaction was open
    when this one began, or None; ``root`` is the outermost dispatch, whose admission every nested call shares."""

    __slots__ = ('parent', 'command', '_root', 'callbacks', 'in_transaction', 'ended', 'active', 'succeeded',
                 'sealed', 'lock')

    def __init__(self, parent) -> None:
        self.parent = parent
        self.command = _command_of(parent)
        self._root = parent.root if parent is not None else None
        self.callbacks: list = []       # (the dispatch that registered it, fn), in the order of registration
        self.in_transaction = False
        self.ended = False
        self.active = False             # its handler is running: only then may it register a callback
        self.succeeded = False          # its handler returned an answer; set once, never by a failure
        self.sealed = False             # its callback list is closed: what it holds is about to run, or never will
        self.lock = threading.Lock()    # of ``sealed`` and of appending to ``callbacks``

    @property
    def root(self):
        # Avoid a self-cycle (and retaining a lock until GC) on every top-level call.
        return self if self._root is None else self._root


def _command_of(scope):
    """The dispatch whose command transaction is open around ``scope``: itself, the one it is nested in, or None."""
    if scope is None:
        return None
    if scope.in_transaction:
        return scope
    outer = scope.command
    return outer if outer is not None and outer.in_transaction else None


class Context:
    """What a handler is given. Made by the dispatcher for one call and not kept after it."""

    __slots__ = ('principal', 'tx', 'closing', '_scope', '_owner', '_call')

    def __init__(self, principal, tx, closing, call, scope, owner) -> None:
        self.principal, self.tx, self.closing = principal, tx, closing
        self._scope = scope             # the dispatch this context is the handler's view of
        self._owner = owner             # the dispatch whose commit its callbacks wait for: the enclosing
        self._call = call               # command when this is a read nested in one, else ``scope`` itself

    def after_commit(self, fn: Callable[[], object]) -> None:
        if not callable(fn):
            raise TypeError('after_commit takes a function of no arguments')
        if not self._scope.active:
            raise RuntimeError('after_commit is called by a running handler: not from a callback, and not after '
                               'the handler has returned')
        owner = self._owner
        with owner.lock:
            if owner.sealed:
                raise RuntimeError('after_commit arrived after the dispatch its callback would wait for had finished')
            owner.callbacks.append((self._scope, fn))

    def call(self, method: str, params=None) -> dict:
        """Params left out, or None, become an empty mapping when the call is to a read of this table that is not
        a built-in; a built-in, or a name with no row, receives what the caller passed."""
        return self._call(method, params)


# ---------------------------------------------------------------------------------- the payload digest
_SHORT = {0x08: '\\b', 0x09: '\\t', 0x0A: '\\n', 0x0C: '\\f', 0x0D: '\\r', 0x22: '\\"', 0x5C: '\\\\'}


def _number(number) -> str:
    """ECMAScript shortest form within the control profile's exact integer range."""
    if not -MAX_INT <= number <= MAX_INT:
        if type(number) is int or number.is_integer():
            raise NoCanonicalText('integer')
        raise NoCanonicalText('number')
    if type(number) is int:
        return str(number)
    if number.is_integer():
        return str(int(number))  # includes both signed zeros
    # At this magnitude repr never needs a positive exponent. Only -5 and
    # -6 switch to fixed point in ECMAScript. Smaller exponents lose padding.
    text = repr(number)
    if 'e' not in text:
        return text
    if text.endswith(('e-05', 'e-06')):
        sign = '-' if number < 0 else ''
        digits = text[len(sign):-4].replace('.', '')
        return sign + ('0.0000' if text[-1] == '5' else '0.00000') + digits
    return text.replace('e-0', 'e-')


# A lone surrogate has no RFC 8785 text. Searched for only in text that is not ASCII (``str.isascii`` is O(1)).
_SURROGATE = re.compile('[\ud800-\udfff]')
# Built once: ``json.dumps`` builds a new encoder on every call that passes a non-default argument. With
# ensure_ascii=False CPython writes RFC 8785's string escapes: the seven short ones, a lower-case u00xx escape for
# every other control, and every other character as itself (DEL, U+2028, U+2029 too). A test holds the two equal.
_TEXT = json.JSONEncoder(ensure_ascii=False)


def _string(text: str) -> str:
    if type(text) is not str:
        return _string_by_character(text)
    if not text.isascii() and _SURROGATE.search(text) is not None:
        raise NoCanonicalText('surrogate')
    return _TEXT.encode(text)


def _string_by_character(text: str) -> str:
    """A ``str`` subclass is written as before, one character at a time, in case it iterates otherwise."""
    out = ['"']
    for ch in text:
        point = ord(ch)
        if 0xD800 <= point <= 0xDFFF:
            raise NoCanonicalText('surrogate')
        out.append(_SHORT.get(point) or ('\\u%04x' % point if point < 0x20 else ch))
    out.append('"')
    return ''.join(out)


def canonical_text(value, depth: int = 0) -> str:
    """``value`` as RFC 8785 writes it. ``NoCanonicalText`` (a ``ValueError``) for a value that has none."""
    if depth > MAX_DEPTH:
        raise NoCanonicalText('depth')
    if value is None:
        return 'null'
    if value is True:
        return 'true'
    if value is False:
        return 'false'
    kind = type(value)
    if kind is int or kind is float:
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    # Admission and UTF-8 decoding cost more than a small request. Probe
    # once at most per tree, only for the wheel's default depth and bounds.
    if (type(depth) is int and depth == 0 and (kind is list or kind is tuple or kind is dict)
            and len(value) >= 32 and _standard_encoding()):
        from ._methods_native import try_native
        text = try_native(value)
        if text is not None:
            return text
    if isinstance(value, (list, tuple)):
        if kind is not list and kind is not tuple:
            return '[' + ','.join(canonical_text(item, depth + 1) for item in value) + ']'
        # join materializes its input anyway. An inline comprehension saves
        # a generator per level, but must still convert a child's StopIteration.
        try:
            items = ','.join([canonical_text(item, depth + 1) for item in value])
        except StopIteration as exc:
            raise RuntimeError('generator raised StopIteration') from exc
        return f'[{items}]'
    if isinstance(value, dict):
        # Validate every key before visiting any values. Only plain ASCII
        # keys can use the default sort (a subclass can override comparison).
        if kind is dict:
            ascii_keys = True
            for key in value:
                if type(key) is not str:
                    if not isinstance(key, str):
                        raise NoCanonicalText('key')
                    ascii_keys = False
                elif not key.isascii():
                    ascii_keys = False
        else:
            if not all(isinstance(key, str) for key in value):
                raise NoCanonicalText('key')
            ascii_keys = all(type(key) is str and key.isascii() for key in value)
        if ascii_keys:
            keys = sorted(value)
        else:
            keys = sorted(value, key=lambda key: key.encode('utf-16-be', 'surrogatepass'))
        try:
            fields = ','.join([_string(key) + ':' + canonical_text(value[key], depth + 1) for key in keys])
        except StopIteration as exc:
            raise RuntimeError('generator raised StopIteration') from exc
        return f'{{{fields}}}'
    raise NoCanonicalText('type')


_DEFAULT_SORT, _DEFAULT_STRING, _DEFAULT_NUMBER = sorted, _string, _number
_DEFAULT_ENCODE, _DEFAULT_CANONICAL, _DEFAULT_SURROGATE = _TEXT.encode, canonical_text, _SURROGATE


def _standard_encoding():
    """Replacements for the Python encoder, sorting or limits must see wide inputs too."""
    return (MAX_DEPTH == 64 and MAX_INT == 2**53 - 1 and sorted is _DEFAULT_SORT
            and _string is _DEFAULT_STRING and _number is _DEFAULT_NUMBER
            and canonical_text is _DEFAULT_CANONICAL and _SURROGATE is _DEFAULT_SURROGATE
            and _TEXT.encode == _DEFAULT_ENCODE)


# Same whole-string receipt key as common.v1 and events/db.py.
_COMMAND_ID = re.compile(r'[A-Za-z0-9._:-]{8,128}')


def _snapshot(value):
    kind = type(value)
    if kind is str or kind is int or kind is float or kind is bool or value is None:
        return value
    if kind is dict or (kind is not list and isinstance(value, Mapping)):
        return {key: _snapshot(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_snapshot(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_snapshot(item) for item in value)
    return value


def payload_digest(params: dict) -> str:
    """The digest a receipt keeps: of the params without the command id. ``ValueError`` when they have no text."""
    text = canonical_text({key: value for key, value in params.items() if key != 'command_id'})
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


# ------------------------------------------------------------------------------------------ the table
def _always_ready(name) -> bool:
    return True


class Signal:
    """A signal that is set once and never cleared: the closing signal. To its readers it is what a
    ``threading.Event`` is, ``is_set()`` and ``wait(timeout)``.

    It is not a ``threading.Event``, because ``Event.set`` takes a lock in Python code. One interruption on the
    way into that code or out of it (a real SIGINT is enough, no tracing) leaves the lock held, and every later
    ``set`` and ``wait`` then blocks for ever: a close that was interrupted there and asked again hung, with its
    services and its store open.

    Here ``set`` holds nothing. It stores the flag, then releases each waiter's own lock: single calls that
    happen or do not. Interrupted at any point it can be called again, any number of times, and finishes what
    it began: a waiter it had not reached is reached then. A waiter holds a lock of its own and nothing else,
    so a waiter that is interrupted takes nothing from anybody. A waiter that leaves, woken or not, takes its
    lock off the list in one call."""

    __slots__ = ('_flag', '_waiters')

    def __init__(self) -> None:
        self._flag = False
        self._waiters: list = []        # one lock for each thread that waits: taken by that thread, released by set

    def is_set(self) -> bool:
        return self._flag

    def set(self) -> None:
        self._flag = True               # first: a waiter that comes after this sees it and does not wait
        for waiter in tuple(self._waiters):
            try:
                waiter.release()
            except RuntimeError:        # released already, by a set that was interrupted after it and is asked again
                pass

    def wait(self, timeout: float | None = None) -> bool:
        """True when the signal is set: at once if it is set already, otherwise when a ``set`` wakes this wait.
        False when ``timeout`` seconds pass first, and that answer stands even if the signal is set a moment
        later: it says whether the wait was woken, as ``threading.Event.wait`` does, and ``is_set()`` says what
        the signal is now. With no timeout it waits."""
        mine = threading.Lock()
        mine.acquire()                  # nobody else has it yet: it is taken at once
        try:
            self._waiters.append(mine)
            if self._flag:              # looked at again, now that a set can find this lock
                return True
            if timeout is None:
                return mine.acquire()
            if timeout > 0:
                return mine.acquire(True, timeout)      # False: the time passed and no set had let this lock go
            return False
        finally:
            try:
                self._waiters.remove(mine)      # ONE call finds it and takes it off. Looking first can miss it:
            except ValueError:                  # a look walks the list while other waiters shorten it
                pass                            # not there: this wait was interrupted before it was put on


class _RegisteredTuple(tuple):
    """What ``MethodTable.registered()`` answers: a real tuple (order, equality, indexing) whose ``in`` is O(1)."""
    def __new__(cls, names=()):
        self = super().__new__(cls, names); self._set = frozenset(self); return self
    def __contains__(self, item) -> bool:
        try: return item in self._set
        except TypeError: return tuple.__contains__(self, item)   # an unhashable probe gets a tuple's answer
_EMPTY_REGISTERED = _RegisteredTuple(())


class MethodTable:
    """The handlers of one composition, and the dispatcher that runs them."""

    def __init__(self) -> None:
        self._handlers: dict[str, Callable] = {}
        self._registered = _EMPTY_REGISTERED          # registered(), cached until the next register()
        self._needs: dict[str, str] = {}             # method -> the service it needs
        self._tenant: dict[str, object] = {}         # command method -> its tenant_of, or INSTALL_TENANT
        self._frozen = False
        self.store = None                            # the event store's transaction helper, or None
        self.service_ready: Callable[[str], bool] = _always_ready
        self.closing = Signal()
        self._slots_lock = threading.Lock()
        self._slots: dict[tuple, list] = {}          # (tenant, method, command_id) -> [lock, waiters]
        self._active = threading.local()             # .scope: the dispatch running on this thread, or None

    # -- registration ----------------------------------------------------------------------------
    def register(self, name: str, handler: Callable, *, service: str | None = None, tenant=None) -> None:
        if self._frozen:
            raise MethodTableError(f'method {name!r}: the table is closed; register at composition')
        if name in MANDATORY or (isinstance(name, str) and name.startswith('run.')):
            raise MethodTableError(f'method {name!r} is answered by the daemon itself and cannot be replaced')
        if name not in METHODS:
            raise MethodTableError(f'method {name!r} is not in the method table')
        if name in self._handlers:
            raise MethodTableError(f'method {name!r} already has a handler')
        if not callable(handler):
            raise MethodTableError(f'method {name!r}: the handler is not callable')
        if service is not None and not (isinstance(service, str) and service):
            raise MethodTableError(f'method {name!r}: service is a name')
        if service != METHODS[name].service:
            raise MethodTableError(f'method {name!r}: service differs from the published row')
        if METHODS[name].idempotency == 'command_id':
            if tenant != INSTALL_TENANT and not callable(tenant):
                raise MethodTableError(f'method {name!r} keeps a receipt: register it with tenant=, a function of '
                                       '(principal, params) or INSTALL_TENANT')
            self._tenant[name] = tenant
        elif tenant is not None:
            raise MethodTableError(f'method {name!r} keeps no receipt and takes no tenant')
        self._handlers[name] = handler; self._registered = None
        if service is not None: self._needs[name] = service

    def freeze(self) -> None: self._frozen = True

    def implemented(self) -> tuple:
        """The methods this daemon answers now, in the table's order."""
        return tuple(name for name in METHODS if name in MANDATORY or name in self._handlers)

    def listing(self) -> dict:
        """The answer of ``methods.list``: every row of the table, and whether this daemon answers it now."""
        answered = set(self.implemented())
        return {'code': 'ok', 'table_version': TABLE_VERSION,
                'methods': [{'name': name, 'implemented': name in answered, 'beta': row.beta}
                            for name, row in METHODS.items()]}

    def registered(self) -> tuple:
        """The methods a lane registered a handler for, in the table's order (one cached tuple per registration)."""
        cached = self._registered
        if cached is None:
            cached = self._registered = _RegisteredTuple(name for name in METHODS if name in self._handlers)
        return cached

    def services_needed(self) -> dict: return dict(self._needs)

    def command_open(self) -> bool:
        """Whether the calling thread is inside a dispatch whose command transaction is open, directly or through
        nested reads. An entry point that answers a mutating built-in itself asks this first and refuses
        ``request_invalid/nested_effect``: such a call must not reach an effect before the commit."""
        return _command_of(getattr(self._active, 'scope', None)) is not None

    # -- dispatch --------------------------------------------------------------------------------
    def dispatch(self, method, params: dict, principal, call: Callable) -> dict:
        """Dispatch an admitted, authorized request. Nested ctx.call inherits the principal and restrictions."""
        row = METHODS.get(method) if isinstance(method, str) else None
        if row is None or method in BUILT_IN: return {'code': 'method_unknown', 'detail': str(method)}
        if method == 'methods.list': return self.listing()
        handler = self._handlers.get(method)
        if handler is None: return {'code': 'unsupported', 'detail': 'not_implemented'}
        needs = self._needs.get(method)
        if needs is not None and not self.service_ready(needs): return {'code': 'unavailable', 'detail': 'service_starting'}
        parent = getattr(self._active, 'scope', None)
        scope = _Dispatch(parent)

        def nested(inner, inner_params=None):
            if scope.root.ended:
                return {'code': 'request_invalid', 'detail': 'dispatch_ended'}
            inner_row = METHODS.get(inner) if isinstance(inner, str) else None
            if inner_row is not None and inner_row.idempotency == 'command_id':
                return {'code': 'request_invalid', 'detail': 'nested_command'}
            if _command_of(scope) is not None and inner_row is not None and inner_row.mutating:
                return {'code': 'request_invalid', 'detail': 'nested_effect'}
            # Params left out by ``ctx.call`` reach a method of this table as an empty mapping; any other value
            # goes on as it is. A built-in, or a name with no row, is the caller's to answer, as before.
            if inner_params is None and inner_row is not None and inner not in BUILT_IN:
                inner_params = {}
            # The scope travels with the call, whichever thread makes it, so that the dispatch it reaches is
            # nested in this one and a command -> read -> built-in chain keeps the command's restriction.
            before = getattr(self._active, 'scope', None)
            self._active.scope = scope
            try:
                return call(inner, inner_params)
            finally:
                self._active.scope = before

        self._active.scope = scope
        try:
            if row.idempotency != 'command_id':
                return self._read(method, params, principal, handler, nested, scope)
            return self._command(method, params, principal, handler, nested, scope)
        finally:
            self._active.scope = parent
            if parent is None:
                scope.ended = True

    def _read(self, method, params, principal, handler, nested, scope) -> dict:
        if type(params) is not dict and not isinstance(params, Mapping):
            return {'code': 'request_invalid', 'detail': 'params'}
        enclosing = scope.command   # the command this read is nested in, whose transaction is open; or None
        owner = enclosing if enclosing is not None else scope
        ctx = Context(principal, None, self.closing, nested, scope, owner)
        # A dispatch that does not reach ``succeeded`` contributes no callbacks, however it left: a refusal, an error,
        # or an interruption caught further out. Nothing is deleted from the list it shares with its siblings.
        scope.active = True
        try:
            answer = handler(ctx, params)
            if not isinstance(answer, dict) or not isinstance(answer.get('code'), str):
                raise TypeError(f'handler of {method} returned no answer')
            scope.succeeded = True
        except NotAccepted as refusal:
            answer = _typed_answer(refusal.answer)
            if answer is None:
                log.error('handler of %s refused without a typed answer', method)
                return {'code': 'unavailable', 'detail': 'handler:NotAccepted'}
            return answer
        except Exception as exc:  # noqa: BLE001 - a handler's bug is an answer, never a dropped call
            log.error('handler of %s failed (%s)', method, type(exc).__name__)
            return {'code': 'unavailable', 'detail': f'handler:{type(exc).__name__}'}
        finally:
            scope.active = False
            if enclosing is None:
                with scope.lock:
                    scope.sealed = True      # nothing joins this list from here on
        # A nested read's callbacks wait on the enclosing command's list until it commits.
        if scope.callbacks:
            answer = copy.deepcopy(answer)   # what the caller gets is not what a callback still holds
        self._run_callbacks(method, scope)
        return answer

    def _command(self, method, params, principal, handler, nested, scope) -> dict:
        store = self.store
        if store is None: return {'code': 'unsupported', 'detail': 'store_absent'}
        if type(params) is not dict and not isinstance(params, Mapping):
            return {'code': 'request_invalid', 'detail': 'params'}
        try:
            params = params.copy() if type(params) is dict else dict(params)
            command_id = params.get('command_id')
            if not isinstance(command_id, str) or not _COMMAND_ID.fullmatch(command_id):
                return {'code': 'request_invalid', 'detail': 'command_id'}
            params = _snapshot(params)
            digest = payload_digest(params)
        except Exception:  # A broken mapping or recursive payload cannot supply a stable command.
            return {'code': 'request_invalid', 'detail': 'params'}
        tenant = self._tenant[method]
        if tenant != INSTALL_TENANT:
            try:
                tenant = tenant(principal, params)
                if not isinstance(tenant, str) or not tenant:
                    raise TypeError(f'tenant_of of {method} named no tenant')
            except NotAccepted as refusal:
                answer = _typed_answer(refusal.answer)
                if answer is None:
                    log.error('the tenant of %s refused without a typed answer', method)
                    return {'code': 'unavailable', 'detail': 'tenant:NotAccepted'}
                return answer
            except Exception as exc:  # noqa: BLE001 - no tenant, no receipt: nothing is run
                log.error('the tenant of %s could not be derived (%s)', method, type(exc).__name__)
                return {'code': 'unavailable', 'detail': f'tenant:{type(exc).__name__}'}
        key = (tenant, method, command_id)
        stage, outcome, committed_answer = 'store', None, None

        def run_command():
            nonlocal stage, outcome, committed_answer
            try:
                with store.transaction() as tx:
                    receipt = tx.receipt_get(tenant, method, command_id)
                    if receipt is not None:
                        kept_digest, kept_answer = receipt
                        if kept_digest == digest:
                            outcome = copy.deepcopy(kept_answer)     # a replay: no handler, no callback
                            return
                        outcome = {'code': 'conflict', 'detail': 'command_id_reused'}
                        return
                    # From here to the end of the transaction this dispatch is a command with its transaction
                    # open: nested calls are restricted, and nested reads' callbacks join this command's.
                    scope.in_transaction = True
                    ctx, stage = Context(principal, tx, self.closing, nested, scope, scope), 'handler'
                    scope.active = True
                    try:
                        answer = handler(ctx, params)
                    finally:
                        scope.active = False
                    if not isinstance(answer, dict) or not isinstance(answer.get('code'), str):
                        raise TypeError(f'handler of {method} returned no answer')
                    # An owned snapshot: neither the handler's object nor the store's copy of it.
                    committed_answer = copy.deepcopy(answer)
                    stage = 'store'
                    tx.receipt_put(tenant, method, command_id, digest, copy.deepcopy(committed_answer))
            except NotAccepted as refusal:
                answer = _typed_answer(refusal.answer)
                if answer is None:
                    log.error('command %s refused without a typed answer', method)
                    outcome = {'code': 'unavailable', 'detail': 'handler:NotAccepted'}
                else:
                    outcome = answer
            except Exception as exc:  # noqa: BLE001 - rolled back by the store's own context manager
                # Whatever failed (the handler, the receipt's write, the commit itself), nothing of this
                # command is committed and no callback runs, the nested reads' included.
                log.error('command %s was rolled back (%s, %s)', method, stage, type(exc).__name__)
                outcome = {'code': 'unavailable', 'detail': f'{stage}:{type(exc).__name__}'}
            finally:
                scope.in_transaction = False
                with scope.lock:
                    scope.sealed = True      # committed or rolled back: no callback joins this command any more

        self._with_slot(key, run_command)
        if outcome is not None:
            return outcome
        # Committed, and the slot is released: callbacks run outside every lock of the dispatcher, the ones
        # nested reads registered among them, in the order they were registered.
        scope.succeeded = True
        self._run_callbacks(method, scope)
        return committed_answer

    def _run_callbacks(self, method, owner) -> None:
        """Run the callbacks that wait for ``owner``, in the order they were registered: each one whose own
        dispatch succeeded, and every dispatch between it and ``owner``. The list is sealed, so it is whole."""
        if not owner.callbacks:
            return
        for registrant, fn in list(owner.callbacks):
            current = registrant
            while current is not owner and current is not None and current.succeeded:
                current = current.parent
            if current is not owner or not owner.succeeded:
                continue                     # its own dispatch, or one around it, did not succeed
            try: fn()
            except Exception as exc:  # noqa: BLE001 - the receipt is committed; a later callback still runs
                log.error('an after-commit callback of %s failed (%s)', method, type(exc).__name__)

    def _enter_count(self, key, marker):
        """Count this caller under the table lock and return its ``[lock, waiters]`` slot.

        The ``with`` and its body are one line. A branch between taking and giving back the lock
        is a second trace event, and an interruption on that event used to leave the table lock
        held, so every command method waited. An exception or an interrupt raised inside the
        bookkeeping leaves through the ``with``, which gives the lock back, but an interrupt from an
        opcode trace on one of the 4 steps of the ``with`` exit itself still leaves it held, and
        this caller's own ``_leave_count`` then waits on it. ``marker[0]`` is the slot before the lock is given back,
        so the caller can drop the count even when this function's return is itself interrupted.
        On the free-threaded 3.14 an interrupt signal delivered right after the ``with`` has taken
        the lock can still leave it held, because that interpreter's own ``with`` has that window
        itself: measured, not promised, 46 of 200 landed signals here, 95 of 200 for a bare
        ``with lock:``, and 0 of 200 on CPython 3.12.
        """
        lock = self._slots_lock
        slots = self._slots
        fresh = [threading.Lock(), 0]
        with lock: slot = slots.setdefault(key, fresh); slot[1] += 1; marker.__setitem__(0, slot)
        return slot

    def _leave_count(self, key, slot):
        """Give this caller's waiter count back. The entry goes when it was the last waiter.

        An exception or an interrupt raised inside the bookkeeping leaves through the one-line
        ``with``, which gives the table lock back, but an interrupt from an opcode trace on one of
        the 4 steps of the ``with`` exit itself still leaves it held.
        On the free-threaded 3.14 an interrupt signal delivered right after the ``with`` has taken
        the lock can still leave it held, because that interpreter's own ``with`` has that window
        itself: measured, not promised, 49 of 200 landed signals here, 95 of 200 for a bare
        ``with lock:``, and 0 of 200 on CPython 3.12.
        """
        lock = self._slots_lock
        slots = self._slots
        missing = object()
        choice = (missing, key)  # index 0 keeps the entry; index 1 drops it. No branch, so no second trace event.
        with lock: slot[1] -= 1; slots.pop(choice[(slot[1] == 0) & (slots.get(key) is slot)], None)

    def _with_slot(self, key, body):
        """Run ``body`` while this caller holds the command slot, then drop the slot before returning.

        The per-key lock is taken with its own ``with``, so there is no Python step between "the lock
        is mine" and "that ``with`` owns the exit". The waiter count is separate accounting and is
        given back on the way out, including when ``body`` is interrupted.
        """
        marker = [None]
        try:
            slot = self._enter_count(key, marker)
            with slot[0]:
                return body()
        finally:
            held = marker[0]
            if held is not None:
                self._leave_count(key, held)
