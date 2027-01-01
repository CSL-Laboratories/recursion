"""The daemon's control API for the owner-only Unix socket, CLI and loopback GUI (CSL-738).

``compose_control`` ties the durable run registry (CSL-798) to RouteService and the launchers.
Every surface uses DaemonControl.call. UnitKillTree reports a successful Stop only after
Daemon.stop attests to it (#916, CSLR-D-012 section 3.4). The socket reserves connections
for Stop, limits each relayed key and bounds the first request's wait (ADV1-4).

Reads combine stored records and observed unit state without writing. A run that ended
on its own, was lost at reboot or cannot be observed keeps its old state in recorded_state.
run.status includes the output tail and route result. run.list pages at the frame limit
via next_after (ADV1-5). The durable breaker preserves trips, bindings and faults across
restarts. Route and plugin inventories report unavailable sources explicitly.

Routes remain beta. Credential custody, O7 interventions, additional socket scopes and
the Control MCP transport are outside this adapter. See route_unsupported for refusals.
"""
from __future__ import annotations

import binascii
import errno
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import threading
import time
import uuid

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control import hooks as control_hooks
from recursion_core.control.registry import InMemoryRunRegistry, StaleGeneration
from recursion_core.control_transport.unix import UNNAMED_PEER
from recursion_core.control_transport.framing import MAX_FRAME_BYTES

from . import RUN_ID, TERMINAL
from ._control_adapter_routes import (
    RouteStarter, RoutesUnreadable, StartRefused, _RecentFailures, _clear_result_temp,
    _discard_opened_result_temp, _json_object, _no_custody, load_routes, no_custody,
    route_connection, route_unbindable, route_unsupported,
)
from ._control_adapter_runtime import (
    Composition, ControlRecordInvalid, DeviceDoor, DurableRunRegistry, compose_control, door_directory, pid_alive,
)
from ._flight_bridge import (PreStartObserverRegistry, ResultObserverRegistry, ServiceControlRegistry,
                             current_start_workspace, dispatch_run_api, resolve_launch_workspace)
from ._frame_scalar import _SURROGATE
from ._frame_scalar import _frame_scalar as _frame_scalar_impl
from ._run_observers import (RunObserverRegistry, _UNIT_MARKER_MAX, _candidate_homes,
                             _installed_profile_store_refusal, _unit_bytes, observe_run_record)

# The cross-OS runtime shares the control classes without composing the installed Linux daemon.
_LAZY_IMPORTS: dict[str, tuple[str, str | None]] = {
    name: (module, name)
    for module, names in (
        ('recursion_core.control.api', ('ControlAPI',)),
        ('recursion_core.control.client', ('socket_directory',)),
        ('recursion_core.settings', ('owner_only_file',)),
        ('recursion_core.control_transport', ('UnixControlServer', 'with_ping_health')),
        ('recursion_core.gui.client', ('ControlClient',)),
        ('recursion_core.plugin_security', ('Refused',)),
        ('recursion_core.routes', ('ClaudeCodeAdapter', 'CodexAdapter', 'ConnectionBreaker', 'RouteService')),
        ('recursion_core.daemon._compose_lifecycle', ('control_host_persistence_status', 'start_composition_locks',
                                                     'start_composition_runtime', 'teardown_composition')),
        ('recursion_core.daemon._mcp_endpoint', ('prepare_route_mcp_request',)),
        ('recursion_core.daemon._fleet_compose', ('build_engine_adapters', 'make_fleet_launcher',
                                                 'parse_routes_data', 'wired_engines_for')),
        ('recursion_core.daemon.breaker', ('DurableRouteBreaker', 'open_breaker_store', 'store_path',
                                          'store_probe_lease_s')),
        ('recursion_core.daemon._run_context', ('RunContext', 'bound_run')),
        ('recursion_core.daemon.launcher', ('EngineUnitManager', 'GuardedProductionLauncher', 'ProductionLauncher',
                                           'UnitKillTree', 'private_dir', 'require_launcher_platform')),
        ('recursion_core.daemon.plugins', ('LEDGER_FILE', 'REVOCATION_FILE', 'PluginHost')),
    )
    for name in names
}
_LAZY_IMPORTS['settings_file'] = ('recursion_core.settings', None)
_LAZY_IMPORTS['route_contract'] = ('recursion_core.routes.contract', None)
_MISSING = object()

def _lazy(name):
    """Honor patched globals on internal calls as well as external attribute access."""
    val = globals().get(name, _MISSING)
    if val is not _MISSING:
        return val
    module, attr = _LAZY_IMPORTS[name]
    source = importlib.import_module(module)
    value = source if attr is None else getattr(source, attr)
    return globals().setdefault(name, value)

def __getattr__(name):
    if name not in _LAZY_IMPORTS:
        raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
    return _lazy(name)

def __dir__():
    return sorted(set(globals()) | set(_LAZY_IMPORTS))

log = lazy_logger(__name__)

DEVICE_TOKEN_FILE = 'gui-device-token'
DEVICE_COOKIE = 'recursion_device'
ROUTES_FILE = 'routes.json'         # $XDG_CONFIG_HOME/recursion/routes.json
OUTPUT_TAIL_BYTES = 64 * 1024
OUTPUT_TAIL_LINES = 50
ENDED, LOST_REBOOT = 'ended', 'lost_reboot'
WIRED_ENGINES = ('claude_code', 'codex')  # the engines compose_control builds an adapter and a launcher for
NO_BAR_EVIDENCE = 'no bar evidence is recorded by the daemon'
_BREAKER_CONNECTION_UNREPRESENTABLE = 'breaker_connection_unrepresentable'
_BREAKER_MODEL_UNREPRESENTABLE = 'breaker_model_unrepresentable'
FAILURES_MAX = 1024  # the refused starts a RouteStarter remembers
# reconcile() doubles the delay between Stop retries up to the cap (ADV1-6).
STOP_RETRY_BASE_S, STOP_RETRY_MAX_S = 30.0, 600.0
# Reserved run.stop connections (ADV1-4), total, local-only and per paired key.
STOP_RESERVE_ROWS = ('daemon.stop_reserved_connections', 'daemon.stop_reserved_local',
                     'daemon.stop_reserved_per_peer')
# Connections hold no ordinary or reserved slot until the first request is read in full.
STOP_SILENT_ROW = 'daemon.stop_reserved_silent_ms'
CONTROL_IDLE_ROW = 'daemon.control_idle_ms'
READING_FRAME_ROW = 'daemon.control_reading_frame_bytes'
READING_MAX_ROW = 'daemon.control_reading_max'
LISTEN_BACKLOG_ROW = 'daemon.control_listen_backlog'
# Cap READING_MAX_ROW below the soft descriptor limit to leave room for the daemon's own files.
DESCRIPTOR_MARGIN = 64
# The member of a control request by which a relay names the paired key it forwards the request for. A request
# without it is this machine's. Its value has the shape of the relay's key names (device-<id>, label-<label>):
# a letter or digit, then letters, digits, dots, underscores or hyphens, 128 in all at most (part of the request's
# form, not a setting).
RELAYED_FOR = 'relayed_for'
_RELAYED_FOR_SHAPE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
# What a request is counted under when it carries relayed_for but not a key id: a paired key, never this machine.
RELAYED_FOR_UNREADABLE = UNNAMED_PEER
# handle()'s principal for a request a relay forwards for a paired key (relayed_for present): it reaches no method
# of the method table until the REMOTE lane gives each key a principal and a scope of its own (O34).
RELAYED_PEER = object()
# The most bytes a run.list answer may take: the socket's frame, less room for the reply envelope
# ({"ok":true,"result":...} and next_after). The request's own "id" is counted per call (ADV1-5).
LIST_ENVELOPE_BYTES = 4096
LIST_REPLY_BYTES = MAX_FRAME_BYTES - LIST_ENVELOPE_BYTES
# The most bytes the route result of a run.status answer may take. The output tail and the run record share
# the frame with it, so a result past this is shortened until the answer fits (E18). Every member that can
# be large is shortened, not only text: a large detail alone used to fail the whole answer.
RESULT_STATUS_BYTES = MAX_FRAME_BYTES // 4
from ._summary_cache import (  # noqa: E402 - exports share RESULT_STATUS_BYTES above
    _LIST_CACHE_BYTES, _LIST_CACHE_ENTRIES, _LIST_RESULT_KEYS, _STATUS_CACHE_BYTES,
    _STATUS_CACHE_ENTRIES, _STATUS_RESULT_KEYS, SummaryCache as _SummaryCache,
    clone_json_value as _clone_json_value, copy_summary as _copy_summary,
    drop_if_that_fits as _drop_if_that_fits_impl, fit_prefix as _fit_prefix_impl,
    list_result as _list_result, observe_cached_result as _observe_cached_result,
    result_sig as _result_sig, status_result as _status_result_impl,
    text_prefix as _text_prefix, wire_size as _wire_size_impl,
)

_JSON_DUMPS = json.dumps
_WIRE_ENCODER = json.JSONEncoder(separators=(',', ':'), ensure_ascii=False, default=str)


def _wire_size(value):
    """Count compact JSON bytes without allocating a UTF-8 copy of an ASCII frame."""
    if json.dumps is not _JSON_DUMPS:
        return _wire_size_impl(value)
    text = _WIRE_ENCODER.encode(value)
    return len(text) if text.isascii() else len(text.encode('utf-8', 'surrogatepass'))


def _frame_scalar(value):
    return _frame_scalar_impl(value, surrogate=_SURROGATE)

def _fit_prefix(short, key, kind, empty, *, force=False):
    """Keep the longest prefix that fits. Unless forced, preserve a value if even emptying it cannot help."""
    return _fit_prefix_impl(short, key, kind, empty, budget=RESULT_STATUS_BYTES,
                            wire_size_fn=_wire_size, text_prefix_fn=_text_prefix, force=force)

def _fit_chars(short, key, *, force=False): _fit_prefix(short, key, str, '', force=force)
def _fit_items(short, key, *, force=False): _fit_prefix(short, key, list, [], force=force)

def _drop_if_that_fits(short, key):
    return _drop_if_that_fits_impl(short, key, budget=RESULT_STATUS_BYTES, wire_size_fn=_wire_size)

def _status_result(result):
    return _status_result_impl(result, budget=RESULT_STATUS_BYTES, wire_size_fn=_wire_size,
                               fit_chars=_fit_chars, fit_items=_fit_items, drop=_drop_if_that_fits)

def _live_summary(result, full):
    framed = _frame_scalar(result if full else _list_result(result))  # a list row frames only the members it shows
    return _copy_summary(_status_result(framed) if full else framed)

def _read_result(path, sig):
    """Check the opened file before reading and never cache an unstable or anonymous identity."""
    with _open_regular(path) as handle:
        opened = _result_sig(os.fstat(handle.fileno()))
        if opened != sig or not hasattr(os, 'O_NOFOLLOW'):
            current = _result_sig(os.lstat(path))
            if opened is not None and current is not None and current != opened:
                raise OSError(errno.EINVAL, 'result file changed')
            if current is None:
                sig = None
        raw = handle.read()
        if _result_sig(os.fstat(handle.fileno())) != opened:
            raise OSError(errno.EINVAL, 'result changed during read')
    return json.loads(raw.decode('utf-8')), opened if sig is not None else None

def _read_summaries(path, sig):
    data, opened = _read_result(path, sig)
    if not isinstance(data, dict):
        return None, None, None
    framed = _frame_scalar(data)
    brief, status = _list_result(framed), _status_result(framed)
    return opened, (brief, _wire_size(brief)), (status, _wire_size(status))

def _open_regular(path):
    """``path`` open for reading, or ``OSError`` when it is not a regular file.

    Opened ``O_NONBLOCK``: the open of a FIFO that has no writer waits for one, and a status or list
    call waited with it (E19). ``O_NOFOLLOW`` refuses a symlink, including one whose target is a
    regular file.
    """
    # A host that lacks a flag (the simulated Windows run of the suites) opens without it.
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, 'not a regular file')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


# -- the object every surface calls -----------------------------------------------------------------
class DaemonControl:
    """``call(method, params) -> dict`` for the socket, the CLI and the GUI."""

    def __init__(self, api, registry, daemon, starter, state_dir, *, routes=None, plugins=None, breaker=None,
                 breaker_store='not composed', list_reply_bytes=LIST_REPLY_BYTES, hooks=None, wired_engines=None):
        self.api, self.registry, self.daemon, self.starter = api, registry, daemon, starter
        self._list_reply_bytes, self._state = list_reply_bytes, Path(state_dir)
        self._result_cache_lock = threading.Lock()
        self._result_cache = _SummaryCache(_LIST_CACHE_ENTRIES, _LIST_CACHE_BYTES)
        self._status_cache = _SummaryCache(_STATUS_CACHE_ENTRIES, _STATUS_CACHE_BYTES)
        self._routes, self._plugins = dict(routes or {}), plugins
        self._breaker, self._breaker_store = breaker, breaker_store
        self._stop_retry = {}  # run_id -> (not before, wait) for a Stop reconcile() could not get sent
        self._starts_lock = threading.Lock()
        self._starts_in_flight = 0  # run.start calls of this process that have not answered yet
        self._run_observers = RunObserverRegistry()
        self._flight_observers = RunObserverRegistry()
        self._flight_pre_start_observers = PreStartObserverRegistry()
        self._service_methods = ServiceControlRegistry()
        self._hooks = hooks  # the composition's control.hooks (seams S1, S5, S13), or None: no table method, as before
        self._wired_engines = _lazy('wired_engines_for')(wired_engines, self._routes, default_wired=WIRED_ENGINES)

    @property
    def plugins(self):
        host = self._plugins
        return host._ensure_host() if getattr(type(host), '_is_lazy_empty_host', False) is True else host

    @plugins.setter
    def plugins(self, value):
        self._plugins = value

    def add_run_observer(self, observer): self._run_observers.add(observer)
    def remove_run_observer(self, observer): self._run_observers.remove(observer)
    def add_flight_observer(self, observer): self._flight_observers.add(observer)
    def remove_flight_observer(self, observer): self._flight_observers.remove(observer)
    def add_flight_pre_start_observer(self, observer): self._flight_pre_start_observers.add(observer)
    def remove_flight_pre_start_observer(self, observer): self._flight_pre_start_observers.remove(observer)
    def observe_run(self, record, *, full=True): return observe_run_record(self, record, full=full)
    def register_control_method(self, method, handler, *, mutating=False): self._service_methods.register(method, handler, mutating=mutating)
    def unregister_control_method(self, method, handler=None): self._service_methods.unregister(method, handler)
    def registered_control_methods(self): return self._service_methods.names()

    def host_persistence_status(self): return _lazy('control_host_persistence_status')(self)

    # -- calls ---------------------------------------------------------------------------------
    def call(self, method, params=None):
        return self._answer(method, params, 0)

    def _answer(self, method, params, reserved_bytes, principal=None):
        if method == 'run.list':
            return self._list(params, reserved_bytes)
        if method == 'route.list':
            return {'code': 'ok', 'routes': self.route_records(), 'breaker_store': self._breaker_store}
        if method in ('plugin.list', 'plugin.status'):
            host = self._plugins
            if host is None:
                return {'code': 'unavailable', 'detail': 'no plugin host is composed'}
            if method == 'plugin.list':
                return {'code': 'ok', **host.inventory()}
            return host.status(params.get('plugin_id') if isinstance(params, dict) else None)
        if self._hooks is not None and (method == 'methods.list' or method in self._hooks.methods.registered()):
            if principal is RELAYED_PEER:
                return {'code': 'scope_refused', 'detail': 'relayed'}
            return self._table(method, params, control_hooks.OWNER if principal is None else principal)
        svc_answer = self._service_methods.dispatch(
            self._hooks, method, params, principal, enter_gate=True, authorize=True, relayed_peer=RELAYED_PEER,
        )
        if svc_answer is not None:
            return svc_answer
        return dispatch_run_api(self, method, params)

    def _list(self, params, reserved_bytes):
        """``run.list``, cut to what one control frame can carry (ADV1-5).

        The API answers the page asked for (``limit`` / ``after``). Each run is observed as before and
        kept while the answer still fits ``list_reply_bytes`` less ``reserved_bytes``; the first run that
        would not fit ends the page, and ``next_after`` names the last run kept. An answer that fits is
        returned unchanged, so a no-parameter list below the frame is what it was. A single run that
        does not fit alone is still sent: the transport answers ``response_too_large``, never a page
        that leaves the run out.
        """
        answer = self.api.call('run.list', dict(params or {}))
        runs = answer.get('runs')
        if answer.get('code') != 'ok' or not isinstance(runs, list):
            return answer
        budget = self._list_reply_bytes - reserved_bytes
        envelope = {k: v for k, v in answer.items() if k != 'next_after'}
        envelope['runs'] = []
        used = _wire_size(envelope)
        for i, run in enumerate(runs):
            if isinstance(run, dict):
                self._observe(run, full=False)
            used += _wire_size(run) + (1 if i else 0)
            if used > budget and i:
                kept = runs[:i]
                paged = {**answer, 'runs': kept, 'next_after': kept[-1]['run_id']}
                self._run_observers.notify('run.list', params, paged)
                return paged
        self._run_observers.notify('run.list', params, answer)
        return answer

    def _is_table_method(self, method):
        return self._hooks is not None and (method == 'methods.list' or method in self._hooks.methods.registered())

    def _dispatch_table(self, method, params, principal):
        return self._hooks.methods.dispatch(
            method, {} if params is None else params, principal,
            lambda inner, inner_params=None: self._nested(inner, inner_params, principal),
        )

    def _table(self, method, params, principal):
        """A method of the method table (seam S1): admitted once, authorized before any receipt is read, the
        admission held through the handler's commit and its after-commit callbacks, released in finally
        (control/hooks.py:154-158)."""
        hooks = self._hooks
        if not hooks.gate.enter():
            return {'code': 'unavailable', 'detail': 'daemon_closing'}
        try:
            refusal = hooks.authorize(principal, method, params)
            if refusal is not None:
                return dict(refusal)
            return self._dispatch_table(method, params, principal)
        finally:
            hooks.gate.leave()

    def _nested(self, method, params, principal):
        """A table method's ctx.call: already admitted by the outer call, so it takes no admission; the same
        principal is authorized again before the method is answered."""
        refusal = self._hooks.authorize(principal, method, params)
        if refusal is not None:
            return dict(refusal)
        if self._is_table_method(method):
            if principal is RELAYED_PEER:
                return {'code': 'scope_refused', 'detail': 'relayed'}
            return self._dispatch_table(method, params, principal)
        svc_answer = self._service_methods.dispatch(
            self._hooks, method, params, principal, enter_gate=False, authorize=False, relayed_peer=RELAYED_PEER,
        )
        if svc_answer is not None:
            return svc_answer
        return self._answer(method, params, 0, principal)

    def route_records(self, *, wired_engines=None):
        """Read current routes, surfaces and plugins. All rows are beta without bar evidence (O50)."""
        if wired_engines is not None:
            engines = tuple(wired_engines)
        else:
            engines = tuple(engine for engine in self._wired_engines
                            if engine in WIRED_ENGINES or engine in self._routes)
        records = []
        for engine in engines:
            entry = self._routes.get(engine)
            record = {'id': f'engine:{engine}', 'class': 'engine', 'engine': engine, 'sign_in': '',
                      'configured': False, 'maturity': 'beta', 'beta': True, 'bars': {}}
            if entry is None:
                record['blocker'] = 'route_not_configured: no entry for this engine in routes.json'
            else:
                route = entry['route']
                connection = route.get('connection')
                kind = connection.get('kind') if isinstance(connection, dict) else None
                record.update(configured=True, sign_in=kind if isinstance(kind, str) else '',
                              model=str(route.get('model')), blocker=NO_BAR_EVIDENCE)
                key = route_connection(entry)
                if self._breaker is not None and key is not None:
                    state, tripped = self._breaker.state(key), self._breaker.tripped(key)
                    if tripped is None:
                        # The store could not be read: whether it holds a trip is unknown, so is the
                        # connection; a start on it is refused until the store reads (ADV2-1, ADV2-6).
                        state = 'unknown'
                    elif tripped and state == 'closed':
                        state = 'open'  # tripped under an earlier daemon; this one fences it at the first request
                    record['breaker'] = {'connection': key, 'state': state, 'tripped_in_store': tripped}
                    if tripped is None:
                        record['blocker'] = ('breaker state unknown: the breaker store could not be read; '
                                             f'starts on this connection are refused; {NO_BAR_EVIDENCE}')
                    elif tripped or state != 'closed':
                        record['blocker'] = f'breaker {state} on this connection (typed limit); {NO_BAR_EVIDENCE}'
                unbindable = route_unbindable(entry, self._breaker)
                if unbindable is not None:  # every start on this route is refused before anything is launched
                    record['blocker'] = f'{unbindable[0]}: {unbindable[1]}'
                unsupported = route_unsupported(entry)
                if unsupported is not None:  # every start on this route is refused, whatever the breaker says
                    record['blocker'] = f"{_lazy('route_contract').LAUNCH_REFUSED}: {unsupported}"
            records.append(record)
        records.append({'id': 'surface:cli', 'class': 'surface', 'surface': 'cli', 'sign_in': '', 'configured': True,
                        'maturity': 'beta', 'beta': True, 'bars': {}, 'blocker': NO_BAR_EVIDENCE})
        host = self._plugins
        if host is not None:
            panels = sum(len(entry.get('panels', ())) for entry in host.registries)
            records.append({'id': 'plugin_panels', 'class': 'plugin_panels', 'sign_in': '', 'configured': panels > 0,
                            'maturity': 'beta', 'beta': True, 'bars': {},
                            'blocker': f'{panels} panel(s) from loaded plugins; {NO_BAR_EVIDENCE}'})
            records.extend(host.route_records())
        return records

    def _row(self, run_id):
        try:
            return self.daemon.registry.get(run_id)
        except KeyError:
            return None
        except Exception as exc:  # noqa: BLE001 - an unreadable registry is reported, never guessed around
            log.error('daemon registry read for %s failed (%s)', run_id, type(exc).__name__)
            return False

    def _observe(self, run, *, full):
        """Add what the daemon last observed of the run's unit. The stored record is not changed."""
        run_id = run.get('run_id')
        row = self._row(run_id) if isinstance(run_id, str) else None
        if row is False:
            run['observed'] = {'state': 'unknown', 'detail': 'daemon registry unreadable'}
        elif row is None:
            run['observed'] = None  # no unit was ever recorded for this run
        else:
            run['observed'] = {'state': row.state, 'detail': row.detail, 'unit': row.unit,
                               'stop_requested': row.stop_requested}
            if run.get('state') in ('running', 'starting') and row.state in (*TERMINAL, 'unknown'):
                # The record says the run is live and the last observation does not: say what was seen.
                run['recorded_state'] = run['state']
                run['state'] = {'terminated': ENDED, 'lost_reboot': LOST_REBOOT}.get(row.state, 'unknown')
        if isinstance(run_id, str):
            if type(self)._result is DaemonControl._default_result and '_result' not in self.__dict__:
                result = self._observed_result(run_id, full=full)
            else:
                result = self._result(run_id)
                if result is not None:
                    result = _live_summary(result, full)
            if result is not None:
                run['result'] = result
        if full and isinstance(run_id, str):
            # run.status carries the tail of the engine's stdout, so every surface that can read a
            # status can watch output arrive without a second method (the CLI and TUI share one
            # command set). ``complete`` is true only once the unit is recorded ended.
            output = self._output(run_id, live=not row or row.state not in TERMINAL)
            if output is not None:
                run['output'] = output

    def _result(self, run_id):
        kept = self.starter.results.get(run_id)
        if kept is not None:
            return kept
        if not RUN_ID.fullmatch(run_id):
            return None
        try:
            path = self._state / 'runs' / run_id / 'result.json'
            data, _ = _read_result(path, _result_sig(os.lstat(path)))
        except (OSError, ValueError, RecursionError):
            return None
        return data if isinstance(data, dict) else None

    # Keep the unbound implementation for comparison even when the class method is replaced.
    _default_result = _result

    def _observed_result(self, run_id, *, full):
        return _observe_cached_result(
            run_id, full=full, state_dir=self._state, starter_results=self.starter.results,
            run_id_re=RUN_ID, lock=self._result_cache_lock, list_cache=self._result_cache,
            status_cache=self._status_cache, lstat_fn=os.lstat, read_fn=_read_summaries,
            live_summary_fn=_live_summary,
        )

    def _output(self, run_id, live):
        """The tail of the engine's stdout file: whole lines only, newest last. A read of a file."""
        if not RUN_ID.fullmatch(run_id):
            return None
        try:
            with _open_regular(self._state / 'runs' / run_id / 'stdout.jsonl') as handle:
                size = max(0, os.fstat(handle.fileno()).st_size)
                start = max(0, size - OUTPUT_TAIL_BYTES)
                # A nonzero start is mid-line unless the byte just before the window is a newline.
                aligned = not start
                if start:
                    handle.seek(start - 1)
                    aligned = handle.read(1) == b'\n'
                # Sample EOF once: bound the read to size so concurrent appends surface on the next poll.
                data = b''
                if size > start:
                    handle.seek(start)
                    data = handle.read(size - start)
        except FileNotFoundError:
            return None  # the run never reached a launch
        except OSError as exc:
            return {'unavailable': type(exc).__name__}
        if start and not aligned:  # mid-line: drop the partial first line; a line start is kept
            data = data[data.find(b'\n') + 1:] if b'\n' in data else b''
        if live and not data.endswith(b'\n'):
            data = data[:data.rfind(b'\n') + 1]
        limit = OUTPUT_TAIL_LINES
        if type(data) is bytes and 0 < limit < len(data):
            # bytes.splitlines recognizes CR, LF and CRLF. Split from the end so discarded
            # lines cost one prefix, even when the window contains thousands of tiny records.
            if b'\r' in data:
                data = data.replace(b'\r\n', b'\n').replace(b'\r', b'\n')
            tail = data.rsplit(b'\n', limit + 1)
            if not tail[-1]:
                tail.pop()
        else:
            tail = data.splitlines()
        lines = [line.decode('utf-8', 'replace') for line in tail[-limit:]]
        return {'bytes': size, 'lines': lines, 'complete': not live}

    # -- recovery ------------------------------------------------------------------------------
    def reconcile(self):
        """Bring control records in line with what the sweep attested. Called after every sweep.

        * A Stop recorded by the daemon registry (a Stop cut short by a daemon death, or a fence)
          whose control record is not ``stopped`` is finished through ``run.stop``: the same
          request, confirm and attestation path as any Stop.
        * A ``starting`` record with no cgroup that this process is not launching is a start the
          previous daemon did not finish recording. With a unit row, the unit's cgroup is recorded
          so Stop can reach it; with none, no unit was ever started and it is ``start_failed``
          (decided only while no ``run.start`` of this process is in flight).
        """
        try:
            records = self.registry.list()
        except Exception:  # noqa: BLE001
            log.exception('control registry unreadable; nothing reconciled this pass')
            return
        for rec in records:
            run_id = rec['run_id']
            if rec.get('state') == 'stopped':
                continue  # _reconcile_one returns for a stopped record on every path: its row is not read
            try:
                self._reconcile_one(rec, self._row(run_id))
            except StaleGeneration:
                pass  # the record moved under us; the next pass reads it again
            except Exception:  # noqa: BLE001
                log.exception('control reconcile of %s failed', run_id)

    def _reconcile_one(self, rec, row):
        run_id = rec['run_id']
        if row is False:
            return
        if rec.get('state') == 'starting' and not rec.get('cgroup'):
            if self.starter.active(run_id):
                return  # this process is still launching it; the start records its own outcome
            if row is None:
                with self._starts_lock:
                    if self._starts_in_flight:
                        return  # it may be a start in flight here; a start left by an earlier daemon waits a pass
                rec['state'] = 'start_failed'
                self.registry.put(rec)
                return
            if row.state not in TERMINAL:
                group, _ = self.daemon.manager.unit_identity(row.unit)
                if group:
                    rec.update(state='running', cgroup=group)
                    rec = self.registry.put(rec)
        if rec.get('state') == 'stopped' or not rec.get('cgroup'):
            return
        stop = rec.get('stop')
        if not ((row is not None and row.stop_requested) or rec.get('state') == 'stop_pending' or stop is not None):
            return
        if rec.get('state') == 'stop_pending' and isinstance(stop, dict) and stop.get('requested') \
                and (stop.get('cgroup'), stop.get('cgroup_marker')) == (rec.get('cgroup'), rec.get('cgroup_marker')):
            # The request was sent and "pending" is recorded. Nothing is written or waited for again
            # until one observation of the unit attests the end (ADV1-6: no rewrite every sweep).
            if row is None or self.daemon.reconcile(run_id).state != 'terminated':
                return
        else:
            held = self._stop_retry.get(run_id)
            if held is not None and time.monotonic() < held[0]:
                return
        if self.api.call('run.stop', {'run_id': run_id}).get('code') == 'pending':
            wait = min(self._stop_retry[run_id][1] * 2, STOP_RETRY_MAX_S) if run_id in self._stop_retry \
                else STOP_RETRY_BASE_S
            self._stop_retry[run_id] = (time.monotonic() + wait, wait)
        else:
            self._stop_retry.pop(run_id, None)

    # -- socket --------------------------------------------------------------------------------
    def handle(self, message, conn):
        """``{"op": "control", "method", "params"}`` -> ``{"ok": true, "result": <control answer>}``.

        A request a relay forwards also carries ``relayed_for``, the id of the paired key it was sent for; one whose
        ``relayed_for`` is not a key id is refused ``request_invalid`` and not carried out."""
        if message.get('op') != 'control':
            return {'ok': False, 'error': {'code': 'unknown_op', 'op': message.get('op')}}
        method, params = message.get('method'), message.get('params')
        if not isinstance(method, str) or (params is not None and not isinstance(params, dict)):
            return {'ok': False, 'error': {'code': 'request_invalid'}}
        relay = relayed_for(message)
        if relay == RELAYED_FOR_UNREADABLE:
            return {'ok': False, 'error': {'code': 'request_invalid', 'detail': (
                'relayed_for must be the id of a paired key: a letter or digit, then letters, digits, dots, '
                'underscores or hyphens, 128 in all at most; the request was not carried out; the relay that sent '
                'it names the key, so update the relay')}}
        if peer_is_engine(conn.peer.pid):
            # The uid check passes for every engine child too (control_transport.handlers). Until
            # scopes exist (D3), a peer inside a run unit, or one whose cgroup cannot be read, gets
            # no control at all.
            return {'ok': False, 'error': {'code': 'scope_refused', 'detail': 'peer is inside a run unit'}}
        # The transport echoes the request's "id" in the reply frame; a run.list page leaves room for it.
        reserved = _wire_size(message['id']) + len(',"id":') if 'id' in message else 0
        principal = RELAYED_PEER if relay is not None else control_hooks.OWNER
        return {'ok': True, 'result': self._answer(method, params, reserved, principal)}

    # -- GUI -----------------------------------------------------------------------------------
    def gui_transport(self, method, path, body):
        """The GUI client's transport, in process: Stop, the route inventory and the O7 reads."""
        if (method, path) == ('GET', '/v1/routes'):
            return 200, json.dumps({'routes': self.route_records()}, sort_keys=True).encode()
        if method == 'POST' and path in ('/v1/runs/stop', '/v1/operator'):
            try:
                payload = json.loads(body or b'')
            except (ValueError, RecursionError):  # a body nested past the parser's limit is malformed too
                payload = None
            if not isinstance(payload, dict):
                return 400, b'{"error": "request_invalid"}'
            if path == '/v1/runs/stop':
                answer = self.call('run.stop', {'run_id': payload.get('run_id')})
                return 200, json.dumps(answer, sort_keys=True).encode()
            host = self._plugins if hasattr(self, '_plugins') else getattr(self, 'plugins', None)
            if host is None:
                return 503, b'{"error": "unavailable: no plugin host is composed"}'
            status, answer = host.operator(payload)
            return status, json.dumps(answer, sort_keys=True).encode()
        return 404, b'{"error": "not_found"}'


def admit_peer(cred):
    """Asked by the socket at accept, before a slot: a peer inside a run unit is closed at once (ADV1-4)."""
    return not peer_is_engine(cred.pid)


def is_stop_request(message):
    return message.get('op') == 'control' and message.get('method') == 'run.stop'


def relayed_for(message):
    """The paired key a request was forwarded for (its ``relayed_for``), or None for a request of this machine (no
    such member). A member that is there but is not a key id gives ``RELAYED_FOR_UNREADABLE``: never this machine."""
    if RELAYED_FOR not in message:
        return None
    value = message[RELAYED_FOR]
    if type(value) is str and _RELAYED_FOR_SHAPE.fullmatch(value):
        return value
    return RELAYED_FOR_UNREADABLE


def control_server(directory, handler, loaded):
    """The owner-only control socket as the daemon serves it, its Stop connections set by the settings in force
    (``loaded``, from ``settings.load``): ``STOP_RESERVE_ROWS`` in all, of those some only for this machine's Stop,
    and at most so many at once for one paired key, named by ``relayed_for``. No connection holds a slot before
    its whole first request is read: it must be whole within ``STOP_SILENT_ROW``, a first request larger than
    ``READING_FRAME_ROW`` is read on an ordinary slot, and between requests a connection may wait
    ``CONTROL_IDLE_ROW``. The reading stage holds at most ``READING_MAX_ROW`` connections; a value above the soft
    descriptor limit less ``DESCRIPTOR_MARGIN`` is refused here, with words naming the row and the limit."""
    reading_max = _in_force(loaded, READING_MAX_ROW)
    soft = _soft_descriptor_limit()
    if soft is not None and reading_max > soft - DESCRIPTOR_MARGIN:
        raise ValueError(f"{READING_MAX_ROW} = {reading_max} is more than this daemon may hold open: its soft limit of "
                         f"open descriptors is {soft}, and {DESCRIPTOR_MARGIN} of them are kept for its own files; "
                         f"set {READING_MAX_ROW} to {max(soft - DESCRIPTOR_MARGIN, 0)} or less in the settings file, "
                         f"or raise the limit (ulimit -n) before the daemon starts; the daemon does not start")
    total, local, per_peer = (loaded[name] for name in STOP_RESERVE_ROWS)
    return _lazy('UnixControlServer')(
        directory, handler, admit=admit_peer, priority=is_stop_request, peer_of=relayed_for,
        reserved_connections=total, reserved_local=local, reserved_per_peer=per_peer,
        reserved_names=STOP_RESERVE_ROWS, reserved_timeout_s=loaded[STOP_SILENT_ROW] / 1000,
        first_request_timeout_s=loaded[STOP_SILENT_ROW] / 1000, idle_timeout_s=_in_force(loaded, CONTROL_IDLE_ROW) / 1000,
        reading_frame_bytes=_in_force(loaded, READING_FRAME_ROW), reading_max=reading_max,
        reading_max_name=READING_MAX_ROW, listen_backlog=_in_force(loaded, LISTEN_BACKLOG_ROW))


def _soft_descriptor_limit():
    """This process's soft limit of open descriptors, or None where it has none or it cannot be read."""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError, ValueError):
        return None
    return None if soft == resource.RLIM_INFINITY or soft < 0 else soft


def _in_force(loaded, name):
    """The value in force of the row ``name``; a mapping handed past the settings reader without it gets the row's
    shipped first value."""
    try:
        return loaded[name]
    except KeyError:
        return _lazy('settings_file').DECLARED[name].default


def peer_is_engine(pid):
    """True when the peer is inside a ``recursion-run-*`` unit, or its cgroup cannot be read."""
    if not isinstance(pid, int) or pid <= 0:
        return True
    try:
        text = Path(f'/proc/{pid}/cgroup').read_text()
    except OSError:
        return True
    return 'recursion-run-' in text
