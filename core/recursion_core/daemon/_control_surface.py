"""DaemonControl surface dispatcher for socket, CLI, and loopback GUI calls."""
from __future__ import annotations

import json
import os
from pathlib import Path
import threading
import time

from recursion_core.control import hooks as control_hooks
from recursion_core.control.registry import StaleGeneration

from . import RUN_ID, TERMINAL
from ._control_common import (
    ENDED,
    LIST_REPLY_BYTES,
    LOST_REBOOT,
    NO_BAR_EVIDENCE,
    OUTPUT_TAIL_BYTES,
    OUTPUT_TAIL_LINES,
    RELAYED_FOR_UNREADABLE,
    RELAYED_PEER,
    STOP_RETRY_BASE_S,
    STOP_RETRY_MAX_S,
    WIRED_ENGINES,
    _LIST_CACHE_BYTES,
    _LIST_CACHE_ENTRIES,
    _STATUS_CACHE_BYTES,
    _STATUS_CACHE_ENTRIES,
    _SummaryCache,
    _facade,
    _lazy,
    _live_summary,
    _observe_cached_result,
    _open_regular,
    _read_result,
    _read_summaries,
    _result_sig,
    _wire_size,
    log,
    peer_is_engine,
    relayed_for,
)
from ._control_routes import _route_unbindable, route_connection, route_unsupported
from ._flight_bridge import PreStartObserverRegistry, ServiceControlRegistry, dispatch_run_api
from ._run_observers import RunObserverRegistry, observe_run_record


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
    def register_control_method(self, method, handler, *, mutating=False):
        self._service_methods.register(method, handler, mutating=mutating)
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
        wire_fn = _facade('_wire_size', _wire_size)
        budget = self._list_reply_bytes - reserved_bytes
        used = wire_fn({k: v for k, v in answer.items() if k != 'next_after'} | {'runs': []})
        for i, run in enumerate(runs):
            if isinstance(run, dict):
                self._observe(run, full=False)
            used += wire_fn(run) + (1 if i else 0)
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
                unbindable = _route_unbindable(entry, self._breaker)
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
            data, _ = _read_result(path, _result_sig(_facade('os', os).lstat(path)))
        except (OSError, ValueError, RecursionError):
            return None
        return data if isinstance(data, dict) else None

    # Keep the unbound implementation for comparison even when the class method is replaced.
    _default_result = _result

    def _observed_result(self, run_id, *, full):
        return _observe_cached_result(
            run_id, full=full, state_dir=self._state, starter_results=self.starter.results,
            run_id_re=RUN_ID, lock=self._result_cache_lock, list_cache=self._result_cache,
            status_cache=self._status_cache, lstat_fn=_facade('os', os).lstat, read_fn=_read_summaries,
            live_summary_fn=_live_summary,
        )

    def _output(self, run_id, live):
        """The tail of the engine's stdout file: whole lines only, newest last. A read of a file."""
        if not RUN_ID.fullmatch(run_id):
            return None
        os_mod = _facade('os', os)
        tail_bytes = _facade('OUTPUT_TAIL_BYTES', OUTPUT_TAIL_BYTES)
        tail_lines = _facade('OUTPUT_TAIL_LINES', OUTPUT_TAIL_LINES)
        try:
            with _facade('_open_regular', _open_regular)(self._state / 'runs' / run_id / 'stdout.jsonl') as handle:
                size = max(0, os_mod.fstat(handle.fileno()).st_size)
                start = max(0, size - tail_bytes)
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
        cut = data.rfind(b'\n')
        whole = data if not live else data[:cut + 1]  # a last line with no newline is complete once the engine is gone
        lines = [line.decode('utf-8', 'replace') for line in whole.splitlines()[-tail_lines:]]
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
        if not isinstance(method, str) or not isinstance(params, (dict, type(None))):
            return {'ok': False, 'error': {'code': 'request_invalid'}}
        if relayed_for(message) == RELAYED_FOR_UNREADABLE:
            return {'ok': False, 'error': {'code': 'request_invalid', 'detail': (
                'relayed_for must be the id of a paired key: a letter or digit, then letters, digits, dots, '
                'underscores or hyphens, 128 in all at most; the request was not carried out; the relay that sent '
                'it names the key, so update the relay')}}
        if _facade('peer_is_engine', peer_is_engine)(conn.peer.pid):
            # The uid check passes for every engine child too (control_transport.handlers). Until
            # scopes exist (D3), a peer inside a run unit, or one whose cgroup cannot be read, gets
            # no control at all.
            return {'ok': False, 'error': {'code': 'scope_refused', 'detail': 'peer is inside a run unit'}}
        # The transport echoes the request's "id" in the reply frame; a run.list page leaves room for it.
        wire_fn = _facade('_wire_size', _wire_size)
        reserved = wire_fn(message['id']) + len(',"id":') if 'id' in message else 0
        principal = RELAYED_PEER if relayed_for(message) is not None else control_hooks.OWNER
        return {'ok': True, 'result': self._answer(method, params, reserved, principal)}

    # -- GUI -----------------------------------------------------------------------------------
    def gui_transport(self, method, path, body):
        """The GUI client's transport, in process: Stop, the route inventory and the O7 reads."""
        if (method, path) == ('GET', '/v1/routes'):
            return 200, json.dumps({'routes': self.route_records()}, sort_keys=True).encode()
        if method == 'POST' and path in ('/v1/runs/stop', '/v1/operator'):
            try:
                payload = json.loads(body or b'')
            except ValueError:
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
