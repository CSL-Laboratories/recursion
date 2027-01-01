"""Route validation, launch, and durable result publication for the daemon control API."""

from __future__ import annotations


class RoutesUnreadable(Exception):
    pass


def _json_object(pairs):
    """One JSON object. A key that appears twice is refused, at whatever depth it sits."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise adapter.RoutesUnreadable('routes file has a repeated member')
        obj[key] = value
    return obj


def load_routes(path, *, wired_engines=None):
    """Read the operator's route file: ``{"routes": {"<engine>": {...}}}``, or {} when there is none.

    Each entry is the route part of a ``recursion.route/v0`` request (model, connection, and the
    engine's own fields) plus ``deadline_s`` and an optional absolute ``binary``. Nothing is
    defaulted: an engine with no entry cannot be started. A repeated key in any object is refused.
    The file must be a regular file of ours that no one else can write. ``wired_engines`` defaults
    to ``WIRED_ENGINES``; ``compose_control`` passes ``hooks.engines.names()``.
    """
    adapter._lazy('require_launcher_platform')()  # the owner check below needs a uid
    path = adapter.Path(path)
    try:
        info = adapter.os.lstat(path)
    except FileNotFoundError:
        return {}
    if not adapter._lazy('owner_only_file')(info):
        raise adapter.RoutesUnreadable('routes file must be an operator-owned regular file, not group/other writable')
    try:
        data = adapter.json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=adapter._json_object)
    except (OSError, ValueError, RecursionError) as exc:
        raise adapter.RoutesUnreadable(f'routes file unreadable: {type(exc).__name__}') from None
    return adapter._lazy('parse_routes_data')(
        data, wired_engines=wired_engines, default_wired=adapter.WIRED_ENGINES, error_cls=adapter.RoutesUnreadable)


def route_connection(entry):
    """The connection key of a loaded route entry, or None when the entry names none."""
    try:
        return adapter._lazy('route_contract').connection_key(entry['route'])
    except (KeyError, TypeError):
        return None


def no_custody(connection_id, env_name):
    """No credential custody layer exists yet (A3). An API-key route therefore refuses to launch."""
    raise KeyError(connection_id)


def route_unsupported(entry):
    """Why the daemon will not launch a loaded route entry, or None when it may.

    Two kinds of route bring a credential the daemon has no custody layer to hand to the engine: an
    API-key route whose key comes from the user's own ``apiKeyHelper`` (``key_source: api_key_helper``),
    and a ``passthrough`` route (Bedrock, Vertex, Foundry, a gateway). The launcher's child environment
    gives the engine a home of its own and only the policy's variables, so the helper's settings and the
    cloud variables never reach it, while the user's sign-in does: the run would be carried by the
    subscription and recorded and metered as the other connection. Until custody exists both are
    refused ``launch_refused`` before anything is bound or launched. The subscription route is not
    touched, and an API-key route with ``key_source: custody`` keeps its own refusal
    (``no credential``).

    The same holds for the routes the entry would switch to. With ``limits.on_limit: fallback`` the
    route service launches the next ``limits.fallback`` route once the primary connection is at a
    limit, so an entry whose fallback list names such a route is refused whole, naming the fallback
    by its place in the list. A fallback list that is only shown to the user (``ask``, ``wait``) is
    never launched from and does not refuse the entry.
    """
    route = entry.get('route') if isinstance(entry, dict) else None
    if not isinstance(route, dict):
        return None
    reason = adapter._no_custody(route)
    if reason is not None:
        return f'no credential custody: {reason}'
    limits = route.get('limits')
    if isinstance(limits, dict) and limits.get('on_limit') == 'fallback' and isinstance(limits.get('fallback'), list):
        for place, other in enumerate(limits['fallback'], 1):
            reason = adapter._no_custody(other)
            if reason is not None:
                return f'no credential custody: fallback {place}: {reason}'
    return None


def _no_custody(route):
    """What kind of custody-less route ``route`` is, or None."""
    connection = route.get('connection') if isinstance(route, dict) else None
    if not isinstance(connection, dict):
        return None
    if connection.get('kind') == 'passthrough':
        return 'a passthrough route is not launched'
    if connection.get('key_source') == 'api_key_helper':
        return 'a key_source api_key_helper route is not launched'
    return None


def route_unbindable(entry, breaker):
    """Why no run on a loaded route entry could be bound in the breaker store: ``(code, detail)``, or None.

    A run is bound in the breaker store to its connection and its model before its engine starts,
    and a binding the store refuses stops the launch. Two things about a route make every binding
    fail. One is a connection id the store cannot key (``breaker_connection_unrepresentable``); a
    limit on such a connection could not be kept across a restart either. The other is a model the
    store cannot record (``breaker_model_unrepresentable``): one longer than 128 characters, or one
    with a space, a control character or a non-ASCII character in it. The start is refused for either
    before the route service is asked, and ``route.list`` names the same refusal as the route's
    blocker. Both read this one function, so they cannot differ. A model that is missing, empty or
    not text is not refused here: the route validator answers ``request_invalid`` for it, as before.

    As in ``route_unsupported``, the routes of a ``limits.fallback`` list count only when the daemon
    would launch from the list (``on_limit: fallback``). A list that is only shown to the user
    (``ask``, ``wait``) never refuses the entry. Every connection id that counts is looked at before
    any model, and a model in the list is named by its place in it.
    """
    route = entry.get('route') if isinstance(entry, dict) else None
    if breaker is None or not isinstance(route, dict):
        return None
    limits = route.get('limits')
    fallbacks = ()
    if isinstance(limits, dict) and limits.get('on_limit') == 'fallback' and isinstance(limits.get('fallback'), list):
        fallbacks = limits.get('fallback', ())
    for candidate in (route, *fallbacks):
        if isinstance(candidate, dict):
            conn = adapter.route_connection({'route': candidate})
            if conn is not None and not breaker.representable(conn):
                # A limit on this connection could never be kept across a restart: refuse, do not run unfenced.
                return adapter._BREAKER_CONNECTION_UNREPRESENTABLE, 'connection id'
    model = route.get('model')
    if isinstance(model, str) and model and not breaker.model_representable(model):
        return adapter._BREAKER_MODEL_UNREPRESENTABLE, 'model'
    for place, other in enumerate(fallbacks, 1):
        model = other.get('model') if isinstance(other, dict) else None
        if isinstance(model, str) and model and not breaker.model_representable(model):
            return adapter._BREAKER_MODEL_UNREPRESENTABLE, f'fallback {place}: model'
    return None


class StartRefused(Exception):
    def __init__(self, code, detail=''):
        super().__init__(f'{code}: {detail}' if detail else code)
        self.code, self.detail = code, detail


class _RecentFailures(dict):
    """The newest ``FAILURES_MAX`` refused starts by run id, oldest first. Written under the starter's lock."""
    def __setitem__(self, run_id, failure):
        self.pop(run_id, None)  # a run refused again counts as the newest
        super().__setitem__(run_id, failure)
        if len(self) > adapter.FAILURES_MAX:
            self.pop(next(iter(self)))


def _clear_result_temp(tmp):
    """Remove a stale or planted ``result.json.tmp`` so the result can be written beside it.

    A file, a FIFO or a symlink is unlinked. An empty directory is removed too: this name is never
    a directory the daemon created, and ``unlink`` refuses one. A directory that still has entries
    is left in place, and the caller keeps the result in memory. The result is durable only when
    the write that follows this succeeds.
    """
    try:
        adapter.os.unlink(tmp)
    except FileNotFoundError:
        return
    except OSError:
        info = adapter.os.lstat(tmp)
        if adapter.stat.S_ISLNK(info.st_mode) or not adapter.stat.S_ISDIR(info.st_mode):
            raise
        adapter.os.rmdir(tmp)


def _discard_opened_result_temp(tmp):
    """Remove a result temp this write opened, after that write failed.

    Leave directories and their contents intact. Cleanup is best-effort so it
    cannot mask the publication error or interrupt.
    """
    try:
        info = adapter.os.lstat(tmp)
    except OSError:
        return
    if not (adapter.stat.S_ISREG(info.st_mode) or adapter.stat.S_ISLNK(info.st_mode)):
        return
    try:
        adapter.os.unlink(tmp)
    except OSError:
        return


class RouteStarter:
    """``starter(params) -> {"cgroup"}`` for the control API.

    The route request runs on its own thread, because the adapter drives the engine until its
    result. The starter returns once the launcher recorded the unit's cgroup, or raises when the
    request ended first (a refusal, a launch failure). A start that outlives ``start_timeout_s``
    is abandoned: the launcher refuses or ends the unit if it gets there later.
    """

    supports_workspace_dir = True
    _lineage_grants = None

    def __init__(self, service, routes, daemon, state_dir, *, start_timeout_s=20.0, exit_grace_s=5.0,
                 breaker=None, breaker_unavailable=None, engine_mcp_socket=None, control_socket=None,
                 lineage=None, environ=None):
        self._service, self._routes, self._daemon = service, dict(routes), daemon
        # A failed durable breaker store refuses every start.
        self._breaker, self._breaker_unavailable = breaker, breaker_unavailable
        self._state = adapter.Path(state_dir)
        self._start_timeout_s, self._exit_grace_s = start_timeout_s, exit_grace_s
        self._engine_mcp_socket, self._control_socket = engine_mcp_socket, control_socket
        self._lineage_provider, self._lineage, self._environ = None, lineage, (dict(environ) if environ is not None else None)
        self._lock, self._active = adapter.threading.Lock(), {}
        self._result_observers = adapter.ResultObserverRegistry()
        self.failures = adapter._RecentFailures()  # run_id -> {"code", "detail"} of a start that did not launch
        self.results = {}    # run_id -> route result, when it could not be written to the run directory

    def configure_mcp(self, *, engine_mcp_socket=None, control_socket=None, lineage=None, lineage_provider=None, grants=None):
        self._lineage_provider, self._lineage_grants = lineage_provider, grants
        self._engine_mcp_socket, self._control_socket, self._lineage = engine_mcp_socket, control_socket, lineage

    def add_result_observer(self, observer): self._result_observers.add(observer)
    def remove_result_observer(self, observer): self._result_observers.remove(observer)
    def _notify_result(self, run_id, result): self._result_observers.notify(run_id, result)
    def _on_result_publish_failed(self, run_id): pass
    def _keep_unpublished_result(self, ctx): return True

    def active(self, run_id):
        with self._lock:
            return run_id in self._active

    def _route_request(self, params, clone):
        run_id, engine = params['run_id'], params['engine']
        if not adapter.RUN_ID.fullmatch(run_id):
            raise self._refuse(run_id, 'request_invalid', 'run_id')
        entry = self._routes.get(engine)
        if entry is None:
            raise self._refuse(run_id, 'route_not_configured', engine)
        contract = adapter._lazy('route_contract')
        unsupported = adapter.route_unsupported(entry)
        if unsupported is not None:
            raise self._refuse(run_id, contract.LAUNCH_REFUSED, unsupported)
        if self._breaker_unavailable is not None:
            raise self._refuse(run_id, 'breaker_store_unavailable', self._breaker_unavailable)
        unbindable = adapter.route_unbindable(entry, self._breaker)
        if unbindable is not None:
            # No run on this route could be bound in the breaker store: refuse before the route service is asked.
            raise self._refuse(run_id, *unbindable)
        raw_ws = adapter.current_start_workspace()
        ws_dir = None
        if raw_ws is not None:
            ws_dir = adapter.resolve_launch_workspace(
                raw_ws, state_dir=self._state, require_unit_safe=(adapter.os.name != 'nt'))
            if ws_dir is None:
                raise self._refuse(run_id, contract.LAUNCH_REFUSED, 'workspace_dir_invalid')
        request = {'contract': contract.CONTRACT_VERSION, 'request_id': run_id,
                   'tenant': params['tenant'], 'prompt': params['prompt'],
                   'deadline_s': entry['deadline_s'], 'route': clone(entry['route'])}
        if ws_dir is not None:
            request['workspace_dir'] = str(ws_dir)
        if (self._engine_mcp_socket is None and self._control_socket is None
                and self._lineage_provider is None and self._lineage is None):
            return request, ws_dir
        route = request['route']
        # Before the endpoint exists no caller can be bound. Leave socket collisions to the full resolver.
        if (self._lineage_grants is not None and 'recursion_core.daemon._mcp_endpoint' not in adapter.sys.modules
                and 'prepare_route_mcp_request' not in vars(adapter)
                and type(route) is dict and route.get('engine') == 'recursion_loop'
                and route.get('mcp_socket') is None and route.get('control_socket') is None
                and not (self._environ or {}).get('RECURSION_CONTROL_SOCKET')):
            if route.get('inject_mcp') is not False:
                if route.get('inject_mcp') is True and self._engine_mcp_socket:
                    route['mcp_socket'] = str(self._engine_mcp_socket)
                request['_mcp_caller_grant'] = self._lineage_grants.issue(run_id)
            return request, ws_dir
        mcp_err = adapter._lazy('prepare_route_mcp_request')(
            request, run_id=run_id, engine_mcp_socket=self._engine_mcp_socket,
            control_socket=self._control_socket, environ=self._environ,
            lineage=self._lineage_provider() if self._lineage_provider is not None else self._lineage)
        if mcp_err is not None:
            raise self._refuse(run_id, *mcp_err)
        return request, ws_dir

    def _claim_run(self, ctx):
        run_id = ctx.run_id
        with self._lock:
            if run_id not in self._active:
                self._active[run_id] = ctx
                self.failures.pop(run_id, None)
                return
        raise self._refuse(run_id, 'start_in_flight', '')  # _refuse also takes the lock

    def __call__(self, params):
        request, ws_dir = self._route_request(params, adapter._clone_json_value)
        run_id = request['request_id']
        ctx = adapter._lazy('RunContext')(run_id, breaker=self._breaker, working_directory=ws_dir)
        self._claim_run(ctx)
        try:
            adapter.threading.Thread(target=self._drive, args=(ctx, request),
                                     name=f'recursion-run-{run_id}', daemon=True).start()
        except BaseException as exc:
            # Release and record failure atomically so a retry cannot inherit this attempt's error.
            with self._lock:
                self._active.pop(run_id, None)
                if isinstance(exc, Exception):
                    self.failures[run_id] = {'code': 'worker_start_failed', 'detail': type(exc).__name__}
            if isinstance(exc, Exception):
                raise adapter.StartRefused('worker_start_failed', type(exc).__name__) from None
            raise
        return self._wait_for_launch(ctx)

    def _wait_for_launch(self, ctx, on_refused=None):
        if ctx.wait_started(self._start_timeout_s):
            return {'cgroup': ctx.cgroup}
        with ctx.changed:
            cgroup, result = ctx.cgroup, ctx.result
        if cgroup is not None:
            return {'cgroup': cgroup}
        if result is None:
            if not ctx.abandon():
                with ctx.changed:
                    cgroup = ctx.cgroup
                return {'cgroup': cgroup}  # published as the wait ran out: the run started
            with ctx.changed:
                result = ctx.result
        if on_refused is not None:
            on_refused(ctx.run_id)
        if result is None:
            raise self._refuse(ctx.run_id, 'launch_timeout', '')
        raise self._refuse(ctx.run_id, str(result.get('code') or 'engine_exited'), str(result.get('detail') or ''))

    def _refuse(self, run_id, code, detail):
        with self._lock:
            self.failures[run_id] = {'code': code, 'detail': detail}
        return adapter.StartRefused(code, detail)

    def _drive(self, ctx, request):
        self._drive_prepared(ctx, lambda: self._service.handle(request))

    def _drive_prepared(self, ctx, complete_fn):
        interrupt = result = None
        try:
            contract = adapter._lazy('route_contract')
            try:
                with adapter._lazy('bound_run')(ctx):
                    try:
                        result = complete_fn()
                    except BaseException as exc:
                        if isinstance(exc, Exception):
                            adapter.log.error('route request for %s failed (%s)', ctx.run_id, type(exc).__name__)
                        else:
                            adapter.log.error('route request for %s was ended by %s', ctx.run_id, type(exc).__name__)
                            interrupt = exc
                        result = contract.result(ctx.run_id, contract.ENGINE_ERROR,
                                                 detail=f'route failure: {type(exc).__name__}')
                self._after_route(ctx, result, interrupt)
            except BaseException as exc:
                # Interrupts in publication, finished or settle must still release and fence the child.
                if interrupt is None:
                    adapter.log.error('route request for %s was ended by %s', ctx.run_id, type(exc).__name__)
                    interrupt = exc
                if result is None:
                    result = contract.result(ctx.run_id, contract.ENGINE_ERROR,
                                             detail=f'route failure: {type(exc).__name__}')
                self._after_interrupt(ctx, result)
        finally:
            with self._lock:
                self._active.pop(ctx.run_id, None)
        if interrupt is not None:
            raise interrupt

    def _finalize_publish_outcome(self, ctx, result):
        if getattr(ctx, '_publish_ok', False) or self._keep_unpublished_result(ctx):
            if not getattr(ctx, '_result_notified', False):
                ctx._result_notified = True
                self._notify_result(ctx.run_id, result)
        elif not getattr(ctx, '_publish_failed_handled', False):
            ctx._publish_failed_handled = True
            self._on_result_publish_failed(ctx.run_id)

    def _after_route(self, ctx, result, interrupt):
        closing = getattr(self._daemon, 'closed', False)  # shutdown: the run is left to the next daemon
        if ctx.process is not None and not closing:
            ctx._publish_started = True
            ctx._publish_ok = self._record_result(ctx.run_id, result) is not False
            if self._breaker is not None and result.get('code') is not None:
                self._breaker.fault_run(ctx.run_id)  # an effect citing this run is refused (4.2)
        ctx.finished(result)
        if ctx.process is None:
            return
        if closing:
            ctx.process.close()
            return
        if interrupt is not None:
            self._settle(ctx, grace_s=0.0, reason='route_interrupted')
        self._finalize_publish_outcome(ctx, result)
        if interrupt is None:
            self._settle(ctx)

    def _after_interrupt(self, ctx, result):
        """Record, release and fence after an interrupt that landed past the route callback."""
        closing = getattr(self._daemon, 'closed', False)
        if ctx.process is not None and not closing:
            # An interrupted attempt may have consumed its handles or already committed the file.
            if not getattr(ctx, '_publish_started', False):
                try:
                    ctx._publish_started = True
                    ctx._publish_ok = self._record_result(ctx.run_id, result) is not False
                except BaseException:
                    adapter.log.error('route result for %s was not written after an interrupt', ctx.run_id)
            if not getattr(ctx, '_publish_ok', False) and self._keep_unpublished_result(ctx):
                with self._lock:
                    self.results.setdefault(ctx.run_id, result)
            try:
                self._finalize_publish_outcome(ctx, result)
            except BaseException:
                adapter.log.error('result notification for %s failed after an interrupt', ctx.run_id)
        if ctx.result is None:
            try:
                ctx.finished(result)
            except BaseException:
                adapter.log.error('route result for %s was not published after an interrupt', ctx.run_id)
        process = ctx.process
        if process is None:
            return
        try:
            # Only a returned fence proves the child stopped. An interrupt can leave `fenced` set.
            if closing or getattr(process, '_stop_returned', False):
                process.close()
            else:
                self._settle(ctx, grace_s=0.0, reason='route_interrupted')
        except BaseException:
            try:
                process.close()
            except BaseException:
                adapter.log.error('handles for %s stayed open after an interrupt', ctx.run_id)

    def _record_result(self, run_id, result):
        tmp, opened = None, False
        try:
            path = self._state / 'runs' / run_id / 'result.json'
            tmp = path.with_name('result.json.tmp')
            # Remove stale entries before opening so a planted FIFO cannot block the writer.
            adapter._clear_result_temp(tmp)
            os = adapter.os
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            opened = True
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                adapter.json.dump(result, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            opened = False
            if hasattr(os, 'O_DIRECTORY'):
                folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_CLOEXEC', 0))
                try:
                    os.fsync(folder)  # the rename is durable only once its folder is; else kept in memory below
                finally:
                    os.close(folder)
            return True
        except (OSError, TypeError, ValueError) as exc:
            adapter.log.error('route result for %s was not written (%s)', run_id, type(exc).__name__)
            with self._lock:
                self.results[run_id] = result
            return False
        finally:
            if opened:
                adapter._discard_opened_result_temp(tmp)

    def _settle(self, ctx, *, grace_s=None, reason='result_recorded'):
        """After the route result: give the engine a moment to exit, then end what is left of its tree."""
        process = ctx.process
        try:
            deadline = adapter.time.monotonic() + (self._exit_grace_s if grace_s is None else grace_s)
            while adapter.time.monotonic() < deadline:
                if getattr(self._daemon, 'closed', False):
                    return  # the daemon is shutting down; it never stops a run on its way out
                try:
                    if self._daemon.reconcile(ctx.run_id).state in adapter.TERMINAL:
                        return
                except Exception as exc:  # noqa: BLE001
                    adapter.log.error('observing %s after its result failed (%s)', ctx.run_id, type(exc).__name__)
                    break
                adapter.time.sleep(0.2)
            process.fence(reason)
            # Set only after `fence` returns. `stop` raising BaseException skips this, and the
            # recovery above asks for the stop again.
            process._stop_returned = True
        finally:
            process.close()


# Resolve collaborators through the adapter at call time, including lazy and patched bindings.
from . import control_adapter as adapter
