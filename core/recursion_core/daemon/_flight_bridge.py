"""Thread-safe daemon service control-method dispatch and route result-observer registries.

Extracted from ``control_adapter.py`` to keep ``DaemonControl`` and ``RouteStarter`` concise
while enforcing ``control_hooks`` gate admission, authorization, relayed-peer refusal, and
nested-effect checks uniformly for registered S13 service methods (such as ``flight.*``).
"""

from __future__ import annotations

import json
import os
import re
import stat
import threading
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from pathlib import Path
from types import BuiltinMethodType, MethodType

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import TERMINAL as _DAEMON_TERMINAL
from recursion_core.daemon._in_process_launcher import _find_active_launcher_handle, _is_publish_failed, in_process_run_id

log = lazy_logger(__name__)
_START_CTX = threading.local()
_HOLD_GUARD = threading.local()  # ids of runs _hold_publishing_run is re-observing on this thread
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_UNIT_PATH_SAFE = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+@,')
_DAEMON_INTERNAL_SUBDIRS = ('flight', 'runs', 'homes', 'plugins', 'breaker')
_MAX_START_KEY_WORKSPACES = 1024
_WORKSPACE_BINDING_FILE = 'workspace_binding.json'
_MAX_BINDING_BYTES = 8192
_RUN_ID_SAFE = re.compile(r'[a-zA-Z0-9_-]{1,64}')

RESERVED_CONTROL_METHODS = frozenset({
    'run.start',
    'run.status',
    'run.list',
    'run.stop',
    'route.list',
    'plugin.list',
    'plugin.status',
    'methods.list',
})


def _callback_key(fn):
    """Use only built-in identities while locked. A fresh bound method has the same receiver and function."""
    if type(fn) is MethodType:
        return id(fn.__self__), id(fn.__func__)
    if type(fn) is BuiltinMethodType and fn.__self__ is not None:
        return id(fn.__self__), fn.__name__
    return id(fn)


class _ObserverRegistry:
    """Keep callbacks alive for as long as their identity keys are registered."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._observers: dict = {}

    def add(self, observer) -> None:
        key = _callback_key(observer)
        with self._lock:
            self._observers.setdefault(key, observer)

    def remove(self, observer) -> None:
        key = _callback_key(observer)
        with self._lock:
            removed = self._observers.pop(key, None)
        del removed  # Finalizers may re-enter the registry.

    def _snapshot(self):
        with self._lock:
            return tuple(self._observers.values())


class ResultObserverRegistry(_ObserverRegistry):
    """Thread-safe registry of fail-safe background route-result observers."""

    def notify(self, run_id: str, result) -> None:
        for observer in self._snapshot():
            try:
                observer(run_id, result)
            except Exception:  # noqa: BLE001 - a result observer never disrupts route settlement
                log.debug('run result observer failed for %s', run_id, exc_info=True)


class PreStartObserverRegistry(_ObserverRegistry):
    """Thread-safe registry of fail-safe pre-start/cleanup observers for ``run.start``."""

    def notify(self, stage: str, token: str, params) -> None:
        for observer in self._snapshot():
            try:
                observer(stage, token, params)
            except Exception:  # noqa: BLE001 - a pre-start observer never disrupts daemon control
                log.debug('pre-start flight observer failed on %s', stage, exc_info=True)


def current_start_workspace() -> str | None:
    """Return the active thread's validated ``run.start`` workspace path hint, if any."""
    return getattr(_START_CTX, 'workspace', None)


def _is_link_or_reparse_path(path: Path | str) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
        or bool(getattr(info, 'st_reparse_tag', 0))
    )


def _same_or_under(candidate: str, ancestor: str) -> bool:
    c_norm = os.path.normcase(os.path.normpath(candidate))
    a_norm = os.path.normcase(os.path.normpath(ancestor))
    try:
        return os.path.commonpath([c_norm, a_norm]) == a_norm
    except ValueError:
        return False


def resolve_launch_workspace(
    raw_ws: str,
    *,
    state_dir: Path | None = None,
    require_unit_safe: bool = False,
) -> Path | None:
    """Validate and canonicalize a ``run.start`` workspace directory for production launch."""
    if not _valid_workspace_hint(raw_ws) or not os.path.isabs(raw_ws):
        return None
    if _is_link_or_reparse_path(raw_ws):
        return None
    try:
        real = os.path.realpath(os.path.abspath(raw_ws), strict=True)
        info = os.lstat(real)
    except OSError:
        return None
    if _is_link_or_reparse_path(real) or not stat.S_ISDIR(info.st_mode):
        return None
    if require_unit_safe:
        if not os.path.isabs(real) or not all(ch in _UNIT_PATH_SAFE for ch in real) or '..' in Path(real).parts:
            return None
    if state_dir is not None:
        try:
            state_real = os.path.realpath(os.path.abspath(os.fspath(state_dir)))
        except OSError:
            return None
        if os.path.normcase(real) == os.path.normcase(state_real):
            return None
        for sub in _DAEMON_INTERNAL_SUBDIRS:
            if _same_or_under(real, os.path.join(state_real, sub)):
                return None
    return Path(real)


def _valid_workspace_hint(value) -> bool:
    if type(value) is not str or not value or '\x00' in value:
        return False
    try:
        raw = value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return len(raw) <= 4096


def _extract_start_api_params(params):
    """Strip validated ``workspace_dir``/``cwd`` hints for workspace-capable starters."""
    if params is None:
        return {}, None, None
    if not isinstance(params, Mapping):
        return params, None, None
    ws_val = params.get('workspace_dir')
    cwd_val = params.get('cwd')
    if ws_val is not None and not _valid_workspace_hint(ws_val):
        return None, None, {'code': 'request_invalid', 'detail': 'workspace_dir'}
    if cwd_val is not None and not _valid_workspace_hint(cwd_val):
        return None, None, {'code': 'request_invalid', 'detail': 'cwd'}
    if ws_val is not None and cwd_val is not None and ws_val != cwd_val:
        return None, None, {'code': 'request_invalid', 'detail': 'workspace_dir_and_cwd_conflict'}
    ws_hint = ws_val if ws_val is not None else cwd_val
    api_params = {k: v for k, v in params.items() if k not in ('workspace_dir', 'cwd')}
    return api_params, ws_hint, None


def _normalize_workspace_binding(ws_hint: str | None) -> str | None:
    return None if ws_hint is None else os.path.normcase(os.path.normpath(ws_hint))


class _StartUnavailable(Exception):
    """A keyed start could not establish its durable workspace binding."""


def _find_retained_start(control, tenant: str, client_key: str) -> dict | None:
    try:
        found = control.registry.find_start(tenant, client_key)
    except Exception as exc:  # Match ControlAPI's registry error without treating it as a free key.
        raise _StartUnavailable(f'find_start:{type(exc).__name__}') from exc
    if found is not None and (not isinstance(found, Mapping) or type(found.get('run_id')) is not str):
        raise _StartUnavailable('find_start:invalid_record')
    return found


def _read_persisted_workspace_binding(state_dir: Path | None, run_id: str) -> tuple[bool, str | None]:
    """Read durable ``runs/<run_id>/workspace_binding.json``; raises ValueError if symlink/corrupt."""
    if state_dir is None or not _RUN_ID_SAFE.fullmatch(run_id):
        return False, None
    runs_dir = state_dir / 'runs'
    run_dir = runs_dir / run_id
    path = run_dir / _WORKSPACE_BINDING_FILE
    if _is_link_or_reparse_path(state_dir) or _is_link_or_reparse_path(runs_dir) or _is_link_or_reparse_path(run_dir) or _is_link_or_reparse_path(path):
        raise ValueError('workspace_binding_symlink')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        raise ValueError(f'workspace_binding_unreadable:{type(exc).__name__}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_BINDING_BYTES:
            raise ValueError('workspace_binding_invalid_file')
        raw = os.read(fd, _MAX_BINDING_BYTES + 1)
    except OSError as exc:
        raise ValueError(f'workspace_binding_unreadable:{type(exc).__name__}') from None
    finally:
        os.close(fd)
    if len(raw) > _MAX_BINDING_BYTES:
        raise ValueError('workspace_binding_too_large')
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError('workspace_binding_corrupt') from None
    if not isinstance(doc, dict) or doc.get('run_id') != run_id:
        raise ValueError('workspace_binding_mismatch')
    ws_val = doc.get('workspace_dir')
    if ws_val is not None and type(ws_val) is not str:
        raise ValueError('workspace_binding_value_invalid')
    return True, ws_val


def _ensure_private_subdir(parent: Path, name: str) -> Path | None:
    if _is_link_or_reparse_path(parent) or not parent.is_dir():
        return None
    target = parent / name
    if not os.path.lexists(target):
        try:
            os.mkdir(target, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return None
    if _is_link_or_reparse_path(target):
        return None
    try:
        info = os.lstat(target)
        if not stat.S_ISDIR(info.st_mode):
            return None
        if os.name != 'nt' and (info.st_mode & 0o077):
            os.chmod(target, 0o700)
    except OSError:
        return None
    return target


def _write_persisted_workspace_binding(state_dir: Path | None, run_id: str, norm_ws: str | None) -> bool:
    """Persist ``runs/<run_id>/workspace_binding.json`` atomically so retries survive restarts/eviction."""
    if norm_ws is None:
        return True  # absence of file encodes unbound (None) without creating extra files
    if state_dir is None or not _RUN_ID_SAFE.fullmatch(run_id):
        return False
    doc = {'run_id': run_id, 'workspace_dir': norm_ws}
    payload = (json.dumps(doc, ensure_ascii=False, sort_keys=True) + '\n').encode('utf-8')
    if len(payload) > _MAX_BINDING_BYTES:
        return False
    runs_dir = _ensure_private_subdir(state_dir, 'runs')
    if runs_dir is None:
        return False
    run_dir = _ensure_private_subdir(runs_dir, run_id)
    if run_dir is None:
        return False
    path = run_dir / _WORKSPACE_BINDING_FILE
    if _is_link_or_reparse_path(path):
        return False
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        tmp = run_dir / f'.{_WORKSPACE_BINDING_FILE}.tmp-{uuid.uuid4().hex}'
        fd = os.open(tmp, flags, 0o600)
    except OSError:
        return False
    try:
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if not written:
                    raise OSError('short workspace binding write')
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        tmp = None
        if hasattr(os, 'O_DIRECTORY'):
            dfd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_CLOEXEC', 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        return True
    except OSError:
        return False
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _workspace_tables(control) -> tuple[dict, OrderedDict]:
    inflight = getattr(control, '_start_key_inflight', None)
    if not isinstance(inflight, dict):
        inflight = {}
        control._start_key_inflight = inflight
    cache = getattr(control, '_start_key_workspaces', None)
    if not isinstance(cache, OrderedDict):
        cache = OrderedDict()
        control._start_key_workspaces = cache
    return inflight, cache


def _lookup_run_workspace_locked(control, cache: OrderedDict, run_id: str) -> tuple[bool, str | None]:
    """Return ``(ok, bound_ws)`` for a retained ``run_id``; ``ok=False`` on corrupt binding."""
    if run_id in cache:
        cache.move_to_end(run_id)
        return True, cache[run_id]
    state_dir = getattr(control, '_state', None)
    try:
        found, bound_ws = _read_persisted_workspace_binding(state_dir, run_id)
    except ValueError:
        return False, None
    _trim_workspace_cache_locked(control, cache, incoming=1)
    cache[run_id] = bound_ws if found else None
    return True, bound_ws if found else None


def _trim_workspace_cache_locked(control, cache: OrderedDict, *, incoming: int = 0) -> None:
    while len(cache) + incoming > _MAX_START_KEY_WORKSPACES:
        cache.popitem(last=False)


def _reserve_start_key_workspace(
    control, params, ws_hint: str | None,
) -> tuple[tuple[str, str] | None, str | None, dict | None]:
    """Check retained/in-flight keyed start workspace bindings and reserve this start atomically."""
    if not isinstance(params, Mapping):
        return None, None, None
    if not set(params).issubset({'tenant', 'engine', 'prompt', 'client_key'}):
        return None, None, None
    if not all(type(params.get(k)) is str and params.get(k) for k in ('tenant', 'engine', 'prompt')):
        return None, None, None
    tenant, client_key = params['tenant'], params.get('client_key')
    if type(client_key) is not str:
        return None, None, None
    norm_ws = _normalize_workspace_binding(ws_hint)
    key = (tenant, client_key)
    with control._starts_lock:
        inflight, cache = _workspace_tables(control)
        active = inflight.get(key)
        if active is not None:
            active_ws, count = active
            if active_ws != norm_ws:
                return None, None, {'code': 'request_invalid', 'detail': 'client_key_reused'}
            inflight[key] = (active_ws, count + 1)
            return key, norm_ws, None
        try:
            prior = _find_retained_start(control, tenant, client_key)
        except _StartUnavailable as exc:
            return None, None, {'code': 'registry_unavailable', 'detail': str(exc)}
        if prior is not None:
            ok, bound_ws = _lookup_run_workspace_locked(control, cache, prior['run_id'])
            if not ok or bound_ws != norm_ws:
                return None, None, {'code': 'request_invalid', 'detail': 'client_key_reused'}
        inflight[key] = (norm_ws, 1)
        return key, norm_ws, None


def _call_bound_start(control, params, norm_ws: str) -> dict:
    """Bind a new run before ControlAPI commits its launch intent, even if the starter later fails."""
    from copy import copy

    api = control.api
    if not callable(getattr(api, '_new_run_id', None)):
        raise _StartUnavailable('workspace_binding_unavailable')

    def bound_run_id():
        rid = api._new_run_id()
        if not _write_persisted_workspace_binding(getattr(control, '_state', None), rid, norm_ws):
            raise _StartUnavailable('workspace_binding_unavailable')
        return rid

    # A request-local factory shares the API's locks, registry and run tables. The API
    # calls it only for a fresh key, under its per-key lock, after argument validation.
    scoped = copy(api)
    scoped._new_run_id = bound_run_id
    return scoped.call('run.start', params)


def _finalize_start_key_workspace(control, key: tuple[str, str] | None, norm_ws: str | None) -> None:
    """Release the reservation. Only bindings read from durable state enter the cache."""
    if key is None:
        return
    with control._starts_lock:
        inflight, _ = _workspace_tables(control)
        active = inflight.get(key)
        if active is not None:
            _, count = active
            if count <= 1:
                inflight.pop(key)
            else:
                inflight[key] = (norm_ws, count - 1)


def _observe_started_run(control, run: dict) -> None:
    """Fast observation path for newly started in-process runs before any disk output exists."""
    rid = run.get('run_id')
    if (
        isinstance(rid, str)
        and in_process_run_id(run.get('cgroup')) == rid
        and control.starter.results.get(rid) is None
    ):
        row = control._row(rid)
        if row is not None and row is not False and row.state not in (*_DAEMON_TERMINAL, 'unknown'):
            _ln, handle = _find_active_launcher_handle(control.daemon, rid)
            if handle is not None and not handle._result_written and not handle.has_written_output:
                run['observed'] = {
                    'state': row.state, 'detail': row.detail, 'unit': row.unit,
                    'stop_requested': row.stop_requested,
                }
                return
    _observe_run(control, run, full=True)


def _observe_run(control, run: dict, *, full: bool) -> None:
    """``control._observe`` followed by the in-process publishing hold (``run.status`` and ``run.list``)."""
    control._observe(run, full=full)
    _hold_publishing_run(control, run, run.get('run_id'), full=full)


def _late_outcome(control, rid: str, obs: dict) -> bool:
    """A result written, or the daemon row changed (publish failed, stop requested), since ``obs`` was taken."""
    result_fn = getattr(control, '_result', None)
    try:
        if callable(result_fn):
            late = result_fn(rid)
        else:
            results = getattr(getattr(control, 'starter', None), 'results', None)
            late = results.get(rid) if isinstance(results, Mapping) else None
    except Exception:  # noqa: BLE001 - an unreadable result keeps the observed end
        late = None
    if late is not None:
        return True
    row_fn = getattr(control, '_row', None)
    try: row = row_fn(rid) if callable(row_fn) else None
    except Exception: row = None  # noqa: BLE001
    if row is None or row is False:
        return False
    seen = (obs.get('state'), obs.get('detail'), obs.get('stop_requested'))
    return (getattr(row, 'state', None), getattr(row, 'detail', None), getattr(row, 'stop_requested', None)) != seen


def _is_inproc_view(run: dict, rid, obs) -> bool:
    """An in-process run: its cgroup names it, or (a ``cgroup=None`` launch intent) its observed unit does."""
    if in_process_run_id(run.get('cgroup')) == rid:
        return True
    return run.get('cgroup') is None and isinstance(obs, dict) and in_process_run_id(obs.get('unit')) == rid


def _mark_publishing(run: dict, rid: str, obs) -> None:
    run.pop('recorded_state', None)
    run['state'] = 'running'
    if isinstance(obs, dict):
        obs['state'], obs['detail'] = 'running', 'in_process_publishing'
    else:
        run['observed'] = {'state': 'running', 'detail': 'in_process_publishing',
                           'unit': f'/in-process/recursion-run-{rid}.service', 'stop_requested': False}


def _hold_publishing_run(control, run: dict, rid, *, full: bool = True) -> None:
    """``_finalize_run`` marks the daemon row terminated just before the route worker publishes the result;
    while that worker is still active and no result exists, the run is still publishing, never ended. Once the
    worker is gone, a result or row change that landed after the observation is re-observed, exactly once."""
    if not isinstance(rid, str):
        return
    obs = run.get('observed')
    daemon = getattr(control, 'daemon', None) or getattr(control, '_daemon', None) or getattr(getattr(control, 'starter', None), '_daemon', None)
    starter = getattr(control, 'starter', None)
    is_pub_fn = getattr(starter, 'is_inproc_publishing', None)
    if callable(is_pub_fn):
        try: is_pub = is_pub_fn(rid) is True  # strict: a Mock starter's truthy child Mock is not True
        except Exception: is_pub = False  # noqa: BLE001 - an unreadable starter keeps the observed state
        if is_pub:  # Dekker order: check is_pub before sticky failure; writer sets sticky failure first
            had_result = run.pop('result', None) is not None
            if isinstance(run.get('output'), dict) and 'complete' in run['output']:
                run['output']['complete'] = False
            ended = run.get('state') == 'ended' or (isinstance(obs, dict) and obs.get('state') == 'terminated')
            if (ended or had_result) and not (isinstance(obs, dict) and obs.get('stop_requested')):
                _mark_publishing(run, rid, obs)
            return
    try: sticky_failed = _is_publish_failed(daemon, rid) is True
    except Exception: sticky_failed = False  # noqa: BLE001
    if (isinstance(obs, dict) and obs.get('detail') == 'result_publish_failed') or sticky_failed:
        run.pop('result', None)
        if run.get('state') != 'ended':
            run.setdefault('recorded_state', run.get('state'))
            run['state'] = 'ended'
        if isinstance(obs, dict):
            obs['state'], obs['detail'] = 'terminated', 'result_publish_failed'
        else:
            run['observed'] = {'state': 'terminated', 'detail': 'result_publish_failed',
                               'unit': f'/in-process/recursion-run-{rid}.service', 'stop_requested': False}
        return
    if not (_is_inproc_view(run, rid, obs) and run.get('result') is None and run.get('state') == 'ended'
            and run.get('recorded_state') in ('running', 'starting')):
        return
    if not (isinstance(obs, dict) and obs.get('state') == 'terminated' and obs.get('detail') == 'in_process_ended'
            and not obs.get('stop_requested')):
        return
    if not callable(is_pub_fn):  # a starter without is_inproc_publishing: an active route worker is still publishing
        active_fn = getattr(starter, 'active', None)
        try: publishing = callable(active_fn) and active_fn(rid) is True
        except Exception: publishing = False  # noqa: BLE001 - an unreadable starter keeps the observed end
        if publishing:
            _mark_publishing(run, rid, obs)
            if isinstance(run.get('output'), dict) and 'complete' in run['output']:
                run['output']['complete'] = False
            return
    guard = getattr(_HOLD_GUARD, 'runs', None)
    if guard is None:
        guard = _HOLD_GUARD.runs = set()
    if id(run) in guard or not _late_outcome(control, rid, obs):
        return
    guard.add(id(run))  # re-observed once: a nested hold from ``control._observe`` never recurses here
    try:
        run['state'] = run.pop('recorded_state')
        control._observe(run, full=full)
    finally:
        guard.discard(id(run))


def dispatch_run_api(control, method: str, params) -> dict:
    """Execute ``control.api.call`` with pre-start workspace hooks, observation, and flight notifications."""
    if method != 'run.start':
        call_params = dict(params) if isinstance(params, Mapping) else ({} if params is None else params)
        answer = control.api.call(method, call_params)
        if isinstance(answer.get('run'), dict):
            _observe_started_run(control, answer['run'])
        if isinstance(answer.get('runs'), list):
            for run in answer['runs']:
                if isinstance(run, dict):
                    _observe_run(control, run, full=False)
        if method in ('run.status', 'run.stop'):
            control._run_observers.notify(method, params, answer)
            control._flight_observers.notify(method, params, answer)
        return answer

    has_ws_key = isinstance(params, Mapping) and ('workspace_dir' in params or 'cwd' in params)
    supports_ws = bool(getattr(control.starter, 'supports_workspace_dir', False))
    if has_ws_key and not supports_ws:
        # Preserve strict ControlAPI contract when no workspace-capable starter is wired.
        api_params, ws_hint = dict(params), None
    else:
        api_params, ws_hint, err = _extract_start_api_params(params)
        if err is not None:
            return err
    token = None
    prev_ws = current_start_workspace()
    reserved_key, reserved_ws, key_err = _reserve_start_key_workspace(control, api_params, ws_hint)
    if key_err is not None:
        return key_err
    try:
        _START_CTX.workspace = ws_hint
        if ws_hint is not None:
            token = f'st-{uuid.uuid4().hex}'
            control._flight_pre_start_observers.notify('before', token, params)
        # The API writes the launch intent before the starter knows the run. reconcile() must not
        # read that gap as a start that never reached a unit (ADV1-8).
        with control._starts_lock:
            control._starts_in_flight += 1
        try:
            if reserved_key is not None and reserved_ws is not None:
                answer = _call_bound_start(control, api_params, reserved_ws)
            else:
                answer = control.api.call(method, api_params)
        except _StartUnavailable as exc:
            answer = {'code': 'registry_unavailable', 'detail': str(exc)}
        finally:
            with control._starts_lock:
                control._starts_in_flight -= 1
        if answer.get('code') == 'start_failed':
            failure = control.starter.failures.get(answer.get('run_id'))
            if failure is not None:
                answer['start_error'] = dict(failure)
        if isinstance(answer.get('run'), dict):
            _observe_started_run(control, answer['run'])
        if isinstance(answer.get('runs'), list):
            for run in answer['runs']:
                if isinstance(run, dict):
                    _observe_run(control, run, full=False)
        control._run_observers.notify(method, params, answer)
        control._flight_observers.notify(method, params, answer)
        return answer
    finally:
        try:
            _finalize_start_key_workspace(control, reserved_key, reserved_ws)
        finally:
            try:
                if token is not None:
                    control._flight_pre_start_observers.notify('after', token, params)
            finally:
                _START_CTX.workspace = prev_ws


class ServiceControlRegistry:
    """Thread-safe registry and authorized dispatcher for S13 service control methods."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handlers: dict[str, tuple] = {}  # method -> (handler, mutating, identity)

    def register(self, method: str, handler, *, mutating: bool = False) -> None:
        if type(method) is not str or not method or method in RESERVED_CONTROL_METHODS:
            raise ValueError('control method name invalid or reserved')
        if not callable(handler):
            raise TypeError('control method handler must be callable')
        entry = (handler, bool(mutating), _callback_key(handler))
        with self._lock:
            previous = self._handlers.get(method)
            self._handlers[method] = entry
        del previous

    def unregister(self, method: str, handler=None) -> None:
        if type(method) is not str:
            return
        key = _callback_key(handler)
        with self._lock:
            entry = self._handlers.get(method)
            if entry is not None and (handler is None or entry[2] == key):
                del self._handlers[method]
        del entry

    def names(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._handlers))

    def _lookup(self, method):
        if type(method) is not str:
            return None
        with self._lock:
            return self._handlers.get(method)

    @staticmethod
    def _pending_detail(hooks, method) -> str | None:
        if hooks is None or type(method) is not str:
            return None
        for svc in getattr(hooks, '_services', ()):
            declared = getattr(svc, 'control_methods', None)
            if declared is not None and method in declared:
                return 'daemon_closing' if getattr(svc, '_stopping', False) else 'service_starting'
        return None

    def dispatch(
        self,
        hooks,
        method,
        params,
        principal,
        *,
        enter_gate: bool,
        authorize: bool,
        relayed_peer,
    ) -> dict | None:
        """Dispatch ``method`` if registered or declared by a service; return None otherwise."""
        entry = self._lookup(method)
        if entry is not None:
            handler, mutating, _ = entry
            pending_detail = 'service_starting'
        else:
            pending_detail = self._pending_detail(hooks, method)
            if pending_detail is None:
                return None
            handler, mutating = None, False

        if principal is relayed_peer or (principal is not None and not isinstance(principal, control_hooks.Principal)):
            return {'code': 'scope_refused', 'detail': 'relayed'}
        eff = control_hooks.OWNER if principal is None else principal
        if enter_gate and hooks is not None:
            if not hooks.gate.enter():
                return {'code': 'unavailable', 'detail': 'daemon_closing'}
        try:
            if authorize and hooks is not None:
                refusal = hooks.authorize(eff, method, params)
                if refusal is not None:
                    return dict(refusal)
            if mutating and hooks is not None and hooks.methods.command_open():
                return {'code': 'request_invalid', 'detail': 'nested_effect'}
            if handler is None:
                return {'code': 'unavailable', 'detail': pending_detail}
            try:
                answer = handler(method, {} if params is None else params)
            except Exception as exc:  # noqa: BLE001 - a handler failure never crashes daemon control
                log.error('control method %s failed (%s)', method, type(exc).__name__)
                return {'code': 'unavailable', 'detail': f'handler:{type(exc).__name__}'}
            if not isinstance(answer, dict) or not isinstance(answer.get('code'), str) or not answer.get('code'):
                return {'code': 'unavailable', 'detail': 'handler:invalid_answer'}
            return answer
        finally:
            if enter_gate and hooks is not None:
                hooks.gate.leave()
