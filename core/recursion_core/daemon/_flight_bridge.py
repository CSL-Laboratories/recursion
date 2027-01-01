"""Daemon service dispatch, run observation and workspace binding for flight observers."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import sys
import threading
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from pathlib import Path

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import TERMINAL as _DAEMON_TERMINAL
from recursion_core.daemon._in_process_launcher import _find_active_launcher_handle, _is_publish_failed, in_process_run_id
from recursion_core.daemon._run_observers import ObserverList

log = lazy_logger(__name__)
_START_CTX = threading.local()
_HOLD_GUARD = threading.local()  # ids of runs _hold_publishing_run is re-observing on this thread
_START_HOLD = threading.local()  # ``held``: the _Held of the start this thread is making
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_UNIT_PATH_SAFE = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+@,')
_DAEMON_INTERNAL_SUBDIRS = ('flight', 'runs', 'homes', 'plugins', 'breaker')
_MAX_START_KEY_WORKSPACES = 1024
_WORKSPACE_BINDING_FILE = 'workspace_binding.json'
_MAX_BINDING_BYTES = 8192
_RUN_ID_SAFE = re.compile(r'[a-zA-Z0-9_-]{1,64}')

RESERVED_CONTROL_METHODS = frozenset({
    'run.start', 'run.status', 'run.list', 'run.stop',
    'route.list', 'plugin.list', 'plugin.status', 'methods.list',
})


class ResultObserverRegistry(ObserverList):
    """Thread-safe registry of fail-safe background route-result observers."""

    def _failed(self, args) -> None:
        log.debug('run result observer failed for %s', args[0], exc_info=True)

    def notify(self, run_id: str, result) -> None:
        self._deliver(run_id, result)


class PreStartObserverRegistry(ObserverList):
    """Thread-safe registry of fail-safe pre-start/cleanup observers for ``run.start``."""

    def _failed(self, args) -> None:
        log.debug('pre-start flight observer failed on %s', args[0], exc_info=True)

    def notify(self, stage: str, token: str, params) -> None:
        self._deliver(stage, token, params)


def current_start_workspace() -> str | None:
    """Return the active thread's validated ``run.start`` workspace path hint, if any."""
    return getattr(_START_CTX, 'workspace', None)


def _is_link_or_reparse_path(path: Path | str) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
            or bool(getattr(info, 'st_reparse_tag', 0)))


def _spelled_under(candidate: str, ancestor: str) -> bool:
    try:
        return os.path.commonpath([candidate, ancestor]) == ancestor
    except ValueError:
        return False


def _same_or_under(candidate: str, ancestor: str) -> bool:
    """Whether ``candidate`` is ``ancestor`` or lies in it. At least one of the two is a folder that exists."""
    c_norm = os.path.normcase(os.path.normpath(candidate))
    a_norm = os.path.normcase(os.path.normpath(ancestor))
    return _spelled_under(c_norm, a_norm) or (sys.platform == 'darwin' and _darwin_same_or_under(c_norm, a_norm))


def _darwin_same_or_under(candidate: str, ancestor: str) -> bool:
    """Ask the volume: APFS reads names with or without case, and realpath keeps the spelling it was given."""
    try:
        try:
            own = os.stat(ancestor)
        except (FileNotFoundError, NotADirectoryError):
            return False  # nothing lies in a folder that is not there, under any spelling
        path = candidate
        while not os.path.samestat(os.stat(path), own):
            parent = os.path.dirname(path)
            if parent == path:
                return False
            path = parent
        return True
    except OSError:  # the volume does not say: refuse every spelling that some volume reads as the same name
        import unicodedata
        folded = [unicodedata.normalize('NFD', unicodedata.normalize('NFD', path).casefold())
                  for path in (candidate, ancestor)]
        return _spelled_under(*folded)


def resolve_launch_workspace(raw_ws: str, *, state_dir: Path | None = None,
                             require_unit_safe: bool = False) -> Path | None:
    """Validate and canonicalize a ``run.start`` workspace directory for production launch."""
    if not _valid_workspace_hint(raw_ws) or not os.path.isabs(raw_ws):
        return None
    absolute = os.path.abspath(raw_ws)  # lstat of ``link/`` or ``link/.`` answers for its target
    if _is_link_or_reparse_path(absolute):
        return None
    try:
        real = os.path.realpath(absolute, strict=True)
        info = os.lstat(real)
    except OSError:
        return None
    if _is_link_or_reparse_path(real) or not stat.S_ISDIR(info.st_mode):
        return None
    if require_unit_safe and (not os.path.isabs(real) or not all(ch in _UNIT_PATH_SAFE for ch in real)
                              or '..' in Path(real).parts):
        return None
    if state_dir is not None:
        try:
            state_real = os.path.realpath(os.path.abspath(os.fspath(state_dir)))
        except OSError:
            return None
        if _same_or_under(real, state_real) and _same_or_under(state_real, real):  # each in the other: one folder
            return None
        for sub in _DAEMON_INTERNAL_SUBDIRS:
            if _same_or_under(real, os.path.join(state_real, sub)):
                return None
    return Path(real)


def _valid_workspace_hint(value) -> bool:
    if type(value) is not str or not value or len(value) > 4096 or '\x00' in value:
        return False
    try:
        return value.isascii() or len(value.encode('utf-8')) <= 4096
    except UnicodeEncodeError:
        return False


def _extract_start_api_params(params):
    """Strip validated ``workspace_dir``/``cwd`` hints for workspace-capable starters."""
    if params is None:
        return {}, None, None
    if type(params) is not dict and not isinstance(params, Mapping):
        return params, None, None
    ws_val, cwd_val = params.get('workspace_dir'), params.get('cwd')
    if ws_val is not None and not _valid_workspace_hint(ws_val):
        return None, None, {'code': 'request_invalid', 'detail': 'workspace_dir'}
    if cwd_val is not None and not _valid_workspace_hint(cwd_val):
        return None, None, {'code': 'request_invalid', 'detail': 'cwd'}
    if ws_val is not None and cwd_val is not None and ws_val != cwd_val:
        return None, None, {'code': 'request_invalid', 'detail': 'workspace_dir_and_cwd_conflict'}
    ws_hint = ws_val if ws_val is not None else cwd_val
    # Filtering both aliases directly keeps the smaller result from retaining the full request's capacity.
    if type(params) is dict and (ws_val is None or cwd_val is None):
        api_params = params.copy()
        api_params.pop('workspace_dir', None)
        api_params.pop('cwd', None)
    else:
        api_params = {k: v for k, v in params.items() if k not in ('workspace_dir', 'cwd')}
    return api_params, ws_hint, None


def _normalize_workspace_binding(ws_hint: str | None) -> str | None:
    return None if ws_hint is None else os.path.normcase(os.path.normpath(ws_hint))


def _read_retained_start(control, tenant: str, client_key: str) -> dict | None:
    """The run retained for this key, or None. A registry that cannot be read raises its own error."""
    finder = getattr(getattr(control, 'registry', None), 'find_start', None)
    if not callable(finder):
        return None
    found = finder(tenant, client_key)
    return found if isinstance(found, Mapping) and isinstance(found.get('run_id'), str) else None


def _find_retained_start(control, tenant: str, client_key: str) -> dict | None:
    try:
        return _read_retained_start(control, tenant, client_key)
    except Exception:  # noqa: BLE001 - let ControlAPI report registry_unavailable
        return None


def _registry_has_run(control, run_id: str) -> bool:
    getter = getattr(getattr(control, 'registry', None), 'get', None)
    try:
        return callable(getter) and getter(run_id) is not None
    except Exception:  # noqa: BLE001
        return True


def _read_persisted_workspace_binding(state_dir: Path | None, run_id: str) -> tuple[bool, str | None]:
    """Read durable ``runs/<run_id>/workspace_binding.json``; raises ValueError if symlink/corrupt."""
    if state_dir is None or not _RUN_ID_SAFE.fullmatch(run_id):
        return False, None
    runs_dir = state_dir / 'runs'
    run_dir = runs_dir / run_id
    path = run_dir / _WORKSPACE_BINDING_FILE
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False, None
    except OSError as exc:  # a run whose binding cannot be read is not an unbound run
        raise ValueError(f'workspace_binding_unreadable:{type(exc).__name__}') from None
    if (_is_link_or_reparse_path(state_dir) or _is_link_or_reparse_path(runs_dir)
            or _is_link_or_reparse_path(run_dir) or _is_link_or_reparse_path(path)):
        raise ValueError('workspace_binding_symlink')
    # O_NONBLOCK: the open of a FIFO waits for a writer, and the caller holds the lock every start takes.
    flags = (os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_CLOEXEC', 0))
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
    from recursion_core.control._integrity import loads as strict_loads  # of two "workspace_dir" the last would win
    try:
        doc = strict_loads(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise ValueError('workspace_binding_corrupt') from None
    if not isinstance(doc, dict) or doc.get('run_id') != run_id:
        raise ValueError('workspace_binding_mismatch')
    ws_val = doc.get('workspace_dir')
    if ws_val is not None and type(ws_val) is not str:
        raise ValueError('workspace_binding_value_invalid')
    return True, ws_val


def _ensure_private_subdir(parent: Path, name: str) -> Path | None:
    try:
        if _is_link_or_reparse_path(parent) or not parent.is_dir():
            return None
    except OSError:  # is_dir raises for a folder this process may not look into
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
    run_dir = state_dir
    for name in ('runs', run_id):
        run_dir = _ensure_private_subdir(run_dir, name)
        if run_dir is None:
            return False
    path = run_dir / _WORKSPACE_BINDING_FILE
    if _is_link_or_reparse_path(path):
        return False
    tmp = run_dir / f'.{_WORKSPACE_BINDING_FILE}.tmp-{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex[:8]}'
    payload = (json.dumps({'run_id': run_id, 'workspace_dir': norm_ws}) + '\n').encode('utf-8')
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(tmp, flags, 0o600)
        try:
            view = memoryview(payload)
            while (written := os.write(fd, view)) < len(view):
                if written <= 0:  # no progress is an error, never an endless loop under the lock every start takes
                    raise OSError(errno.EIO, 'short write')
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        if hasattr(os, 'O_DIRECTORY'):
            dfd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_CLOEXEC', 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        return True
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(exc, OSError):
            return False
        raise


class _Held:
    """What one start has to give back. Each field changes in one line with the count it stands for, and that line
    calls nothing: an interrupt lands before it or after it, so what is noted here is exactly what is held."""

    __slots__ = ('key', 'counted')

    def __init__(self) -> None:
        self.key: tuple | None = None  # (table key, workspace) while ``_start_key_inflight`` counts this start
        self.counted = False  # while ``_starts_in_flight`` counts it


def _workspace_tables(control) -> tuple[dict, OrderedDict]:
    if not isinstance(inflight := getattr(control, '_start_key_inflight', None), dict):
        inflight = control._start_key_inflight = {}
    if not isinstance(cache := getattr(control, '_start_key_workspaces', None), OrderedDict):
        cache = control._start_key_workspaces = OrderedDict()
    return inflight, cache


def _lookup_run_workspace_locked(control, cache: OrderedDict, run_id: str) -> tuple[bool, str | None]:
    """Return ``(ok, bound_ws)`` for a retained ``run_id``; ``ok=False`` on corrupt binding."""
    if (entry := cache.get(run_id)) is not None:
        cache.move_to_end(run_id)
        return True, entry[0]
    state_dir = getattr(control, '_state', None)
    try:
        found, bound_ws = _read_persisted_workspace_binding(state_dir, run_id)
    except ValueError:
        return False, None
    bound_ws = bound_ws if found else None
    cache[run_id] = (bound_ws, True)
    _trim_workspace_cache_locked(control, cache)
    return True, bound_ws


def _trim_workspace_cache_locked(control, cache: OrderedDict) -> None:
    excess = len(cache) - _MAX_START_KEY_WORKSPACES
    if excess <= 0:
        return
    # Persisted bindings are recoverable. Find them in LRU order before mutating the table.
    evict = []
    for rid, (_ws, persisted) in cache.items():
        if persisted:
            evict.append(rid)
            if len(evict) == excess:
                break
    for rid in evict:
        cache.pop(rid, None)
    while len(cache) > _MAX_START_KEY_WORKSPACES:
        evict_id = next((rid for rid in cache if not _registry_has_run(control, rid)), None)
        if evict_id is None:
            break
        cache.pop(evict_id, None)


def _reserve_start_key_workspace(
    control, params, ws_hint: str | None,
) -> tuple[tuple[str, str] | None, str | None, dict | None]:
    """Reserve a checked binding under the lock. The caller's ``_START_HOLD.held`` covers interruptions."""
    if type(params) is dict:
        if len(params) != 4:  # all four names below are required for a keyed reservation
            return None, None, None
    elif not isinstance(params, Mapping) or not set(params).issubset({'tenant', 'engine', 'prompt', 'client_key'}):
        return None, None, None
    for name in ('tenant', 'engine', 'prompt'):
        if type(value := params.get(name)) is not str or not value:
            return None, None, None
    tenant, client_key = params['tenant'], params.get('client_key')
    if type(client_key) is not str:
        return None, None, None
    norm_ws = _normalize_workspace_binding(ws_hint)
    key = (tenant, client_key)
    held = getattr(_START_HOLD, 'held', None) or _Held()
    with control._starts_lock:
        inflight, cache = _workspace_tables(control)
        active = inflight.get(key)
        if active is not None:
            active_ws, count = active
            if active_ws != norm_ws:
                return None, None, {'code': 'request_invalid', 'detail': 'client_key_reused'}
            inflight[key], held.key = (active_ws, count + 1), (key, norm_ws)
            return key, norm_ws, None
        try:
            prior = _read_retained_start(control, tenant, client_key)
        except Exception as exc:  # noqa: BLE001 - the API reads again: a run found only then has no compared binding
            return None, None, {'code': 'registry_unavailable', 'detail': f'find_start:{type(exc).__name__}'}
        if prior is not None:
            ok, bound_ws = _lookup_run_workspace_locked(control, cache, prior['run_id'])
            if not ok or bound_ws != norm_ws:
                return None, None, {'code': 'request_invalid', 'detail': 'client_key_reused'}
        inflight[key], held.key = (norm_ws, 1), (key, norm_ws)
        return key, norm_ws, None


def _release_start_key_locked(inflight: dict, key: tuple[str, str], held: _Held) -> None:
    active = inflight.get(key)
    if active is None:
        held.key = None
    elif active[1] > 1:
        inflight[key], held.key = (active[0], active[1] - 1), None
    else:
        del inflight[key]; held.key = None


def _finalize_start_key_workspace(
    control, key: tuple[str, str] | None, norm_ws: str | None, held: _Held | None = None,
) -> None:
    """Persist binding whenever ControlAPI retained a start record (including ``start_failed``)."""
    if key is None:
        return
    tenant, client_key = key
    with control._starts_lock:
        inflight, cache = _workspace_tables(control)
        try:
            retained = _find_retained_start(control, tenant, client_key)
            if retained is not None and (rid := retained['run_id']) not in cache:
                persisted = _write_persisted_workspace_binding(getattr(control, '_state', None), rid, norm_ws)
                cache[rid] = (norm_ws, persisted)
                _trim_workspace_cache_locked(control, cache)
        finally:
            _release_start_key_locked(inflight, key, held or _Held())


def _observe_started_run(control, run: dict) -> None:
    """Fast observation path for newly started in-process runs before any disk output exists."""
    rid = run.get('run_id')
    if (isinstance(rid, str) and in_process_run_id(run.get('cgroup')) == rid
            and control.starter.results.get(rid) is None):
        row = control._row(rid)
        state = 'unknown' if row is None or row is False else row.state
        terminal = _DAEMON_TERMINAL if type(state) is str else tuple(_DAEMON_TERMINAL)
        if state not in terminal and state != 'unknown':
            _ln, handle = _find_active_launcher_handle(control.daemon, rid)
            if handle is not None and not handle._result_written and not handle.has_written_output:
                run['observed'] = {'state': row.state, 'detail': row.detail, 'unit': row.unit,
                                   'stop_requested': row.stop_requested}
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
    cgroup = run.get('cgroup')
    return in_process_run_id(cgroup) == rid or (
        cgroup is None and isinstance(obs, dict) and in_process_run_id(obs.get('unit')) == rid)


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
    starter = getattr(control, 'starter', None)
    daemon = getattr(control, 'daemon', None) or getattr(control, '_daemon', None) or getattr(starter, '_daemon', None)
    is_pub_fn = getattr(starter, 'is_inproc_publishing', None)
    if callable(is_pub_fn):
        try: is_pub = is_pub_fn(rid) is True  # strict: a Mock starter's truthy child Mock is not True
        except Exception: is_pub = False  # noqa: BLE001 - an unreadable starter keeps the observed state
        if is_pub:  # Dekker order: check is_pub before sticky failure; writer sets sticky failure first
            had_result = run.pop('result', None) is not None
            if isinstance(output := run.get('output'), dict) and 'complete' in output:
                output['complete'] = False
            ended = run.get('state') == 'ended' or (isinstance(obs, dict) and obs.get('state') == 'terminated')
            if (ended or had_result) and not (isinstance(obs, dict) and obs.get('stop_requested')):
                _mark_publishing(run, rid, obs)
            return
    try: sticky_failed = _is_publish_failed(daemon, rid) is True
    except Exception: sticky_failed = False  # noqa: BLE001
    if (isinstance(obs, dict) and obs.get('detail') == 'result_publish_failed') or sticky_failed:
        run.pop('result', None)
        if (state := run.get('state')) != 'ended':
            run.setdefault('recorded_state', state)
            run['state'] = 'ended'
        if isinstance(obs, dict):
            obs['state'], obs['detail'] = 'terminated', 'result_publish_failed'
        else:
            run['observed'] = {'state': 'terminated', 'detail': 'result_publish_failed',
                               'unit': f'/in-process/recursion-run-{rid}.service', 'stop_requested': False}
        return
    if not (run.get('result') is None and run.get('state') == 'ended'
            and run.get('recorded_state') in ('running', 'starting')):
        return
    if not (isinstance(obs, dict) and obs.get('state') == 'terminated' and obs.get('detail') == 'in_process_ended'
            and not obs.get('stop_requested') and _is_inproc_view(run, rid, obs)):
        return
    if not callable(is_pub_fn):  # a starter without is_inproc_publishing: an active route worker is still publishing
        active_fn = getattr(starter, 'active', None)
        try: publishing = callable(active_fn) and active_fn(rid) is True
        except Exception: publishing = False  # noqa: BLE001 - an unreadable starter keeps the observed end
        if publishing:
            _mark_publishing(run, rid, obs)
            if isinstance(output := run.get('output'), dict) and 'complete' in output:
                output['complete'] = False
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


def _observe_answer(control, method, params, answer, notify=True):
    if isinstance(run := answer.get('run'), dict):
        _observe_started_run(control, run)
    if isinstance(runs := answer.get('runs'), list):
        for run in runs:
            if isinstance(run, dict):
                _observe_run(control, run, full=False)
    if notify:
        control._run_observers.notify(method, params, answer)
        control._flight_observers.notify(method, params, answer)
    return answer


def dispatch_run_api(control, method: str, params) -> dict:
    """Execute ``control.api.call`` with pre-start workspace hooks, observation, and flight notifications."""
    if method != 'run.start':
        if type(params) is dict:
            call_params = params.copy()
        else:
            call_params = dict(params) if isinstance(params, Mapping) else ({} if params is None else params)
        answer = control.api.call(method, call_params)
        return _observe_answer(control, method, params, answer, method in ('run.status', 'run.stop'))

    has_ws_key = (type(params) is dict or isinstance(params, Mapping)) and ('workspace_dir' in params or 'cwd' in params)
    supports_ws = bool(getattr(control.starter, 'supports_workspace_dir', False))
    if has_ws_key and not supports_ws:
        # Preserve strict ControlAPI contract when no workspace-capable starter is wired.
        api_params, ws_hint = dict(params), None
    else:
        api_params, ws_hint, err = _extract_start_api_params(params)
        if err is not None:
            return err
    token = f'st-{uuid.uuid4().hex}' if ws_hint is not None else ''  # the token only tags pre-start observers
    prev_ws = getattr(_START_CTX, 'workspace', None)
    held = _Held()
    try:
        return _run_start(control, method, params, api_params, ws_hint, token, held, prev_ws)
    finally:  # its own cleanup can be interrupted too: what that left is given back here
        _START_CTX.workspace = prev_ws
        if held.counted:  # or reconcile() would wait for this start for good
            _count_start_out(control, held)
        if held.key is not None:  # or the key would be refused to every other workspace for good
            _finalize_start_key_workspace(control, *held.key, held)


def _count_start_out(control, held: _Held) -> None:
    with control._starts_lock:
        control._starts_in_flight, held.counted = control._starts_in_flight - 1, False


def _run_start(control, method: str, params, api_params, ws_hint, token: str, held: _Held, prev_ws) -> dict:
    _START_HOLD.held = held
    began = False
    try:
        _key, _ws, key_err = _reserve_start_key_workspace(control, api_params, ws_hint)
        if key_err is not None:
            return key_err
        began = True
        _START_CTX.workspace = ws_hint
        if ws_hint is not None:
            control._flight_pre_start_observers.notify('before', token, params)
        # The API writes the launch intent before the starter knows the run. reconcile() must not
        # read that gap as a start that never reached a unit (ADV1-8).
        try:
            with control._starts_lock:
                control._starts_in_flight, held.counted = control._starts_in_flight + 1, True
            answer = control.api.call(method, api_params)
        finally:
            if held.counted:
                _count_start_out(control, held)
        if answer.get('code') == 'start_failed':
            failure = control.starter.failures.get(answer.get('run_id'))
            if failure is not None:
                answer['start_error'] = dict(failure)
        return _observe_answer(control, method, params, answer)
    finally:
        try:
            key, workspace = held.key or (None, None)
            _finalize_start_key_workspace(control, key, workspace, held)
        finally:
            try:
                if began and ws_hint is not None:
                    control._flight_pre_start_observers.notify('after', token, params)
            finally:
                _START_CTX.workspace = prev_ws  # or this thread's next start would inherit this one's workspace


class ServiceControlRegistry:
    """Thread-safe registry and authorized dispatcher for S13 service control methods."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handlers: dict[str, tuple] = {}  # method -> (handler, mutating)

    def register(self, method: str, handler, *, mutating: bool = False) -> None:
        if type(method) is not str or not method or method in RESERVED_CONTROL_METHODS:
            raise ValueError('control method name invalid or reserved')
        if not callable(handler):
            raise TypeError('control method handler must be callable')
        with self._lock:
            self._handlers[method] = (handler, bool(mutating))

    def unregister(self, method: str, handler=None) -> None:
        with self._lock:
            entry = self._handlers.get(method)
        if entry is None or not (handler is None or entry[0] == handler):  # compared outside the lock
            return
        with self._lock:
            if self._handlers.get(method) is entry:
                self._handlers.pop(method, None)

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

    def dispatch(self, hooks, method, params, principal, *, enter_gate: bool, authorize: bool,
                 relayed_peer) -> dict | None:
        """Dispatch ``method`` if registered or declared by a service; return None otherwise."""
        entry = self._lookup(method)
        if entry is not None:
            handler, mutating = entry
            pending_detail = 'service_starting'
        else:
            pending_detail = self._pending_detail(hooks, method)
            if pending_detail is None:
                return None
            handler, mutating = None, False

        if principal is relayed_peer or (principal is not None and not isinstance(principal, control_hooks.Principal)):
            return {'code': 'scope_refused', 'detail': 'relayed'}
        eff = control_hooks.OWNER if principal is None else principal
        if enter_gate and hooks is not None and not hooks.gate.enter():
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
