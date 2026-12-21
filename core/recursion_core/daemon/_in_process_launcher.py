"""In-process engine launcher, handle, daemon run-row bridge, and KillTree hooks for ``recursion_loop``."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid
import weakref

from recursion_core.child_env import policy as _env_policy
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.routes import contract as _route_contract

from . import RUN_ID, TERMINAL, UNIT

log = logging.getLogger('recursion_core.daemon.launcher')

_ENGINE_NAME_RE = re.compile(r'[a-z][a-z0-9_]*')
IN_PROCESS_ENGINES = frozenset({'recursion_loop'})
IN_PROCESS_CGROUP_PREFIX = '/in-process/'
MAX_IN_PROCESS_OUTPUT_BYTES = 1024 * 1024 * 1024
_DAEMON_LAUNCHERS_LOCK = threading.Lock()
_DAEMON_LAUNCHERS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def is_in_process_engine(engine):
    """True when ``engine`` runs natively in-process without spawning an external CLI binary."""
    return isinstance(engine, str) and engine in IN_PROCESS_ENGINES


def _current_run_context():
    from . import launcher as _daemon_launcher
    return getattr(_daemon_launcher._current, 'ctx', None)


def _prepare_in_process_context(ctx, engine):
    if ctx.cancelled:
        raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
    if ctx.launches:
        raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
    if ctx.breaker is not None and ctx.admitted is None:
        raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'breaker_admission_missing')
    if ctx.breaker is not None and ctx.admitted is not None and not ctx.bound:
        error = ctx.breaker.bind_run(ctx.run_id, ctx.admitted[0], engine, ctx.admitted[1])
        if error is not None:
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'breaker_bind_failed:' + error)
        ctx.bound = True
        if ctx.cancelled:
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')


def _ensure_in_process_run_dir(state_dir, run_id):
    if state_dir is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return None
    try:
        st_info = os.lstat(state_dir)
        if stat.S_ISLNK(st_info.st_mode) or not stat.S_ISDIR(st_info.st_mode):
            return None
        runs_root = state_dir / 'runs'
        try:
            rr_info = os.lstat(runs_root)
        except FileNotFoundError:
            try:
                os.mkdir(runs_root, 0o700)
            except FileExistsError:
                pass
            rr_info = os.lstat(runs_root)
        if stat.S_ISLNK(rr_info.st_mode) or not stat.S_ISDIR(rr_info.st_mode):
            return None
        run_dir = runs_root / run_id
        created_fresh = False
        try:
            os.mkdir(run_dir, 0o700)
            created_fresh = True
        except FileExistsError:
            pass
        if not created_fresh:
            info = os.lstat(run_dir)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return None
            euid_fn = getattr(os, 'geteuid', None)
            if euid_fn is not None and info.st_uid != euid_fn():
                return None
        return run_dir
    except OSError:
        return None


class _BoundedOutputWriter:
    """Bounded, immediately visible JSONL delta writer for ``runs/<run_id>/stdout.jsonl``.

    When constructed with ``run_dir=None`` and ``state_dir``/``run_id`` (context-bound in-process
    launches), ``stdout.jsonl`` is created lazily on the first non-empty delta so ``run.start``
    performs zero eager disk I/O; zero-delta runs therefore omit an empty ``output`` block until
    a delta arrives.
    """

    def __init__(self, run_dir=None, *, state_dir=None, run_id=None, max_bytes=MAX_IN_PROCESS_OUTPUT_BYTES):
        self._lock, self._max_bytes, self._fd, self._written, self._capped = threading.Lock(), max_bytes, None, 0, False
        self._closed = False
        self._open_attempted = False
        self._state_dir = Path(state_dir) if state_dir is not None else None
        self._run_id = run_id
        if run_dir is not None:
            self._open_locked(Path(run_dir))

    def _open_locked(self, run_dir):
        self._open_attempted = True
        if run_dir is None:
            return
        path = os.path.join(os.fspath(run_dir), 'stdout.jsonl')
        try:
            no_follow = getattr(os, 'O_NOFOLLOW', 0)
            if not no_follow and os.path.islink(path):
                return
            flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | no_follow | getattr(os, 'O_CLOEXEC', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
            fd = os.open(path, flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    os.close(fd)
                    return
                if os.name != 'nt' and hasattr(os, 'set_blocking'):
                    os.set_blocking(fd, True)
                if os.name != 'nt' and hasattr(os, 'fchmod') and (info.st_mode & 0o077):
                    os.fchmod(fd, 0o600)
                self._written, self._fd = info.st_size, fd
            except BaseException:
                os.close(fd)
                raise
        except OSError:
            log.warning('in-process stdout.jsonl could not be opened under %s', run_dir)

    @property
    def capped(self):
        with self._lock:
            return self._capped

    def _close_locked(self):
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def write_delta(self, text, *, item_id='direct-main'):
        if not isinstance(text, str) or not text:
            return False
        raw = (json.dumps({'method': 'item/agentMessage/delta', 'params': {'itemId': item_id, 'delta': text}},
                          separators=(',', ':'), ensure_ascii=False) + '\n').encode('utf-8')
        with self._lock:
            if self._closed or self._capped:
                return False
            if self._fd is None:
                if self._open_attempted:
                    return False
                run_dir = _ensure_in_process_run_dir(self._state_dir, self._run_id)
                self._open_locked(run_dir)
                if self._fd is None:
                    return False
            if self._written + len(raw) > self._max_bytes:
                self._capped = True
                self._close_locked()
                return False
            try:
                view = memoryview(raw)
                while view:
                    view = view[os.write(self._fd, view):]
                self._written += len(raw)
                return True
            except OSError:
                log.warning('in-process stdout.jsonl write stopped after OSError')
                self._capped = True
                self._close_locked()
                return False

    def close(self):
        with self._lock:
            self._closed = True
            self._close_locked()


def _attach_in_process_launcher(daemon, launcher):
    if daemon is None:
        return
    with _DAEMON_LAUNCHERS_LOCK:
        try:
            bucket = _DAEMON_LAUNCHERS.setdefault(daemon, weakref.WeakSet())
            bucket.add(launcher)
            return
        except TypeError:
            pass
        bucket = getattr(daemon, '_in_process_launchers', None)
        if bucket is None:
            bucket = weakref.WeakSet()
            try:
                setattr(daemon, '_in_process_launchers', bucket)
            except (AttributeError, TypeError):
                return
        bucket.add(launcher)


def _launchers_for_daemon(daemon):
    if daemon is None:
        return ()
    with _DAEMON_LAUNCHERS_LOCK:
        try:
            bucket = _DAEMON_LAUNCHERS.get(daemon)
        except TypeError:
            bucket = None
        if bucket is None:
            bucket = getattr(daemon, '_in_process_launchers', None)
        return tuple(bucket) if bucket is not None else ()


def _daemon_registry(daemon):
    reg = getattr(daemon, 'registry', None)
    return reg if reg is not None and callable(getattr(reg, 'add', None)) and callable(getattr(reg, 'state', None)) else None


def _daemon_boot_id(daemon):
    boot_fn = getattr(daemon, 'boot_id', None)
    if callable(boot_fn):
        try:
            val = boot_fn()
            if isinstance(val, str) and val:
                return val
        except Exception:  # noqa: BLE001 - fallback label when synthetic daemon lacks boot_id
            pass
    return 'in-process'


def _register_daemon_run(daemon, run_id):
    reg = _daemon_registry(daemon)
    if reg is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return False
    reg.add(run_id, _daemon_boot_id(daemon))
    reg.state(run_id, 'running', 'in_process')
    return True


def _mark_daemon_state(daemon, run_id, state_val, detail):
    reg = _daemon_registry(daemon)
    if reg is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return
    try:
        reg.state(run_id, state_val, detail)
    except Exception:  # noqa: BLE001 - best-effort observation update never suppresses stop
        log.exception('in-process daemon state update failed for %s', run_id)


def _mark_daemon_stop(daemon, run_id):
    reg = _daemon_registry(daemon)
    req_stop = getattr(reg, 'request_stop', None) if reg is not None else None
    if callable(req_stop) and isinstance(run_id, str) and RUN_ID.fullmatch(run_id):
        try:
            req_stop(run_id)
        except KeyError:
            return


def in_process_run_id(cgroup):
    """Extract ``run_id`` from an ``/in-process/recursion-run-<id>.service`` cgroup path, or None."""
    if (not isinstance(cgroup, str) or not cgroup.startswith(IN_PROCESS_CGROUP_PREFIX)
            or '\x00' in cgroup or '..' in Path(cgroup).parts):
        return None
    unit = Path(cgroup).name
    if not UNIT.fullmatch(unit):
        return None
    return unit[len('recursion-run-'):-len('.service')]


def in_process_request_stop(daemon, cgroup):
    """Handle ``UnitKillTree.request_stop`` for an in-process cgroup; return True when handled."""
    run_id = in_process_run_id(cgroup)
    if run_id is None:
        return False
    _mark_daemon_stop(daemon, run_id)
    for launcher in _launchers_for_daemon(daemon):
        handle = launcher.get_active_handle(run_id)
        if handle is not None:
            handle.fence('stop')
            if not handle.is_running:
                _mark_daemon_state(daemon, run_id, 'terminated', 'in_process_stopped')
            return True
    return True


def _find_active_launcher_handle(daemon, run_id):
    for launcher in _launchers_for_daemon(daemon):
        handle = launcher.get_active_handle(run_id)
        if handle is not None:
            return launcher, handle
    return None, None


def _is_in_process_run(daemon, run, cgroup, handle):
    if handle is not None or in_process_run_id(cgroup) == run.run_id:
        return True
    if isinstance(run.detail, str) and run.detail.startswith('in_process'):
        return True
    reg = getattr(daemon, 'registry', None)
    ctrl_id = getattr(reg, 'control_identity', None)
    if callable(ctrl_id):
        try:
            _recorded, group = ctrl_id(run.run_id)
            if in_process_run_id(group) == run.run_id:
                return True
        except Exception:  # noqa: BLE001 - unreadable control record falls back to normal reconcile
            pass
    return False


def owns_in_process_run(daemon, run, *, cgroup=None):
    """Return True when ``run`` belongs to an in-process launcher on ``daemon`` (never query systemd)."""
    _launcher, handle = _find_active_launcher_handle(daemon, run.run_id)
    return _is_in_process_run(daemon, run, cgroup, handle)


def in_process_reconcile(daemon, run, *, cgroup=None):
    """Reconcile an in-process run during ``Daemon.sweep`` / ``Daemon.reconcile`` without calling systemd."""
    launcher, handle = _find_active_launcher_handle(daemon, run.run_id)
    if not _is_in_process_run(daemon, run, cgroup, handle):
        return False
    if handle is not None:
        if run.stop_requested and not handle.stopped:
            handle.fence('stop')
        if handle.is_running:
            if run.stop_requested:
                state = 'stopping'
                detail = 'in_process_worker_alive' if handle.has_live_workers else 'in_process_stopping'
            else:
                state, detail = 'running', 'in_process'
        else:
            if launcher is not None:
                launcher._reap_if_drained(run.run_id, handle)
            state = 'terminated'
            detail = 'in_process_stopped' if (run.stop_requested or handle.stopped) else 'in_process_ended'
    else:
        state = 'terminated'
        detail = 'in_process_stopped' if run.stop_requested else 'in_process_ended'
    if (state, detail[:500]) != (run.state, run.detail):
        daemon.registry.state(run.run_id, state, detail)
    stop_resend = getattr(daemon, '_stop_resend', None)
    if isinstance(stop_resend, dict):
        stop_resend.pop(run.run_id, None)
    return True


def in_process_confirm(daemon, cgroup, timeout_s):
    """Handle ``UnitKillTree.confirm`` for an in-process cgroup; return registry status or None."""
    run_id = in_process_run_id(cgroup)
    if run_id is None:
        return None
    for launcher in _launchers_for_daemon(daemon):
        handle = launcher.get_active_handle(run_id)
        if handle is not None:
            if handle.stop('stop', timeout_s=timeout_s):
                _mark_daemon_state(daemon, run_id, 'terminated', 'in_process_stopped')
                launcher._reap_if_drained(run_id, handle)
                return EMPTY
            _mark_daemon_state(daemon, run_id, 'stopping', 'in_process_worker_alive')
            return POPULATED
    reg = _daemon_registry(daemon)
    if reg is not None:
        try:
            row = reg.get(run_id)
        except KeyError:
            return UNKNOWN
        if getattr(row, 'state', None) not in TERMINAL:
            _mark_daemon_state(daemon, run_id, 'terminated', 'in_process_stopped')
    return EMPTY


class InProcessHandle:
    """Cancellable run handle for an in-process ``recursion_loop`` execution with truthful Stop."""

    def __init__(self, run_id, engine, *, on_fence=None, output_writer=None, working_directory=None):
        self.run_id = run_id
        self.engine = engine
        self.working_directory = working_directory
        self._cancel = threading.Event()
        self._finished = threading.Event()
        self._lock = threading.Lock()
        self._on_fence = on_fence
        self._output_writer = output_writer
        self.fenced = []
        self._exit_code = None
        self._closed = False
        self._loop_entered = False
        self._workers = []
        self._live_workers = set()
        self._release_requested = False
        self._on_drained = None
        self._drained_called = False
        self._stop_pending = False
        self._stop_returned = False
        self._run_dir_ensured = False

    @property
    def cancel_event(self):
        return self._cancel

    @property
    def stopped(self):
        return self._cancel.is_set()

    @property
    def closed(self):
        with self._lock:
            return self._closed

    @property
    def exit_code(self):
        with self._lock:
            return self._exit_code

    @property
    def stop_pending(self):
        with self._lock:
            return self._stop_pending

    def _has_live_workers_locked(self):
        self._workers = [w for w in self._workers if w in self._live_workers or w.is_alive()]
        return bool(self._live_workers) or any(w.is_alive() for w in self._workers)

    @property
    def has_live_workers(self):
        with self._lock:
            return self._has_live_workers_locked()

    @property
    def is_running(self):
        with self._lock:
            if self._loop_entered:
                loop_live = not self._finished.is_set()
            else:
                loop_live = not (self._closed or self._release_requested or self._cancel.is_set())
            return loop_live or self._has_live_workers_locked()

    def output_limit(self):
        return None

    def publish_delta(self, text):
        writer = self._output_writer
        if writer is not None:
            writer.write_delta(text)

    def _close_output(self):
        writer = self._output_writer
        if writer is not None:
            writer.close()

    def enter_loop(self):
        with self._lock:
            self._loop_entered = True

    def _ensure_run_dir(self):
        if self._run_dir_ensured:
            return
        writer = self._output_writer
        if writer is not None and writer._state_dir is not None and not writer._open_attempted:
            if _ensure_in_process_run_dir(writer._state_dir, writer._run_id) is not None:
                self._run_dir_ensured = True

    def exit_loop(self):
        self._ensure_run_dir()
        self._close_output()
        self._finished.set()

    def track_worker(self, worker):
        with self._lock:
            self._workers = [w for w in self._workers if w in self._live_workers or w.is_alive()]
            self._workers.append(worker)
            self._live_workers.add(worker)

    def worker_done(self, worker):
        """Record completion of a tracked tool worker and fire deferred drain once all workers finish."""
        drain_cb = None
        with self._lock:
            self._live_workers.discard(worker)
            self._workers = [w for w in self._workers if w is not worker and (w in self._live_workers or w.is_alive())]
            loop_done = (not self._loop_entered) or self._finished.is_set()
            if self._release_requested and loop_done and not self._live_workers and not self._workers:
                self._closed = True
                if not self._drained_called:
                    self._drained_called = True
                    drain_cb = self._on_drained
        if callable(drain_cb):
            drain_cb()

    def request_release(self, on_drained):
        """End and drain immediately when no tool workers remain live, else defer until workers exit."""
        self._ensure_run_dir()
        self._close_output()
        with self._lock:
            self._release_requested = True
            self._on_drained = on_drained
            loop_done = (not self._loop_entered) or self._finished.is_set()
            if loop_done and not self._has_live_workers_locked():
                self._closed = True
                if self._drained_called:
                    return False
                self._drained_called = True
                return True
            return False

    def mark_completed(self, code=0):
        self._ensure_run_dir()
        with self._lock:
            if not self.fenced and self._exit_code is None:
                self._exit_code = int(code)

    def fence(self, reason):
        cb = None
        with self._lock:
            self.fenced.append(str(reason))
            if self._exit_code is None:
                self._exit_code = -15
            cb = self._on_fence
        self._cancel.set()
        if callable(cb):
            try:
                cb(reason)
            except Exception:  # noqa: BLE001 - fence callback failure never suppresses cancellation
                log.exception('in-process fence callback failed for %s', self.run_id)

    def stop(self, reason='stop', *, timeout_s=1.0):
        """Cancel and wait boundedly for loop and tool workers; return False if any worker stays live."""
        self.fence(reason)
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._lock:
            entered = self._loop_entered
        if entered:
            rem = deadline - time.monotonic()
            if rem > 0:
                self._finished.wait(rem)
        with self._lock:
            workers = list(self._workers)
        for worker in workers:
            rem = deadline - time.monotonic()
            if rem > 0 and worker.is_alive():
                worker.join(rem)
        drain_cb = None
        with self._lock:
            live_workers = self._has_live_workers_locked()
            loop_done = (not self._loop_entered) or self._finished.is_set()
            done = loop_done and not live_workers
            self._stop_pending = not done
            if done:
                self._stop_returned = True
                if self._release_requested and not self._drained_called:
                    self._closed = True
                    self._drained_called = True
                    drain_cb = self._on_drained
        if callable(drain_cb):
            drain_cb()
        return done

    def close(self):
        self._close_output()
        with self._lock:
            uncompleted = self._exit_code is None
            if not self._has_live_workers_locked():
                self._closed = True
        if uncompleted:
            self._cancel.set()


class InProcessLoopLauncher:
    """In-process launch seam for ``recursion_loop`` requiring no external CLI binary."""

    is_in_process = True

    def __init__(self, engine='recursion_loop', daemon=None, manager=None, state_dir=None, *,
                 max_output_bytes=MAX_IN_PROCESS_OUTPUT_BYTES):
        if not isinstance(engine, str) or not _ENGINE_NAME_RE.fullmatch(engine) or engine not in IN_PROCESS_ENGINES:
            raise ValueError(engine)
        if type(max_output_bytes) is not int or max_output_bytes < 1:
            raise ValueError('max_output_bytes must be a positive int')
        self.engine = engine
        self._daemon = daemon
        self._manager = manager
        self._state = Path(state_dir) if state_dir is not None else None
        self._max_output_bytes = max_output_bytes
        self._lock = threading.Lock()
        self._active = {}
        _attach_in_process_launcher(daemon, self)

    def __call__(self, argv=None, *, env=None, shell=False, run_id=None, on_fence=None, **options):
        if shell is not False or options:
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'launch_option_denied')
        if argv is not None:
            if not isinstance(argv, list) or not all(isinstance(a, str) and '\0' not in a for a in argv):
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'argv_malformed')
        if env is not None:
            if not isinstance(env, dict):
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'env_malformed')
            for name, value in env.items():
                if not isinstance(name, str) or not isinstance(value, str) or '\0' in name or '\0' in value:
                    raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'env_malformed')
                if _env_policy._DENIED.search(name):
                    raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, f'in_process_env_denied:{name}')
        ctx = _current_run_context()
        inproc_cgroup = None
        if ctx is not None:
            _prepare_in_process_context(ctx, self.engine)
            effective_id = ctx.run_id
            unit = f'recursion-run-{effective_id}.service'
            if not UNIT.fullmatch(unit):
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_id')
            inproc_cgroup = f'{IN_PROCESS_CGROUP_PREFIX}{unit}'
        else:
            effective_id = run_id if isinstance(run_id, str) and run_id else f'inproc-{uuid.uuid4().hex[:12]}'
        work_dir = getattr(ctx, 'working_directory', None) if ctx is not None else None
        handle = InProcessHandle(effective_id, self.engine, on_fence=on_fence, working_directory=work_dir)
        with self._lock:
            if effective_id in self._active:
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
            self._active[effective_id] = handle
        registered = False
        try:
            registered = _register_daemon_run(self._daemon, effective_id)
        except Exception as exc:  # noqa: BLE001 - unreadable daemon registry refuses launch
            with self._lock:
                self._active.pop(effective_id, None)
            handle.close()
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED,
                                             f'daemon_registry_failed:{type(exc).__name__}') from None
        try:
            if self._state is not None:
                if ctx is not None:
                    handle._output_writer = _BoundedOutputWriter(
                        None, state_dir=self._state, run_id=effective_id, max_bytes=self._max_output_bytes,
                    )
                else:
                    run_dir = _ensure_in_process_run_dir(self._state, effective_id)
                    if run_dir is not None:
                        handle._output_writer = _BoundedOutputWriter(run_dir, max_bytes=self._max_output_bytes)
            if ctx is not None:
                ctx.launches += 1
                if not ctx.launched(inproc_cgroup, handle):
                    handle.fence('start_abandoned')
                    if registered:
                        _mark_daemon_state(self._daemon, effective_id, 'terminated', 'start_abandoned')
                    raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
        except BaseException:
            with self._lock:
                if self._active.get(effective_id) is handle:
                    self._active.pop(effective_id, None)
            handle.close()
            raise
        return handle

    def _finalize_run(self, run_id, handle):
        handle._close_output()
        with self._lock:
            if self._active.get(run_id) is handle:
                self._active.pop(run_id, None)
        detail = 'in_process_stopped' if handle.stopped else 'in_process_ended'
        _mark_daemon_state(self._daemon, run_id, 'terminated', detail)

    def _reap_if_drained(self, run_id, handle):
        if handle._release_requested and not handle.is_running:
            handle.close()
            self._finalize_run(run_id, handle)

    def _reap_drained_all(self):
        with self._lock:
            items = list(self._active.items())
        for rid, handle in items:
            self._reap_if_drained(rid, handle)

    def get_active_handle(self, run_id):
        self._reap_drained_all()
        with self._lock:
            return self._active.get(run_id)

    def stop(self, run_id, reason='stop', *, timeout_s=1.0):
        """Cancel an active in-process run truthfully and return True only when stopped."""
        handle = self.get_active_handle(run_id)
        if handle is None:
            return False
        done = handle.stop(reason, timeout_s=timeout_s)
        if done:
            self._reap_if_drained(run_id, handle)
        return done

    def active_run_ids(self):
        self._reap_drained_all()
        with self._lock:
            return tuple(sorted(self._active))

    def release(self, run_id):
        with self._lock:
            handle = self._active.get(run_id)
        if handle is None:
            return
        if handle.request_release(lambda: self._finalize_run(run_id, handle)):
            self._finalize_run(run_id, handle)
