"""Acyclic fleet launcher helpers extracted from ``daemon.launcher`` to keep module sizes bounded."""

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

from recursion_core.child_env import EnvRefused, build_child_env, policy as _env_policy
from recursion_core.routes import contract as _route_contract

from . import END_RECORD, RUN_ID, UNIT

log = logging.getLogger('recursion_core.daemon.launcher')

OUTPUT_LIMIT_FILE = 'output.limit.json'
_GUARDED_ENGINE_NAME = re.compile(r'[a-z][a-z0-9_]*')
_GUARDED_ROUTE_CREDS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY')
_END_RECORD_MAX_BYTES = 65536
IN_PROCESS_ENGINES = frozenset({'recursion_loop'})


def freeze_cgroup(cgroup_root, group):
    """Write 1 to ``group``'s cgroup.freeze (cgroup v2), so every task of the run stops writing at once."""
    if cgroup_root is None or not isinstance(group, str) or '\x00' in group or not group.startswith('/') \
            or '..' in Path(group).parts or not UNIT.fullmatch(Path(group).name):
        return False
    try:
        fd = os.open(Path(cgroup_root) / group.lstrip('/') / 'cgroup.freeze', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError):
        return False
    try:
        os.write(fd, b'1')
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def record_output_limit(run_dir, record):
    """Write ``run_dir``/output.limit.json once per run (O_EXCL temp, fsync, atomic rename)."""
    path = Path(run_dir) / OUTPUT_LIMIT_FILE
    if os.path.lexists(path):
        return True
    tmp = Path(run_dir) / f'.{OUTPUT_LIMIT_FILE}.tmp-{os.getpid()}-{threading.get_ident()}'
    data = json.dumps(record, sort_keys=True).encode('utf-8')
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        folder = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
        return True
    except OSError:
        log.exception('output.limit.json of %s could not be written', run_dir)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def exit_code_from_end_record(end):
    """Parse numeric exit status from a systemd ``end`` record (negative for signal); None when unknown."""
    if not isinstance(end, dict):
        return None
    raw_exit = end.get('exit')
    code = None
    if type(raw_exit) is int:
        code = raw_exit
    elif isinstance(raw_exit, str):
        if raw_exit.isdigit():
            code = int(raw_exit)
        elif raw_exit.startswith('signal '):
            sig = raw_exit[len('signal '):].split(',', 1)[0].strip()
            if sig.isdigit() and int(sig) > 0:
                code = -int(sig)
    if code is None:
        return None
    kills = end.get('memory_kills')
    oom = type(kills) is int and kills > 0
    if code == 0 and (oom or end.get('unit_result') not in (None, 'success')):
        return None
    return code


def _read_end_json(run_dir):
    if run_dir is None:
        return None
    path = Path(run_dir) / END_RECORD
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _END_RECORD_MAX_BYTES:
            return None
        raw = os.read(fd, _END_RECORD_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > _END_RECORD_MAX_BYTES:
        return None
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_unit_exit_code(daemon, run_id, run_dir):
    """Read the unit's recorded numeric exit code once ended; never guesses 0 when unavailable."""
    end = _read_end_json(run_dir)
    if end is not None:
        return exit_code_from_end_record(end)
    manager = getattr(daemon, 'manager', None)
    read_end = getattr(manager, 'read_end', None)
    if not callable(read_end) or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return None
    try:
        end = read_end(f'recursion-run-{run_id}.service')
    except Exception:  # noqa: BLE001 - unreadable unit exit status stays unknown (None)
        return None
    return exit_code_from_end_record(end)


def validate_guarded_engine(engine):
    """Validate a guarded fleet engine name or raise ValueError."""
    if not isinstance(engine, str) or not _GUARDED_ENGINE_NAME.fullmatch(engine):
        raise ValueError(engine)
    return engine


def guarded_environment(engine, state_dir, env, *, private_dir_fn, refused_fn):
    """Validate and assemble child environment for guarded fleet engines (opencode/pi/hermes/cursor/agy/devin)."""
    parent = {str(k): v for k, v in dict(env).items()}
    if engine == 'devin':
        devin_key = parent.pop('DEVIN_API_KEY', None)
        if devin_key is not None and (not isinstance(devin_key, str) or not devin_key or '\0' in devin_key):
            raise refused_fn('child_env:DEVIN_API_KEY:route_key_malformed')
        home = private_dir_fn(Path(state_dir) / 'homes' / engine)
        try:
            validated = build_child_env('codex', home=str(home), auth_mode='subscription', parent=parent)
        except EnvRefused as exc:
            raise refused_fn(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        lost = sorted(name for name in parent
                      if name not in validated and name != 'HOME' and _env_policy._DENIED.search(name))
        if lost:
            raise refused_fn(f'child_env:{lost[0]}:not_carried_by_policy')
        launched = validated.to_dict()
        if devin_key is not None:
            launched['DEVIN_API_KEY'] = devin_key
        return validated, launched, home
    from recursion_core.subscription_routes.validated_launch import launch_env

    route_home = parent.get('HOME')
    if not isinstance(route_home, str) or not route_home or '\0' in route_home:
        raise refused_fn('child_env:HOME:home_unsafe')
    opencode_no_update = None
    if engine == 'opencode' and parent.get('OPENCODE_DISABLE_AUTOUPDATE') == '1':
        opencode_no_update = parent.pop('OPENCODE_DISABLE_AUTOUPDATE')
    creds = [name for name in _GUARDED_ROUTE_CREDS if name in parent]
    if len(creds) > 1:
        raise refused_fn('child_env:route:extra_credential_env')
    cred_name = creds[0] if creds else ''
    try:
        validated, launched = launch_env(parent, route_home=route_home, credential_env=cred_name)
    except EnvRefused as exc:
        raise refused_fn(f'child_env:{exc.name or "-"}:{exc.cause}') from None
    if opencode_no_update is not None:
        launched['OPENCODE_DISABLE_AUTOUPDATE'] = opencode_no_update
    return validated, launched, Path(route_home)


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
    if state_dir is None or os.name == 'nt':
        return
    try:
        if not state_dir.exists() or state_dir.is_symlink():
            return
        runs_root = state_dir / 'runs'
        if not runs_root.exists() and not runs_root.is_symlink():
            os.mkdir(runs_root, 0o700)
        if runs_root.is_symlink():
            return
        run_dir = runs_root / run_id
        if not run_dir.exists() and not run_dir.is_symlink():
            os.mkdir(run_dir, 0o700)
    except OSError:
        return


class InProcessHandle:
    """Cancellable run handle for an in-process ``recursion_loop`` execution with truthful Stop."""

    def __init__(self, run_id, engine, *, on_fence=None):
        self.run_id = run_id
        self.engine = engine
        self._cancel = threading.Event()
        self._finished = threading.Event()
        self._lock = threading.Lock()
        self._on_fence = on_fence
        self.fenced = []
        self._exit_code = None
        self._closed = False
        self._loop_entered = False
        self._workers = []
        self._stop_pending = False
        self._stop_returned = False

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

    @property
    def has_live_workers(self):
        with self._lock:
            return any(worker.is_alive() for worker in self._workers)

    def output_limit(self):
        return None

    def enter_loop(self):
        with self._lock:
            self._loop_entered = True

    def exit_loop(self):
        self._finished.set()

    def track_worker(self, worker):
        with self._lock:
            self._workers = [w for w in self._workers if w.is_alive()]
            self._workers.append(worker)

    def mark_completed(self, code=0):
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
        with self._lock:
            self._workers = [w for w in self._workers if w.is_alive()]
            loop_done = (not self._loop_entered) or self._finished.is_set()
            workers_done = not self._workers
            done = loop_done and workers_done
            self._stop_pending = not done
            if done:
                self._stop_returned = True
            return done

    def close(self):
        with self._lock:
            self._closed = True
            uncompleted = self._exit_code is None
        if uncompleted:
            self._cancel.set()


class InProcessLoopLauncher:
    """In-process launch seam for ``recursion_loop`` requiring no external CLI binary."""

    is_in_process = True

    def __init__(self, engine='recursion_loop', daemon=None, manager=None, state_dir=None):
        validated = validate_guarded_engine(engine)
        if validated not in IN_PROCESS_ENGINES:
            raise ValueError(engine)
        self.engine = validated
        self._daemon = daemon
        self._manager = manager
        self._state = Path(state_dir) if state_dir is not None else None
        self._lock = threading.Lock()
        self._active = {}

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
            inproc_cgroup = f'/in-process/{unit}'
        else:
            effective_id = run_id if isinstance(run_id, str) and run_id else f'inproc-{uuid.uuid4().hex[:12]}'
        handle = InProcessHandle(effective_id, self.engine, on_fence=on_fence)
        with self._lock:
            if effective_id in self._active:
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
            self._active[effective_id] = handle
        if ctx is not None:
            _ensure_in_process_run_dir(self._state, effective_id)
            ctx.launches += 1
            if not ctx.launched(inproc_cgroup, handle):
                with self._lock:
                    self._active.pop(effective_id, None)
                handle.fence('start_abandoned')
                handle.close()
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
        return handle

    def stop(self, run_id, reason='stop', *, timeout_s=1.0):
        """Cancel an active in-process run truthfully and return True only when stopped."""
        with self._lock:
            handle = self._active.get(run_id)
        if handle is None:
            return False
        return handle.stop(reason, timeout_s=timeout_s)

    def active_run_ids(self):
        with self._lock:
            return tuple(sorted(self._active))

    def release(self, run_id):
        with self._lock:
            handle = self._active.pop(run_id, None)
        if handle is not None:
            handle.close()
