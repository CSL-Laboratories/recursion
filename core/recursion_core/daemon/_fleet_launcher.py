"""Acyclic fleet launcher helpers extracted from ``daemon.launcher`` to keep module sizes bounded."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import stat
import threading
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


class InProcessHandle:
    """Cancellable run handle for an in-process ``recursion_loop`` execution with truthful Stop."""

    def __init__(self, run_id, engine, *, on_fence=None):
        self.run_id = run_id
        self.engine = engine
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._on_fence = on_fence
        self.fenced = []
        self._exit_code = None
        self._closed = False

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

    def output_limit(self):
        return None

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

    def stop(self, reason='stop'):
        self.fence(reason)
        return self._cancel.is_set()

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
        effective_id = run_id if isinstance(run_id, str) and run_id else f'inproc-{uuid.uuid4().hex[:12]}'
        handle = InProcessHandle(effective_id, self.engine, on_fence=on_fence)
        with self._lock:
            if effective_id in self._active:
                raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
            self._active[effective_id] = handle
        return handle

    def stop(self, run_id, reason='stop'):
        """Cancel an active in-process run truthfully and return True when fenced."""
        with self._lock:
            handle = self._active.get(run_id)
        if handle is None:
            return False
        return handle.stop(reason)

    def active_run_ids(self):
        with self._lock:
            return tuple(sorted(self._active))

    def release(self, run_id):
        with self._lock:
            handle = self._active.pop(run_id, None)
        if handle is not None:
            handle.close()
