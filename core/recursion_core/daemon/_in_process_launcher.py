"""In-process engine launcher, handle, daemon run-row bridge, and KillTree hooks for ``recursion_loop``."""

from __future__ import annotations

import collections, contextlib, json, os, queue, re, stat, sys, threading, time, uuid, weakref
from pathlib import Path
from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control._lazy_record import replace_record
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.routes import contract as _route_contract

from . import RUN_ID, TERMINAL, UNIT
from ._crossos_store import _win32_close_handle, _win32_create_result_tmp, _win32_delete_and_close, _win32_open_stdout_fd
from ._run_context import _current, bounded_wait_s
log = lazy_logger('recursion_core.daemon.launcher')
_ENGINE_NAME_RE = re.compile(r'[a-z][a-z0-9_]*')
IN_PROCESS_ENGINES, IN_PROCESS_CGROUP_PREFIX, MAX_IN_PROCESS_OUTPUT_BYTES = frozenset({'recursion_loop'}), '/in-process/', 1024 * 1024 * 1024
_DAEMON_LAUNCHERS_LOCK, _DAEMON_LAUNCHERS = threading.Lock(), weakref.WeakKeyDictionary()
_HAS_GIL = getattr(sys, '_is_gil_enabled', lambda: True)()
_PREP_LOCK, _PREP_Q, _PREP_WORKERS, _PUBLISH_FAILED_MAX = threading.Lock(), None, 0, 4096
_FASTPATH_MOD = None  # lazy: a top-level import cycles via control_adapter

def is_in_process_engine(engine):
    """True when ``engine`` runs natively in-process without spawning an external CLI binary."""
    return isinstance(engine, str) and engine in IN_PROCESS_ENGINES
def _current_run_context(): return getattr(_current, 'ctx', None)
def _prepare_in_process_context(ctx, engine):
    if ctx.cancelled: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
    if ctx.launches: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
    if ctx.breaker is not None and ctx.admitted is None:
        raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'breaker_admission_missing')
    if ctx.breaker is not None and ctx.admitted is not None and not ctx.bound:
        err = ctx.breaker.bind_run(ctx.run_id, ctx.admitted[0], engine, ctx.admitted[1])
        if err is not None: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'breaker_bind_failed:' + err)
        ctx.bound = True
        if ctx.cancelled: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
def _quietly(fn, *args):
    try: fn(*args)
    except OSError: pass  # best-effort fd close / unlink / rmdir
def _win32_api(): from recursion_core.win32 import _api as wapi; return wapi
def _plain_dir(info):  # a Windows junction reads as a directory, never as a link: refuse every reparse point
    return stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400
def _fastpath():
    global _FASTPATH_MOD
    if _FASTPATH_MOD is None:
        from . import _inproc_fastpath as _FASTPATH_MOD
    return _FASTPATH_MOD

def _submit_dir_prep(fn):
    global _PREP_Q, _PREP_WORKERS
    with _PREP_LOCK:
        if _PREP_Q is None:
            q = queue.SimpleQueue()
            def _loop():
                global _PREP_Q, _PREP_WORKERS
                while True:
                    try: task = q.get(timeout=30.0)
                    except queue.Empty:
                        with _PREP_LOCK:
                            if q.empty():
                                _PREP_WORKERS = max(0, _PREP_WORKERS - 1)
                                if _PREP_WORKERS == 0 and _PREP_Q is q: _PREP_Q = None
                                return
                        continue
                    try: task()
                    except BaseException: pass  # noqa: BLE001 - one bad task never kills a shared prep worker
            started = 0
            try:
                for idx in range(2):
                    threading.Thread(target=_loop, name=f'inproc-dir-prep-{idx}', daemon=True).start()
                    started += 1
            except BaseException:
                if started == 0: raise
            _PREP_WORKERS, _PREP_Q = _PREP_WORKERS + started, q
        _PREP_Q.put(fn)

def _verified_runs_root(state_dir):
    base = os.fspath(state_dir)
    if not _plain_dir(os.lstat(base)): return None
    runs_root = os.path.join(base, 'runs')
    try: rr_info = os.lstat(runs_root)
    except FileNotFoundError:
        try: os.mkdir(runs_root, 0o700)
        except FileExistsError: pass
        rr_info = os.lstat(runs_root)
    return runs_root if _plain_dir(rr_info) else None

def _ensure_in_process_run_dir_ex(state_dir, run_id):
    if state_dir is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return None, False
    try:
        runs_root = _verified_runs_root(state_dir)
        if runs_root is None: return None, False
        run_dir = os.path.join(runs_root, run_id)
        try: os.mkdir(run_dir, 0o700); return Path(run_dir), True
        except FileExistsError: info = os.lstat(run_dir)
        if not _plain_dir(info) or ((euid_fn := getattr(os, 'geteuid', None)) is not None and info.st_uid != euid_fn()): return None, False
        return Path(run_dir), False
    except (OSError, ValueError): return None, False  # ValueError: a NUL in the state folder's name
def _ensure_in_process_run_dir(state_dir, run_id): return _ensure_in_process_run_dir_ex(state_dir, run_id)[0]

class _BoundedOutputWriter:
    """Bounded JSONL delta writer for ``runs/<run_id>/stdout.jsonl``: synchronous by default (always for keyed runs);
    opt-in deferred mode (ephemeral native-Win32 runs) keeps deltas in memory for ``_CoalescedStdoutFlusher``."""
    _TMP_WAIT_S = 5.0  # take_result_handles' bound on an in-progress result.json.tmp create
    def __init__(self, run_dir=None, *, state_dir=None, run_id=None, max_bytes=MAX_IN_PROCESS_OUTPUT_BYTES,
                 created_fresh=False, keep_dir_handle=False, dir_creator=None, defer_disk_stdout=False,
                 stdout_flusher=None, tail_cache=None, pre_minted=None, on_release_debt=None):
        if type(max_bytes) is not int or max_bytes < 1: raise ValueError('max_bytes must be a positive int')
        self._lock, self._max_bytes, self._fd, self._written, self._capped = threading.Lock(), max_bytes, None, 0, False
        self._closed, self._open_attempted, self._preopened_stdout, self._prep_started = False, False, False, False
        self._state_dir = state_dir if isinstance(state_dir, Path) else (Path(state_dir) if state_dir is not None else None)
        self._run_id, self._keep_dir_handle, self._dir_creator = run_id, bool(keep_dir_handle), dir_creator
        self._on_release_debt = on_release_debt  # slot-pool refill debt: released once the result handles go
        self._dir_handle, self._tmp_handle, self._run_dir_path = None, None, None
        self._dir_ev, self._tmp_ev, self._dir_res = None, None, None
        self._tmp_busy = self._dh_close_deferred = False  # a tmp create is running on dh / it must close dh itself
        self._defer_disk_stdout, self._stdout_flusher, self._tail_cache = bool(defer_disk_stdout), stdout_flusher, tail_cache
        self._deferred_buf = _fastpath()._DeferredStdoutBuffer(max_bytes=max_bytes) if self._defer_disk_stdout else None
        if pre_minted is not None:  # (run_dir, dir_h, tmp_h) minted off the hot path by _Win32RunSlotPool
            self._run_dir_path, self._dir_handle, self._tmp_handle, self._prep_started = Path(pre_minted[0]), *pre_minted[1:], True
        if run_dir is not None: self._open_locked(Path(run_dir), created_fresh=created_fresh)

    def start_async_dir_prep(self):
        if not is_native_win32(): return
        with self._lock:
            if self._closed or self._open_attempted or self._prep_started or self._state_dir is None: return
            self._prep_started = True
            dir_ev, tmp_ev = threading.Event(), threading.Event()
            self._dir_ev, self._tmp_ev = dir_ev, tmp_ev
            sd, rid, creator = self._state_dir, self._run_id, self._dir_creator
        def _do_tmp(dh):
            with self._lock:
                skip = self._tmp_ev is not tmp_ev or not self._keep_dir_handle
                if not skip: self._tmp_busy = True
            if skip: tmp_ev.set(); return
            tmp_h = orphan_tmp = orphan_dh = None
            try:
                try: tmp_h = _win32_create_result_tmp(dh)
                except Exception: tmp_h = None  # noqa: BLE001
            finally:  # even on BaseException: _tmp_busy clears, a deferred dh is closed here, tmp_ev always fires
                with self._lock:
                    self._tmp_busy = False
                    if self._dh_close_deferred: self._dh_close_deferred, orphan_tmp, orphan_dh = False, tmp_h, dh  # we own both
                    elif tmp_h is not None:
                        if self._tmp_ev is tmp_ev and self._keep_dir_handle: self._tmp_handle = tmp_h
                        else: orphan_tmp = tmp_h
                tmp_ev.set()
                with contextlib.ExitStack() as stack:  # LIFO: tmp first, and a failing tmp close still closes dh
                    if orphan_dh is not None: stack.callback(_win32_close_handle, orphan_dh)
                    if orphan_tmp is not None: stack.callback(_win32_delete_and_close, orphan_tmp)
        def _do():
            dh = pfd = rd = None; fresh = owned = want_tmp = False
            try:
                try:
                    res = creator(rid) if callable(creator) else None
                    if res is None: rd, fresh = _ensure_in_process_run_dir_ex(sd, rid); res = (rd, fresh, None)
                    rd, fresh, dh = res
                    if fresh and dh is not None and not self._defer_disk_stdout:
                        try: pfd = _win32_open_stdout_fd(dh)
                        except Exception: pfd = None  # noqa: BLE001
                except Exception: rd, fresh, dh, pfd = None, False, None, None  # noqa: BLE001
                with self._lock:
                    if self._dir_ev is dir_ev:
                        self._dir_res, owned = (rd, fresh, dh, pfd), True
                        want_tmp = fresh and dh is not None and self._keep_dir_handle and not self._closed
            finally:
                dir_ev.set()
                if not owned:  # superseded, or a BaseException before the hand-off: never leak dh or pfd
                    try:
                        if pfd is not None:
                            with self._lock:  # exclude fallback writes between the size check and unlink
                                try: empty = os.fstat(pfd).st_size == 0
                                except OSError: empty = False
                                finally: _quietly(os.close, pfd)
                                if empty and self._fd is None and rd is not None: _quietly(os.unlink, os.path.join(os.fspath(rd), 'stdout.jsonl'))
                    finally:
                        if dh is not None: _win32_close_handle(dh)
                if not want_tmp: tmp_ev.set()
            if want_tmp: _do_tmp(dh)  # single hop: already on a prep worker
        try: _submit_dir_prep(_do)
        except BaseException:
            with self._lock:
                if self._dir_ev is dir_ev: self._dir_ev = None
                if self._tmp_ev is tmp_ev: self._tmp_ev = None
                self._prep_started = False
            raise
    def _consume_dir_locked(self):
        ev = self._dir_ev
        if ev is None: return None
        self._lock.release()
        try: waited = ev.wait(5.0)
        finally: self._lock.acquire()
        if self._dir_ev is not ev: return None
        if not waited and self._dir_res is None: self._dir_ev = None; return None
        res, self._dir_res, self._dir_ev = self._dir_res, None, None
        if res is None: return None
        if res[0] is not None: self._run_dir_path = res[0]
        if res[2] is not None: self._dir_handle = res[2]
        if res[3] is not None:
            if self._closed:
                _quietly(os.close, res[3])
                if res[0] is not None: _quietly(os.unlink, os.path.join(os.fspath(res[0]), 'stdout.jsonl'))
            elif self._fd is None:
                self._fd, self._written, self._open_attempted, self._preopened_stdout = res[3], 0, True, True
        return res

    def ensure_dir_ready(self):
        with self._lock:
            if self._dir_ev is not None: self._consume_dir_locked()
            if self._run_dir_path is not None or self._dir_handle is not None or self._open_attempted: return True
            sd, rid = self._state_dir, self._run_id
        return _ensure_in_process_run_dir(sd, rid) is not None

    def take_result_handles(self):
        with self._lock:
            tmp_ev = self._tmp_ev
            if self._dir_ev is not None: self._consume_dir_locked()
        waited = True if tmp_ev is None else tmp_ev.wait(self._TMP_WAIT_S)
        with self._lock:
            if not waited and self._tmp_busy:  # never hand off a dh a stalled tmp create still uses: it closes both
                if self._tmp_ev is tmp_ev and self._dir_handle is not None: self._dh_close_deferred = True  # monotonic
                self._dir_handle, self._tmp_handle, self._tmp_ev = None, None, None
                return None, None
            dh, th, self._dir_handle, self._tmp_handle, self._tmp_ev = self._dir_handle, self._tmp_handle, None, None, None
            return dh, th

    def _release_debt(self):
        release, self._on_release_debt = self._on_release_debt, None  # idempotent: the pool pops it once
        if release is not None: release(self._run_id)
    def close_result_handles(self):
        with contextlib.ExitStack() as stack:  # LIFO, every step runs: a BaseException closing th never leaks dh or debt
            stack.callback(self._release_debt)
            dh, th = self.take_result_handles()
            if dh is not None: stack.callback(_win32_close_handle, dh)
            if th is not None: stack.callback(_win32_delete_and_close, th)

    def _open_locked(self, run_dir, *, created_fresh=False, dir_handle=None):
        self._open_attempted = True
        if run_dir is None: return
        if created_fresh and dir_handle is not None:
            fd = _win32_open_stdout_fd(dir_handle)
            if fd is not None: self._written, self._fd = 0, fd; return
        path = os.path.join(os.fspath(run_dir), 'stdout.jsonl')
        try:
            no_follow = getattr(os, 'O_NOFOLLOW', 0)
            if not no_follow and os.path.islink(path): return  # O_EXCL too creates a dangling link's target on Windows
            append = os.O_WRONLY | os.O_CREAT | os.O_APPEND | no_follow | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_BINARY', 0)
            if created_fresh:
                try: self._written, self._fd = 0, os.open(path, append | os.O_EXCL, 0o600); return
                except FileExistsError: pass
            fd = os.open(path, append | getattr(os, 'O_NONBLOCK', 0), 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1: os.close(fd); return  # never another name's file
                if os.name != 'nt' and hasattr(os, 'set_blocking'): os.set_blocking(fd, True)
                if os.name != 'nt' and hasattr(os, 'fchmod') and (info.st_mode & 0o077): os.fchmod(fd, 0o600)
                self._written, self._fd = info.st_size, fd
            except BaseException: os.close(fd); raise
        except OSError:
            log.warning('in-process stdout.jsonl could not be opened under %s', run_dir)

    @property
    def capped(self):
        with self._lock: return self._capped
    def _close_locked(self):
        fd, self._fd = self._fd, None
        if fd is not None: _quietly(os.close, fd)
    def tail_snapshot(self, live=True): return self._deferred_buf.tail_snapshot(live) if self._deferred_buf is not None else None
    def write_delta(self, text, *, item_id='direct-main'):
        if not isinstance(text, str) or not text: return False
        raw = (json.dumps({'method': 'item/agentMessage/delta', 'params': {'itemId': item_id, 'delta': text}},
                          separators=(',', ':'), ensure_ascii=False) + '\n').encode('utf-8', 'backslashreplace')  # a lone surrogate: its JSON escape
        if self._deferred_buf is not None:  # in memory; a spill is enqueued atomically under self._lock
            with self._lock: return self._deferred_buf.write_locked(self, raw)
        with self._lock:
            if self._closed or self._capped: return False
            if self._fd is None:
                if self._open_attempted: return False
                prep = self._consume_dir_locked()
                if self._closed or self._capped: return False
                if self._fd is None:
                    if self._open_attempted: return False
                    if prep is not None: run_dir, created_fresh, dh = prep[0], prep[1], prep[2]
                    elif self._run_dir_path is not None: run_dir, created_fresh, dh = self._run_dir_path, False, self._dir_handle
                    else: run_dir, created_fresh = _ensure_in_process_run_dir_ex(self._state_dir, self._run_id); dh = None
                    self._open_locked(run_dir, created_fresh=created_fresh, dir_handle=dh)
                    if self._fd is None: return False
            if self._written + len(raw) > self._max_bytes:
                self._capped = True; self._close_locked(); return False
            try:
                view = memoryview(raw)
                while view: view = view[os.write(self._fd, view):]
                self._written += len(raw)
                return True
            except BaseException as exc:  # part of a line may be on disk: nothing is ever appended to it
                self._capped = True; self._close_locked()
                if not isinstance(exc, OSError): raise
                log.warning('in-process stdout.jsonl write stopped after OSError'); return False

    def close(self):
        unlink_empty = None
        with self._lock:
            first, self._closed = not self._closed, True
            if self._dir_ev is not None: self._consume_dir_locked()
            self._close_locked()
            if first and self._deferred_buf is not None: self._deferred_buf.close_locked(self)  # FIFO after spills
            if self._preopened_stdout and self._written == 0 and self._run_dir_path is not None:
                unlink_empty = os.path.join(os.fspath(self._run_dir_path), 'stdout.jsonl')
                self._preopened_stdout = False
            keep = self._keep_dir_handle
        if unlink_empty is not None: _quietly(os.unlink, unlink_empty)
        if not keep: self.close_result_handles()

    def discard_unused(self):
        with self._lock:
            self._keep_dir_handle = False
            if self._deferred_buf is not None: self._deferred_buf.clear(); self._written = 0
        self.close()
        if (rd := self._run_dir_path) is not None: _quietly(os.rmdir, os.fspath(rd))

def _attach_in_process_launcher(daemon, launcher):
    if daemon is None: return
    with _DAEMON_LAUNCHERS_LOCK:
        try: _DAEMON_LAUNCHERS.setdefault(daemon, weakref.WeakSet()).add(launcher); return
        except TypeError: pass
        bucket = getattr(daemon, '_in_process_launchers', None)
        if bucket is None:
            bucket = weakref.WeakSet()
            try: setattr(daemon, '_in_process_launchers', bucket)
            except (AttributeError, TypeError): return
        bucket.add(launcher)
def _launchers_for_daemon(daemon):
    if daemon is None: return ()
    with _DAEMON_LAUNCHERS_LOCK:
        try: bucket = _DAEMON_LAUNCHERS.get(daemon)
        except TypeError: bucket = None
        if bucket is None: bucket = getattr(daemon, '_in_process_launchers', None)
        return tuple(bucket) if bucket is not None else ()
def _daemon_registry(daemon):
    reg = getattr(daemon, 'registry', None)
    return reg if reg is not None and callable(getattr(reg, 'add', None)) and callable(getattr(reg, 'state', None)) else None
def _daemon_boot_id(daemon):
    boot_fn = getattr(daemon, 'boot_id', None)
    try: val = boot_fn() if callable(boot_fn) else None
    except Exception: val = None  # noqa: BLE001 - fallback label when synthetic daemon lacks boot_id
    return val if isinstance(val, str) and val else 'in-process'
def _register_daemon_run(daemon, run_id):
    reg = _daemon_registry(daemon)
    if reg is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return False
    reg.add(run_id, _daemon_boot_id(daemon)); reg.state(run_id, 'running', 'in_process')
    return True
def _pin_in_mem_publish_failed(target, run_id):
    """A failed (e.g. ``query_only``) SQLite write leaves ``_in_mem`` stale: pin the publish failure in memory."""
    in_mem = getattr(target, '_in_mem', None)
    if not isinstance(in_mem, dict): return
    try:
        lock = getattr(target, '_lock', None) or contextlib.nullcontext()
        with lock: cur = in_mem.get(run_id)
        if cur is None:
            try: cur = target.get(run_id)
            except Exception: cur = None  # noqa: BLE001
        if cur is None:
            from ._crossos_registry import CrossOSObservedRow
            cur = CrossOSObservedRow('terminated', 'result_publish_failed', f'{IN_PROCESS_CGROUP_PREFIX}recursion-run-{run_id}.service')
        with lock: in_mem[run_id] = replace_record(in_mem.get(run_id) or cur, state='terminated', detail='result_publish_failed')
    except Exception: log.exception('in-process publish-failure pin failed for %s', run_id)  # noqa: BLE001
def _state_or_pin(target, run_id, state_val, detail, *, daemon=None):
    try: target.state(run_id, state_val, detail)
    except Exception:  # noqa: BLE001 - persistence failure: the sticky launcher set and in-memory pin stay truthful
        log.exception('in-process daemon state update failed for %s', run_id)
        if detail == 'result_publish_failed': _pin_in_mem_publish_failed(target, run_id)
    if detail != 'result_publish_failed' and daemon is not None and _is_publish_failed(daemon, run_id): _state_or_pin(target, run_id, 'terminated', 'result_publish_failed')
def _mark_daemon_state(daemon, run_id, state_val, detail):
    reg = _daemon_registry(daemon)
    if reg is not None and isinstance(run_id, str) and RUN_ID.fullmatch(run_id):
        if detail != 'result_publish_failed' and _is_publish_failed(daemon, run_id): state_val, detail = 'terminated', 'result_publish_failed'
        _state_or_pin(reg, run_id, state_val, detail, daemon=daemon)
def _mark_daemon_stop(daemon, run_id):
    req_stop = getattr(_daemon_registry(daemon), 'request_stop', None)  # None when no registry
    if callable(req_stop) and isinstance(run_id, str) and RUN_ID.fullmatch(run_id):
        with contextlib.suppress(KeyError): req_stop(run_id)
def in_process_run_id(cgroup):
    """Extract ``run_id`` from an ``/in-process/recursion-run-<id>.service`` cgroup path, or None."""
    if not isinstance(cgroup, str) or not cgroup.startswith(IN_PROCESS_CGROUP_PREFIX) or '\x00' in cgroup: return None
    rest = cgroup[len(IN_PROCESS_CGROUP_PREFIX):]
    if '/' in rest or '\\' in rest:
        if '..' in Path(cgroup).parts: return None
        unit = Path(cgroup).name
    else: unit = rest
    return unit[len('recursion-run-'):-len('.service')] if UNIT.fullmatch(unit) else None

def in_process_request_stop(daemon, cgroup):
    """Handle ``UnitKillTree.request_stop`` for an in-process cgroup; return True when handled."""
    run_id = in_process_run_id(cgroup)
    if run_id is None: return False
    _mark_daemon_stop(daemon, run_id)
    launcher, handle = _find_active_launcher_handle(daemon, run_id)
    if handle is not None:
        handle.fence('stop')
        if not handle.is_running: _mark_daemon_state(daemon, run_id, 'terminated', _stopped_detail(daemon, run_id, launcher))
    return True
def _find_active_launcher_handle(daemon, run_id):
    for launcher in _launchers_for_daemon(daemon):
        if (handle := launcher.get_active_handle(run_id)) is not None: return launcher, handle
    return None, None
def _is_publish_failed(daemon, run_id, launcher=None):
    lns = (launcher, *_launchers_for_daemon(daemon)) if launcher is not None else _launchers_for_daemon(daemon)
    return any(getattr(ln, 'is_publish_failed', lambda _r: False)(run_id) is True for ln in lns)
def _stopped_detail(daemon, run_id, launcher=None):
    return 'result_publish_failed' if _is_publish_failed(daemon, run_id, launcher) else 'in_process_stopped'
def _is_in_process_run(daemon, run, cgroup, handle):
    if handle is not None or run.run_id in (in_process_run_id(cgroup), in_process_run_id(getattr(run, 'unit', None))): return True
    if isinstance(run.detail, str) and run.detail.startswith('in_process'): return True
    ctrl_id = getattr(getattr(daemon, 'registry', None), 'control_identity', None)
    if callable(ctrl_id):
        try:
            _recorded, group = ctrl_id(run.run_id)
            if in_process_run_id(group) == run.run_id: return True
        except Exception: pass  # noqa: BLE001 - unreadable control record falls back to normal reconcile
    return False
def owns_in_process_run(daemon, run, *, cgroup=None):
    """Return True when ``run`` belongs to an in-process launcher on ``daemon`` (never query systemd)."""
    return _is_in_process_run(daemon, run, cgroup, _find_active_launcher_handle(daemon, run.run_id)[1])
def in_process_reconcile(daemon, run, *, cgroup=None):
    """Reconcile an in-process run during ``Daemon.sweep`` / ``Daemon.reconcile`` without calling systemd."""
    launcher, handle = _find_active_launcher_handle(daemon, run.run_id)
    pub_failed = _is_publish_failed(daemon, run.run_id, launcher)  # sticky: outranks live workers and stale rows
    if not pub_failed and not _is_in_process_run(daemon, run, cgroup, handle): return False
    if handle is not None:
        if run.stop_requested and not handle.stopped: handle.fence('stop')
        running = handle.is_running
        if not running and launcher is not None: launcher._reap_if_drained(run.run_id, handle)
        if pub_failed: state, detail = 'terminated', 'result_publish_failed'
        elif running:
            state, detail = ('stopping', 'in_process_worker_alive' if handle.has_live_workers else 'in_process_stopping') \
                if run.stop_requested else ('running', 'in_process')
        else: state, detail = 'terminated', 'in_process_stopped' if (run.stop_requested or handle.stopped) else 'in_process_ended'
    else:
        kept = pub_failed or (run.state, run.detail) == ('terminated', 'result_publish_failed')  # even after a failed write
        state, detail = 'terminated', 'result_publish_failed' if kept else ('in_process_stopped' if run.stop_requested else 'in_process_ended')
    if (state, detail[:500]) != (run.state, run.detail):
        if detail == 'result_publish_failed': _state_or_pin(daemon.registry, run.run_id, state, detail)
        else:
            daemon.registry.state(run.run_id, state, detail)
            if _is_publish_failed(daemon, run.run_id, launcher): _state_or_pin(daemon.registry, run.run_id, 'terminated', 'result_publish_failed')
    stop_resend = getattr(daemon, '_stop_resend', None)
    if isinstance(stop_resend, dict): stop_resend.pop(run.run_id, None)
    return True

def in_process_confirm(daemon, cgroup, timeout_s):
    """Handle ``UnitKillTree.confirm`` for an in-process cgroup; return registry status or None."""
    run_id = in_process_run_id(cgroup)
    if run_id is None: return None
    for launcher in _launchers_for_daemon(daemon):
        if (handle := launcher.get_active_handle(run_id)) is not None:
            if handle.stop('stop', timeout_s=timeout_s):
                _mark_daemon_state(daemon, run_id, 'terminated', _stopped_detail(daemon, run_id, launcher))
                launcher._reap_if_drained(run_id, handle)
                return EMPTY
            _mark_daemon_state(daemon, run_id, 'stopping', 'in_process_worker_alive')
            return POPULATED
    reg = _daemon_registry(daemon)
    if reg is not None:
        try: row = reg.get(run_id)
        except KeyError: return UNKNOWN
        if getattr(row, 'state', None) not in TERMINAL:
            _mark_daemon_state(daemon, run_id, 'terminated', _stopped_detail(daemon, run_id))
    return EMPTY

class InProcessHandle:
    """Cancellable run handle for an in-process ``recursion_loop`` execution with truthful Stop."""
    def __init__(self, run_id, engine, *, on_fence=None, output_writer=None, working_directory=None):
        self.run_id, self.engine, self.working_directory = run_id, engine, working_directory
        self._cancel, self._finished, self._lock = threading.Event(), threading.Event(), threading.Lock()
        self._on_fence, self._output_writer, self.fenced = on_fence, output_writer, []
        self._exit_code, self._closed, self._loop_entered = None, False, False
        self._workers, self._live_workers, self._release_requested, self._on_drained, self._drained_called = [], set(), False, None, False
        self._stop_pending, self._stop_returned, self._run_dir_ensured, self._result_written = False, False, False, False

    @property
    def cancel_event(self): return self._cancel
    @property
    def stopped(self): return self._cancel.is_set()
    @property
    def closed(self):
        with self._lock: return self._closed
    @property
    def exit_code(self):
        with self._lock: return self._exit_code
    @property
    def stop_pending(self):
        with self._lock: return self._stop_pending
    def _has_live_workers_locked(self):
        self._workers = [w for w in self._workers if w in self._live_workers or w.is_alive()]
        return bool(self._live_workers) or any(w.is_alive() for w in self._workers)
    @property
    def has_live_workers(self):
        with self._lock: return self._has_live_workers_locked()
    @property
    def is_running(self):
        with self._lock:
            loop_live = (not self._finished.is_set()) if self._loop_entered else not (
                self._closed or self._release_requested or self._cancel.is_set()
            )
            return loop_live or self._has_live_workers_locked()
    def output_limit(self): return None
    @property
    def has_written_output(self): return self._output_writer is not None and self._output_writer._written > 0
    def publish_delta(self, text):
        if self._output_writer is not None: self._output_writer.write_delta(text)
    def _close_output(self):
        if self._output_writer is not None: self._output_writer.close()
    def enter_loop(self):
        with self._lock: self._loop_entered = True
        if self._output_writer is not None: self._output_writer.start_async_dir_prep()
    def take_result_handles(self):
        return self._output_writer.take_result_handles() if self._output_writer is not None else (None, None)
    def _ensure_run_dir(self):
        if not self._run_dir_ensured and self._output_writer is not None and self._output_writer._state_dir is not None:
            if self._output_writer.ensure_dir_ready(): self._run_dir_ensured = True
    def exit_loop(self):
        try: self._ensure_run_dir(); self._close_output()
        finally: self._finished.set()  # else Stop would wait on a loop that has ended
    def track_worker(self, worker):
        with self._lock:
            self._workers = [w for w in self._workers if w in self._live_workers or w.is_alive()]
            self._workers.append(worker); self._live_workers.add(worker)
    def worker_done(self, worker):
        """Record completion of a tracked tool worker and fire deferred drain once all workers finish."""
        drain_cb = None
        with self._lock:
            self._live_workers.discard(worker)
            self._workers = [w for w in self._workers if w is not worker and (w in self._live_workers or w.is_alive())]
            if self._release_requested and ((not self._loop_entered) or self._finished.is_set()) and not self._live_workers and not self._workers:
                self._closed = True
                if not self._drained_called: self._drained_called = True; drain_cb, self._on_drained = self._on_drained, None
        if callable(drain_cb): drain_cb()

    def request_release(self, on_drained):
        """End and drain immediately when no tool workers remain live, else defer until workers exit."""
        try: self._ensure_run_dir(); self._close_output()
        except BaseException:  # still released: the next sweep, Stop or worker exit drains it
            with self._lock: self._release_requested, self._on_drained = True, on_drained
            raise
        with self._lock:
            self._release_requested = True
            if (self._loop_entered and not self._finished.is_set()) or self._has_live_workers_locked():
                self._on_drained = on_drained
                return False
            self._closed, self._on_drained = True, None
            first, self._drained_called = not self._drained_called, True
            return first

    def mark_completed(self, code=0):
        self._ensure_run_dir()
        with self._lock:
            if not self.fenced and self._exit_code is None: self._exit_code = int(code)
    def fence(self, reason):
        with self._lock:
            self.fenced.append(str(reason))
            if self._exit_code is None: self._exit_code = -15
            cb = self._on_fence
        self._cancel.set()
        if callable(cb):
            try: cb(reason)
            except Exception: log.exception('in-process fence callback failed for %s', self.run_id)  # noqa: BLE001

    def stop(self, reason='stop', *, timeout_s=1.0):
        """Cancel and wait boundedly for loop and tool workers; return False if any worker stays live."""
        self.fence(reason)
        deadline = time.monotonic() + bounded_wait_s(timeout_s)
        with self._lock: entered = self._loop_entered
        if entered and (rem := deadline - time.monotonic()) > 0: self._finished.wait(rem)
        with self._lock: workers = list(self._workers)
        for worker in workers:
            if (rem := deadline - time.monotonic()) > 0 and worker.is_alive(): worker.join(rem)
        drain_cb = None
        with self._lock:
            done = ((not self._loop_entered) or self._finished.is_set()) and not self._has_live_workers_locked()
            self._stop_pending = not done
            if done:
                self._stop_returned = True
                if self._release_requested and not self._drained_called:
                    self._closed = True; self._drained_called = True; drain_cb, self._on_drained = self._on_drained, None
        if callable(drain_cb): drain_cb()
        return done

    def close(self):
        with contextlib.ExitStack() as stack:  # LIFO, every step runs: a failed output close never leaks the result handles
            stack.callback(self._mark_closed)
            if self._output_writer is not None: stack.callback(self._output_writer.close_result_handles)
            self._close_output()
    def _mark_closed(self):
        with self._lock:
            uncompleted = self._exit_code is None
            if not self._has_live_workers_locked(): self._closed, self._on_drained, self._on_fence = True, None, None
        if uncompleted: self._cancel.set()
class InProcessLoopLauncher:
    """In-process launch seam for ``recursion_loop`` requiring no external CLI binary."""
    is_in_process = True
    def __init__(self, engine='recursion_loop', daemon=None, manager=None, state_dir=None, *,
                 max_output_bytes=MAX_IN_PROCESS_OUTPUT_BYTES, cache_runs_handle=False):
        if not isinstance(engine, str) or not _ENGINE_NAME_RE.fullmatch(engine) or engine not in IN_PROCESS_ENGINES: raise ValueError(engine)
        if type(max_output_bytes) is not int or max_output_bytes < 1: raise ValueError('max_output_bytes must be a positive int')
        self.engine, self._daemon, self._manager = engine, daemon, manager
        self._state = Path(state_dir) if state_dir is not None else None
        self._max_output_bytes, self._cache_runs_handle = max_output_bytes, bool(cache_runs_handle)
        self._runs_lock, self._runs_handle, self._runs_root, self._closed = threading.Lock(), None, None, False
        self._lock, self._active, self._prepped = threading.Lock(), {}, {}
        self._publish_failed: set[str] = set(); self._pf_order: collections.deque[str] = collections.deque()
        self._defer_disk_stdout = self._cache_runs_handle and is_native_win32() and self._state is not None
        self._slot_pool = self._stdout_flusher = self._tail_cache = None
        if self._defer_disk_stdout:  # every helper starts dormant: no thread, no runs/ directory yet
            from ._win32_run_slots import _Win32RunSlotPool; fp = _fastpath()
            self._slot_pool = _Win32RunSlotPool(self._win32_make_run_dir, size=8, low_water=0, quiet_window_s=0.0,
                                                debt_defer_s=0.025, defer_debt_at_low_water=True)
            self._tail_cache = fp._OutputTailCache(maxsize=256)
            self._stdout_flusher = fp._CoalescedStdoutFlusher(dir_opener=self._win32_open_run_dir_relative,
                on_flushed=self._tail_cache.on_flushed, publish_busy=self._slot_pool.is_hot_path_busy,
                quiet_s=0.08, max_wait_s=1.5, batch_size=256, max_dirs_per_cycle=1)
        _attach_in_process_launcher(daemon, self)
    @property
    def slot_pool(self): return self._slot_pool
    def cached_output(self, run_id, live=False):
        with self._lock: writer = getattr(self._active.get(run_id), '_output_writer', None)
        snap = writer.tail_snapshot(live) if writer is not None else None
        if snap is not None or self._tail_cache is None: return snap
        fl, valid = self._stdout_flusher, isinstance(run_id, str) and bool(RUN_ID.fullmatch(run_id))
        rdir = os.path.join(os.fspath(self._state), 'runs', run_id) if valid and self._state is not None else None
        if fl is not None and valid and (fl.has_failed(run_id) or (rdir is not None and fl.has_failed(rdir))):
            return {'unavailable': 'stdout_flush_failed'}  # a failed write outranks any cached tail, even before on_flushed
        snap = self._tail_cache.get(run_id, live)
        if snap is None and fl is not None and rdir is not None and not fl.flush_run(rdir): return {'unavailable': 'stdout_flush_failed'}
        return snap

    def is_publish_failed(self, run_id: str) -> bool:
        with self._lock: return run_id in self._publish_failed
    def mark_publish_failed(self, run_id: str) -> bool:
        """Mark an in-process run's terminal observation detail as 'result_publish_failed' without exposing payload."""
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return False
        with self._lock:  # sticky first, before any I/O: a failed SQLite write below never loses the failure
            if run_id not in self._publish_failed:
                for _ in range(len(self._pf_order) if len(self._publish_failed) >= _PUBLISH_FAILED_MAX else 0):
                    if len(self._publish_failed) < _PUBLISH_FAILED_MAX: break
                    old = self._pf_order.popleft()
                    self._pf_order.append(old) if old in self._active else self._publish_failed.discard(old)
                self._publish_failed.add(run_id); self._pf_order.append(run_id)
        reg, obs = _daemon_registry(self._daemon), getattr(self._manager, '_observations', None)
        for target in (reg, obs if obs is not None and obs is not reg and callable(getattr(obs, 'state', None)) else None):
            if target is not None: _state_or_pin(target, run_id, 'terminated', 'result_publish_failed')
        return True
    def _release_slot_debt(self, run_id):
        if self._slot_pool is not None and run_id: self._slot_pool.release_debt(run_id)
    def _new_writer(self, run_id):
        pre = self._slot_pool.take(run_id) if self._slot_pool is not None else None
        try:
            defer = self._defer_disk_stdout and not _fastpath().is_durable_inproc_run(self._daemon, run_id)
            return _BoundedOutputWriter(None, state_dir=self._state, run_id=run_id, max_bytes=self._max_output_bytes,
                                        keep_dir_handle=True, dir_creator=self._win32_make_run_dir, pre_minted=pre,
                                        defer_disk_stdout=defer, stdout_flusher=self._stdout_flusher if defer else None,
                                        tail_cache=self._tail_cache if defer else None,
                                        on_release_debt=self._release_slot_debt if self._slot_pool is not None else None)
        except BaseException:
            if pre is not None: self._slot_pool._cleanup_slot(*pre)
            self._release_slot_debt(run_id)
            raise

    def begin_pre_prep(self, run_id):
        if not is_native_win32() or self._state is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return
        with self._lock:
            if self._closed or run_id in self._active or run_id in self._prepped: return
            writer = self._new_writer(run_id)
            self._prepped[run_id] = writer
        try: writer.start_async_dir_prep()  # no-op for a pre-minted slot
        except BaseException:
            with self._lock:
                if self._prepped.get(run_id) is writer: self._prepped.pop(run_id, None)
            writer.discard_unused()
            raise

    def discard_pre_prep(self, run_id):
        with self._lock: writer = self._prepped.pop(run_id, None)
        if writer is not None: writer.discard_unused()
        self._release_slot_debt(run_id)
    def _win32_make_run_dir(self, run_id):
        if self._state is None or not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return None
        wapi = _win32_api()
        with self._runs_lock:
            if self._closed: return None
            if self._runs_handle is None:
                try: rr = _verified_runs_root(self._state)
                except (OSError, ValueError): return None
                if rr is None: return None
                if self._cache_runs_handle:  # held runs/ never traverses a junctioned ancestor and cannot be swapped
                    rh = _fastpath()._win32_open_dir_no_reparse(rr, access=0x00100086, share=wapi.FILE_SHARE_NO_DELETE)
                else: rh = wapi._kernel32.CreateFileW(rr, 0x00100006, wapi.FILE_SHARE_ALL, None, 3, 0x02200000, None)
                if rh in (None, 0, wapi._INVALID): return None
                if self._cache_runs_handle: self._runs_handle, self._runs_root = rh, rr
            else: rh, rr = self._runs_handle, self._runs_root
            try: _st, dh = wapi._nt_open(rh, run_id, 0x00100002, wapi.FILE_CREATE, wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT)
            finally:
                if not self._cache_runs_handle: wapi._kernel32.CloseHandle(rh)
            return (Path(os.path.join(rr, run_id)), True, dh) if dh is not None else None
    def _win32_open_run_dir_relative(self, run_dir_str):
        with self._runs_lock: return _fastpath()._win32_open_run_dir_under(self._runs_handle, self._runs_root, run_dir_str)
    def close(self):
        with self._lock: self._closed, prepped, self._prepped = True, list(self._prepped.values()), {}
        with contextlib.ExitStack() as stack:  # LIFO, every step runs: the pool first, while _runs_handle is still valid
            stack.callback(self._close_runs_handle)
            if self._stdout_flusher is not None: stack.callback(self._stdout_flusher.close)
            for writer in prepped: stack.callback(writer.discard_unused)
            if self._slot_pool is not None: stack.callback(self._slot_pool.close)
    def _close_runs_handle(self):
        with self._runs_lock: rh, self._runs_handle = self._runs_handle, None
        if rh is not None: _win32_close_handle(rh)

    def __call__(self, argv=None, *, env=None, shell=False, run_id=None, on_fence=None, **options):
        if shell is not False or options: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'launch_option_denied')
        if argv is not None and (not isinstance(argv, list) or not all(isinstance(a, str) and '\0' not in a for a in argv)):
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'argv_malformed')
        if env is not None and (not isinstance(env, dict) or not all(
                isinstance(text, str) and '\0' not in text for pair in env.items() for text in pair)):
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'env_malformed')
        for name in env or ():
            from recursion_core.child_env import policy as _env_policy
            if _env_policy._DENIED.search(name): raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, f'in_process_env_denied:{name}')
        ctx, inproc_cgroup = _current_run_context(), None
        if ctx is not None:
            _prepare_in_process_context(ctx, self.engine); effective_id, unit = ctx.run_id, f'recursion-run-{ctx.run_id}.service'
            if not UNIT.fullmatch(unit): raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_id')
            inproc_cgroup = f'{IN_PROCESS_CGROUP_PREFIX}{unit}'
        else: effective_id = run_id if isinstance(run_id, str) and run_id else f'inproc-{uuid.uuid4().hex[:12]}'
        if self._tail_cache is not None: self._tail_cache.invalidate(effective_id)
        handle = InProcessHandle(effective_id, self.engine, on_fence=on_fence,
                                 working_directory=getattr(ctx, 'working_directory', None) if ctx is not None else None)
        with self._lock:
            if effective_id in self._active: raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'run_already_launched')
            self._active[effective_id] = handle
            if effective_id in self._publish_failed: self._publish_failed.discard(effective_id); self._pf_order.remove(effective_id)
        try: registered = _register_daemon_run(self._daemon, effective_id)
        except BaseException as exc:  # noqa: BLE001 - unreadable daemon registry refuses launch
            with self._lock: self._active.pop(effective_id, None)
            handle.close()
            if not isinstance(exc, Exception): raise
            raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, f'daemon_registry_failed:{type(exc).__name__}') from None
        try:
            if self._state is not None:
                if ctx is not None:
                    with self._lock: writer = self._prepped.pop(effective_id, None)
                    handle._output_writer = writer if writer is not None else self._new_writer(effective_id)
                else:
                    run_dir, created_fresh = _ensure_in_process_run_dir_ex(self._state, effective_id)
                    if run_dir is not None: handle._output_writer = _BoundedOutputWriter(run_dir, max_bytes=self._max_output_bytes, created_fresh=created_fresh)
            if ctx is not None:
                ctx.launches += 1
                if not ctx.launched(inproc_cgroup, handle):
                    handle.fence('start_abandoned')
                    raise _route_contract.RouteError(_route_contract.LAUNCH_REFUSED, 'start_abandoned')
        except BaseException:
            with self._lock:
                if self._active.get(effective_id) is handle: self._active.pop(effective_id, None)
            if handle._output_writer is not None: handle._output_writer.discard_unused()
            handle.close(); self._release_slot_debt(effective_id)
            if registered: _mark_daemon_state(self._daemon, effective_id, 'terminated', 'start_abandoned')  # its row said running
            raise
        return handle
    def _finalize_run(self, run_id, handle):
        handle._close_output()
        with self._lock:
            if self._active.get(run_id) is handle: self._active.pop(run_id, None)
            pub_failed = run_id in self._publish_failed  # never overwritten by a late in_process_ended / _stopped
        _mark_daemon_state(self._daemon, run_id, 'terminated', 'result_publish_failed' if pub_failed
                           else ('in_process_stopped' if handle.stopped else 'in_process_ended'))
        # A run about to publish keeps its refill debt until begin/end_publish; an aborted or slotless one frees it now.
        if pub_failed or handle.stopped or handle._result_written or getattr(handle._output_writer, '_dir_handle', None) is None:
            self._release_slot_debt(run_id)
        if self._slot_pool is not None and not self._closed: self._slot_pool.activate()
    def _reap_if_drained(self, run_id, handle):
        if handle._release_requested and not handle.is_running:
            handle.close(); self._finalize_run(run_id, handle)
    def _reap_drained_all(self):
        with self._lock: items = list(self._active.items())
        for rid, handle in items: self._reap_if_drained(rid, handle)
    def get_active_handle(self, run_id):
        self._reap_drained_all()
        with self._lock: return self._active.get(run_id)
    def stop(self, run_id, reason='stop', *, timeout_s=1.0):
        """Cancel an active in-process run truthfully and return True only when stopped."""
        if (handle := self.get_active_handle(run_id)) is None: return False
        done = handle.stop(reason, timeout_s=timeout_s)
        if done: self._reap_if_drained(run_id, handle)
        return done
    def active_run_ids(self):
        self._reap_drained_all()
        with self._lock: return tuple(sorted(self._active))
    def release(self, run_id):
        with self._lock: handle = self._active.get(run_id)
        if handle is None: return
        if handle.request_release(lambda: self._finalize_run(run_id, handle)): self._finalize_run(run_id, handle)
