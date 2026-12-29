"""Validated native CLI launch and bounded pipe reader for all local platforms."""

from __future__ import annotations

import contextlib
import contextvars
import errno
import inspect
import os
import queue
import selectors
import shutil
import stat
import subprocess
import threading
import time
from pathlib import Path

from recursion_core.child_env import EnvRefused, profile_for
from recursion_core.child_env.launch import _resolve_executable
from recursion_core.control_transport.errors import TransportRefused
from recursion_core.hostos.persistence import PersistenceRefused, is_native_win32
from ._local_endpoint import win32_open_verified_dir
from recursion_core.routes.launch import OutputLimit, ReadTimeout
from ._crossos_killtree import TrackedRun, _terminate_tree, spawn_isolated_process
from ._crossos_proc import close_win32_job
from ._fleet_launcher import guarded_environment, production_child_environment
from ._in_process_launcher import _prepare_in_process_context
from .launcher import MAX_LINE_BYTES, MAX_OUTPUT_BYTES, SEND_TIMEOUT_S, _current, refused

_EOF = object()
_NO_LINE = object()
_STDIN_CHUNK = 16384
_REAL_THREAD = threading.Thread
_THREAD_SUPPORTS_CONTEXT = "context" in inspect.signature(_REAL_THREAD.__init__).parameters


def _make_daemon_thread(target, *, name: str) -> threading.Thread:
    if _THREAD_SUPPORTS_CONTEXT and threading.Thread is _REAL_THREAD:
        return threading.Thread(target=target, name=name, daemon=True, context=contextvars.Context())
    return threading.Thread(target=target, name=name, daemon=True)


def _write_all(stream, data: bytes | bytearray | memoryview) -> None:
    """Persist the complete payload to an unbuffered or raw binary stream."""
    with memoryview(data) as raw_view:
        view = raw_view if raw_view.format == "B" and raw_view.ndim == 1 else raw_view.cast("B")
        try:
            total = len(view)
            offset = 0
            while offset < total:
                if offset == 0:
                    written = stream.write(view)
                else:
                    with view[offset:] as chunk:
                        written = stream.write(chunk)
                if type(written) is not int or written <= 0 or written > total - offset:
                    raise OSError(errno.EIO, f"short stdout write returned {written!r}")
                offset += written
        finally:
            if view is not raw_view:
                view.release()


def private_directory(path: Path) -> Path:
    """Create and verify an owner-only private directory on Windows (DACL) or POSIX (0700)."""
    path = Path(os.path.abspath(os.fspath(path)))
    if not path.parent.exists() and path.parent != path:
        private_directory(path.parent)
    if is_native_win32():
        real, handle, _sid, _sddl, _native = win32_open_verified_dir(str(path), create=True, repair=True)
        real.release_handle(handle)
        return path
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise PersistenceRefused("scope_refused", "not_a_directory", str(path))
    if hasattr(os, "geteuid") and (info.st_uid != os.geteuid() or (info.st_mode & 0o077)):
        raise PersistenceRefused("scope_refused", "permissions_refused", str(path))
    return path


def _output_file(path: Path):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb", buffering=0)


class CrossOSEngineProcess:
    """A bounded producer/consumer reader; no POSIX-only pipe polling."""

    def __init__(self, process, *, daemon, run_id, cgroup, stdout_file, stderr_file,
                 max_line_bytes=MAX_LINE_BYTES, max_output_bytes=MAX_OUTPUT_BYTES,
                 send_timeout_s=SEND_TIMEOUT_S):
        self._process, self._daemon = process, daemon
        self.run_id, self.cgroup = run_id, cgroup
        self._stdout_file, self._stderr_file = stdout_file, stderr_file
        self._max_line, self._max_output = max_line_bytes, max_output_bytes
        self._send_timeout_s = max(0.05, float(send_timeout_s))
        self._lines = queue.Queue(maxsize=16)
        self._closed = threading.Event()
        self._eof = threading.Event()
        self._stdin_closed = threading.Event()
        self._lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._stdin_serialize = threading.Lock()
        self._stdin_fd: int | None = None
        self._stdin_active = 0
        self._win_writer_handle = None
        self._limit = None
        self.fenced = []
        raw_stdin = getattr(process, "stdin", None)
        dup_fd: int | None = None
        raw_closed = False
        try:
            if raw_stdin is not None and not getattr(raw_stdin, "closed", True):
                dup_fd = os.dup(raw_stdin.fileno())
                with contextlib.suppress(OSError):
                    os.set_inheritable(dup_fd, False)
                if not is_native_win32() and hasattr(os, "set_blocking"):
                    with contextlib.suppress(OSError, ValueError):
                        os.set_blocking(dup_fd, False)
                try:
                    raw_stdin.close()
                except (OSError, ValueError):
                    pass
                finally:
                    raw_closed = True
                self._stdin_fd = dup_fd
            self._reader = _make_daemon_thread(self._read, name=f"crossos-stdout-{run_id}")
            self._reader.start()
        except BaseException:
            self._closed.set()
            self._stdin_closed.set()
            if raw_stdin is not None and not raw_closed and not getattr(raw_stdin, "closed", True):
                with contextlib.suppress(OSError, ValueError):
                    raw_stdin.close()
            fd_to_close, self._stdin_fd = self._stdin_fd, None
            if fd_to_close is None:
                fd_to_close = dup_fd
            if fd_to_close is not None:
                with contextlib.suppress(OSError):
                    os.close(fd_to_close)
            raise

    def _put(self, line):
        while not self._closed.is_set():
            try:
                self._lines.put(line, timeout=0.05)
                return
            except queue.Full:
                pass

    def _cap(self, stream, limit, size):
        with self._lock:
            if self._limit is not None:
                return
            self._limit = OutputLimit(stream, limit, size)
        self.fence("output_limit")

    def _read(self):
        total = 0
        try:
            while not self._closed.is_set():
                line = self._process.stdout.readline(self._max_line + 1)
                if not line:
                    break
                total += len(line)
                if len(line) > self._max_line or total > self._max_output:
                    self._cap("stdout", min(self._max_line, self._max_output), total)
                    break
                _write_all(self._stdout_file, line)
                self._put(line.decode("utf-8", "strict"))
        except (OSError, ValueError) as exc:
            self._put(exc)
        finally:
            self._eof.set()
            try:
                self._lines.put_nowait(_EOF)
            except queue.Full:
                self._put(_EOF)
            with contextlib.suppress(OSError):
                self._stdout_file.close()
            with contextlib.suppress(OSError):
                self._process.stdout.close()

    def _check_stderr(self):
        with self._lock:
            if self._limit is not None:
                return self._limit
        with contextlib.suppress(OSError, ValueError):
            size = os.fstat(self._stderr_file.fileno()).st_size
            if size > self._max_output:
                self._cap("stderr", self._max_output, size)
        with self._lock:
            return self._limit

    def output_limit(self):
        return self._check_stderr()

    def read_line(self, timeout_s):
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        while True:
            try:
                item = self._lines.get_nowait()
            except queue.Empty:
                # Only a blocking wait needs a second check before it starts.
                limit = self._check_stderr()
                if limit is not None:
                    raise OutputLimit(limit.stream, limit.limit, limit.size) from None
                if self._eof.is_set() and self._lines.empty():
                    return None
                remaining = deadline - time.monotonic()
                try:
                    item = self._lines.get(timeout=max(0.0, min(remaining, 0.05)))
                except queue.Empty:
                    item = _NO_LINE
            limit = self._check_stderr()
            if limit is not None:
                # Raising the stored exception would retain and share each reader's traceback.
                raise OutputLimit(limit.stream, limit.limit, limit.size)
            if item is _NO_LINE:
                if self._eof.is_set():
                    # The producer queues its last line before publishing EOF. It
                    # may have done both just as our timed wait expired.
                    if self._lines.empty():
                        return None
                    continue
                if time.monotonic() >= deadline:
                    raise ReadTimeout() from None
                continue
            if item is _EOF:
                return None
            if isinstance(item, Exception):
                raise item
            return item

    def _cancel_win32_writer_locked(self) -> None:
        """Issue non-blocking CancelSynchronousIo while ``_stdin_lock`` guards the handle."""
        handle = self._win_writer_handle
        if not handle or not is_native_win32():
            return
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CancelSynchronousIo.argtypes = (wintypes.HANDLE,)
        k32.CancelSynchronousIo.restype = wintypes.BOOL
        with contextlib.suppress(OSError):
            k32.CancelSynchronousIo(handle)

    def _release_stdin_user(self) -> None:
        fd_to_close: int | None = None
        with self._stdin_lock:
            self._stdin_active = max(0, self._stdin_active - 1)
            if self._stdin_active == 0 and self._stdin_closed.is_set() and self._stdin_fd is not None:
                fd_to_close, self._stdin_fd = self._stdin_fd, None
        if fd_to_close is not None:
            with contextlib.suppress(OSError):
                os.close(fd_to_close)

    def _write_posix(self, fd: int, payload: bytes, deadline: float) -> None:
        view = memoryview(payload)
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_WRITE)
            while view:
                if self._closed.is_set() or self._stdin_closed.is_set():
                    raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError(errno.ETIMEDOUT, "engine did not read its stdin")
                if not sel.select(min(left, 0.05)):
                    continue
                if self._closed.is_set() or self._stdin_closed.is_set():
                    raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
                try:
                    written = os.write(fd, view)
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
                view = view[written:]

    def _write_win32(self, fd: int, payload: bytes, deadline: float) -> None:
        """Write to a Windows pipe on a worker that owns both its thread handle and the stdin refcount."""
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentThreadId.restype = wintypes.DWORD
        k32.OpenThread.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.OpenThread.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL
        done = threading.Event()
        err_box: list[BaseException] = []

        def _worker() -> None:
            h_thr = k32.OpenThread(0x00100001, False, k32.GetCurrentThreadId()) or None
            try:
                with self._stdin_lock:
                    if self._closed.is_set() or self._stdin_closed.is_set():
                        err_box.append(BrokenPipeError(errno.EPIPE, "engine stdin is closed"))
                        return
                    self._win_writer_handle = h_thr
                view = memoryview(payload)
                while view:
                    if self._closed.is_set() or self._stdin_closed.is_set():
                        err_box.append(BrokenPipeError(errno.EPIPE, "engine stdin is closed"))
                        return
                    n = os.write(fd, view[:_STDIN_CHUNK])
                    if n <= 0:
                        err_box.append(BrokenPipeError(errno.EPIPE, "engine stdin is closed"))
                        return
                    view = view[n:]
            except BaseException as exc:  # noqa: BLE001
                err_box.append(exc)
            finally:
                with self._stdin_lock:
                    if h_thr is not None and self._win_writer_handle == h_thr:
                        self._win_writer_handle = None
                    if h_thr is not None:
                        with contextlib.suppress(OSError):
                            k32.CloseHandle(h_thr)
                self._release_stdin_user()
                done.set()

        t = _make_daemon_thread(_worker, name=f"crossos-stdin-{self.run_id}")
        try:
            t.start()
        except BaseException:
            self._release_stdin_user()
            raise
        timed_out = False
        cancelled = False
        while not done.is_set():
            if self._closed.is_set() or self._stdin_closed.is_set():
                cancelled = True
                break
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            done.wait(min(left, 0.05))
        if not done.is_set():
            cancel_end = time.monotonic() + 0.5
            while not done.is_set() and time.monotonic() < cancel_end:
                with self._stdin_lock:
                    self._cancel_win32_writer_locked()
                done.wait(0.02)
            if not done.is_set():
                with contextlib.suppress(Exception):
                    self._daemon.stop(self.run_id, cgroup=self.cgroup)
                done.wait(0.5)
        t.join(timeout=0.5)
        if not done.is_set():
            # Worker is still inside a blocked WriteFile: poison stdin so no later send() can collide.
            self._stdin_closed.set()
        if timed_out:
            raise TimeoutError(errno.ETIMEDOUT, "engine did not read its stdin")
        if cancelled:
            raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
        if err_box:
            raise err_box[0]

    def send(self, line):
        if not isinstance(line, str):
            raise ValueError("stdin_line_not_str")
        if self._closed.is_set() or self._stdin_closed.is_set():
            raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
        payload = (line.rstrip("\n") + "\n").encode("utf-8")
        if len(payload) > self._max_line:
            raise ValueError("stdin_line_too_large")
        deadline = time.monotonic() + self._send_timeout_s
        if not self._stdin_serialize.acquire(timeout=self._send_timeout_s):
            raise TimeoutError(errno.ETIMEDOUT, "engine did not read its stdin")
        try:
            with self._stdin_lock:
                if self._closed.is_set() or self._stdin_closed.is_set() or self._stdin_fd is None:
                    raise BrokenPipeError(errno.EPIPE, "engine stdin is closed")
                fd = self._stdin_fd
                self._stdin_active += 1
            if is_native_win32():
                # _write_win32 transfers the _stdin_active refcount to the worker's finally block.
                self._write_win32(fd, payload, deadline)
            else:
                try:
                    self._write_posix(fd, payload, deadline)
                finally:
                    self._release_stdin_user()
        finally:
            self._stdin_serialize.release()

    def close_stdin(self):
        self._stdin_closed.set()
        fd_to_close: int | None = None
        with self._stdin_lock:
            self._cancel_win32_writer_locked()
            if self._stdin_active == 0 and self._stdin_fd is not None:
                fd_to_close, self._stdin_fd = self._stdin_fd, None
        if fd_to_close is not None:
            with contextlib.suppress(OSError):
                os.close(fd_to_close)

    @property
    def exit_code(self):
        # Reconciliation owns POSIX reaping so a child PID cannot be recycled before tree cleanup.
        self._daemon.sweep()
        try:
            return self._daemon.registry.get(self.run_id).exit_code
        except KeyError:
            return None

    def fence(self, reason):
        self.fenced.append(str(reason))
        self._daemon.stop(self.run_id, cgroup=self.cgroup)

    def close(self):
        self._closed.set()
        with contextlib.suppress(queue.Full):
            self._lines.put_nowait(_EOF)
        self.close_stdin()
        if self._reader is not threading.current_thread():
            self._reader.join(timeout=1.0)
        self._stderr_file.close()


class CrossOSProcessLauncher:
    def __init__(self, engine, daemon, state_dir, *, kill_tree, reconciler, starter,
                 max_line_bytes=MAX_LINE_BYTES, max_output_bytes=MAX_OUTPUT_BYTES):
        self.engine, self._daemon, self._state = engine, daemon, Path(state_dir)
        self._kill_tree, self._reconciler, self._starter = kill_tree, reconciler, starter
        self._max_line, self._max_output = max_line_bytes, max_output_bytes

    def _environment(self, env):
        profile = "grok" if self.engine == "grok_build" else self.engine
        if profile_for(profile) is not None:
            return production_child_environment(
                profile, self._state, env, refused_fn=refused,
                make_home=lambda: private_directory(self._state / "homes" / self.engine),
            ).to_dict()
        _validated, launched, _home = guarded_environment(
            self.engine, self._state, env, private_dir_fn=private_directory, refused_fn=refused,
        )
        return launched

    @staticmethod
    def _executable(name, env):
        if os.name != "nt":
            return _resolve_executable(name, env)
        if os.path.isabs(name):
            found = name
        elif os.path.dirname(name):
            raise refused("argv0_relative")
        else:
            found = shutil.which(name, path=env.get("PATH", os.defpath))
        if not found:
            raise refused("argv0_not_found")
        info = os.lstat(found)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise refused("argv0_not_regular")
        return found

    def __call__(self, argv, *, env, shell=False, **options):
        if shell is not False or options:
            raise refused("launch_option_denied")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and "\0" not in a for a in argv):
            raise refused("argv_malformed")
        ctx = getattr(_current, "ctx", None)
        if ctx is None:
            raise refused("run_context_missing")
        _prepare_in_process_context(ctx, self.engine)
        iso = entry = process = stdout_file = stderr_file = None
        registered = recorded = False
        group = f"local-run:{ctx.run_id}"
        try:
            child_env = self._environment(env)
            exe = self._executable(argv[0], child_env)
            folder = private_directory(self._state / "runs" / ctx.run_id)
            stdout_file, stderr_file = _output_file(folder / "stdout.jsonl"), _output_file(folder / "stderr.log")
            if ctx.cancelled or self._daemon.closed:
                raise refused("start_abandoned")
            iso = spawn_isolated_process([exe, *argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=stderr_file, cwd=ctx.working_directory, env=child_env)
            proc, job, pgid = iso.claim()
            entry = TrackedRun(run_id=ctx.run_id, cgroup=group, process=proc, job_handle=job,
                               pgid=pgid, create_time=iso.create_time, job_name=iso.job_name,
                               capture_stdout=False, on_exit=lambda p=proc.pid: self._starter.release_pid(p))
            self._kill_tree.register(entry)
            registered = True
            self._starter.track_active_pid(proc.pid)
            self._reconciler.record_launch(ctx.run_id, pid=proc.pid, create_time=iso.create_time,
                                           pgid=pgid, cgroup=group, job_name=iso.job_name)
            recorded = True
            process = CrossOSEngineProcess(proc, daemon=self._daemon, run_id=ctx.run_id, cgroup=group,
                                            stdout_file=stdout_file, stderr_file=stderr_file,
                                            max_line_bytes=self._max_line, max_output_bytes=self._max_output)
            ctx.launches += 1
            if not ctx.launched(group, process):
                raise refused("start_abandoned")
            return process
        except BaseException as exc:
            if entry is not None:
                with contextlib.suppress(Exception):
                    _terminate_tree(entry, force=True)
                if registered:
                    with contextlib.suppress(Exception):
                        self._kill_tree.confirm(group, 1.0)
                    self._kill_tree.unregister(group, run_id=ctx.run_id)
                close_win32_job(entry.job_handle)
                self._starter.release_pid(entry.process.pid if entry.process is not None else iso.process.pid)
            elif iso is not None:
                iso.terminate_and_close()
            if recorded:
                with contextlib.suppress(Exception):
                    self._reconciler._registry.save_observation(
                        ctx.run_id,
                        observed={"state": "terminated", "detail": "launch_failed", "unit": group, "stop_requested": False},
                    )
                    self._daemon.registry.state(ctx.run_id, "terminated", "failed")
            if process is not None:
                process.close()
            else:
                if entry is not None and entry.process is not None:
                    for pipe in (getattr(entry.process, "stdin", None), getattr(entry.process, "stdout", None)):
                        if pipe is not None and not getattr(pipe, "closed", False):
                            with contextlib.suppress(OSError, ValueError):
                                pipe.close()
                for stream in (stdout_file, stderr_file):
                    if stream is not None:
                        with contextlib.suppress(OSError, ValueError):
                            stream.close()
            if isinstance(exc, (OSError, ValueError, EnvRefused, PersistenceRefused, TransportRefused)):
                raise refused(f"launch_failed:{exc}") from None
            raise
