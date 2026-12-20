"""Validated native CLI launch and bounded pipe reader for all local platforms."""

from __future__ import annotations

import contextlib
import os
import queue
import shutil
import stat
import subprocess
import threading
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
from .launcher import MAX_LINE_BYTES, MAX_OUTPUT_BYTES, _current, refused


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
                 max_line_bytes=MAX_LINE_BYTES, max_output_bytes=MAX_OUTPUT_BYTES):
        self._process, self._daemon = process, daemon
        self.run_id, self.cgroup = run_id, cgroup
        self._stdout_file, self._stderr_file = stdout_file, stderr_file
        self._max_line, self._max_output = max_line_bytes, max_output_bytes
        self._lines = queue.Queue(maxsize=16)
        self._closed = threading.Event()
        self._eof = threading.Event()
        self._lock = threading.Lock()
        self._limit = None
        self.fenced = []
        self._reader = threading.Thread(target=self._read, name=f"crossos-stdout-{run_id}", daemon=True)
        self._reader.start()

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
                self._stdout_file.write(line)
                self._put(line.decode("utf-8", "strict"))
        except (OSError, ValueError) as exc:
            self._put(exc)
        finally:
            self._eof.set()
            self._stdout_file.close()
            with contextlib.suppress(OSError):
                self._process.stdout.close()

    def output_limit(self):
        with self._lock:
            return self._limit

    def read_line(self, timeout_s):
        limit = self.output_limit()
        if limit is not None:
            raise limit
        with contextlib.suppress(OSError, ValueError):
            size = os.fstat(self._stderr_file.fileno()).st_size
            if size > self._max_output:
                self._cap("stderr", self._max_output, size)
        if self.output_limit() is not None:
            raise self.output_limit()
        if self._eof.is_set() and self._lines.empty():
            return None
        try:
            item = self._lines.get(timeout=max(0.0, float(timeout_s)))
        except queue.Empty:
            if self._eof.is_set():
                return None
            raise ReadTimeout() from None
        if isinstance(item, Exception):
            raise item
        return item

    def send(self, line):
        if not isinstance(line, str) or self._closed.is_set():
            raise OSError("stdin_closed")
        payload = (line.rstrip("\n") + "\n").encode("utf-8")
        if len(payload) > self._max_line:
            raise ValueError("stdin_line_too_large")
        self._process.stdin.write(payload)
        self._process.stdin.flush()

    def close_stdin(self):
        with contextlib.suppress(OSError):
            self._process.stdin.close()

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
                for stream in (stdout_file, stderr_file):
                    if stream is not None:
                        stream.close()
            if isinstance(exc, (OSError, ValueError, EnvRefused, PersistenceRefused, TransportRefused)):
                raise refused(f"launch_failed:{exc}") from None
            raise
