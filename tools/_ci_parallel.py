#!/usr/bin/env python3
"""Bounded parallel step runner for tools/ci_gate.py.

Runs independent per-file test subprocesses concurrently using a bounded
ThreadPoolExecutor with isolated per-step TMPDIR/TEMP/TMP directories, while
preserving deterministic output order, STRICT-area counts, keep-going red-step
reporting, fail-fast semantics, and exact --jobs 1 sequential fallback.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, NamedTuple

JOBS_ENV = "RECURSION_CI_JOBS"
DEFAULT_MAX_WORKERS = 4
TEMP_ENV_KEYS = ("TMPDIR", "TEMP", "TMP")
TERM_GRACE_SECONDS = 0.25
REAP_TIMEOUT_SECONDS = 2.0
TASKKILL_TIMEOUT_SECONDS = 5.0
MAX_BUFFERED_BYTES = 4 * 1024 * 1024  # soft submission cap on buffered stdout/stderr chars
_DEFAULT_RUN = subprocess.run
_REAL_POPEN = _DEFAULT_POPEN = subprocess.Popen
_UNSET = object()

# Test files that must run alone (gate self-test or tight latency/RSS/timing tests).
SERIAL_TESTS: frozenset[str] = frozenset({
    "tools/test_ci_gate.py", "tools/test_host_measure.py",
    "core/recursion_core/tui/tests/test_stop_load.py",
    "core/recursion_core/daemon/tests/test_gui_early_answer_whole.py",
    "core/recursion_core/approvals/tests/test_soundgate_barrier.py",
    *(f"core/recursion_core/child_env/tests/test_simulated_windows_share_{i}.py" for i in range(6)),
    "core/recursion_core/control/mcp/client/tests/test_590c7_flood_guard_and_late_progress.py",
    "core/recursion_core/control/mcp/client/tests/test_answer_and_listing_bounds.py",
    "core/recursion_core/control/mcp/client/tests/test_ending_open_progress_and_marks.py",
    "core/recursion_core/control/mcp/client/tests/test_text_outbox_and_numbers.py",
    "core/recursion_core/plugin_host/tests/test_wall_linux_proof.py",
    "tests/test_loop.py", "tests/test_xfam.py", "tests/test_ext.py",
    "tests/test_os_use.py", "tests/test_ui_surface.py",
    "core/recursion_core/gui/tests/test_gv8b_live_surface_fps.py",
    "core/recursion_core/gui/tests/test_root_package_test_ui.py",
})


class StepSpec(NamedTuple):
    """One scheduled gate step (single test file or multi-argument program)."""
    key: str
    kind: str  # "test" or "program"
    target: str | tuple[str, ...]
    count: bool = False
    serial: bool = False


class StepOutcome(NamedTuple):
    """Buffered execution result of one parallel step, emitted in planned order."""
    step: StepSpec
    header: str
    stdout: str = ""
    stderr: str = ""
    counts: Any = None
    error: BaseException | None = None


def default_jobs() -> int:
    """Default worker count: bounded at DEFAULT_MAX_WORKERS and host CPU count."""
    return max(1, min(DEFAULT_MAX_WORKERS, os.cpu_count() or 2))


def _parse_positive_int(raw: object, label: str) -> int:
    value = 0
    if isinstance(raw, int) and not isinstance(raw, bool):
        value = raw
    elif isinstance(raw, str):
        with contextlib.suppress(ValueError):
            value = int(raw.strip())
    if value < 1:
        raise SystemExit(f"gate failed: {label}={raw!r} is not a whole number of at least 1")
    return value


def resolve_jobs(cli_jobs: int | str | None = None, env: Mapping[str, str] | None = None) -> int:
    """Resolve worker count from --jobs, RECURSION_CI_JOBS, or default_jobs()."""
    if cli_jobs is not None:
        return _parse_positive_int(cli_jobs, "--jobs")
    source = os.environ if env is None else env
    raw = source.get(JOBS_ENV, "").strip()
    if not raw:
        return default_jobs()
    return _parse_positive_int(raw, JOBS_ENV)


def python_cmd(*args: str) -> list[str]:
    """Propagate an explicit free-threaded run to child interpreters."""
    return [sys.executable, *(["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []), "-X", "utf8", "-B", *args]


def test_command(
    rel: str, root: Path, *, count: bool,
    has_script_entry: Callable[[Path], bool], unittest_runner: str,
) -> tuple[list[str], str, str]:
    """Return (python_args, display, run_header) for one discovered test file."""
    use_script = has_script_entry(root / rel) and not count
    cmd, display = ([rel], rel) if use_script else (["-c", unittest_runner, rel], f"unittest {rel}")
    return cmd, display, f"RUN {display} (counted: STRICT area)" if count else f"RUN {display}"


def core_pythonpath_env(
    rel: str, root: Path, base_env: Mapping[str, str],
    *, core_root: str = "core", copy_always: bool = False,
) -> dict[str, str] | None:
    """Return child env with core/ prepended to PYTHONPATH for core/ tests."""
    if not rel.startswith(core_root + "/"):
        return dict(base_env) if copy_always else None
    env = dict(base_env)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str((root / core_root).resolve()), env.get("PYTHONPATH", "")) if p)
    return env


def isolated_step_env(base_env: Mapping[str, str], temp_dir: str | Path) -> dict[str, str]:
    """Return a copy of base_env pointing TMPDIR/TEMP/TMP at temp_dir."""
    env = dict(base_env)
    value = str(temp_dir)
    for key in TEMP_ENV_KEYS:
        env[key] = value
    return env


def timeout_error(display: str, timeout: int) -> SystemExit:
    return SystemExit(
        f"gate failed: {display} did not end within {timeout} seconds and was stopped "
        "(the limit is RUN_TIMEOUT in tools/ci_gate.py). Look for a test that waits for "
        "something that never comes: a process, a socket, a lock or input."
    )


def test_exit_error(
    rel: str, display: str, returncode: int, *, count: bool, counts: Any = None,
) -> SystemExit:
    if count and counts is not None and not getattr(counts, "error", "") and getattr(counts, "collected", 1) == 0:
        return SystemExit(
            f"gate failed: {rel} is a test file of a STRICT area and the gate could not "
            f"count it: no unittest test was collected from it (exit {returncode}). "
            "Every file of a STRICT area is counted through the unittest loader, a script "
            "with its own entry point too: write its checks as unittest tests so the gate "
            "can see that they ran."
        )
    return SystemExit(f"gate failed: {display} (exit {returncode})")


def _decode_output(raw: bytes | None) -> str:
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n") if raw else ""


def _spawn_kwargs() -> dict[str, Any]:
    return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}


def _step_scratch_base() -> str | None:
    """Use /tmp on macOS so per-step TMPDIR stays short enough for 104-byte AF_UNIX paths."""
    return "/tmp" if sys.platform == "darwin" and Path("/tmp").is_dir() else None


def _read_file_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _signal_posix_direct(proc: subprocess.Popen[bytes], sig: int) -> None:
    with contextlib.suppress(OSError):
        (proc.terminate if sig == signal.SIGTERM else proc.kill)()


def _signal_posix_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(pid, sig)
            return
    _signal_posix_direct(proc, sig)


if sys.platform == "win32":
    import ctypes
    from ctypes.wintypes import BOOL, DWORD, HANDLE, LPCWSTR, UINT

    _CREATE_SUSPENDED, _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, _JOB_OBJECT_EXTENDED_LIMIT_INFO = 0x4, 0x2000, 9
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", DWORD), ("SchedulingClass", DWORD),
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits), ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    for _fn, _args, _res in (
        ("CreateJobObjectW", (ctypes.c_void_p, LPCWSTR), HANDLE),
        ("SetInformationJobObject", (HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD), BOOL),
        ("AssignProcessToJobObject", (HANDLE, HANDLE), BOOL),
        ("TerminateJobObject", (HANDLE, UINT), BOOL),
    ):
        getattr(_kernel32, _fn).argtypes, getattr(_kernel32, _fn).restype = _args, _res
    _ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    _ntdll.NtResumeProcess.argtypes, _ntdll.NtResumeProcess.restype = (HANDLE,), ctypes.c_long

    def _valid_win_handle(raw: object) -> bool:
        return isinstance(raw, int) and not isinstance(raw, bool) and raw not in (0, _INVALID_HANDLE_VALUE)

    def _create_windows_job() -> subprocess.Handle | None:
        raw = _kernel32.CreateJobObjectW(None, None)
        if not _valid_win_handle(raw):
            return None
        job = subprocess.Handle(raw)
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if _kernel32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFO, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            return job
        _close_windows_job(job, terminate=False)
        return None

    def _windows_job(proc: subprocess.Popen[bytes]) -> subprocess.Handle | None:
        """Assign an existing Windows process into a kill-on-close Job Object."""
        handle = getattr(proc, "_handle", None)
        if not _valid_win_handle(handle):
            return None
        job = _create_windows_job()
        if job is not None and _kernel32.AssignProcessToJobObject(job, handle):
            return job
        _close_windows_job(job, terminate=False)
        return None

    class _OwnedPopen(subprocess.Popen):
        """Retain Popen handle ownership if pipe-fd teardown is interrupted after CreateProcess."""

        def __init__(self, *args: Any, _owner: list[Any], **kwargs: Any) -> None:
            _owner[0] = self
            self._close_error: BaseException | None = None
            super().__init__(*args, **kwargs)

        def _close_pipe_fds(self, *fds: Any) -> None:
            try:
                super()._close_pipe_fds(*fds)
            except BaseException as exc:
                self._close_error = exc

        def _execute_child(self, *args: Any, **kwargs: Any) -> None:
            try:
                super()._execute_child(*args, **kwargs)
            finally:
                if self._close_error is not None:
                    err, self._close_error = self._close_error, None
                    raise err

    @contextlib.contextmanager
    def _defer_main_sigint():
        """Defer main-thread SIGINT across suspended CreateProcess -> _handle binding."""
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        prev = signal.getsignal(signal.SIGINT)
        if prev in (signal.SIG_IGN, None):
            yield
            return
        pending: list[tuple[int, Any]] = []
        try:
            signal.signal(signal.SIGINT, lambda s, f: pending.append((s, f)))
        except ValueError:
            yield
            return
        try:
            yield
        finally:
            signal.signal(signal.SIGINT, prev)
            if pending:
                if callable(prev):
                    prev(*pending[0])
                elif prev == signal.SIG_DFL:
                    raise KeyboardInterrupt


def _terminate_windows_job(job: Any) -> bool:
    if sys.platform != "win32" or job is None:
        return False
    try:
        return bool(_kernel32.TerminateJobObject(job, 1))
    except OSError:
        return False


def _close_windows_job(job: Any, *, terminate: bool = True) -> None:
    if job is None:
        return
    try:
        if terminate:
            _terminate_windows_job(job)
    finally:
        close = getattr(job, "Close", None)
        if callable(close):
            with contextlib.suppress(OSError):
                close()


def _taskkill_tree(pid: int) -> bool:
    try:
        res = subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=TASKKILL_TIMEOUT_SECONDS, check=False)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class _TrackedProc:
    """Per-process lock pinning PID/PGID against recycling until reaping completes."""

    def __init__(
        self, proc: subprocess.Popen[bytes], *, job: Any = _UNSET, own_session: bool | None = None
    ) -> None:
        self.proc = proc
        self.job = (_windows_job(proc) if sys.platform == "win32" and os.name == "nt" else None) if job is _UNSET else job
        self._own_session: bool | None = None if own_session is None else bool(own_session)
        self.lock = threading.Lock()
        self.reaped = proc.returncode is not None
        self.abort_in_progress = False
        self.abort_done_event, self.reaped_event = threading.Event(), threading.Event()
        self.abort_done_event.set()
        if self.reaped:
            self.reaped_event.set()

    def close(self) -> None:
        """Terminate and close the Windows Job Object so no descendant outlives the step."""
        with self.lock:
            job, self.job = self.job, None
        if job is not None:
            _close_windows_job(job, terminate=True)

    def is_reaped(self) -> bool:
        with self.lock:
            return self.reaped

    def begin_posix_abort_locked(self) -> bool:
        """Acquire POSIX abort ownership (or immediately terminate on Windows) under self.lock."""
        with self.lock:
            if self.reaped or self.proc.returncode is not None:
                self.reaped = True
                self.reaped_event.set()
                if os.name == "nt" and self.job is not None:
                    _terminate_windows_job(self.job)
                return False
            if self.abort_in_progress:
                return False
            if os.name == "nt":
                if self.proc.poll() is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    if self.job is not None:
                        _terminate_windows_job(self.job)
                    return False
                if self.job is not None and _terminate_windows_job(self.job):
                    return False
                if not _taskkill_tree(self.proc.pid):
                    with contextlib.suppress(OSError):
                        self.proc.kill()
                return False
            self.abort_in_progress = True
            self.abort_done_event.clear()
            return True

    def _signal_posix_locked(self, sig: int) -> None:
        if not self.reaped and self.proc.returncode is None:
            use_group = (os.name != "nt") if self._own_session is None else self._own_session
            (_signal_posix_group if use_group else _signal_posix_direct)(self.proc, sig)

    def send_posix_term_locked(self) -> None:
        """Send POSIX SIGTERM under self.lock while abort_in_progress pins the PGID."""
        with self.lock:
            self._signal_posix_locked(signal.SIGTERM)

    def finish_posix_abort_locked(self) -> None:
        """Send POSIX SIGKILL under self.lock while PGID stays pinned, then release reap barrier."""
        with self.lock:
            try:
                self._signal_posix_locked(signal.SIGKILL)
            finally:
                self.abort_in_progress = False
                self.abort_done_event.set()

    def kill_tree(self, *, grace: float = TERM_GRACE_SECONDS) -> None:
        acquired = False
        try:
            acquired = self.begin_posix_abort_locked()
            if acquired:
                self.send_posix_term_locked()
                if grace > 0:
                    time.sleep(grace)
        finally:
            if acquired:
                self.finish_posix_abort_locked()
        if not acquired:
            self.abort_done_event.wait(timeout=TERM_GRACE_SECONDS + 1.0)

    def wait_and_reap(self, deadline: float) -> bool:
        """Poll and reap proc strictly under self.lock; defers reaping while POSIX abort escalates."""
        interval = 0.005
        while True:
            wait_abort = False
            with self.lock:
                if self.reaped or self.proc.returncode is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    return True
                if self.abort_in_progress:
                    wait_abort = True
                elif self.proc.poll() is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if wait_abort:
                self.abort_done_event.wait(timeout=min(0.05, remaining))
            else:
                time.sleep(min(interval, remaining))
                interval = min(interval * 1.5, 0.05)


_DEFAULT_TRACKED_PROC = _TrackedProc


def _spawn_tracked_proc(args: list[str], **popen_kwargs: Any) -> _TrackedProc:
    """Spawn a subprocess into a Windows kill-on-close Job (deferring main-thread SIGINT) or POSIX session."""
    if sys.platform == "win32" and os.name == "nt" and subprocess.Popen is _DEFAULT_POPEN and _TrackedProc is _DEFAULT_TRACKED_PROC:
        job = _create_windows_job()
        if job is None:
            raise OSError("failed to configure Windows Job Object")
        kw = dict(popen_kwargs)
        kw["creationflags"] = int(kw.get("creationflags", 0)) | subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED
        owner: list[subprocess.Popen[bytes] | None] = [None]
        try:
            with _defer_main_sigint():
                if subprocess.Popen is _REAL_POPEN:
                    proc: subprocess.Popen[bytes] = _OwnedPopen(args, _owner=owner, **kw)
                else:
                    proc = owner[0] = subprocess.Popen(args, **kw)
            handle = getattr(proc, "_handle", None)
            if not _valid_win_handle(handle):
                raise OSError("Windows process handle unavailable for Job assignment")
            if not _kernel32.AssignProcessToJobObject(job, handle):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
            status = _ntdll.NtResumeProcess(handle)
            if status != 0:
                raise OSError(f"NtResumeProcess failed: 0x{status & 0xFFFFFFFF:08x}")
            return _TrackedProc(proc, job=job, own_session=False)
        except BaseException:
            proc = owner[0]
            try:
                if proc is not None and (not isinstance(proc, _OwnedPopen) or _valid_win_handle(getattr(proc, "_handle", None))):
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                        proc.wait(timeout=REAP_TIMEOUT_SECONDS)
                    close_h = getattr(getattr(proc, "_handle", None), "Close", None)
                    if callable(close_h):
                        with contextlib.suppress(OSError):
                            close_h()
                elif isinstance(proc, _OwnedPopen):
                    proc._child_created = False
            finally:
                _close_windows_job(job, terminate=True)
            raise
    kw = dict(popen_kwargs)
    kw.update(_spawn_kwargs())
    return _TrackedProc(subprocess.Popen(args, **kw))


def run_bounded_tree(
    display: str, args: list[str], cwd: Path, timeout: int, env: Mapping[str, str] | None
) -> subprocess.CompletedProcess[bytes]:
    """Stream a serial step's output and stop its process tree on timeout or interruption."""
    # Preserve the gate's subprocess.run hook when a caller supplies a custom runner.
    if subprocess.run is not _DEFAULT_RUN:
        return subprocess.run(args, cwd=cwd, timeout=timeout, check=False, env=env)
    tracked = _spawn_tracked_proc(args, cwd=cwd, env=env)
    try:
        if not tracked.wait_and_reap(time.monotonic() + timeout):
            raise timeout_error(display, timeout)
    except BaseException:
        tracked.kill_tree()
        tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
        raise
    finally:
        if isinstance(tracked, _DEFAULT_TRACKED_PROC):
            tracked.close()
    return subprocess.CompletedProcess(args, tracked.proc.returncode)


def _terminate_process_tree(proc: subprocess.Popen[bytes], *, grace: float = TERM_GRACE_SECONDS) -> None:
    """Terminate proc and all descendants (process group on POSIX, job/taskkill on Windows)."""
    tracked = _TrackedProc(proc)
    try:
        tracked.kill_tree(grace=grace)
    finally:
        if isinstance(tracked, _DEFAULT_TRACKED_PROC):
            tracked.close()


class ProcTracker:
    """Thread-safe active child-process registry with ordered abort cutoffs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[int, _TrackedProc] = {}
        self._cutoff: int | None = None

    def should_skip(self, index: int) -> bool:
        with self._lock:
            return self._cutoff is not None and index > self._cutoff

    def register(self, index: int, tracked: _TrackedProc) -> bool:
        with self._lock:
            if self._cutoff is not None and index > self._cutoff:
                return False
            self._procs[index] = tracked
            return True

    def unregister(self, index: int) -> None:
        with self._lock:
            self._procs.pop(index, None)

    def abort_after(self, cutoff: int) -> None:
        """Stop all steps strictly after cutoff (-1 aborts every active step)."""
        with self._lock:
            if self._cutoff is None or cutoff < self._cutoff:
                self._cutoff = cutoff
            victims = [tracked for idx, tracked in self._procs.items() if idx > self._cutoff]
        if not victims:
            return
        pending: list[_TrackedProc] = []
        try:
            for tracked in victims:
                if tracked.begin_posix_abort_locked():
                    pending.append(tracked)
                    tracked.send_posix_term_locked()
            if pending and TERM_GRACE_SECONDS > 0:
                time.sleep(TERM_GRACE_SECONDS)
        finally:
            for tracked in pending:
                tracked.finish_posix_abort_locked()


def execute_test_subprocess(
    step: StepSpec, *, root: Path, timeout: int, has_script_entry: Callable[[Path], bool],
    unittest_runner: str, counted_module_name: Callable[[str, Path | None], str],
    read_counts: Callable[[Path], Any], core_root: str = "core",
    tracker: ProcTracker | None = None, step_index: int = 0,
) -> StepOutcome:
    """Run one test step in an isolated tempdir, capturing output via temp files."""
    assert isinstance(step.target, str)
    rel = step.target
    cmd, display, header = test_command(
        rel, root, count=step.count, has_script_entry=has_script_entry, unittest_runner=unittest_runner
    )
    if tracker is not None and tracker.should_skip(step_index):
        return StepOutcome(step, header)
    with tempfile.TemporaryDirectory(prefix="g-", dir=_step_scratch_base(), ignore_cleanup_errors=True) as scratch:
        scratch_path = Path(scratch)
        child_tmp = scratch_path / "t"
        child_tmp.mkdir(mode=0o700)
        env = core_pythonpath_env(rel, root, os.environ, core_root=core_root, copy_always=True)
        assert env is not None
        env = isolated_step_env(env, child_tmp)
        argv = python_cmd(*cmd)
        counts_path = scratch_path / "c.json" if step.count else None
        if counts_path is not None:
            argv.extend([str(counts_path), counted_module_name(rel, root)])
        if tracker is not None and tracker.should_skip(step_index):
            return StepOutcome(step, header)
        out_path, err_path = scratch_path / "stdout.bin", scratch_path / "stderr.bin"
        with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f:
            tracked = _spawn_tracked_proc(
                argv, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f,
            )
        proc, registered = tracked.proc, False
        try:
            if tracker is not None:
                if not tracker.register(step_index, tracked):
                    tracked.kill_tree()
                    tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
                    return StepOutcome(step, header)
                registered = True
            if not tracked.wait_and_reap(time.monotonic() + timeout):
                tracked.kill_tree()
                tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
                return StepOutcome(
                    step, header, stdout=_decode_output(_read_file_bytes(out_path)),
                    stderr=_decode_output(_read_file_bytes(err_path)), error=timeout_error(display, timeout),
                )
        finally:
            if not tracked.is_reaped():
                tracked.kill_tree()
                tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
            if isinstance(tracked, _DEFAULT_TRACKED_PROC):
                tracked.close()
            if registered and tracker is not None:
                tracker.unregister(step_index)
        stdout, stderr = _decode_output(_read_file_bytes(out_path)), _decode_output(_read_file_bytes(err_path))
        counts = read_counts(counts_path) if counts_path is not None else None
        error = test_exit_error(rel, display, proc.returncode, count=step.count, counts=counts) if proc.returncode else None
        return StepOutcome(step, header, stdout=stdout, stderr=stderr, counts=counts, error=error)


def build_steps(
    contract: list[tuple[str, ...]],
    extra: list[tuple[str, ...]],
    strict_files: set[str] | frozenset[str],
    *,
    serial_tests: frozenset[str] = SERIAL_TESTS,
) -> list[StepSpec]:
    """Convert contract + extra suite programs into ordered StepSpecs with serial tags."""
    steps: list[StepSpec] = []
    for program in contract:
        if len(program) == 1:
            rel = program[0]
            steps.append(StepSpec(rel, "test", rel, rel in strict_files, rel in serial_tests))
        else:
            steps.append(StepSpec(" ".join(program), "program", tuple(program), False, True))
    for program in extra:
        rel = program[0]
        steps.append(StepSpec(rel, "test", rel, rel in strict_files, rel in serial_tests))
    return steps


def emit_outcome(outcome: StepOutcome, gate: Any, counts_out: dict[str, Any]) -> None:
    """Emit one completed step in planned order and feed its result into GateRun."""
    if outcome.step.count and outcome.counts is not None:
        counts_out[outcome.step.key] = outcome.counts
    print(outcome.header, flush=True)
    if outcome.stdout:
        sys.stdout.write(outcome.stdout)
        sys.stdout.flush()
    if outcome.stderr:
        sys.stderr.write(outcome.stderr)
        sys.stderr.flush()

    def _finish() -> None:
        if outcome.error is not None:
            raise outcome.error

    gate.step(_finish)


def _run_parallel_batch(
    batch: list[StepSpec],
    *,
    jobs: int,
    gate: Any,
    counts_out: dict[str, Any],
    run_parallel: Callable[[StepSpec, ProcTracker, int], StepOutcome],
) -> None:
    workers = min(jobs, len(batch))
    max_buffered = max(workers * 16, 64)
    tracker = ProcTracker()
    next_submit = 0
    next_emit = 0
    buffered_bytes = 0
    in_flight: dict[concurrent.futures.Future[StepOutcome], int] = {}
    completed: dict[int, StepOutcome] = {}
    earliest_fail: int | None = None

    def _run_indexed(index: int, step: StepSpec) -> StepOutcome:
        try:
            return run_parallel(step, tracker, index)
        except (Exception, SystemExit) as exc:
            return StepOutcome(step, f"RUN {step.key}", error=exc)

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ci-gate")
    try:
        while next_emit < len(batch):
            while (
                next_submit < len(batch)
                and len(in_flight) < workers
                and len(completed) < max_buffered
                and buffered_bytes < MAX_BUFFERED_BYTES
                and (earliest_fail is None or next_submit < earliest_fail)
            ):
                fut = executor.submit(_run_indexed, next_submit, batch[next_submit])
                in_flight[fut] = next_submit
                next_submit += 1
            if next_emit not in completed:
                done, _ = concurrent.futures.wait(
                    in_flight, return_when=concurrent.futures.FIRST_COMPLETED
                )
                for fut in done:
                    idx = in_flight.pop(fut)
                    outcome = fut.result()
                    completed[idx] = outcome
                    buffered_bytes += len(outcome.stdout) + len(outcome.stderr)
                    if not gate.keep_going and outcome.error is not None:
                        if earliest_fail is None or idx < earliest_fail:
                            earliest_fail = idx
                            tracker.abort_after(earliest_fail)
            while next_emit in completed:
                outcome = completed.pop(next_emit)
                buffered_bytes -= len(outcome.stdout) + len(outcome.stderr)
                next_emit += 1
                emit_outcome(outcome, gate, counts_out)
    finally:
        tracker.abort_after(-1)
        for fut in in_flight:
            fut.cancel()
        executor.shutdown(wait=True, cancel_futures=True)


def run_steps(
    steps: list[StepSpec], *, jobs: int, gate: Any, counts_out: dict[str, Any],
    run_serial: Callable[[StepSpec], None], run_parallel: Callable[[StepSpec, ProcTracker, int], StepOutcome],
) -> None:
    """Execute ordered steps: jobs==1 runs strictly serially; jobs>1 batches non-serial steps."""
    if jobs <= 1:
        for step in steps:
            run_serial(step)
        return
    batch: list[StepSpec] = []
    for step in steps:
        if step.serial:
            if batch:
                _run_parallel_batch(batch, jobs=jobs, gate=gate, counts_out=counts_out, run_parallel=run_parallel)
                batch = []
            run_serial(step)
        else:
            batch.append(step)
    if batch:
        _run_parallel_batch(batch, jobs=jobs, gate=gate, counts_out=counts_out, run_parallel=run_parallel)


def run_one_test(
    rel: str, strict_files: set[str] | frozenset[str], counts_out: dict[str, Any], run_test_file: Callable[..., Any],
) -> None:
    """Run one test file sequentially, preserving KeepGoingTests' 1-arg stand-in contract."""
    if rel in strict_files:
        counted = run_test_file(rel, count=True, counts_out=counts_out)
        if counted is not None:
            counts_out[rel] = counted
    else:
        run_test_file(rel)


def run_suite_steps(
    *, contract: list[tuple[str, ...]], extra: list[tuple[str, ...]],
    strict_files: set[str] | frozenset[str], jobs: int, gate: Any, counts_out: dict[str, Any],
    root: Path, timeout: int, core_root: str, unittest_runner: str,
    has_script_entry: Callable[[Path], bool], counted_module_name: Callable[[str, Path | None], str],
    read_counts: Callable[[Path], Any], run_test_file: Callable[..., Any],
    run_program: Callable[[list[str]], None], serial_tests: frozenset[str] = SERIAL_TESTS,
) -> None:
    """Run all contract and extra suite steps with bounded parallelism and serial barriers."""
    steps = build_steps(contract, extra, strict_files, serial_tests=serial_tests)

    def _run_serial(step: StepSpec) -> None:
        if step.kind == "program":
            assert isinstance(step.target, tuple)
            gate.step(run_program, list(step.target))
            return
        assert isinstance(step.target, str)
        gate.step(run_one_test, step.target, strict_files, counts_out, run_test_file)

    def _run_parallel(step: StepSpec, tracker: ProcTracker, index: int) -> StepOutcome:
        return execute_test_subprocess(
            step, root=root, timeout=timeout, has_script_entry=has_script_entry,
            unittest_runner=unittest_runner, counted_module_name=counted_module_name,
            read_counts=read_counts, core_root=core_root, tracker=tracker, step_index=index,
        )

    run_steps(
        steps, jobs=jobs, gate=gate, counts_out=counts_out,
        run_serial=_run_serial, run_parallel=_run_parallel,
    )
