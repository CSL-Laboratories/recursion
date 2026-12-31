#!/usr/bin/env python3
"""Bounded parallel step runner for tools/ci_gate.py.

Runs independent per-file test subprocesses concurrently using a bounded
ThreadPoolExecutor with isolated per-step TMPDIR/TEMP/TMP directories, while
preserving deterministic output order, STRICT-area counts, keep-going red-step
reporting, fail-fast semantics, and exact --jobs 1 sequential fallback.
"""
from __future__ import annotations

import concurrent.futures
import os
import signal
import stat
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
_DEFAULT_RUN = subprocess.run

# Test files that must run alone (gate self-test or tight latency/RSS/timing tests).
SERIAL_TESTS: frozenset[str] = frozenset(
    {
        "tools/test_ci_gate.py",
        "core/recursion_core/tui/tests/test_stop_load.py",
        "tools/test_host_measure.py",
        "core/recursion_core/daemon/tests/test_gui_early_answer_whole.py",
        "core/recursion_core/approvals/tests/test_soundgate_barrier.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_0.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_1.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_2.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_3.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_4.py",
        "core/recursion_core/child_env/tests/test_simulated_windows_share_5.py",
        "core/recursion_core/control/mcp/client/tests/test_590c7_flood_guard_and_late_progress.py",
        "core/recursion_core/control/mcp/client/tests/test_answer_and_listing_bounds.py",
        "core/recursion_core/control/mcp/client/tests/test_ending_open_progress_and_marks.py",
        "core/recursion_core/control/mcp/client/tests/test_text_outbox_and_numbers.py",
        "core/recursion_core/plugin_host/tests/test_wall_linux_proof.py",
        "tests/test_loop.py",
        "tests/test_xfam.py",
        "tests/test_ext.py",
        "tests/test_os_use.py",
        "tests/test_ui_surface.py",
        "core/recursion_core/gui/tests/test_gv8b_live_surface_fps.py",
        "core/recursion_core/gui/tests/test_root_package_test_ui.py",
    }
)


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
    """Judge raw by its exact type: a bool, a float or a subclass is never a worker count."""
    value = 0
    if type(raw) is int:
        value = raw
    elif type(raw) is str:
        digits = raw.strip()
        # int() alone also takes "1_0", "+4" and digits of other scripts.
        if digits.isascii() and digits.isdigit():
            try:
                value = int(digits)
            except ValueError:  # longer than the interpreter converts
                pass
    if value < 1:
        raise SystemExit(f"gate failed: {label}={raw!r} is not a whole number of at least 1")
    return value


def checked_timeout(timeout: object) -> float:
    """Refuse a bound that cannot end a wait: every comparison with NaN is false."""
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be an int or a float exactly")
    if not 0 < timeout <= threading.TIMEOUT_MAX:
        raise ValueError("timeout must be positive, finite and at most threading.TIMEOUT_MAX")
    return timeout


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
    rel: str,
    root: Path,
    *,
    count: bool,
    has_script_entry: Callable[[Path], bool],
    unittest_runner: str,
) -> tuple[list[str], str, str]:
    """Return (python_args, display, run_header) for one discovered test file."""
    path = root / rel
    if has_script_entry(path) and not count:
        cmd = [rel]
        display = rel
    else:
        cmd = ["-c", unittest_runner, rel]
        display = f"unittest {rel}"
    header = f"RUN {display} (counted: STRICT area)" if count else f"RUN {display}"
    return cmd, display, header


def core_pythonpath_env(
    rel: str,
    root: Path,
    base_env: Mapping[str, str],
    *,
    core_root: str = "core",
    copy_always: bool = False,
) -> dict[str, str] | None:
    """Return child env with core/ prepended to PYTHONPATH for core/ tests."""
    if rel.startswith(core_root + "/"):
        env = dict(base_env)
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (str((root / core_root).resolve()), env.get("PYTHONPATH", "")) if part
        )
        return env
    return dict(base_env) if copy_always else None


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
    rel: str,
    display: str,
    returncode: int,
    *,
    count: bool,
    counts: Any = None,
) -> SystemExit:
    if (
        count
        and counts is not None
        and not getattr(counts, "error", "")
        and getattr(counts, "collected", 1) == 0
    ):
        return SystemExit(
            f"gate failed: {rel} is a test file of a STRICT area and the gate could not "
            f"count it: no unittest test was collected from it (exit {returncode}). "
            "Every file of a STRICT area is counted through the unittest loader, a script "
            "with its own entry point too: write its checks as unittest tests so the gate "
            "can see that they ran."
        )
    return SystemExit(f"gate failed: {display} (exit {returncode})")


def _decode_output(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n")


def _remove_special_entry(path: Path) -> None:
    """Leave ordinary files and directories alone, including a directory at a former link."""
    mode = os.lstat(path).st_mode
    if stat.S_ISDIR(mode):
        if os.path.isjunction(path):  # Windows reports junctions as directories, even with lstat.
            os.rmdir(path)
    elif not stat.S_ISREG(mode):
        os.unlink(path)


def _drop_special_file(path: Path) -> None:
    """Remove a FIFO, link or device a child left at path: reading it could wait forever."""
    try:
        _remove_special_entry(path)
    except OSError:  # The counts reader reports missing or inaccessible paths.
        pass


def _spawn_kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _step_scratch_base() -> str | None:
    """Use /tmp on macOS so per-step TMPDIR stays short enough for 104-byte AF_UNIX paths."""
    if sys.platform == "darwin" and Path("/tmp").is_dir():
        return "/tmp"
    return None


def _signal_posix_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            if sig == signal.SIGTERM:
                proc.terminate()
            else:
                proc.kill()
        except OSError:
            pass


if sys.platform == "win32":
    import ctypes
    from ctypes.wintypes import HANDLE, UINT

    _kernel32 = ctypes.WinDLL("kernel32")
    _kernel32.CreateJobObjectW.restype = HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = (HANDLE, HANDLE)
    _kernel32.TerminateJobObject.argtypes = (HANDLE, UINT)

    def _windows_job(proc: subprocess.Popen[bytes]) -> subprocess.Handle | None:
        """Group descendants at launch in case taskkill /T is unavailable."""
        handle = getattr(proc, "_handle", None)
        if not isinstance(handle, int):
            return None
        raw = _kernel32.CreateJobObjectW(None, None)
        if not raw:
            return None
        job = subprocess.Handle(raw)
        if _kernel32.AssignProcessToJobObject(job, handle):
            return job
        job.Close()
        return None


def _taskkill_tree(pid: int) -> bool:
    try:
        result = subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=TASKKILL_TIMEOUT_SECONDS,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class _TrackedProc:
    """Per-process lock pinning PID/PGID against recycling until reaping completes."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.job = _windows_job(proc) if sys.platform == "win32" else None
        self.lock = threading.Lock()
        self.reaped = proc.returncode is not None
        self.abort_in_progress = False
        self.abort_done_event = threading.Event()
        self.abort_done_event.set()
        self.reaped_event = threading.Event()
        if self.reaped:
            self.reaped_event.set()

    def is_reaped(self) -> bool:
        with self.lock:
            return self.reaped

    def begin_posix_abort_locked(self) -> bool:
        """Acquire POSIX abort ownership (or immediately taskkill on Windows) under self.lock."""
        with self.lock:
            if self.reaped or self.proc.returncode is not None:
                self.reaped = True
                self.reaped_event.set()
                return False
            if self.abort_in_progress:
                return False
            if os.name == "nt":
                if self.proc.poll() is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    return False
                killed = False
                try:
                    killed = _taskkill_tree(self.proc.pid)
                finally:  # an interrupted taskkill still ends the tree
                    if not killed and not (self.job is not None and _kernel32.TerminateJobObject(self.job, 1)):
                        try:
                            self.proc.kill()
                        except OSError:
                            pass
                return False
            self.abort_in_progress = True
            self.abort_done_event.clear()
            return True

    def send_posix_term_locked(self) -> None:
        """Send POSIX SIGTERM under self.lock while abort_in_progress pins the PGID."""
        with self.lock:
            if not self.reaped and self.proc.returncode is None:
                _signal_posix_group(self.proc, signal.SIGTERM)

    def finish_posix_abort_locked(self) -> None:
        """Send POSIX SIGKILL under self.lock while PGID stays pinned, then release reap barrier."""
        with self.lock:
            try:
                if not self.reaped and self.proc.returncode is None:
                    _signal_posix_group(self.proc, signal.SIGKILL)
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


def _spawn_tracked(args: list[str], **kwargs: Any) -> _TrackedProc:
    """Start args in its own group; a child that cannot be tracked is ended, not leaked."""
    proc = subprocess.Popen(args, **kwargs, **_spawn_kwargs())
    try:
        return _TrackedProc(proc)
    except BaseException:
        proc.kill()
        proc.wait(timeout=REAP_TIMEOUT_SECONDS)
        raise


def _wait_or_kill(tracked: _TrackedProc, timeout: float) -> bool:
    """Whether the child ended in time; on a timeout or any exception its whole tree is ended."""
    ended = False
    try:
        ended = tracked.wait_and_reap(time.monotonic() + timeout)
    finally:
        if not ended:
            tracked.kill_tree()
            tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
    return ended


def run_captured_tree(
    args: list[str], *, timeout: float, cwd: Path | None = None, stdin: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    """subprocess.run(capture_output=True) whose timeout ends descendants too.

    Files stand in for pipes, so a descendant that inherits them cannot hold the caller.
    """
    timeout = checked_timeout(timeout)
    with tempfile.TemporaryFile() as in_f, tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        in_f.write(stdin)
        in_f.seek(0)
        tracked = _spawn_tracked(args, cwd=cwd, stdin=in_f, stdout=out_f, stderr=err_f)
        if not _wait_or_kill(tracked, timeout):
            raise subprocess.TimeoutExpired(args, timeout)
        out_f.seek(0)
        err_f.seek(0)
        return subprocess.CompletedProcess(args, tracked.proc.returncode, out_f.read(), err_f.read())


def run_bounded_tree(
    display: str, args: list[str], cwd: Path, timeout: int, env: Mapping[str, str] | None
) -> subprocess.CompletedProcess[bytes]:
    """Stream a serial step's output and stop its process tree on timeout or interruption."""
    timeout = checked_timeout(timeout)
    # Preserve the gate's subprocess.run hook when a caller supplies a custom runner.
    if subprocess.run is not _DEFAULT_RUN:
        return subprocess.run(args, cwd=cwd, timeout=timeout, check=False, env=env)
    tracked = _spawn_tracked(args, cwd=cwd, env=env)
    if not _wait_or_kill(tracked, timeout):
        raise timeout_error(display, timeout)
    return subprocess.CompletedProcess(args, tracked.proc.returncode)


def _terminate_process_tree(proc: subprocess.Popen[bytes], *, grace: float = TERM_GRACE_SECONDS) -> None:
    """Terminate proc and all descendants (process group on POSIX, taskkill /T on Windows)."""
    _TrackedProc(proc).kill_tree(grace=grace)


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
        failure: BaseException | None = None
        # An interrupt while one victim is stopped must not spare the others.
        for tracked in victims:
            try:
                if tracked.begin_posix_abort_locked():
                    pending.append(tracked)
                    tracked.send_posix_term_locked()
            except BaseException as exc:
                failure = failure or exc
        try:
            if pending and failure is None and TERM_GRACE_SECONDS > 0:
                time.sleep(TERM_GRACE_SECONDS)
        except BaseException as exc:
            failure = exc
        for tracked in pending:
            try:
                tracked.finish_posix_abort_locked()
            except BaseException as exc:
                failure = failure or exc
        if failure is not None:
            raise failure


def execute_test_subprocess(
    step: StepSpec,
    *,
    root: Path,
    timeout: int,
    has_script_entry: Callable[[Path], bool],
    unittest_runner: str,
    counted_module_name: Callable[[str, Path | None], str],
    read_counts: Callable[[Path], Any],
    core_root: str = "core",
    tracker: ProcTracker | None = None,
    step_index: int = 0,
) -> StepOutcome:
    """Run one test step in an isolated tempdir, capturing output via temp files."""
    assert isinstance(step.target, str)
    timeout = checked_timeout(timeout)
    rel = step.target
    cmd, display, header = test_command(
        rel, root, count=step.count, has_script_entry=has_script_entry, unittest_runner=unittest_runner
    )
    if tracker is not None and tracker.should_skip(step_index):
        return StepOutcome(step, header)
    with tempfile.TemporaryDirectory(
        prefix="g-", dir=_step_scratch_base(), ignore_cleanup_errors=True
    ) as scratch:
        scratch_path = Path(scratch)
        child_tmp = scratch_path / "t"
        child_tmp.mkdir(mode=0o700)
        env = core_pythonpath_env(rel, root, os.environ, core_root=core_root, copy_always=True)
        assert env is not None
        env = isolated_step_env(env, child_tmp)
        argv = python_cmd(*cmd)
        counts_path: Path | None = None
        if step.count:
            counts_path = scratch_path / "c.json"
            argv.extend([str(counts_path), counted_module_name(rel, root)])
        if tracker is not None and tracker.should_skip(step_index):
            return StepOutcome(step, header)
        out_path = scratch_path / "stdout.bin"
        err_path = scratch_path / "stderr.bin"
        # The read ends are opened before the child runs: it can swap these names for a FIFO or a link.
        with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f, \
                open(out_path, "rb") as out_r, open(err_path, "rb") as err_r:
            tracked = _spawn_tracked(
                argv, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f
            )
            registered = ended = False
            try:
                if tracker is not None:
                    registered = tracker.register(step_index, tracked)
                    if not registered:
                        return StepOutcome(step, header)
                ended = _wait_or_kill(tracked, timeout)
            finally:
                try:
                    if not tracked.is_reaped():
                        tracked.kill_tree()
                        tracked.wait_and_reap(time.monotonic() + REAP_TIMEOUT_SECONDS)
                finally:
                    if registered and tracker is not None:
                        tracker.unregister(step_index)
            stdout, stderr = _decode_output(out_r.read()), _decode_output(err_r.read())
        if not ended:
            return StepOutcome(step, header, stdout=stdout, stderr=stderr, error=timeout_error(display, timeout))
        returncode = tracked.proc.returncode
        counts = None
        if counts_path is not None:
            _drop_special_file(counts_path)  # no timeout covers this read: the child has ended
            counts = read_counts(counts_path)
        error: BaseException | None = None
        if returncode:
            error = test_exit_error(rel, display, returncode, count=step.count, counts=counts)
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
    for program in (*contract, *extra):
        if isinstance(program, str) or not program:  # a str would be split into characters
            raise TypeError(f"a step program must be a nonempty tuple of arguments, not {program!r}")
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


def _write_text(stream: Any, text: str) -> None:
    """Write child output; what the stream's encoding lacks is escaped, never an exception."""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
    stream.flush()


def emit_outcome(outcome: StepOutcome, gate: Any, counts_out: dict[str, Any]) -> None:
    """Emit one completed step in planned order and feed its result into GateRun."""
    if outcome.step.count and outcome.counts is not None:
        counts_out[outcome.step.key] = outcome.counts
    _write_text(sys.stdout, outcome.header + "\n")
    if outcome.stdout:
        _write_text(sys.stdout, outcome.stdout)
    if outcome.stderr:
        _write_text(sys.stderr, outcome.stderr)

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
                    if not gate.keep_going and outcome.error is not None:
                        if earliest_fail is None or idx < earliest_fail:
                            earliest_fail = idx
                            tracker.abort_after(earliest_fail)
            while next_emit in completed:
                outcome = completed.pop(next_emit)
                next_emit += 1
                emit_outcome(outcome, gate, counts_out)
    finally:
        try:
            tracker.abort_after(-1)
        finally:
            executor.shutdown(wait=True, cancel_futures=True)


def run_steps(
    steps: list[StepSpec],
    *,
    jobs: int,
    gate: Any,
    counts_out: dict[str, Any],
    run_serial: Callable[[StepSpec], None],
    run_parallel: Callable[[StepSpec, ProcTracker, int], StepOutcome],
) -> None:
    """Execute ordered steps: jobs==1 runs strictly serially; jobs>1 batches non-serial steps."""
    jobs = _parse_positive_int(jobs, "jobs")  # a NaN count would never schedule a step
    if jobs == 1:
        for step in steps:
            run_serial(step)
        return
    batch: list[StepSpec] = []
    for step in steps:
        if step.serial:
            if batch:
                _run_parallel_batch(
                    batch, jobs=jobs, gate=gate, counts_out=counts_out, run_parallel=run_parallel
                )
                batch = []
            run_serial(step)
        else:
            batch.append(step)
    if batch:
        _run_parallel_batch(
            batch, jobs=jobs, gate=gate, counts_out=counts_out, run_parallel=run_parallel
        )


def run_one_test(
    rel: str,
    strict_files: set[str] | frozenset[str],
    counts_out: dict[str, Any],
    run_test_file: Callable[..., Any],
) -> None:
    """Run one test file sequentially, preserving KeepGoingTests' 1-arg stand-in contract."""
    if rel in strict_files:
        counted = run_test_file(rel, count=True, counts_out=counts_out)
        if counted is not None:
            counts_out[rel] = counted
    else:
        run_test_file(rel)


def run_suite_steps(
    *,
    contract: list[tuple[str, ...]],
    extra: list[tuple[str, ...]],
    strict_files: set[str] | frozenset[str],
    jobs: int,
    gate: Any,
    counts_out: dict[str, Any],
    root: Path,
    timeout: int,
    core_root: str,
    unittest_runner: str,
    has_script_entry: Callable[[Path], bool],
    counted_module_name: Callable[[str, Path | None], str],
    read_counts: Callable[[Path], Any],
    run_test_file: Callable[..., Any],
    run_program: Callable[[list[str]], None],
    serial_tests: frozenset[str] = SERIAL_TESTS,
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
            step,
            root=root,
            timeout=timeout,
            has_script_entry=has_script_entry,
            unittest_runner=unittest_runner,
            counted_module_name=counted_module_name,
            read_counts=read_counts,
            core_root=core_root,
            tracker=tracker,
            step_index=index,
        )

    run_steps(
        steps,
        jobs=jobs,
        gate=gate,
        counts_out=counts_out,
        run_serial=_run_serial,
        run_parallel=_run_parallel,
    )
