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
DRAIN_TIMEOUT_SECONDS = 2.0
TASKKILL_TIMEOUT_SECONDS = 5.0

# Test files that must run alone (gate self-test or tight latency/RSS/timing tests).
SERIAL_TESTS: frozenset[str] = frozenset(
    {
        "tools/test_ci_gate.py",
        "core/recursion_core/tui/tests/test_stop_load.py",
        "tools/test_host_measure.py",
        "core/recursion_core/daemon/tests/test_gui_early_answer_whole.py",
        "core/recursion_core/approvals/tests/test_soundgate_barrier.py",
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
    if isinstance(raw, bool):
        value = 0
    elif isinstance(raw, int):
        value = raw
    elif isinstance(raw, str):
        try:
            value = int(raw.strip())
        except ValueError:
            value = 0
    else:
        value = 0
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


def _spawn_kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError, RuntimeError):
                pass


def _read_pipe(stream: Any, chunks: list[bytes], done: threading.Event) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
    except (OSError, ValueError, RuntimeError):
        pass
    finally:
        try:
            stream.close()
        except (OSError, ValueError, RuntimeError):
            pass
        done.set()


class _PipeDrain:
    """Drains proc stdout/stderr in daemon threads without calling proc.communicate()."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self._out: list[bytes] = []
        self._err: list[bytes] = []
        self._out_done = threading.Event()
        self._err_done = threading.Event()
        self._threads: list[threading.Thread] = []
        for stream, bucket, done in (
            (proc.stdout, self._out, self._out_done),
            (proc.stderr, self._err, self._err_done),
        ):
            if stream is None:
                done.set()
                continue
            thread = threading.Thread(
                target=_read_pipe, args=(stream, bucket, done), name="ci-gate-pipe", daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def wait(self, deadline: float) -> bool:
        for done in (self._out_done, self._err_done):
            if not done.wait(timeout=max(0.0, deadline - time.monotonic())):
                return False
        for thread in self._threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        return all(not thread.is_alive() for thread in self._threads)

    def finish(self, timeout: float = DRAIN_TIMEOUT_SECONDS) -> tuple[bytes, bytes]:
        if not self.wait(time.monotonic() + timeout):
            _close_pipes(self._proc)
            for thread in self._threads:
                thread.join(timeout=0.1)
        else:
            _close_pipes(self._proc)
        return b"".join(self._out), b"".join(self._err)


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
        self.lock = threading.Lock()
        self.reaped = proc.returncode is not None
        self.reaped_event = threading.Event()
        if self.reaped:
            self.reaped_event.set()

    def is_reaped(self) -> bool:
        with self.lock:
            return self.reaped

    def signal_term_locked(self) -> bool:
        """Signal tree under self.lock if unreaped; returns True if POSIX grace is needed."""
        with self.lock:
            if self.reaped or self.proc.returncode is not None:
                self.reaped = True
                self.reaped_event.set()
                return False
            if os.name == "nt":
                if not _taskkill_tree(self.proc.pid):
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
                return False
            _signal_posix_group(self.proc, signal.SIGTERM)
            return True

    def signal_kill_locked(self) -> None:
        """Send POSIX SIGKILL to the process group under self.lock if still unreaped."""
        with self.lock:
            if self.reaped or self.proc.returncode is not None:
                self.reaped = True
                self.reaped_event.set()
                return
            _signal_posix_group(self.proc, signal.SIGKILL)

    def kill_tree(self, *, grace: float = TERM_GRACE_SECONDS) -> None:
        if self.signal_term_locked():
            if grace > 0:
                self.reaped_event.wait(timeout=grace)
            self.signal_kill_locked()

    def wait_and_reap(self, deadline: float) -> bool:
        """Poll and reap proc strictly under self.lock so signaling never races PID reuse."""
        while True:
            with self.lock:
                if self.reaped or self.proc.returncode is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    return True
                if self.proc.poll() is not None:
                    self.reaped = True
                    self.reaped_event.set()
                    return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.02, remaining))


def _terminate_process_tree(proc: subprocess.Popen[bytes], *, grace: float = TERM_GRACE_SECONDS) -> None:
    """Terminate proc and all descendants (process group on POSIX, taskkill /T on Windows)."""
    _TrackedProc(proc).kill_tree(grace=grace)


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    """Kill the entire process tree, drain pipes with a strict bound, close handles, and reap."""
    tracked = _TrackedProc(proc)
    drain = _PipeDrain(proc)
    tracked.kill_tree()
    out_bytes, err_bytes = drain.finish(DRAIN_TIMEOUT_SECONDS)
    tracked.wait_and_reap(time.monotonic() + DRAIN_TIMEOUT_SECONDS)
    return out_bytes, err_bytes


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
        pending = [tracked for tracked in victims if tracked.signal_term_locked()]
        if not pending:
            return
        deadline = time.monotonic() + TERM_GRACE_SECONDS
        while time.monotonic() < deadline:
            pending = [tracked for tracked in pending if not tracked.is_reaped()]
            if not pending:
                return
            time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
        for tracked in pending:
            tracked.signal_kill_locked()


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
    """Run one test step in an isolated tempdir, capturing output and STRICT counts."""
    assert isinstance(step.target, str)
    rel = step.target
    cmd, display, header = test_command(
        rel, root, count=step.count, has_script_entry=has_script_entry, unittest_runner=unittest_runner
    )
    if tracker is not None and tracker.should_skip(step_index):
        return StepOutcome(step, header)
    with tempfile.TemporaryDirectory(prefix="g-", ignore_cleanup_errors=True) as scratch:
        scratch_path = Path(scratch)
        child_tmp = scratch_path / "t"
        child_tmp.mkdir(mode=0o700)
        env = core_pythonpath_env(rel, root, os.environ, core_root=core_root, copy_always=True)
        assert env is not None
        env = isolated_step_env(env, child_tmp)
        argv = [sys.executable, "-X", "utf8", "-B", *cmd]
        counts_path: Path | None = None
        if step.count:
            counts_path = scratch_path / "c.json"
            argv.extend([str(counts_path), counted_module_name(rel, root)])
        if tracker is not None and tracker.should_skip(step_index):
            return StepOutcome(step, header)
        proc = subprocess.Popen(
            argv,
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_spawn_kwargs(),
        )
        tracked = _TrackedProc(proc)
        drain: _PipeDrain | None = None
        registered = False
        try:
            if tracker is not None:
                if not tracker.register(step_index, tracked):
                    tracked.kill_tree()
                    _close_pipes(proc)
                    tracked.wait_and_reap(time.monotonic() + DRAIN_TIMEOUT_SECONDS)
                    return StepOutcome(step, header)
                registered = True
            drain = _PipeDrain(proc)
            deadline = time.monotonic() + timeout
            pipes_done = drain.wait(deadline)
            reaped = pipes_done and tracked.wait_and_reap(deadline)
            if not reaped:
                tracked.kill_tree()
                out_bytes, err_bytes = drain.finish(DRAIN_TIMEOUT_SECONDS)
                tracked.wait_and_reap(time.monotonic() + DRAIN_TIMEOUT_SECONDS)
                return StepOutcome(
                    step,
                    header,
                    stdout=_decode_output(out_bytes),
                    stderr=_decode_output(err_bytes),
                    error=timeout_error(display, timeout),
                )
            out_bytes, err_bytes = drain.finish(DRAIN_TIMEOUT_SECONDS)
        finally:
            if not tracked.is_reaped():
                tracked.kill_tree()
            if drain is not None:
                drain.finish(DRAIN_TIMEOUT_SECONDS)
            else:
                _close_pipes(proc)
            if not tracked.is_reaped():
                tracked.wait_and_reap(time.monotonic() + DRAIN_TIMEOUT_SECONDS)
            if registered and tracker is not None:
                tracker.unregister(step_index)
        stdout = _decode_output(out_bytes)
        stderr = _decode_output(err_bytes)
        counts = read_counts(counts_path) if counts_path is not None else None
        error: BaseException | None = None
        if proc.returncode:
            error = test_exit_error(rel, display, proc.returncode, count=step.count, counts=counts)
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
        tracker.abort_after(-1)
        for fut in in_flight:
            fut.cancel()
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
    if jobs <= 1:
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
