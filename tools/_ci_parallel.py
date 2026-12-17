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
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, NamedTuple

JOBS_ENV = "RECURSION_CI_JOBS"
DEFAULT_MAX_WORKERS = 4
TEMP_ENV_KEYS = ("TMPDIR", "TEMP", "TMP")

# Test files that must run alone (gate self-test or tight latency/RSS measurements).
SERIAL_TESTS: frozenset[str] = frozenset(
    {
        "tools/test_ci_gate.py",
        "core/recursion_core/tui/tests/test_stop_load.py",
        "tools/test_host_measure.py",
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


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            return


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        out_bytes, err_bytes = proc.communicate(timeout=5.0)
        return out_bytes or b"", err_bytes or b""
    except (OSError, subprocess.TimeoutExpired):
        return b"", b""


class ProcTracker:
    """Thread-safe active child-process registry with ordered abort cutoffs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[int, subprocess.Popen[bytes]] = {}
        self._cutoff: int | None = None

    def should_skip(self, index: int) -> bool:
        with self._lock:
            return self._cutoff is not None and index > self._cutoff

    def register(self, index: int, proc: subprocess.Popen[bytes]) -> bool:
        with self._lock:
            if self._cutoff is not None and index > self._cutoff:
                aborted = True
            else:
                self._procs[index] = proc
                aborted = False
        if aborted:
            _terminate_proc(proc)
            return False
        return True

    def unregister(self, index: int) -> None:
        with self._lock:
            self._procs.pop(index, None)

    def abort_after(self, cutoff: int) -> None:
        """Stop all steps strictly after cutoff (-1 aborts every active step)."""
        with self._lock:
            if self._cutoff is None or cutoff < self._cutoff:
                self._cutoff = cutoff
            victims = [proc for idx, proc in self._procs.items() if idx > self._cutoff]
        for proc in victims:
            _terminate_proc(proc)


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
        )
        if tracker is not None and not tracker.register(step_index, proc):
            _kill_and_reap(proc)
            return StepOutcome(step, header)
        try:
            out_bytes, err_bytes = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            out_bytes, err_bytes = _kill_and_reap(proc)
            return StepOutcome(
                step,
                header,
                stdout=_decode_output(out_bytes),
                stderr=_decode_output(err_bytes),
                error=timeout_error(display, timeout),
            )
        finally:
            if tracker is not None:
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
