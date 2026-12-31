#!/usr/bin/env python3
"""Measure checkout performance offline, with a fresh interpreter per CLI sample.

    python tools/perf_baseline.py --output base.json
    python tools/perf_baseline.py --compare base.json --max-regression-pct 10

Use the same host, interpreter, filesystem and sampling mode for comparisons.
Cold means a new process, including shutdown, with no OS cache flushing.
Percentiles are nearest ranks. Memory is in MiB (Python allocations only
when using tracemalloc). Source bytes use LF line endings. Native ratio is
elapsed native / elapsed Python for the same JCS inputs (lower is better).
The delta is null when either side has only the fallback.
On SQLite versions affected by the WAL-reset bug, the worker reports the
real version and stubs the version check only when opening disposable logs.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "recursion-perf-baseline/1"
TURN_COUNT = 200
FRAME_COUNT = 100
FALLBACK = "fallback_only"
RATES = ("turnlog_append_tps", "wire_canonical_ops_per_sec")
COUNTS = ("import_module_count", "wheel_source_bytes")
STARTUP = "cold_cli_startup_ms"
NATIVE = "native_dispatch_ratio"
METRICS = (STARTUP, *COUNTS, "peak_rss_mb", *RATES,
           "tui_frame_render_p95_ms", "tui_frame_render_p99_ms", NATIVE)


def _percentile(samples, pct):
    return sorted(samples)[math.ceil(len(samples) * pct / 100) - 1]


def _python():
    cmd = [sys.executable, "-B", "-X", f"utf8={sys.flags.utf8_mode}"]
    if "gil" in sys._xoptions:
        cmd.extend(["-X", f"gil={sys._xoptions['gil']}"])
    return cmd


def _child_env():
    env = os.environ.copy()
    paths = [str(ROOT / "core"), str(ROOT / "tools")]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env.update(PYTHONPATH=os.pathsep.join(paths), PYTHONHASHSEED="0")
    return env


def _startup(env, count):
    cmd = [*_python(), "-m", "recursion_core", "--version"]
    samples = []
    for _ in range(count):
        start = perf_counter_ns()
        result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, check=True)
        samples.append((perf_counter_ns() - start) / 1e6)
        if not result.stdout.strip():
            raise ValueError("empty version output")
    return {"median": median(samples), "p95": _percentile(samples, 95)}


def _import_count(env):
    # Keep the probe independent of all imports needed by the harness itself.
    code = ("import sys; n = len(sys.modules); import recursion_core; "
            "print(len(sys.modules) - n)")
    return int(subprocess.check_output([*_python(), "-c", code], cwd=ROOT, env=env))


def _turns():
    return [
        {"kind": "turn", "turn_id": f"turn-{i:04d}",
         "payload": {"role": "assistant" if i % 2 else "user",
                     "text": f"Review change {i} and summarize the test results.",
                     "usage": {"input": 128 + i, "output": 48}}}
        for i in range(TURN_COUNT)
    ]


@contextmanager
def _temporary_turnlog(parent, runtime):
    import sqlite3

    from recursion_core.events.db import sqlite_wal_affected
    from recursion_core.events.turnlog import TurnLog

    version = sqlite3.sqlite_version
    affected = sqlite_wal_affected(version)
    runtime.update(sqlite_version=version, sqlite_wal_stub_used=affected)
    # Even a directly invoked worker must never open an existing store under the stub.
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        path = Path(scratch) / "turns.db"
        try:
            if affected:
                from recursion_core.events.tests.sqlite_wal_stub import REPAIRED

                sqlite3.sqlite_version = REPAIRED
            log = TurnLog(path, clock=lambda: 1700000000.0)
        finally:
            if affected:
                sqlite3.sqlite_version = version
        try:
            yield log
        finally:
            log.close()


def _append(directory, turns, runtime):
    with _temporary_turnlog(directory, runtime) as log:
        start = perf_counter_ns()
        seqs = log.append_turns(turns)
        elapsed = perf_counter_ns() - start
        if seqs != list(range(1, len(turns) + 1)):
            raise ValueError("unexpected turn sequence")
        return len(turns) * 1e9 / elapsed


def _memory_and_append(directory, rounds, runtime=None):
    # Run first in a fresh worker. Never charge tracing overhead to throughput.
    if runtime is None:
        runtime = {}
    rates = []
    try:
        import resource
    except ImportError:
        import tracemalloc

        tracemalloc.start()
        try:
            turns = _turns()
            _append(directory, turns, runtime)
            peak = tracemalloc.get_traced_memory()[1] / (1024 ** 2)
        finally:
            tracemalloc.stop()
        source = "tracemalloc"
    else:
        turns = _turns()
        rates.append(_append(directory, turns, runtime))
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak = rss / (1024 ** 2 if sys.platform == "darwin" else 1024)
        source = "getrusage"

    for _ in range(len(rates), rounds):
        rates.append(_append(directory, turns, runtime))
    return peak, source, median(rates)


def _elapsed(fn, inputs):
    start = perf_counter_ns()
    for value in inputs:
        fn(value)
    return perf_counter_ns() - start


def _wire_rate(bodies, rounds):
    from recursion_core.events import _wire_fast, turn_codec

    for body in bodies:
        if _wire_fast.canonical(body) != turn_codec.canonical(body):
            raise ValueError("canonical wire bytes disagree")
    inputs = bodies * 10
    ns = median(_elapsed(_wire_fast.canonical, inputs) for _ in range(rounds))
    return len(inputs) * 1e9 / ns


def _native_ratio(dispatch, bodies, rounds):
    if not dispatch.native_available():
        return FALLBACK
    native = dispatch.impl("jcs_canonicalize")
    pure = dispatch._canonicalize
    if native is pure:
        return FALLBACK
    for body in bodies:
        if native(body) != pure(body):
            raise ValueError("native and Python JCS disagree")
    ratios = []
    for i in range(rounds):
        first, second = (native, pure) if i % 2 == 0 else (pure, native)
        a, b = _elapsed(first, bodies), _elapsed(second, bodies)
        ratios.append(a / b if i % 2 == 0 else b / a)
    return median(ratios)


def _frames():
    from recursion_core.tui import damage

    width, height = 80, 24
    previous = [("Recursion", "header")] + [("", None)] * (height - 2) + [("> ", "prompt")]
    damage.apply_ansi(damage.plan(None, previous, width, height), color=True)
    samples = []
    for i in range(FRAME_COUNT):
        frame = previous.copy()
        frame[1 + i % (height - 2)] = (f"Turn {i:03d}  Completed review", None)
        frame[-1] = (f"> Reviewing change {i + 1}", "prompt")
        start = perf_counter_ns()
        output = damage.apply_ansi(damage.plan(previous, frame, width, height), color=True)
        samples.append((perf_counter_ns() - start) / 1e6)
        if not output:
            raise ValueError("empty TUI diff")
        previous = frame
    return _percentile(samples, 95), _percentile(samples, 99)


def _worker():
    directory, rounds = Path(sys.argv[1]), int(sys.argv[2])
    runtime = {}
    peak, runtime["memory_source"], tps = _memory_and_append(directory, rounds, runtime)
    from recursion_core.plugin_security import _native_dispatch as dispatch

    bodies = [{"kind": t["kind"], "payload": t["payload"], "refs": {}} for t in _turns()]
    wire = _wire_rate(bodies, rounds)
    p95, p99 = _frames()
    metrics = {
        "peak_rss_mb": peak,
        "turnlog_append_tps": tps,
        "wire_canonical_ops_per_sec": wire,
        "tui_frame_render_p95_ms": p95,
        "tui_frame_render_p99_ms": p99,
        NATIVE: _native_ratio(dispatch, bodies, rounds),
    }
    print(json.dumps([metrics, runtime], allow_nan=False))


def _wheel_bytes():
    if __package__:
        from .check_wheel_reachability import scan_repo
    else:
        from check_wheel_reachability import scan_repo

    report = scan_repo(str(ROOT))
    if report.missing_entrypoints or report.unparseable or not report.reachable:
        raise ValueError("incomplete wheel reachability scan")
    # Compare the same source bytes across LF and CRLF checkouts.
    return sum(len((ROOT / "core" / name).read_bytes().replace(b"\r\n", b"\n"))
               for name in report.reachable)


def measure(quick=False):
    samples, rounds = (5, 1) if quick else (25, 5)
    env = _child_env()
    with tempfile.TemporaryDirectory(prefix="recursion-perf-") as directory:
        cmd = [*_python(), "-c", "from perf_baseline import _worker; _worker()",
               directory, str(rounds)]
        metrics, runtime = json.loads(subprocess.check_output(cmd, cwd=ROOT, env=env))
    metrics[STARTUP] = _startup(env, samples)
    metrics["import_module_count"] = _import_count(env)
    metrics["wheel_source_bytes"] = _wheel_bytes()
    return {
        "schema": SCHEMA,
        "runtime": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "gil_enabled": getattr(sys, "_is_gil_enabled", lambda: True)(),
            "utf8_mode": bool(sys.flags.utf8_mode),
            **runtime,
        },
        "workload": {"startup_samples": samples, "rounds": rounds,
                     "turns": TURN_COUNT, "frames": FRAME_COUNT},
        "metrics": metrics,
    }


def _values(report):
    """Validate both sides before allowing a comparison to pass."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        raise ValueError(f"expected schema {SCHEMA}")
    metrics = report.get("metrics")
    if not isinstance(metrics, dict) or set(metrics) != set(METRICS):
        raise ValueError(f"expected metrics {', '.join(METRICS)}")
    values = metrics.copy()
    startup = values.pop(STARTUP)
    if not isinstance(startup, dict) or set(startup) != {"median", "p95"}:
        raise ValueError(f"expected {STARTUP} median and p95")
    values.update({f"{STARTUP}.{key}": value for key, value in startup.items()})
    for name, value in values.items():
        if name == NATIVE and value == FALLBACK:
            continue
        if name in COUNTS and type(value) is not int:
            raise ValueError(f"{name} must be an integer")
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value) or value <= 0):
            raise ValueError(f"{name} must be finite and positive")
    return values


def compare(baseline, current, limit):
    from decimal import Decimal

    before, after = _values(baseline), _values(current)
    threshold = Decimal(str(limit))
    deltas, regressions = {}, []
    for name, value in after.items():
        old = before[name]
        if FALLBACK in (old, value):
            deltas[name] = None
            continue
        # Decimal keeps a change exactly at the threshold from rounding over it.
        base = Decimal(str(old))
        delta = (Decimal(str(value)) - base) * 100 / base
        deltas[name] = float(delta)
        regression = -delta if name in RATES else delta
        if regression > threshold:
            regressions.append(name)
    return {"status": "FAIL" if regressions else "PASS", "max_regression_pct": limit,
            "delta_pct": deltas, "regressions": sorted(regressions)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, metavar="JSON", help="also write the report to JSON")
    parser.add_argument("--compare", type=Path, metavar="BASELINE", help="compare to a saved report")
    parser.add_argument("--max-regression-pct", type=float, default=10.0, metavar="PCT",
                        help="fail above this percent increase in time/size or decrease in rate (default 10)")
    parser.add_argument("--quick", action="store_true", help="5 CLI samples and 1 throughput round")
    args = parser.parse_args(argv)
    if not math.isfinite(args.max_regression_pct) or args.max_regression_pct < 0:
        parser.error("--max-regression-pct must be finite and nonnegative")
    try:
        if args.compare:
            baseline = json.loads(args.compare.read_text(encoding="utf-8"))
            _values(baseline)
        report = measure(args.quick)
        _values(report)
        if args.compare:
            report["comparison"] = compare(baseline, report, args.max_regression_pct)
        encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False)
        if args.output:
            args.output.write_text(encoded + "\n", encoding="ascii", newline="\n")
        print(encoded)
        return int(bool(report.get("comparison", {}).get("regressions")))
    except (OSError, ValueError, ArithmeticError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
