#!/usr/bin/env python3
"""Measure deterministic runtime workloads. Timings are descriptive, in ns/op.

Each row covers one input size. For structured inputs payload_bytes is the
compact JSON size. The UI cases exercise the same Python code in both modes.
Percentiles use nearest rank over per-round averages. Peak allocation is
sampled separately on the first round. With tracing already active in-process,
the reported increase is a lower bound when the old peak masks the new one.
Compare two single-mode reports across modes, or two matrices mode by mode.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from contextlib import contextmanager
from functools import partial
from pathlib import Path

SCHEMA = "recursion-perf-runtime-matrix/1"
CORE = Path(__file__).resolve().parents[1] / "core"
SKIPPED = "skipped_native_unavailable"
CASES = {
    "jcs_canonical": (4, 256),
    "crc32c_and_blake3": (64, 4096, 65536),
    "lz4_roundtrip": (256, 4096, 65536),
    "tui_keymap_build": (64, 256),
    "tui_damage_merge": (64, 256),
    "gui_damage_coalesce": (16, 64),
}


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":"), default=bytes.hex)


def _hashes(dispatch, data):
    crc = dispatch.impl("crc32c_masked")(data)
    # The dispatcher's _hash imports the optional third-party blake3 package.
    # Use its stdlib reference implementation even if that package is installed.
    blake = dispatch._blake3_256 if dispatch.dispatch_mode() == "0" else dispatch.impl("blake3_hash")
    return crc, blake(data)


def _roundtrip(codec, data):
    block = codec.compress_frame_lz4(data)
    decoded = codec.decompress_frame_lz4(block, len(data))
    if decoded != data:
        raise ValueError("LZ4 round trip changed the input")
    return decoded


def _keymap(keymap, bindings):
    km = keymap.Keymap()
    for sequence, action in bindings:
        problem = km.bind("global", sequence, action)
        if problem:
            raise ValueError(problem)
    return km.bindings["global"]


def _workload(case, size):
    """Build inputs outside the timed loop, independent of selection and order."""
    rng = random.Random(238 + size)
    if case == "jcs_canonical":
        from recursion_core.plugin_security.canonical import CANONICAL_PROFILE_JCS, canonical

        data = {"rows": [
            {"tags": ["caf\u00e9", None, i % 2 == 0], "id": i,
             "meta": {"scores": [rng.randrange(10000) for _ in range(4)]}}
            for i in range(size)
        ]}
        fn = partial(canonical, data, profile=CANONICAL_PROFILE_JCS)
    elif case == "crc32c_and_blake3":
        from recursion_core.plugin_security import _native_dispatch

        data = rng.randbytes(size)
        fn = partial(_hashes, _native_dispatch, data)
    elif case == "lz4_roundtrip":
        from recursion_core.events import _lz4_native

        data = rng.randbytes(size // 4) * 4
        fn = partial(_roundtrip, _lz4_native, data)
    elif case == "tui_keymap_build":
        from recursion_core.tui import keymap

        data = [(f"<leader> p {i >> 4:x} {i & 15:x}", f"plugin.bench.run{i}") for i in range(size)]
        rng.shuffle(data)
        fn = partial(_keymap, keymap, data)
    elif case == "tui_damage_merge":
        from recursion_core.tui.damage import merge_regions

        data = [4 * i + rng.randrange(3) for i in range(size)]
        rng.shuffle(data)
        fn = partial(merge_regions, data)
    elif case == "gui_damage_coalesce":
        from recursion_core.gui import surface_render_plan as plan

        data = [(i % 8 * 32, i // 8 * 32, rng.randrange(8, 24), 16) for i in range(size)]
        rng.shuffle(data)
        fn = partial(plan._coalesce, data, plan.MAX_SCISSOR_REGIONS, 256)
    else:
        raise ValueError(f"unknown case {case}")
    return fn, len(data) if isinstance(data, bytes) else len(_canonical(data))


def _output(case, result):
    # Keymap uses tuple keys. Encode the entire table outside the timed loop.
    if case == "tui_keymap_build":
        result = sorted(result.items())
    return _canonical(result)


def _peak(fn):
    """Measure one extra call without resetting a caller's existing peak."""
    owned = not tracemalloc.is_tracing()
    if owned:
        tracemalloc.start()
    try:
        before, old_peak = tracemalloc.get_traced_memory()
        _retained = fn()  # Keep output live through the memory reading.
        current, peak = tracemalloc.get_traced_memory()
        # With an older, higher peak only the live increase is observable.
        return max(0, (peak if peak > old_peak else current) - before)
    finally:
        if owned:
            tracemalloc.stop()


def _sample(case, fn, iterations):
    expected = _output(case, fn())  # Warm up imports, caches and dispatch.
    enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.perf_counter_ns()
        for _ in range(iterations):
            result = fn()
        elapsed = time.perf_counter_ns() - start
    finally:
        if enabled:
            gc.enable()
    if _output(case, result) != expected:
        raise ValueError(f"{case}: unstable output")
    return elapsed / iterations, expected


def _switch(mode):
    return {"RECURSION_NATIVE": "1" if mode == "native" else "0", "RECURSION_NATIVE_SHADOW": "0"}


@contextmanager
def _runtime(mode):
    settings = _switch(mode)
    saved = {key: os.environ.get(key) for key in settings}
    sys.path.insert(0, str(CORE))
    try:
        os.environ.update(settings)
        yield
    finally:
        sys.path.remove(str(CORE))
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _round(cases, mode, iterations, trace):
    with _runtime(mode):
        from recursion_core import _native
        from recursion_core.plugin_security import _native_dispatch as dispatch

        if mode == "native":
            try:
                dispatch.resolve()
            except dispatch.NativeDispatchError as exc:
                if exc.code != dispatch.E_NATIVE_UNAVAILABLE:
                    raise
                return []
        metadata = dict(platform=sys.platform, python_version=platform.python_version(),
                        free_threaded=_native.free_threaded_build(),
                        gil_enabled=getattr(sys, "_is_gil_enabled", lambda: True)(),
                        native_mode=mode, iterations=iterations)
        rows = []
        for case in cases:
            for size in CASES[case]:
                fn, payload_bytes = _workload(case, size)
                ns, output = _sample(case, fn, iterations)
                implementation = "python" if case.startswith(("tui_", "gui_")) else mode
                rows.append(dict(metadata, case=case, size=size, payload_bytes=payload_bytes,
                                 implementation=implementation, ns=ns, output=output,
                                 peak_allocated_bytes=_peak(fn) if trace else None))
        return rows


def _child(cases, mode, iterations, trace):
    cmd = [sys.executable, "-B", "-X", f"utf8={sys.flags.utf8_mode}"]
    if "gil" in sys._xoptions:
        cmd.extend(["-X", f"gil={sys._xoptions['gil']}"])
    cmd.extend([str(Path(__file__).resolve()), "--worker", "trace" if trace else "time",
                "--mode", mode, "--iterations", str(iterations), "--cases", *cases])
    env = dict(os.environ, **_switch(mode), PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0")
    env.pop("PYTHONTRACEMALLOC", None)
    run = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, check=True)
    return json.loads(run.stdout)


def _summary(row, samples):
    samples.sort()
    count = len(samples)
    median = statistics.median(samples)
    return dict(row, rounds=count, median_ns=median,
                p95_ns=samples[math.ceil(count * 0.95) - 1],
                p99_ns=samples[math.ceil(count * 0.99) - 1],
                throughput_ops_s=1e9 / median)


def _validate(cases, mode, rounds, iterations):
    if not cases or len(set(cases)) != len(cases) or any(name not in CASES for name in cases):
        raise ValueError("empty, unknown or duplicate case selection, see --list")
    if mode not in ("both", "python", "native"):
        raise ValueError("invalid mode")
    if any(type(count) is not int or not 1 <= count <= sys.maxsize for count in (rounds, iterations)):
        raise ValueError("rounds and iterations must be positive integers")


def run_matrix(cases, *, mode="both", rounds=3, iterations=1, in_process=False):
    """Alternate the first mode each round. Compare actual outputs before hashing."""
    cases = list(cases)
    _validate(cases, mode, rounds, iterations)
    modes = ["python", "native"] if mode == "both" else [mode]
    measure = _round if in_process else _child
    outputs, rows, samples = {}, {}, {}
    skipped = []
    for index in range(rounds):
        order = modes[::-1] if index % 2 else modes.copy()
        for current in order:
            batch = measure(cases, current, iterations, index == 0)
            if not batch:
                if current != "native" or index:
                    raise ValueError(f"{current}: missing measurements")
                skipped.append(dict(native_mode=current, status=SKIPPED, cases=list(cases)))
                modes.remove(current)
                if not modes:
                    return dict(schema=SCHEMA, benchmarks=[], skipped=skipped)
                continue
            for row in batch:
                case, size = row["case"], row["size"]
                output = row.pop("output")
                if outputs.setdefault((case, size), output) != output:
                    raise ValueError(f"{case}/{size}: result mismatch in {current} round {index + 1}")
                key = case, size, current
                samples.setdefault(key, []).append(row.pop("ns"))
                if index == 0:
                    row["result_digest"] = hashlib.sha256(output.encode("ascii")).hexdigest()
                    rows[key] = row
    benchmarks = [_summary(row, samples[key]) for key, row in rows.items()]
    return dict(schema=SCHEMA, benchmarks=benchmarks, skipped=skipped)


def _index(report):
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        raise ValueError("invalid runtime matrix schema")
    rows = report.get("benchmarks")
    if not isinstance(rows, list) or not rows:
        raise ValueError("no measurements to compare")
    indexed = {}
    for row in rows:
        key = row["case"], row["size"], row["native_mode"]
        digest = row.get("result_digest")
        if (not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)):
            raise ValueError(f"{key}: invalid result_digest")
        ns = row["median_ns"]
        # Comparing with the largest float also rejects NaN and never converts a huge integer.
        if not (type(ns) is int or type(ns) is float) or not 0 < ns <= sys.float_info.max:
            raise ValueError(f"{key}: invalid median_ns")
        if key in indexed:
            raise ValueError(f"{key}: duplicate benchmark")
        indexed[key] = row
    if len({key[2] for key in indexed}) == 1:
        return {key[:2]: row for key, row in indexed.items()}
    return indexed


def compare_reports(baseline, candidate):
    """Speedup is baseline time divided by candidate time, with no timing gate."""
    base, head = _index(baseline), _index(candidate)
    if base.keys() != head.keys():
        raise ValueError("benchmark sets differ")
    comparisons = []
    for key, old in base.items():
        new = head[key]
        if old["result_digest"] != new["result_digest"]:
            raise ValueError(f"{key}: result_digest mismatch")
        if old["payload_bytes"] != new["payload_bytes"]:
            raise ValueError(f"{key}: payload size mismatch")
        speedup = old["median_ns"] / new["median_ns"]
        if not math.isfinite(speedup):
            raise ValueError(f"{key}: speedup out of range")
        comparisons.append(dict(case=old["case"], size=old["size"],
                                baseline_mode=old["native_mode"], candidate_mode=new["native_mode"],
                                baseline_ns=old["median_ns"], candidate_ns=new["median_ns"],
                                speedup=speedup))
    return {"comparisons": comparisons}


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(text.encode("ascii"))
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def _format(report):
    for row in report.get("benchmarks", []):
        yield f"{row['case']}/{row['size']} {row['native_mode']} {row['median_ns']} ns/op"
    for skip in report.get("skipped", []):
        yield skip["status"]
    for row in report.get("comparisons", []):
        yield (f"{row['case']}/{row['size']} {row['baseline_mode']} -> "
               f"{row['candidate_mode']} {row['speedup']}x")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true")
    action.add_argument("--compare", nargs=2, type=Path, metavar=("BASELINE", "CANDIDATE"))
    action.add_argument("--worker", choices=("trace", "time"), help=argparse.SUPPRESS)
    parser.add_argument("--cases", nargs="+", help="space- or comma-separated case names (default all)")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--mode", choices=("python", "native", "both"), default="both")
    parser.add_argument("--in-process", action="store_true", help="test only, changes process environment")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--out", type=Path, help="atomically replace this file with JSON")
    args = parser.parse_args(argv)
    cases = [name.strip() for part in args.cases for name in part.split(",")] if args.cases else list(CASES)
    try:
        _validate(cases, args.mode, args.rounds, args.iterations)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        if args.worker:
            print(_canonical(_round(cases, args.mode, args.iterations, args.worker == "trace")))
            return 0
        if args.list:
            report = {"cases": list(CASES)}
        elif args.compare:
            report = compare_reports(*(json.loads(path.read_text(encoding="utf-8")) for path in args.compare))
        else:
            report = run_matrix(cases, mode=args.mode, rounds=args.rounds,
                                iterations=args.iterations, in_process=args.in_process)
        text = _canonical(report) + "\n"
        if args.out:
            _write(args.out, text)
        if args.json:
            sys.stdout.write(text)
        else:
            print("\n".join(CASES if args.list else _format(report)))
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, OverflowError,
            subprocess.CalledProcessError) as exc:
        print(f"PERF_RUNTIME_FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
