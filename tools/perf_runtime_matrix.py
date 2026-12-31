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
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from contextlib import contextmanager
from functools import partial
from pathlib import Path

SCHEMA = "recursion-perf-runtime-matrix/1"
CORE = Path(__file__).resolve().parents[1] / "core"
SKIPPED = "skipped_native_unavailable"
MAX_JSON_BYTES = 16 * 1024 * 1024
_RUNTIME_LOCK = threading.RLock()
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
    # Native dispatch, sys.path, GC and tracing are process-wide settings.
    with _RUNTIME_LOCK:
        settings = _switch(mode)
        saved = {key: os.environ.get(key) for key in settings}
        added = str(CORE)
        sys.path.insert(0, added)
        try:
            os.environ.update(settings)
            yield
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            for index, path in enumerate(sys.path):
                if path is added:
                    del sys.path[index]
                    break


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
    batch = _decode(run.stdout)
    if not isinstance(batch, list) or any(not isinstance(item, dict) for item in batch):
        raise ValueError("invalid worker output")
    return batch


def _summary(row, samples):
    samples = list(samples)
    if not samples or not all(_positive_number(value) for value in samples):
        raise ValueError("invalid timing sample")
    samples.sort()
    count = len(samples)
    median = statistics.median(samples)
    throughput = 1e9 / median
    if not _positive_number(throughput):
        raise ValueError("invalid throughput")
    return dict(row, rounds=count, median_ns=median,
                p95_ns=samples[math.ceil(count * 0.95) - 1],
                p99_ns=samples[math.ceil(count * 0.99) - 1],
                throughput_ops_s=throughput)


def _positive_number(value):
    if type(value) is int:
        return 0 < value <= sys.float_info.max
    return type(value) is float and math.isfinite(value) and value > 0


def _validate(cases, mode, rounds, iterations):
    if (not cases or any(type(name) is not str or name not in CASES for name in cases)
            or len(set(cases)) != len(cases)):
        raise ValueError("empty, unknown or duplicate case selection, see --list")
    if type(mode) is not str or mode not in ("both", "python", "native"):
        raise ValueError("invalid mode")
    if type(rounds) is not int or type(iterations) is not int or min(rounds, iterations) < 1:
        raise ValueError("rounds and iterations must be positive integers")


def _snapshot(row):
    if not isinstance(row, dict):
        raise ValueError("invalid benchmark row")
    row = dict.copy(row)
    case, size, mode = row.get("case"), row.get("size"), row.get("native_mode")
    if (type(case) is not str or not case.strip() or "\0" in case
            or type(mode) is not str or mode not in ("native", "python")
            or type(size) is not int or size <= 0):
        raise ValueError("invalid benchmark identity")
    if type(row.get("payload_bytes")) is not int or row["payload_bytes"] <= 0:
        raise ValueError("invalid payload_bytes")
    return (case, size, mode), row


def run_matrix(cases, *, mode="both", rounds=3, iterations=1, in_process=False):
    """Alternate the first mode each round. Compare actual outputs before hashing."""
    if type(in_process) is not bool:
        raise ValueError("in_process must be a boolean")
    try:
        cases = (cases,) if isinstance(cases, str) else tuple(cases)
    except TypeError:
        raise ValueError("invalid case selection") from None
    _validate(cases, mode, rounds, iterations)
    modes = ["python", "native"] if mode == "both" else [mode]
    measure = _round if in_process else _child
    outputs, rows, samples = {}, {}, {}
    skipped = []
    for index in range(rounds):
        order = modes[::-1] if index % 2 else modes.copy()
        for current in order:
            batch = measure(cases, current, iterations, index == 0)
            if not isinstance(batch, list):
                raise ValueError("invalid worker output")
            if not batch:
                if current != "native" or index:
                    raise ValueError(f"{current}: missing measurements")
                skipped.append(dict(native_mode=current, status=SKIPPED, cases=list(cases)))
                modes.remove(current)
                if not modes:
                    return dict(schema=SCHEMA, benchmarks=[], skipped=skipped)
                continue
            pending = {(case, size, current) for case in cases for size in CASES[case]}
            for item in batch:
                key, row = _snapshot(item)
                if key not in pending:
                    raise ValueError(f"{key}: unexpected or duplicate measurement")
                pending.remove(key)
                case, size, _ = key
                output, ns = row.pop("output", None), row.pop("ns", None)
                if type(output) is not str or not output.isascii() or not _positive_number(ns):
                    raise ValueError(f"{key}: invalid measurement")
                expected, payload = outputs.setdefault((case, size), (output, row["payload_bytes"]))
                if payload != row["payload_bytes"]:
                    raise ValueError(f"{key}: payload size mismatch")
                if expected != output:
                    raise ValueError(f"{case}/{size}: result mismatch in {current} round {index + 1}")
                samples.setdefault(key, []).append(ns)
                if index == 0:
                    row["result_digest"] = hashlib.sha256(output.encode("ascii")).hexdigest()
                    rows[key] = row
            if pending:
                raise ValueError(f"{current}: missing measurements")
    benchmarks = [_summary(row, samples[key]) for key, row in rows.items()]
    return dict(schema=SCHEMA, benchmarks=benchmarks, skipped=skipped)


def _index(report):
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        raise ValueError("invalid runtime matrix schema")
    rows = report.get("benchmarks")
    if not isinstance(rows, list) or not (snapshot := rows.copy()):
        raise ValueError("no measurements to compare")
    indexed = {}
    for row in snapshot:
        key, row = _snapshot(row)
        digest = row.get("result_digest")
        if (type(digest) is not str or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)):
            raise ValueError(f"{key}: invalid result_digest")
        if not _positive_number(row.get("median_ns")):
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
        if not _positive_number(speedup):
            raise ValueError(f"{key}: invalid speedup")
        comparisons.append(dict(case=old["case"], size=old["size"],
                                baseline_mode=old["native_mode"], candidate_mode=new["native_mode"],
                                baseline_ns=old["median_ns"], candidate_ns=new["median_ns"],
                                speedup=speedup))
    return {"comparisons": comparisons}


def _decode(raw):
    def unique(pairs):
        obj = {}
        for name, value in pairs:
            if name in obj:
                raise ValueError("duplicate JSON key")
            obj[name] = value
        return obj

    def finite(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        return value

    if len(raw) > MAX_JSON_BYTES:
        raise ValueError("runtime report too large")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=finite, parse_float=finite)
    except RecursionError:
        raise ValueError("runtime report nested too deeply") from None


def _regular(path):
    if "\0" in os.fspath(path):
        raise ValueError("invalid report path")
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("report must be a regular file")


def _read(path):
    _regular(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("report must be a regular file")
        if st.st_size > MAX_JSON_BYTES:
            raise ValueError("runtime report too large")
        raw = bytearray()
        while len(raw) <= MAX_JSON_BYTES:
            chunk = os.read(fd, min(65536, MAX_JSON_BYTES - len(raw) + 1))
            if not chunk:
                break
            raw.extend(chunk)
    finally:
        os.close(fd)
    return _decode(raw)


def _write(path, text):
    _regular(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(text.encode("ascii"))
        os.replace(tmp.name, path)
    except BaseException:
        Path(tmp.name).unlink(missing_ok=True)
        raise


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
            report = compare_reports(*(_read(path) for path in args.compare))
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
