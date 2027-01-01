#!/usr/bin/env python3
"""Small provider-free benchmark of the M1A planning kernel.

Times canonical digest, strict decode, policy validation, and DAG validation.
The workload is frozen in tools/perf_workload.json plus a fixed in-memory
document, so a PR and its base run the same inputs. No network and no live
AI provider is used.

    python -X utf8 -B tools/perf_bench.py --out /tmp/head.json
    python -X utf8 -B tools/perf_bench.py --root /path/to/tree --out /tmp/base.json
"""
from __future__ import annotations

import argparse
import gc
import json
import math
import os
import socket
import stat
import sys
import time
from contextlib import contextmanager, suppress
from pathlib import Path
from types import SimpleNamespace

SCHEMA = "recursion-perf-bench/1"
HARNESS_ROOT = Path(__file__).resolve().parents[1]
WORKLOAD_PATH = Path(__file__).with_name("perf_workload.json")
DEFAULT_ROUNDS = 5
DEFAULT_ROUND_MS = 50
DEFAULT_WARMUP_MS = 30
MAX_DURATION_MS = 86_400_000  # One day per round or warmup.
# Paired PR comparison. Rounds alternate which side goes first so a warm cache
# does not land on only one tree. 8 * 50ms * 2 sides * 4 benches is a few seconds.
PAIRED_ROUNDS = 8
PAIRED_REPEATS = 3
PAIRED_ROUND_S = 0.05
PAIRED_WARMUP_S = 0.02
PAIRED_DEADLINE_S = 40
DAG_NODES = 32
REPLAY_EVENTS = 24
_BENCH_GENESIS = {
    "genesis_schema_version": "m1a-genesis-1",
    "stream_id": "STREAM-PERF",
    "current_pause_epoch": 0,
    "current_pause_policy_ref": {
        "policy_id": "POLICY-PAUSE",
        "policy_version": 1,
        "content_digest": "a2ee2a1c66b179baed3cade14f163917cf3d28915960eed12994a72e1707a378",
    },
}
_BENCH_PRIVACY = {
    "policy_id": "POLICY-PRIVACY",
    "policy_version": 1,
    "content_digest": "49b764f8e8bad681fcb62a8662f156f67808d236021e3e853777aa9bf05d7d22",
}

_GUARD_INSTALLED = False


class BenchError(RuntimeError):
    """The suite could not produce a measurement."""


def install_network_guard() -> None:
    """Refuse connect/send so a benchmark cannot call a live provider."""
    global _GUARD_INSTALLED
    if _GUARD_INSTALLED:
        return
    original = socket.socket

    class GuardedSocket(original):
        def connect(self, address):  # noqa: ANN001 - socket API
            raise RuntimeError("perf benchmarks must not open network connections")

        def connect_ex(self, address):  # noqa: ANN001
            raise RuntimeError("perf benchmarks must not open network connections")

        def sendto(self, data, *args):  # noqa: ANN001
            raise RuntimeError("perf benchmarks must not open network connections")

        def sendmsg(self, *args):  # noqa: ANN001 - takes an address, like sendto
            raise RuntimeError("perf benchmarks must not open network connections")

    def blocked(*args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("perf benchmarks must not open network connections")

    socket.socket = GuardedSocket
    socket.create_connection = blocked
    _GUARD_INSTALLED = True


def _drop_imported_product() -> None:
    for name in list(sys.modules):
        if name == "scripts" or name.startswith("scripts."):
            del sys.modules[name]


@contextmanager
def _restored_sys_path():
    """Drop the measured trees from sys.path. A base tree is temporary and precedes the stdlib there."""
    path, entries = sys.path, list(sys.path)
    try:
        yield
    finally:
        path[:] = entries
        sys.path = path


def load_product(root: Path):
    """Import the planning kernel from ``root``, not from a previously imported tree."""
    sys.dont_write_bytecode = True
    root_s = str(root.resolve())
    sys.path = [path for path in sys.path if path != root_s]
    sys.path.insert(0, root_s)
    _drop_imported_product()
    from scripts.v3.planning.replay.kernel import genesis, reduce  # noqa: WPS433
    from scripts.v3.planning.validation.canonical import (  # noqa: WPS433
        decode, digest, seal, validate_policy_fixture,
    )
    from scripts.v3.planning.validation.contracts import validate_dag  # noqa: WPS433

    return SimpleNamespace(
        decode=decode,
        digest=digest,
        seal=seal,
        genesis=genesis,
        reduce=reduce,
        validate_policy_fixture=validate_policy_fixture,
        validate_dag=validate_dag,
    )


def _document() -> dict:
    rows = []
    for index in range(64):
        rows.append({
            "id": f"task-{index:04d}",
            "version": index,
            "flags": [index % 2 == 0, index % 3 == 0],
            "nested": {
                "path": f"goals/{index}/spec",
                "tokens": index * 10,
                "note": "x" * 32,
            },
        })
    return {"schema": "bench", "rows": rows, "tags": {str(index): index for index in range(32)}}


def _dag(nodes: int = DAG_NODES):
    tasks = []
    edges = []
    plan_ref = {"object_type": "plan-revision", "id": "plan-1", "version": 1}
    for index in range(nodes):
        node_id = f"n{index:03d}"
        deps = [f"n{index - 1:03d}"] if index else []
        if index:
            edges.append({"from_node_id": deps[0], "to_node_id": node_id})
        tasks.append({
            "object_type": "task-node",
            "id": node_id,
            "version": 1,
            "content_digest": "ab" * 32,
            "payload": {
                "plan_ref": dict(plan_ref),
                "dependency_node_ids": deps,
                "write_resource_paths": [f"out/{index}"],
                "read_resource_paths": [f"in/{index}"],
                "effect_keys": [f"effect-{index}"],
            },
        })
    refs = sorted(
        (
            {
                "object_type": task["object_type"],
                "id": task["id"],
                "version": task["version"],
                "content_digest": task["content_digest"],
            }
            for task in tasks
        ),
        key=lambda item: item["id"],
    )
    plan = {
        "object_type": "plan-revision",
        "id": "plan-1",
        "version": 1,
        "payload": {"task_node_refs": refs, "dependency_edges": edges},
    }
    return plan, tasks


def _replay_stream(product, count: int = REPLAY_EVENTS):
    """Deterministic OwnerIntentRecorded chain used by the replay reduce bench."""

    state = product.genesis(_BENCH_GENESIS)
    events = []
    for index in range(1, count + 1):
        record = product.seal({
            "object_type": "owner-intent",
            "schema_version": "m1a-owner-intent-1",
            "id": f"INTENT-PERF-{index:04d}",
            "version": 1,
            "created_by_actor_id": "OWNER-LUCAS",
            "created_under_lease": None,
            "causation_id": f"CMD-PERF-{index:04d}",
            "correlation_id": "CORR-M1A",
            "created_logical_time": index,
            "payload": {
                "intent_text": f"perf replay intent {index:04d}",
                "source_kind": "owner-prompt",
                "source_digest": "f6abb8b64b9d1c555085b9c1b91a9175ee87092a7d1793d377389b2f37ea7c58",
                "privacy_policy_ref": dict(_BENCH_PRIVACY),
                "supersedes_ref": None,
            },
        })
        event = {
            "event_schema_version": "m1a-event-1",
            "event_id": f"EV-PERF-{index:04d}",
            "stream_id": state["stream_id"],
            "sequence": index,
            "previous_event_digest": state["last_event_digest"] if not events else events[-1]["content_digest"],
            "logical_time": index,
            "command_id": f"CMD-PERF-{index:04d}",
            "command_digest": "ab" * 32,
            "event_type": "OwnerIntentRecorded",
            "primary_record": record,
            "related_records": [],
        }
        event["state_delta_digest"] = product.digest({
            "event_type": event["event_type"],
            "primary_record": event["primary_record"],
            "related_records": event["related_records"],
        })
        events.append(product.seal(event))
    return state, events


def _duration(value: object, label: str, *, zero_ok: bool = False) -> float:
    """Refuse a duration that cannot bound a loop: every comparison with NaN is false."""
    if type(value) is not int and type(value) is not float:
        raise BenchError(f"{label} must be an int or a float")
    if not 0 <= value <= MAX_DURATION_MS / 1000 or not (value or zero_ok):
        raise BenchError(f"{label} must be {'at least 0' if zero_ok else 'positive'} "
                         f"and at most {MAX_DURATION_MS // 1000} seconds")
    return value


def _count(value: object, label: str) -> int:
    if type(value) is not int or value < 1:
        raise BenchError(f"{label} must be >= 1")
    return value


def _strict_json(text: str) -> object:
    """json.loads that refuses a repeated key (the last would hide the others), NaN and infinities."""
    def pairs(items):
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("a JSON object repeats a key")
        return out

    def constant(token):
        raise ValueError(f"{token} is not a JSON number")

    def number(token):
        value = float(token)
        return value if math.isfinite(value) else constant(token)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_float=number)


def load_workload() -> dict:
    try:
        if not stat.S_ISREG(os.lstat(WORKLOAD_PATH).st_mode):
            raise OSError("not a regular file")
        payload = _strict_json(WORKLOAD_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise BenchError(f"cannot read {WORKLOAD_PATH.name}: {exc}") from exc
    if not isinstance(payload, dict):
        raise BenchError("workload is not a JSON object")
    if not isinstance(payload.get("command_json"), str) or not payload["command_json"]:
        raise BenchError("workload command_json is missing")
    policies = payload.get("policies")
    if not isinstance(policies, list) or not policies:
        raise BenchError("workload policies are missing")
    return payload


def build_cases(product, workload: dict) -> list[tuple[str, object]]:
    document = _document()
    command_json = workload["command_json"]
    policies = workload["policies"]
    plan, tasks = _dag()

    def canonical_digest() -> None:
        digest = product.digest(document)
        if not isinstance(digest, str) or len(digest) != 64:
            raise RuntimeError("digest was not a sha256 hex string")

    def decode_command() -> None:
        decoded = product.decode(command_json)
        if decoded.get("command_type") != "record-owner-intent":
            raise RuntimeError("frozen command did not decode")

    def validate_policy() -> None:
        for policy in policies:
            product.validate_policy_fixture(policy)

    def validate_dag() -> None:
        error, _witness = product.validate_dag(plan, tasks)
        if error is not None:
            raise RuntimeError(error)

    genesis_state, replay_events = _replay_stream(product)

    def replay_reduce() -> None:
        state = genesis_state
        for event in replay_events:
            state = product.reduce(state, event)
        if state["last_event_sequence"] != len(replay_events):
            raise RuntimeError("replay reduce did not consume the frozen stream")

    return [
        ("canonical_digest", canonical_digest),
        ("decode_command", decode_command),
        ("validate_policy", validate_policy),
        ("validate_dag", validate_dag),
        ("replay_reduce", replay_reduce),
    ]


def _warmup(fn, warmup_s: float) -> None:
    deadline = time.perf_counter() + warmup_s
    while time.perf_counter() < deadline:
        fn()


def _positive_median(samples: list[float]) -> float:
    if not samples:
        raise BenchError("median requires at least one sample")
    for sample in samples:
        # An int beyond every float makes math.isfinite raise, so bound it by comparison.
        if (type(sample) is not int and type(sample) is not float) or not abs(sample) <= sys.float_info.max:
            raise BenchError("median requires finite samples")
    ordered = sorted(samples)
    mid = len(ordered) // 2
    median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
    if not math.isfinite(median) or median <= 0:
        raise BenchError("median must be finite and positive")
    return median


def _calibrate_iterations(fn, round_s: float) -> int:
    started = time.perf_counter()
    counted = 0
    while counted < 1 or (time.perf_counter() - started < min(0.01, round_s) and counted < 10000):
        fn()
        counted += 1
    per_call = (time.perf_counter() - started) / counted
    if per_call <= 0:
        per_call = 1e-9
    return max(1, min(20000, int(round_s / per_call)))


def _timed_call(fn, iterations: int) -> float:
    """Time ``iterations`` calls of ``fn``; re-enables GC afterward only if the caller had it on."""
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.perf_counter()
        for _index in range(iterations):
            fn()
        elapsed = time.perf_counter() - start
    finally:
        if was_enabled:
            gc.enable()
    return elapsed / iterations


def measure(fn, *, rounds: int, round_s: float, warmup_s: float) -> dict:
    """Median seconds per call. Warmup and GC pauses sit outside the samples."""
    _count(rounds, "rounds")
    _duration(round_s, "round_s")
    _duration(warmup_s, "warmup_s", zero_ok=True)
    _warmup(fn, warmup_s)
    iterations = _calibrate_iterations(fn, round_s)
    samples: list[float] = []
    for _ in range(rounds):
        gc.collect()
        samples.append(_timed_call(fn, iterations))
    return {
        "median_s": _positive_median(samples),
        "rounds": rounds,
        "iterations_per_round": iterations,
        "samples_s": samples,
    }


def _one_pass(base_fn, head_fn, *, rounds: int, base_iters: int, head_iters: int) -> tuple[list[float], list[float]]:
    base_samples: list[float] = []
    head_samples: list[float] = []
    for index in range(rounds):
        if index % 2 == 0:
            base_samples.append(_timed_call(base_fn, base_iters))
            head_samples.append(_timed_call(head_fn, head_iters))
        else:
            head_samples.append(_timed_call(head_fn, head_iters))
            base_samples.append(_timed_call(base_fn, base_iters))
    return base_samples, head_samples


def measure_pair(
    base_fn,
    head_fn,
    *,
    rounds: int,
    round_s: float,
    warmup_s: float,
    repeats: int = PAIRED_REPEATS,
) -> tuple[dict, dict]:
    """Interleave both sides. The reported time is the median of repeat medians."""
    if type(rounds) is not int or rounds < 2 or rounds % 2:
        raise BenchError("paired rounds must be an even number >= 2")
    _count(repeats, "repeats")
    _duration(round_s, "round_s")
    _duration(warmup_s, "warmup_s", zero_ok=True)
    for fn in (base_fn, head_fn):
        _warmup(fn, warmup_s)
    for _ in range(8):
        base_fn()
        head_fn()
    # Per-side counts keep each round near round_s, so a large regression on one
    # side cannot multiply the fast side's iteration count and blow the deadline.
    base_iters = _calibrate_iterations(base_fn, round_s)
    head_iters = _calibrate_iterations(head_fn, round_s)
    base_passes: list[float] = []
    head_passes: list[float] = []
    base_samples: list[float] = []
    head_samples: list[float] = []
    for _repeat in range(repeats):
        base_round, head_round = _one_pass(
            base_fn, head_fn, rounds=rounds, base_iters=base_iters, head_iters=head_iters,
        )
        base_passes.append(_positive_median(base_round))
        head_passes.append(_positive_median(head_round))
        base_samples.extend(base_round)
        head_samples.extend(head_round)
    return (
        {
            "median_s": _positive_median(base_passes),
            "pass_medians_s": base_passes,
            "samples_s": base_samples,
            "rounds": rounds,
            "repeats": repeats,
            "iterations_per_round": base_iters,
        },
        {
            "median_s": _positive_median(head_passes),
            "pass_medians_s": head_passes,
            "samples_s": head_samples,
            "rounds": rounds,
            "repeats": repeats,
            "iterations_per_round": head_iters,
        },
    )


def _report(root: Path, benchmarks: list[dict]) -> dict:
    return {
        "schema": SCHEMA,
        "provider_calls": 0,
        "python": sys.version.split()[0],
        "root": str(root),
        "workload": WORKLOAD_PATH.name,
        "benchmarks": benchmarks,
    }


def _check_cases(cases: list[tuple[str, object]]) -> None:
    for name, fn in cases:
        try:
            fn()
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - surface the kernel error and stop
            raise BenchError(f"{name} failed before timing: {exc}") from exc


def _load_cases(root: Path, workload: dict) -> list[tuple[str, object]]:
    """Import one tree's kernel and try each case once.

    The kernel is the code under test: a sys.exit(0) in it must read as a failed
    measurement, not end the harness with a green exit.
    """
    try:
        cases = build_cases(load_product(root), workload)
    except (Exception, SystemExit) as exc:  # noqa: BLE001
        raise BenchError(f"cannot load the planning kernel: {type(exc).__name__}: {exc}") from exc
    _check_cases(cases)
    return cases


@_restored_sys_path()
def run_paired(
    baseline_root: Path,
    candidate_root: Path,
    *,
    rounds: int = PAIRED_ROUNDS,
    repeats: int = PAIRED_REPEATS,
    round_s: float = PAIRED_ROUND_S,
    warmup_s: float = PAIRED_WARMUP_S,
    deadline_s: float = PAIRED_DEADLINE_S,
) -> tuple[dict, dict]:
    """Time the same workload on two trees in one process.

    Separate processes on a noisy host false-flag identical code. Alternating
    rounds keeps both kernels on the same CPU window.
    """
    _duration(deadline_s, "deadline_s")
    install_network_guard()
    started = time.perf_counter()
    baseline_root = baseline_root.resolve()
    candidate_root = candidate_root.resolve()
    for root in (baseline_root, candidate_root):
        if not (root / "scripts" / "v3" / "planning" / "validation" / "canonical.py").is_file():
            raise BenchError(f"{root} has no M1A planning kernel")
    workload = load_workload()
    # Capture baseline callables before the candidate import replaces sys.modules.
    baseline_cases = _load_cases(baseline_root, workload)
    candidate_cases = _load_cases(candidate_root, workload)
    if [name for name, _fn in baseline_cases] != [name for name, _fn in candidate_cases]:
        raise BenchError("baseline and candidate benchmark names differ")
    base_rows = []
    head_rows = []
    for (name, base_fn), (_head_name, head_fn) in zip(baseline_cases, candidate_cases):
        if time.perf_counter() - started > deadline_s:
            raise BenchError(f"paired benchmark exceeded {deadline_s:.0f}s")
        try:
            base_sample, head_sample = measure_pair(
                base_fn, head_fn,
                rounds=rounds, repeats=repeats, round_s=round_s, warmup_s=warmup_s,
            )
        except BenchError:
            raise
        except (Exception, SystemExit) as exc:  # noqa: BLE001
            raise BenchError(f"{name} failed during timing: {exc}") from exc
        base_rows.append({"name": name, "unit": "s/op", **base_sample})
        head_rows.append({"name": name, "unit": "s/op", **head_sample})
    return _report(baseline_root, base_rows), _report(candidate_root, head_rows)


@_restored_sys_path()
def run_suite(
    root: Path,
    *,
    rounds: int = DEFAULT_ROUNDS,
    round_s: float = DEFAULT_ROUND_MS / 1000,
    warmup_s: float = DEFAULT_WARMUP_MS / 1000,
) -> dict:
    install_network_guard()
    root = root.resolve()
    if not (root / "scripts" / "v3" / "planning" / "validation" / "canonical.py").is_file():
        raise BenchError(f"{root} has no M1A planning kernel")
    cases = _load_cases(root, load_workload())
    benchmarks = []
    for name, fn in cases:
        try:
            sample = measure(fn, rounds=rounds, round_s=round_s, warmup_s=warmup_s)
        except BenchError:
            raise
        except (Exception, SystemExit) as exc:  # noqa: BLE001
            raise BenchError(f"{name} failed during timing: {exc}") from exc
        benchmarks.append({"name": name, "unit": "s/op", **sample})
    return _report(root, benchmarks)


def write_report(path: Path, text: str) -> None:
    """Replace path in one step: a reader sees the old report or the new one, never a part."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(mode):  # a link's target, a FIFO or a device is not ours to replace
            raise OSError(f"{path} is not a regular file")
    pending = path.with_name(f".{path.name}.{os.urandom(8).hex()}.tmp")
    try:
        with open(pending, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(pending, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(pending)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HARNESS_ROOT, help="tree whose kernel is timed")
    parser.add_argument("--out", type=Path, help="write the JSON report here")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--round-ms", type=float, default=DEFAULT_ROUND_MS)
    parser.add_argument("--warmup-ms", type=float, default=DEFAULT_WARMUP_MS)
    args = parser.parse_args(argv)
    if not (0 < args.round_ms <= MAX_DURATION_MS and 0 <= args.warmup_ms <= MAX_DURATION_MS):
        raise SystemExit("round-ms must be positive and warmup-ms must be >= 0, "
                         f"both finite and at most {MAX_DURATION_MS} ms")
    try:
        report = run_suite(
            args.root,
            rounds=args.rounds,
            round_s=args.round_ms / 1000,
            warmup_s=args.warmup_ms / 1000,
        )
    except BenchError as exc:
        print(f"PERF_BENCH_FAIL: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(report, indent=2, allow_nan=False) + "\n"
    if args.out:
        write_report(args.out, text)
    else:
        sys.stdout.write(text)
    for row in report["benchmarks"]:
        print(
            f"PERF_BENCH name={row['name']} median_s={row['median_s']:.9f} "
            f"rounds={row['rounds']} iters={row['iterations_per_round']}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"PERF_BENCH_FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
