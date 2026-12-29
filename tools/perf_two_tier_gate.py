"""Offline Wave 3B performance gates. Ratios are fractions, not percentages.

The CLI prints a JSON decision and returns 0 for pass, 1 for a failed gate
or 2 for malformed input. Use '-' to read a report from standard input.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import json
import math
import operator
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval.scorecard import sequential_savi

E_PERF_T1_INSTR_REGRESSION = "E_PERF_T1_INSTR_REGRESSION"
E_PERF_T1_SYSCALL_DELTA = "E_PERF_T1_SYSCALL_DELTA"
E_PERF_T2_REGRESSION = "E_PERF_T2_REGRESSION"
E_PERF_T2_EFFECT_TOO_SMALL = "E_PERF_T2_EFFECT_TOO_SMALL"
E_PERF_UNDERPOWERED_NO_CLAIM = "E_PERF_UNDERPOWERED_NO_CLAIM"
E_PERF_T2_UNPINNED_RUNNER = "E_PERF_T2_UNPINNED_RUNNER"
E_SAVI_BANNED_ESTIMATOR = "E_SAVI_BANNED_ESTIMATOR"
E_PERF_RING_THROUGHPUT = "E_PERF_RING_THROUGHPUT"
E_PERF_RING_RTT = "E_PERF_RING_RTT"
E_PERF_JCS = "E_PERF_JCS"
E_PERF_ED25519 = "E_PERF_ED25519"
E_PERF_HASH = "E_PERF_HASH"
E_PERF_LZ4 = "E_PERF_LZ4"
E_PERF_O1_DISPATCH = "E_PERF_O1_DISPATCH"
E_PERF_O2_EXT_LOAD = "E_PERF_O2_EXT_LOAD"

HOT_SYSCALLS = frozenset({
    "read", "write", "openat", "close", "mmap", "munmap", "mprotect", "sendmsg", "recvmsg", "ioctl",
})


class PerfGateError(RuntimeError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(f"{code}: {detail}")


def _guard():
    try:
        sequential_savi.assert_no_banned_estimators()
    except sequential_savi.BannedEstimatorError as exc:
        raise PerfGateError(E_SAVI_BANNED_ESTIMATOR, "estimator check failed") from exc


if __name__ != "__main__":
    _guard()


def _decision(code=None, **details):
    return {"ok": code is None, "code": code, **details}


def _number(value):
    return (type(value) is int and abs(value) <= sys.float_info.max) or (
        type(value) is float and math.isfinite(value)
    )


def _ratio(value):
    from fractions import Fraction
    return Fraction(value) if type(value) is int else Fraction(str(value))


def _common_units(a, b):
    if all(type(x) is int for side in (a, b) for x in side):
        return a, b, 1
    values = [_ratio(x) for side in (a, b) for x in side]
    scale = math.lcm(*(x.denominator for x in values))
    units = [x.numerator * (scale // x.denominator) for x in values]
    if scale > sys.float_info.max or max(map(abs, units)) > (1 << 51):
        return a, b, 1
    return units[:len(a)], units[len(a):], scale


def _instructions(base, head, limit):
    if not isinstance(base, Mapping) or not isinstance(head, Mapping) or not head:
        raise ValueError("expected benchmark maps and at least one head measurement")
    if not _number(limit) or limit < 0:
        raise ValueError("invalid regression limit")
    for data in (base, head):
        for key, count in data.items():
            if not isinstance(key, str) or not key.strip() or not _number(count) or count <= 0:
                raise ValueError(f"invalid measurement for {key!r}")
    exact_limit = _ratio(limit)
    exact_deltas = {k: _ratio(head[k]) / _ratio(base[k]) - 1 for k in sorted(base.keys() & head.keys())}
    deltas = {}
    for k, ratio in exact_deltas.items():
        try:
            val = float(ratio)
        except OverflowError as exc:
            raise ValueError(f"derived delta overflow for {k!r}") from exc
        if not math.isfinite(val):
            raise ValueError(f"derived delta overflow for {k!r}")
        deltas[k] = val
    missing = sorted(base.keys() - head.keys())
    regressions = [k for k, ratio in exact_deltas.items() if ratio > exact_limit]
    code = E_PERF_T1_INSTR_REGRESSION if regressions or missing else None
    return _decision(code, deltas=deltas, regressions=regressions, missing=missing,
                     exempt_new=sorted(head.keys() - base.keys()))


def evaluate_t1_gungraun(base_ir, head_ir, *, max_regression=0.02):
    return _instructions(base_ir, head_ir, max_regression)


def evaluate_t1_codspeed(base_ops, head_ops, *, max_regression=0.02):
    """Compare the number of operations per invocation (lower is better)."""
    return _instructions(base_ops, head_ops, max_regression)


def parse_gungraun(text):
    """Read one Gungraun 0.20 summary per line from --output-format=json."""
    counts = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        summary = _loads_unique(line)
        try:
            if not isinstance(summary, Mapping):
                raise ValueError("expected JSON object")
            name = summary["function_name"]
            if type(name) is not str or not name.strip() or name in counts or summary["version"] != "7":
                raise ValueError("duplicate benchmark or unsupported summary schema")
            profile, = (p for p in summary["profiles"] if isinstance(p, Mapping) and p.get("tool") == "Callgrind")
            value = profile["data"]["total"]["metrics"]["Ir"]["values"]["new"]
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed Gungraun summary") from exc
        if not _number(value) or value <= 0:
            raise ValueError(f"invalid instruction count for {name!r}")
        counts[name] = value
    if not counts:
        raise ValueError("no Callgrind summaries")
    return counts


_STRACE_FLOAT = re.compile(r"\d+(?:\.\d+)?")
_STRACE_SYSCALL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASCII_WS = " \t\r\n\f\v"


def parse_strace_summary(text):
    """Read calls, not errors, from strace -c -f (the errors column can be blank)."""
    counts = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] == "strace:" or line.lstrip().startswith("strace:"):
            continue
        if all(set(f) <= {"-"} for f in fields) or fields[-1] in ("syscall", "total"):
            continue
        if (len(fields) not in (5, 6)
                or not _STRACE_FLOAT.fullmatch(fields[0])
                or not _STRACE_FLOAT.fullmatch(fields[1])
                or not (fields[2].isascii() and fields[2].isdigit())
                or not (fields[3].isascii() and fields[3].isdigit())
                or (len(fields) == 6 and not (fields[4].isascii() and fields[4].isdigit()))
                or not _STRACE_SYSCALL.fullmatch(fields[-1])
                or fields[-1] in counts):
            raise ValueError(f"invalid strace row: {line}")
        counts[fields[-1]] = int(fields[3])
    if not counts:
        raise ValueError("empty strace summary")
    return counts


def _syscalls(run):
    if isinstance(run, str):
        run = parse_strace_summary(run)
    if (not isinstance(run, Mapping)
            or any(type(k) is not str or not k.strip() or type(v) is not int or v < 0 for k, v in run.items())):
        raise ValueError("expected nonnegative syscall counts")
    return run


def evaluate_t1_strace(base_runs, head_runs):
    """Confirm a changed count vector in two of the first three paired runs."""
    if not base_runs or len(base_runs) != len(head_runs):
        raise ValueError("expected paired strace runs")
    changes = []
    for base, head in zip(base_runs, head_runs):
        base, head = _syscalls(base), _syscalls(head)
        diff = {k: head.get(k, 0) - base.get(k, 0) for k in sorted(HOT_SYSCALLS)
                if head.get(k, 0) != base.get(k, 0)}
        changes.append(diff)
        if (len(changes) == 1 and not diff) or len(changes) == 3:
            break
    changed = sum(map(bool, changes))
    failed = changed >= 2 or (changed == 1 and len(changes) < 3)
    return _decision(E_PERF_T1_SYSCALL_DELTA if failed else None,
                     k=len(changes), changed=changed, deltas=changes)


def _parse_cpuset(raw) -> set[int] | None:
    if not isinstance(raw, str) or not raw.isascii():
        return None
    cpus = set()
    for part in raw.strip(_ASCII_WS).split(","):
        # Bound decimal conversion to five digits even with leading zeros.
        bounds = re.fullmatch(r"0*([0-9]{1,5})(?:-0*([0-9]{1,5}))?", part)
        if bounds is None:
            return None
        lo = int(bounds[1])
        hi = int(bounds[2]) if bounds[2] is not None else lo
        if hi < lo or hi > 65535 or hi - lo > 4096:
            return None
        cpus.update(range(lo, hi + 1))
    return cpus or None


def _parse_taskset_cpus(raw) -> set[int] | None:
    """Decode a hexadecimal taskset mask, with CPU 0 in the least significant bit."""
    if not isinstance(raw, str) or not raw.isascii():
        return None
    text = raw.strip(_ASCII_WS)
    if "," in text:
        # Linux prints 32-bit words most significant first. Only the first may be short.
        groups = text.split(",", 2048)
        if len(groups) > 2048:
            return None
        for index, group in enumerate(groups):
            if (index and len(group) != 8) or not re.fullmatch(r"[0-9a-fA-F]{1,8}", group):
                return None
        mask = int("".join(groups), 16)
    else:
        if text.startswith(("0x", "0X")):
            text = text[2:]
        if not re.fullmatch(r"[0-9a-fA-F]{1,16384}", text):
            return None
        mask = int(text, 16)
    if mask <= 0:
        return None
    if mask.bit_count() > 128:
        return {i for i, bit in enumerate(bin(mask)[:1:-1]) if bit == "1"}
    cpus = set()
    while mask:
        lsb = mask & -mask
        cpus.add(lsb.bit_length() - 1)
        mask ^= lsb
    return cpus


def verify_runner_attestation(attestation):
    a = attestation if isinstance(attestation, Mapping) else {}
    cpuset_cpus = _parse_cpuset(a.get("cgroup_v2_cpuset"))
    mask_cpus = _parse_taskset_cpus(a.get("taskset_mask"))
    valid = (
        cpuset_cpus is not None
        and mask_cpus is not None
        and mask_cpus <= cpuset_cpus
        and a.get("governor") == "performance"
        and a.get("smt_sibling_idle") is True
        and a.get("interleaved_ab_ba") is True
        and type(a.get("order_seed")) is int
    )
    return _decision(None if valid else E_PERF_T2_UNPINNED_RUNNER, results_discarded=not valid)


def _confidence_sequence(test):
    """Invert the two-sided e-process at this look, in original measurement units.

    SAVI's delta_mde bisects safe_t_two_sided_closed(delta * sqrt(n), n, g)
    at 1/alpha. Substituting delta = abs(dbar - mu) / s gives both endpoints.
    An unreachable boundary leaves every shift admissible, even if s is zero.
    """
    if not math.isfinite(test.mde_delta):
        return -math.inf, math.inf
    radius = test.mde_delta * test.s
    return test.dbar - radius, test.dbar + radius


def _validate_t2_samples(base_samples, head_samples, min_k=10, max_k=20):
    if any(not isinstance(side, Sequence) or isinstance(side, (str, bytes, bytearray))
           for side in (base_samples, head_samples)):
        raise ValueError("expected paired sample arrays")
    n = len(base_samples)
    if (type(min_k) is not int or type(max_k) is not int
            or not 2 <= min_k <= n <= max_k <= 20 or n != len(head_samples)):
        raise ValueError("invalid number of paired samples")
    for name, samples in (("baseline", base_samples), ("candidate", head_samples)):
        if any(not _number(x) or x <= 0 for x in samples):
            raise ValueError(f"relative shift undefined: {name} samples must be finite and positive")
    return n


def evaluate_t2_samples(base_samples, head_samples, *, attestation, aa_mde_rel, alpha=0.05,
                        hl_rel_min=0.15, require_claim=False, lower_is_better=True, min_k=10, max_k=20):
    """Evaluate paired trials against a relative MDE from the runner's 24h A/A calibration."""
    _guard()
    runner = verify_runner_attestation(attestation)
    if not runner["ok"]:
        return {**runner, "claim_recorded": False}
    n = _validate_t2_samples(base_samples, head_samples, min_k, max_k)
    if (not _number(alpha) or not 0 < alpha < 1 or not _number(hl_rel_min) or hl_rel_min < 0
            or not _number(aa_mde_rel) or aa_mde_rel < 0
            or type(lower_is_better) is not bool or type(require_claim) is not bool):
        raise ValueError("invalid T2 configuration")

    # Negate both latency series to preserve the absolute baseline median.
    direction = -1 if lower_is_better else 1
    score_a = [direction * x for x in base_samples]
    score_b = [direction * x for x in head_samples]
    score_a, score_b, scale = _common_units(score_a, score_b)
    test = sequential_savi.safe_t_test(score_a, score_b, alpha=alpha, hl_rel_min=hl_rel_min)
    low, high = _confidence_sequence(test)
    if math.isfinite(test.mde_delta):
        low, high = low / scale, high / scale
        if not (math.isfinite(low) and math.isfinite(high)):
            raise ValueError("derived confidence sequence overflowed")
    hl = test.hl / scale
    if not math.isfinite(hl):
        raise ValueError("derived Hodges-Lehmann shift overflowed")
    excludes = low > 0.0 or high < 0.0
    # Positive signs in the rollback monitor represent a worse candidate.
    monitor = sequential_savi.ErtcMonitor(mode="paired", alpha_roll=alpha)
    monitor.consume_diffs([(a > b) - (a < b) for a, b in zip(score_a, score_b)], stop_on_cross=False)
    threshold = 1 / alpha
    rel = test.hl_rel
    code = banner = None
    claim = False
    if test.e_minus >= threshold:
        code = E_PERF_T2_REGRESSION
    elif aa_mde_rel > hl_rel_min or (n >= max_k and max(test.e_plus, test.e_minus) < threshold):
        banner = "UNDERPOWERED -- NO CLAIM"
        if require_claim:
            code = E_PERF_UNDERPOWERED_NO_CLAIM
    elif rel is None:
        raise ValueError("relative shift undefined for this baseline")
    elif abs(rel) < aa_mde_rel:
        banner = "NOISE: observed shift below MDE"
        if require_claim:
            code = E_PERF_T2_EFFECT_TOO_SMALL
    elif aa_mde_rel <= hl_rel_min and test.e_plus >= threshold and excludes and rel >= hl_rel_min:
        claim = True
    elif require_claim:
        code = E_PERF_T2_EFFECT_TOO_SMALL if test.e_plus >= threshold else E_PERF_UNDERPOWERED_NO_CLAIM
    return _decision(code, k=n, results_discarded=False, claim_recorded=claim, banner=banner,
                     e_plus=test.e_plus, e_minus=test.e_minus, e_two_sided=test.e_two_sided,
                     cs_low=low, cs_high=high, cs_excludes_zero=excludes, hl=hl, hl_rel=rel,
                     ertc_crossed=monitor.crossed, ertc_e=monitor.e_value, aa_mde_rel=aa_mde_rel)


# Binding Wave 3B Sections 3.4 and 1.2.2. Each dispatch pair is (pure ms, native ms).
_O1_CEILINGS = {
    "linux.p50": (1.0, 0.5), "linux.p95": (3.0, 1.5), "linux.p99": (5.0, 2.5),
    "windows.p50": (1.5, 0.8), "windows.p95": (4.0, 2.0), "windows.p99": (6.0, 3.0),
}
_SLO_OPS = {">=": operator.ge, "<=": operator.le, "<": operator.lt}
SLO_SPECS = {
    "H1-a": {"code": E_PERF_RING_THROUGHPUT, "op": ">=", "bound": 1_500_000.0, "unit": "frames/s"},
    "H1-a.gbps": {"code": E_PERF_RING_THROUGHPUT, "op": ">=", "bound": 6.0, "unit": "GB/s"},
    "H1-b": {"code": E_PERF_RING_THROUGHPUT, "op": ">=", "bound": 1_000_000.0, "unit": "frames/s"},
    "H1-b.gbps": {"code": E_PERF_RING_THROUGHPUT, "op": ">=", "bound": 4.0, "unit": "GB/s"},
    "H2": {"code": E_PERF_RING_RTT, "op": "<", "bound": 1.2, "unit": "us"},
    "H3-a": {"code": E_PERF_JCS, "op": "<=", "bound": 15.0, "unit": "us"},
    "H3-a.speedup": {"code": E_PERF_JCS, "op": ">=", "bound": 10.0, "unit": "x"},
    "H3-b": {"code": E_PERF_JCS, "op": "<=", "bound": 5.0, "unit": "us"},
    "H4": {"code": E_PERF_ED25519, "op": "<=", "bound": 45.0, "unit": "us"},
    "H5": {"code": E_PERF_HASH, "op": ">=", "bound": 7.5, "unit": "GB/s"},
    "H5.crc32c": {"code": E_PERF_HASH, "op": ">=", "bound": 20.0, "unit": "GB/s"},
    "H6": {"code": E_PERF_LZ4, "op": "<=", "bound": 0.02, "unit": "rel_regression"},
    **{f"O1-{mode}.{suffix}": {"code": E_PERF_O1_DISPATCH, "op": "<=", "bound": bound, "unit": "ms"}
       for suffix, pair in _O1_CEILINGS.items() for mode, bound in zip("ab", pair)},
    "O2": {"code": E_PERF_O2_EXT_LOAD, "op": "<=", "bound": 10.0, "unit": "ms"},
}
SLO_CODES = {name: spec["code"] for name, spec in SLO_SPECS.items()}


def evaluate_slos(metrics):
    """Check all objectives against the pinned bounds and paired dispatch timings.

    Each ID maps to a finite measurement or {"value": measurement} (optional matching "unit").
    Reports supplying "min" or "max" bounds are rejected fail-closed.
    """
    if not isinstance(metrics, Mapping):
        raise ValueError("expected a mapping of SLO IDs to measurements")
    failures = []
    values = {}
    for name, spec in SLO_SPECS.items():
        code, op, target, unit = spec["code"], spec["op"], spec["bound"], spec["unit"]
        if name not in metrics:
            failures.append({"slo": name, "code": code, "reason": "missing"})
            continue
        row = metrics[name]
        if isinstance(row, Mapping):
            if "min" in row or "max" in row or not set(row).issubset({"value", "unit"}):
                failures.append({"slo": name, "code": code, "reason": "caller_bounds_forbidden"})
                continue
            if "unit" in row and row["unit"] != unit:
                failures.append({"slo": name, "code": code, "reason": "unit_mismatch"})
                continue
            value = row.get("value")
        else:
            value = row
        min_allowed = -1.0 if unit == "rel_regression" else 0.0
        if not _number(value) or value < min_allowed:
            failures.append({"slo": name, "code": code, "reason": "invalid"})
            continue
        values[name] = value
        if not _SLO_OPS[op](value, target):
            failures.append({"slo": name, "code": code, "value": value, "op": op, "bound": target})
    for suffix in _O1_CEILINGS:
        native, pure = f"O1-b.{suffix}", f"O1-a.{suffix}"
        if native in values and pure in values and values[native] >= values[pure]:
            failures.append({"slo": native, "code": E_PERF_O1_DISPATCH, "reason": "native_not_faster_than_pure"})
    return _decision(failures[0]["code"] if failures else None, failures=failures)


def _loads_unique(text):
    def hook(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key: {k}")
            out[k] = v
        return out

    def bad_const(token):
        raise ValueError(f"non-finite JSON constant: {token}")

    def finite_float(token):
        val = float(token)
        if not math.isfinite(val):
            raise ValueError(f"non-finite float: {token}")
        return val

    return json.loads(text, object_pairs_hook=hook, parse_constant=bad_const, parse_float=finite_float)


def _read(path):
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


def _run(args):
    if args.gate == "strace":
        return evaluate_t1_strace([_read(p) for p in args.base], [_read(p) for p in args.head])
    if args.gate == "gungraun":
        parse = parse_gungraun if args.json_lines else _loads_unique
        return evaluate_t1_gungraun(parse(_read(args.base)), parse(_read(args.head)))
    if args.gate == "codspeed":
        return evaluate_t1_codspeed(_loads_unique(_read(args.base)), _loads_unique(_read(args.head)))
    report = _loads_unique(_read(args.report))
    if not isinstance(report, dict):
        raise ValueError("expected a JSON object")
    if args.gate == "slos":
        return evaluate_slos(report)
    result = evaluate_t2_samples(report.get("base_samples"), report.get("head_samples"),
                                 attestation=report.get("attestation"), aa_mde_rel=report.get("aa_mde_rel"),
                                 lower_is_better=report.get("lower_is_better", True),
                                 require_claim=args.require_claim)
    # Runner refusal skips evaluation, but supplied CLI samples must still be valid.
    if result["results_discarded"] and ("base_samples" in report or "head_samples" in report):
        _validate_t2_samples(report.get("base_samples"), report.get("head_samples"))
    if result["ok"]:
        slos = evaluate_slos(report["metrics"] if "metrics" in report else {})
        if not slos["ok"]:
            return {**result, **slos, "claim_recorded": False}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    gates = parser.add_subparsers(dest="gate", required=True)
    for name in ("gungraun", "codspeed"):
        sub = gates.add_parser(name, help="compare JSON maps of benchmark names to counts")
        sub.add_argument("base")
        sub.add_argument("head")
        if name == "gungraun":
            sub.add_argument("--json-lines", action="store_true", help="read native runner output")
    trace = gates.add_parser("strace", help="compare paired strace -c -f reports")
    trace.add_argument("--base", nargs="+", required=True)
    trace.add_argument("--head", nargs="+", required=True)
    t2 = gates.add_parser("t2", help="assess an attested paired sample report")
    t2.add_argument("report", help="JSON with base_samples, head_samples, attestation, aa_mde_rel and metrics")
    t2.add_argument("--require-claim", action="store_true")
    gates.add_parser("slos", help="check all SLO measurements and bounds").add_argument("report")
    args = parser.parse_args(argv)
    try:
        decision = _run(args)
        print(json.dumps(decision, allow_nan=False, sort_keys=True))
        return 0 if decision["ok"] else 1
    except PerfGateError as exc:
        print(json.dumps(_decision(exc.code)))
        return 1
    except (KeyError, OSError, TypeError, ValueError, OverflowError, RecursionError, sequential_savi.SaviError) as exc:
        print(f"invalid gate input: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    try:
        _guard()
    except PerfGateError as exc:
        print(json.dumps(_decision(exc.code)))
        sys.exit(1)
    sys.exit(main())
