"""The 120 Hz frame oracle (CSL-238, W1.2, candidate): a gate over frame evidence, read from files only.

It reads two files:

- a results file of the ``ui_e2e_receipt.v1`` harness (``daemon/evidence_ui_harness.py``, #760), as its
  legs write it: one JSON object per line. Its records are validated and its bytes hashed; the schema and its
  ``SCHEMA_SHA256`` are not touched, and nothing is added to it;
- a separate ``hz120.frames.v1`` sidecar, a JSON object that binds those exact results bytes::

      {"schema": "hz120.frames.v1", "results_schema": "ui_e2e_receipt.v1",
       "results_sha256": "<sha256 of the results file's bytes>", "period_ns": 8333333, "budget_ops": 2048,
       "attempts": 1200, "late": 3, "skipped": 1, "frame_ops": [412, 388, ...]}

  ``frame_ops`` holds the ops of the latest frames (at most ``attempts`` of them, at least one).

The gate passes only when all three hold:

1. the 99th percentile (nearest rank) of ``frame_ops`` is at most ``budget_ops``; the mean is reported, never
   gated on;
2. frames over ``budget_ops`` are at most 1% of ``frame_ops``;
3. ``(late + skipped) / (attempts + skipped)`` is at most 5%.

Exit codes (``evaluate(...).code`` and ``main``): 0 the gate passes; 1 a gate failed or the data is invalid (an
unreadable results file, a digest that does not match, a malformed sidecar, a period that is not 120 Hz); 2 the
frame evidence is missing (no sidecar file, or a sidecar with no frames). A usage error of ``main`` is 1.

Usage: ``python -m recursion_core.tui.frame_oracle RESULTS FRAMES [--json]``. Standard library only; it opens
the two files it is given and nothing else, and makes no network call.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import re
import stat
import sys
from fractions import Fraction
from pathlib import Path
from typing import NamedTuple

from recursion_core.tui.frame_budget import SLOT_NS_120HZ

FRAMES_SCHEMA = "hz120.frames.v1"
RESULTS_SCHEMA = "ui_e2e_receipt.v1"
PASS, FAIL, MISSING = 0, 1, 2
OVER_BUDGET_PERCENT = 1  # frames over budget, at most this percent
LATE_PERCENT = 5  # (late + skipped) / (attempts + skipped), at most this percent
_COUNTS = ("budget_ops", "attempts", "late", "skipped")
MAX_BYTES = 16 * 1024 * 1024
MAX_COUNT = 10**18
_COUNTER_KEYS = frozenset(("console_errors", "page_errors", "unhandled_rejections", "csp_violations",
                           "d48_blocked_requests", "axe_critical_serious"))
_LATENCY_KEYS = frozenset(("desktop_stop_confirm_p95", "gui_stop_under_load_max", "pty_resize_max",
                           "pty_stop_prompt_p95"))


class Verdict(NamedTuple):
    code: int
    reasons: tuple[str, ...]
    stats: dict


def p99(values: list[int]) -> int:
    """The 99th percentile by nearest rank: the value at rank ceil(0.99 * n)."""

    if not values:
        raise ValueError("p99 requires at least one value")
    ranked = sorted(values)
    return ranked[(99 * len(ranked) + 99) // 100 - 1]


def _count(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_COUNT


def _constant(value: str):
    raise ValueError(f"non-finite JSON constant: {value}")


def _pairs(items: list) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _json(raw: bytes):
    return json.loads(raw.decode("utf-8"), parse_constant=_constant, object_pairs_hook=_pairs)


def _results_valid(raw: bytes) -> bool:
    # Leg records are JSON lines, not the assembled receipt. Require their check
    # fields and reject any explicit schema that disagrees with the sidecar.
    if len(raw) > MAX_BYTES or not raw.strip():
        return False
    seen = False
    try:
        for line in raw.splitlines():
            item = _json(line)
            if not isinstance(item, dict) or item.get("schema", RESULTS_SCHEMA) != RESULTS_SCHEMA:
                return False
            for name, keys in (("counters", _COUNTER_KEYS), ("latency", _LATENCY_KEYS)):
                if name in item:
                    values = item[name]
                    if (not isinstance(values, dict) or not values or values.keys() - keys
                            or not all(_count(v) and v <= 9007199254740991 for v in values.values())):
                        return False
            if "engine" in item and item["engine"] not in ("chromium", "webkit", "pty", "plain", "conpty", "contract"):
                return False
            if "id" not in item:
                if not (item.keys() & {"counters", "latency"}) or item.keys() - {
                        "schema", "engine", "counters", "latency"}:
                    return False
                continue
            if not isinstance(item.get("id"), str) or not re.fullmatch(r"U[1-4][.][0-9]{1,2}", item["id"]):
                return False
            if item.get("verdict") not in ("PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE"):
                return False
            if not _count(item.get("ms")) or item["ms"] > 9007199254740991:
                return False
            if "word" in item and (not isinstance(item["word"], str)
                                   or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["word"])):
                return False
            if item.keys() - {"schema", "id", "verdict", "ms", "engine", "word", "counters", "latency"}:
                return False
            seen = True
    except (ValueError, RecursionError):
        return False
    return seen


class _EvidencePath:
    """Check the file type when open asks for the native path, before any blocking read."""

    def __init__(self, path: str):
        self.path = Path(path)

    def __fspath__(self) -> str:
        if not stat.S_ISREG(self.path.stat().st_mode):
            raise OSError("expected a regular evidence file")
        return str(self.path)


def _read_bytes(path: str) -> bytes | None:
    try:
        with open(_EvidencePath(path), "rb") as f:
            return f.read(MAX_BYTES + 1)
    except (OSError, ValueError):
        return None


def make_sidecar(stats: dict, results: bytes) -> dict:
    """A ``hz120.frames.v1`` sidecar from ``FrameScheduler.stats()``, bound to the exact results bytes."""

    return {"schema": FRAMES_SCHEMA, "results_schema": RESULTS_SCHEMA,
            "results_sha256": hashlib.sha256(results).hexdigest(), "period_ns": stats["period_ns"],
            "budget_ops": stats["budget_ops"], "attempts": stats["attempts"], "late": stats["late"],
            "skipped": stats["skipped"], "frame_ops": list(stats["frame_ops"])}


def judge(sidecar: object, results: bytes) -> Verdict:
    """The gate over a parsed sidecar and the results bytes it must bind."""

    if not isinstance(sidecar, dict):
        return Verdict(FAIL, ("invalid: the sidecar is not a JSON object",), {})
    frames = sidecar.get("frame_ops")
    bad = []
    if not _results_valid(results):
        bad.append("invalid: results are not valid ui_e2e_receipt.v1 leg records")
    if sidecar.get("schema") != FRAMES_SCHEMA:
        bad.append(f"invalid: schema is not {FRAMES_SCHEMA}")
    if sidecar.get("results_schema") != RESULTS_SCHEMA:
        bad.append(f"invalid: results_schema is not {RESULTS_SCHEMA}")
    if sidecar.get("results_sha256") != hashlib.sha256(results).hexdigest():
        bad.append("invalid: results_sha256 does not match the results file's bytes")
    if type(sidecar.get("period_ns")) is not int or sidecar.get("period_ns") != SLOT_NS_120HZ:
        bad.append(f"invalid: period_ns is not {SLOT_NS_120HZ} (120 Hz)")
    bad += [f"invalid: {name} is not a whole number, 0 or more" for name in _COUNTS if not _count(sidecar.get(name))]
    if frames is not None and (not isinstance(frames, list) or not all(_count(v) for v in frames)):
        bad.append("invalid: frame_ops is not a list of whole numbers, 0 or more")
    if bad:
        return Verdict(FAIL, tuple(bad), {})
    budget, attempts, late, skipped = (sidecar[name] for name in _COUNTS)
    if budget <= 0:
        return Verdict(FAIL, ("invalid: budget_ops is 0",), {})
    if frames is None or frames == [] or attempts == 0:
        return Verdict(MISSING, ("missing: the sidecar holds no frames",), {})
    if len(frames) > attempts or late > attempts:
        return Verdict(FAIL, ("invalid: more frames or late frames than attempts",), {})
    ops = frames
    observed = p99(ops)
    over = sum(1 for v in ops if v > budget)
    stats = {"frames": len(ops), "p99_ops": p99(ops), "mean_ops": float(Fraction(sum(ops), len(ops))), "budget_ops": budget,
             "over_budget": over, "attempts": attempts, "late": late, "skipped": skipped}
    reasons = []
    if observed > budget:
        reasons.append(f"gate: p99 ops {observed} is over the budget {budget}")
    if over * 100 > OVER_BUDGET_PERCENT * len(ops):
        reasons.append(f"gate: {over} of {len(ops)} frames are over the budget (more than {OVER_BUDGET_PERCENT}%)")
    if (late + skipped) * 100 > LATE_PERCENT * (attempts + skipped):
        reasons.append(f"gate: late {late} + skipped {skipped} of {attempts + skipped} slots is more than "
                       f"{LATE_PERCENT}%")
    return Verdict(FAIL if reasons else PASS, tuple(reasons), stats)


def evaluate(results_path: str, frames_path: str) -> Verdict:
    """The gate over the two files."""

    raw = _read_bytes(frames_path)
    if raw is None:
        return Verdict(MISSING, ("missing: no frame evidence (the sidecar cannot be read)",), {})
    results = _read_bytes(results_path)
    if results is None:
        return Verdict(FAIL, ("invalid: the results file cannot be read, so nothing binds the frames",), {})
    if len(raw) > MAX_BYTES or len(results) > MAX_BYTES:
        return Verdict(FAIL, ("invalid: evidence exceeds the byte limit",), {})
    try:
        sidecar = _json(raw)
    except (ValueError, RecursionError):
        return Verdict(FAIL, ("invalid: the sidecar is not JSON",), {})
    return judge(sidecar, results)


def _write_line(stream, text: str) -> None:
    try:
        stream.write(text + "\n")
        stream.flush()
    except OSError as exc:
        windows_pipe = sys.platform == "win32" and exc.errno in (errno.EPIPE, errno.EINVAL)
        if not isinstance(exc, BrokenPipeError) and not windows_pipe:
            raise
        if stream is sys.stdout:
            # Only term.py may import os in this package. Use the platform's null device.
            sys.stdout = open("nul" if sys.platform == "win32" else "/dev/null", "w")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="frame_oracle", description="The 120 Hz frame gate.")
    parser.add_argument("results", help="the ui_e2e_receipt.v1 results file (JSON lines)")
    parser.add_argument("frames", help="the hz120.frames.v1 sidecar")
    parser.add_argument("--json", action="store_true", help="print the verdict as one JSON object")
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:  # argparse exits 2 on a usage error; 2 here means missing frame evidence
        return PASS if stop.code == 0 else FAIL
    verdict = evaluate(args.results, args.frames)
    word = {PASS: "PASS", FAIL: "FAIL", MISSING: "MISSING"}[verdict.code]
    if args.json:
        text = json.dumps({"code": verdict.code, "verdict": word, "reasons": list(verdict.reasons),
                           "stats": verdict.stats}, sort_keys=True)
    else:
        text = f"frame_oracle: {word}" + "".join(f"\n  {r}" for r in verdict.reasons)
    _write_line(sys.stdout, text)
    return verdict.code


if __name__ == "__main__":
    sys.exit(main())
