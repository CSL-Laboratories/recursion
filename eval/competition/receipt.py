"""Canonical receipts, their domain-separated Merkle root, and the exact scores computed from them.

* Canonical JSON: sorted keys, no spaces, ASCII only, no NaN; the same bytes on every OS and runtime.
* Merkle tree (RFC 6962 split): leaf ``SHA-256(0x00 || receipt)``, node ``SHA-256(0x01 || left || right)``,
  root ``SHA-256(0x02 || leaf_count as 8 bytes big-endian || tree head)``; the empty tree's head is
  ``SHA-256("")``.
* pass@k is the unbiased estimator ``1 - C(n - c, k) / C(n, k)`` in exact ``Fraction`` arithmetic: the
  numerator counts the ways to draw k failures, never the passes.
* p99 is the nearest rank: the value at 1-based rank ``ceil(99 n / 100)`` of the sorted list, an integer
  index, never an interpolation.
* cost per success is every attempt's cost, failures included, over the number of successes.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from fractions import Fraction

LEAF = b"\x00"
NODE = b"\x01"
ROOT = b"\x02"


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def fraction_text(value) -> str:
    """A Fraction as ``numerator/denominator`` (``3/1`` for 3), or ``none``."""
    if value is None:
        return "none"
    value = Fraction(value)
    return f"{value.numerator}/{value.denominator}"


def _tree_head(hashes: list) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    split = 1 << ((len(hashes) - 1).bit_length() - 1)  # the largest power of two below the count
    return hashlib.sha256(NODE + _tree_head(hashes[:split]) + _tree_head(hashes[split:])).digest()


def merkle_root(receipts) -> str:
    leaves = [hashlib.sha256(LEAF + canonical_json(receipt)).digest() for receipt in receipts]
    head = _tree_head(leaves) if leaves else hashlib.sha256(b"").digest()
    return hashlib.sha256(ROOT + len(leaves).to_bytes(8, "big") + head).hexdigest()


def pass_at_k(n: int, c: int, k: int) -> Fraction:
    """Unbiased pass@k for one task with n attempts of which c passed."""
    for name, value in (("n", n), ("c", c), ("k", k)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative int")
    if not 1 <= k <= n or c > n:
        raise ValueError("need 1 <= k <= n and c <= n")
    if n - c < k:
        return Fraction(1)
    return 1 - Fraction(math.comb(n - c, k), math.comb(n, k))


def mean_pass_at_k(counts, k: int) -> Fraction:
    """The suite's pass@k: the mean over tasks of each task's pass@k; ``counts`` is [(n, c), ...]."""
    counts = list(counts)
    if not counts:
        raise ValueError("no tasks")
    return sum((pass_at_k(n, c, k) for n, c in counts), Fraction(0)) / len(counts)


def nearest_rank(values, pct: int):
    """The nearest-rank percentile: the value at 1-based rank ceil(pct * n / 100) of the sorted values."""
    ordered = sorted(values)
    if not ordered or isinstance(pct, bool) or not isinstance(pct, int) or not 1 <= pct <= 100:
        raise ValueError("need values and an int pct in 1..100")
    rank = (pct * len(ordered) + 99) // 100
    return ordered[rank - 1]


def p99(values):
    return nearest_rank(values, 99)


def validate_receipt(r: dict) -> None:
    """Reject malformed observations before any aggregation or table generation."""
    from eval.competition import OFFLINE_FIXTURE_MARKER, attribution
    from eval.competition.task_protocol import SUITES

    def need(ok):
        if not ok:
            raise ValueError("receipt_semantics")

    need(r["schema"] == "recursion-competition-receipt/1" and r["marker"] == OFFLINE_FIXTURE_MARKER)
    for field in ("arm", "policy", "task_id"):
        need(isinstance(r[field], str) and bool(r[field]) and r[field].isascii())
    need(r["suite"] in SUITES)
    for field, size in (("task_digest", 64), ("recipe_digest", 64), ("run_id", 16), ("seed", 16)):
        need(isinstance(r[field], str) and re.fullmatch(r"[0-9a-f]{%d}" % size, r[field]) is not None)
    for field in ("attempt_index", "turns_used", "elapsed_ms", "cost_micros", "turn_cap", "time_ms"):
        need(type(r[field]) is int and r[field] >= (1 if field in ("turn_cap", "time_ms") else 0))
    need(r["turns_used"] <= r["turn_cap"])
    need(r["status"] != "turn_cap" or r["turns_used"] == r["turn_cap"])
    need(r["attempt_kind"] in ("primary", "rerun"))
    need(r["rerun_reason"] is None if r["attempt_kind"] == "primary" else
         isinstance(r["rerun_reason"], str) and bool(r["rerun_reason"].strip()))
    need(type(r["passed"]) is bool and (r["agent_claim"] is None or type(r["agent_claim"]) is bool))
    need(r["status"] in ("finished", "turn_cap", "timeout", "infra_error"))
    need(not r["passed"] or r["status"] in ("finished", "turn_cap"))
    need(isinstance(r["error"], str) and bool(r["error"]) if r["status"] == "infra_error" else
         r["error"] is None)
    need(r["status"] in ("timeout", "infra_error") or r["elapsed_ms"] <= r["time_ms"])
    a = r["attribution"]
    need(isinstance(a, dict) and set(a) == {"label", "replays", "rules_version", "source"})
    need(type(a["rules_version"]) is int and a["rules_version"] == attribution.RULES_VERSION)
    if r["passed"]:
        need(a["label"] is None and a["replays"] is None and a["source"] == "not_needed")
    else:
        need(a["label"] in attribution.LABELS and a["source"] in ("local", "local_fallback", "telemetry"))
        need(isinstance(a["replays"], dict) and set(a["replays"]) == set(attribution.REPLAYS))
        need(all(v is None or type(v) is bool for v in a["replays"].values()))
        if a["source"] != "telemetry":
            primary = None if r["status"] == "infra_error" else r["passed"]
            need(a["label"] == attribution.label_from({"primary": primary, **a["replays"]}))


def cost_per_success(receipts):
    """Total cost of every attempt (failed ones included) over the number of passes; None with no pass."""
    receipts = list(receipts)
    if any(type(r["cost_micros"]) is not int or r["cost_micros"] < 0 for r in receipts):
        raise ValueError("invalid_cost")
    total = sum(receipt["cost_micros"] for receipt in receipts)
    successes = sum(1 for receipt in receipts if receipt["passed"] is True)
    if successes == 0:
        return None
    return Fraction(total, successes)


SUMMARY_COLUMNS = ("arm", "suite", "tasks", "attempts", "passes", "pass_at_1", "pass_at_k", "k", "p99_ms",
                   "cost_per_success", "env_flakiness", "harness_tool", "context_bloat", "model_reasoning",
                   "unknown")


def summary_rows(receipts) -> list:
    """One row per (arm, suite) plus an ``all`` row per arm, from primary receipts only, sorted."""
    primaries = [r for r in receipts if r["attempt_kind"] == "primary"]
    groups = {}
    for receipt in primaries:
        for suite in (receipt["suite"], "all"):
            groups.setdefault((receipt["arm"], suite), []).append(receipt)
    rows = []
    for (arm, suite), group in sorted(groups.items()):
        per_task = {}
        for receipt in group:
            per_task.setdefault((receipt["suite"], receipt["task_id"]), []).append(receipt["passed"] is True)
        counts = [(len(flags), sum(flags)) for _key, flags in sorted(per_task.items())]
        k = min(n for n, _c in counts)
        labels = [r["attribution"]["label"] for r in group]
        rows.append({"arm": arm, "suite": suite, "tasks": len(counts), "attempts": len(group),
                     "passes": sum(c for _n, c in counts), "pass_at_1": fraction_text(mean_pass_at_k(counts, 1)),
                     "pass_at_k": fraction_text(mean_pass_at_k(counts, k)), "k": k,
                     "p99_ms": p99([r["elapsed_ms"] for r in group]),
                     "cost_per_success": fraction_text(cost_per_success(group)),
                     **{label: labels.count(label) for label in SUMMARY_COLUMNS[10:]}})
    return rows
