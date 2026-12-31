"""The pre-registered plan: a strict schema, an HMAC signature, an exclusive create, and the receipt audit.

A plan names the arms, the tasks, k, every primary attempt (the full arms x tasks x 0..k-1 product, no
more and no less), every allowed rerun with its reason, the comparisons, alpha and the bootstrap settings.
``write_plan`` creates the file with ``O_CREAT | O_EXCL`` and ``fsync``: a plan is written once, before any
run, and is never overwritten. ``audit`` refuses a receipt set that misses a planned primary, adds an
unplanned one, repeats one, or holds a rerun the plan does not name with the same explicit reason.

``EXAMPLE_FIXTURE_KEY`` is a published example key for offline conformance fixtures only. It proves
nothing about who signed: a real scorecard needs a key held by its publisher.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
from fractions import Fraction
from types import SimpleNamespace

from eval import record
from eval.competition.receipt import canonical_json, validate_receipt
from eval.competition.supervisor import derive_seed

PLAN_SCHEMA = "recursion-competition-plan/1"
EXAMPLE_FIXTURE_KEY = b"offline-conformance-fixture-key/not-a-production-signing-key"
EXAMPLE_KEY_ID = "offline-fixture-example"
SIGNATURE_ALG = "hmac-sha256"
PLAN_KEYS = ("schema", "plan_id", "arms", "tasks", "k", "primary_attempts", "reruns", "comparisons", "alpha",
             "bootstrap", "disclaimer")
RECEIPT_KEYS = ("schema", "marker", "arm", "policy", "suite", "task_id", "task_digest", "recipe_digest",
                "attempt_index", "attempt_kind", "rerun_reason", "turn_cap", "time_ms", "attribution", "run_id",
                "seed", "status", "error", "passed", "agent_claim", "turns_used", "elapsed_ms", "cost_micros")
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_FRACTION = re.compile(r"[0-9]{1,64}/[1-9][0-9]{0,63}")  # bounded: int() refuses very long digit strings
_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_DEPTH = 32
_MAX_INT_BITS = 256


class PlanError(ValueError):
    """The plan does not fit the strict schema; the message is the reason code."""


class AuditError(ValueError):
    """The receipts do not match the plan; the message is the reason code."""


def plain_copy(value, depth: int = 0):
    """A private copy of a JSON value. ValueError unless every part has an exact JSON type, a finite number
    and a str key: a subclass can show a check one content and its later reader another."""
    kind = type(value)
    if value is None or kind is bool or kind is str:
        return value
    if kind is int and value.bit_length() <= _MAX_INT_BITS or kind is float and math.isfinite(value):
        return value
    if depth < _MAX_DEPTH:
        if kind is list:
            return [plain_copy(item, depth + 1) for item in value]
        if kind is dict and all(type(name) is str for name in value):
            return {name: plain_copy(item, depth + 1) for name, item in value.items()}
    raise ValueError("not_plain_json")


def _is_plain(value) -> bool:
    try:
        plain_copy(value)
    except ValueError:
        return False
    return True


def _key_usable(key, key_id) -> bool:
    """HMAC takes an empty key, and anyone can sign with that."""
    return type(key) is bytes and key != b"" and type(key_id) is str and key_id != ""


def _body(doc: dict) -> bytes:
    body = {key: value for key, value in doc.items() if key != "signature"}
    body["signature"] = {k: doc["signature"][k] for k in ("alg", "key_id")}
    return canonical_json(body)


def sign(doc: dict, key: bytes, key_id: str = EXAMPLE_KEY_ID) -> dict:
    """A signed private copy of ``doc``: a later change to the caller's document cannot reach it."""
    if type(doc) is not dict or not _key_usable(key, key_id):
        raise ValueError("unsignable")
    doc = {**plain_copy(doc), "signature": {"alg": SIGNATURE_ALG, "key_id": key_id}}
    mac = hmac.new(key, _body(doc), hashlib.sha256).hexdigest()
    return {**{k: v for k, v in doc.items() if k != "signature"},
            "signature": {"alg": SIGNATURE_ALG, "key_id": key_id, "value": mac}}


def signature_ok(doc: dict, key: bytes, key_id: str = EXAMPLE_KEY_ID) -> bool:
    if type(doc) is not dict or not _key_usable(key, key_id) or not _is_plain(doc):
        return False
    signature = doc.get("signature")
    if not isinstance(signature, dict) or sorted(signature) != ["alg", "key_id", "value"]:
        return False
    if signature["alg"] != SIGNATURE_ALG or not isinstance(signature["value"], str):
        return False
    if signature["key_id"] != key_id or re.fullmatch(r"[0-9a-f]{64}", signature["value"]) is None:
        return False
    expected = hmac.new(key, _body(doc), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature["value"])


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise PlanError(code)


def _is_int(value, low: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def attempt_key(entry: dict) -> tuple:
    return (entry["arm"], entry["suite"], entry["task_id"], entry["attempt_index"])


def _valid_attempt(entry: dict) -> bool:
    return (_is_int(entry.get("attempt_index"), 0)
            and all(isinstance(entry.get(field), str) for field in ("arm", "suite", "task_id")))


def validate_plan(plan) -> dict:
    """The plan if it fits the strict schema; PlanError naming the first misfit otherwise."""
    _need(type(plan) is dict, "plan_not_object")
    _need(_is_plain(plan), "plan_not_plain_json")
    body = {key: value for key, value in plan.items() if key != "signature"}
    _need(sorted(body) == sorted(PLAN_KEYS), "plan_keys")
    _need(plan["schema"] == PLAN_SCHEMA, "plan_schema")
    _need(isinstance(plan["plan_id"], str) and _NAME.fullmatch(plan["plan_id"]) is not None, "plan_id")
    arms = plan["arms"]
    _need(isinstance(arms, list) and len(arms) >= 2 and len(set(map(str, arms))) == len(arms), "arms")
    _need(all(isinstance(arm, str) and _NAME.fullmatch(arm) for arm in arms), "arms")
    tasks = plan["tasks"]
    _need(isinstance(tasks, list) and tasks, "tasks")
    for task in tasks:
        _need(isinstance(task, dict) and sorted(task) == ["recipe_digest", "suite", "task_digest", "task_id"],
              "task_keys")
        _need(isinstance(task["suite"], str) and _NAME.fullmatch(task["suite"]) is not None, "task_keys")
        _need(isinstance(task["task_id"], str) and _NAME.fullmatch(task["task_id"]) is not None, "task_keys")
        _need(isinstance(task["task_digest"], str) and _HEX64.fullmatch(task["task_digest"]) is not None,
              "task_digest")
        _need(isinstance(task["recipe_digest"], str) and _HEX64.fullmatch(task["recipe_digest"]) is not None,
              "recipe_digest")
    _need(len({(t["suite"], t["task_id"]) for t in tasks}) == len(tasks), "task_duplicate")
    _need(_is_int(plan["k"], 1), "k")
    primaries = plan["primary_attempts"]
    _need(isinstance(primaries, list), "primary_attempts")
    for entry in primaries:
        _need(isinstance(entry, dict) and sorted(entry) == ["arm", "attempt_index", "suite", "task_id"],
              "primary_attempt_keys")
        _need(_valid_attempt(entry), "primary_attempt_keys")
    planned = {attempt_key(entry) for entry in primaries}
    _need(len(planned) == len(primaries), "primary_attempt_duplicate")
    # Unique members of a finite product cover it exactly when the cardinalities agree.
    arm_ids = set(arms)
    task_ids = {(t["suite"], t["task_id"]) for t in tasks}
    _need(len(planned) >= len(arms) * len(tasks) * plan["k"], "primary_attempt_missing")
    _need(all(a in arm_ids and (s, t) in task_ids and i < plan["k"] for a, s, t, i in planned),
          "primary_attempt_unplanned")
    reruns = plan["reruns"]
    _need(isinstance(reruns, list), "reruns")
    for entry in reruns:
        _need(isinstance(entry, dict) and sorted(entry) == ["arm", "attempt_index", "reason", "suite", "task_id"],
              "rerun_keys")
        _need(isinstance(entry["reason"], str) and entry["reason"].strip() != "", "rerun_reason_missing")
        _need(_valid_attempt(entry) and attempt_key(entry) in planned, "rerun_unplanned_attempt")
    _need(len({attempt_key(e) for e in reruns}) == len(reruns), "rerun_duplicate")
    comparisons = plan["comparisons"]
    _need(isinstance(comparisons, list) and comparisons, "comparisons")
    for pair in comparisons:
        _need(isinstance(pair, list) and len(pair) == 2 and pair[0] != pair[1]
              and all(isinstance(a, str) and a in arm_ids for a in pair), "comparison")
    _need(len({tuple(pair) for pair in comparisons}) == len(comparisons), "comparison_duplicate")
    _need(isinstance(plan["alpha"], str) and _FRACTION.fullmatch(plan["alpha"]) is not None, "alpha")
    _need(0 < Fraction(plan["alpha"]) < 1, "alpha")
    boot = plan["bootstrap"]
    _need(isinstance(boot, dict) and sorted(boot) == ["level", "resamples", "seed"], "bootstrap")
    _need(_is_int(boot["resamples"], 1) and boot["resamples"] <= 100000, "bootstrap_resamples")
    _need(isinstance(boot["seed"], str) and re.fullmatch(r"(?:[0-9a-f]{2}){8,32}", boot["seed"]) is not None,
          "bootstrap_seed")
    _need(isinstance(boot["level"], str) and _FRACTION.fullmatch(boot["level"]) is not None
          and 0 < Fraction(boot["level"]) < 1, "bootstrap_level")
    _need(isinstance(plan["disclaimer"], str) and plan["disclaimer"].strip() != "", "disclaimer")
    return plan


def _task_row(entry) -> dict:
    if isinstance(entry, dict):
        _need(set(entry) == {"suite", "task_id", "task_digest", "recipe_digest"}, "task_keys")
        return dict(entry)
    if all(hasattr(entry, attr) for attr in ("suite", "id", "digest", "recipe_digest")):
        return {"suite": entry.suite, "task_id": entry.id, "task_digest": entry.digest(),
                "recipe_digest": entry.recipe_digest}
    if isinstance(entry, (tuple, list)) and len(entry) == 4:
        suite, task_id, task_digest, recipe_digest = entry
        return {"suite": suite, "task_id": task_id, "task_digest": task_digest, "recipe_digest": recipe_digest}
    raise PlanError("task_keys")


def make_plan(plan_id: str, arms, tasks, k: int, *, reruns=(), comparisons=None, alpha: str = "1/20",
              resamples: int = 400, seed: str = "00c0ffee00c0ffee", level: str = "19/20") -> dict:
    """A plan with the full primary product and pinned task digests listed."""
    _need(_is_int(k, 1), "k")
    _need(not isinstance(arms, (str, bytes)), "arms")
    arms = list(arms)
    _need(len(arms) >= 2, "arms")
    if comparisons is None:
        comparisons = [[arms[1], arms[0]]]
    pairs = []
    for pair in comparisons:
        _need(isinstance(pair, (list, tuple)), "comparison")
        pairs.append(list(pair))
    reruns = list(reruns)
    _need(all(isinstance(entry, dict) for entry in reruns), "rerun_keys")
    task_rows = [_task_row(entry) for entry in tasks]
    primaries = [{"arm": arm, "suite": t["suite"], "task_id": t["task_id"], "attempt_index": index}
                 for arm in arms for t in task_rows for index in range(k)]
    plan = {"schema": PLAN_SCHEMA, "plan_id": plan_id, "arms": arms, "tasks": task_rows, "k": k,
            "primary_attempts": primaries, "reruns": [dict(entry) for entry in reruns],
            "comparisons": pairs, "alpha": alpha,
            "bootstrap": {"resamples": resamples, "seed": seed, "level": level},
            "disclaimer": "offline conformance fixture plan; no public benchmark score is claimed"}
    return validate_plan(plan)


def write_plan(path, plan: dict, key: bytes, key_id: str = EXAMPLE_KEY_ID) -> dict:
    """Validate, sign and create the plan file exactly once (O_CREAT | O_EXCL, then fsync)."""
    signed = sign(validate_plan(plan), key, key_id)
    data = canonical_json(signed) + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags, 0o644)
    directory = None
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("plan write made no progress")
            view = view[written:]
        os.fsync(fd)
        # Windows cannot open directories for fsync; the file itself is flushed above.
        if os.name != "nt":
            directory = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | os.O_DIRECTORY)
            os.fsync(directory)
    except BaseException:
        # Close before unlinking on Windows. Never remove a different file at the same name.
        try:
            created = os.fstat(fd)
        finally:
            os.close(fd)
        try:
            if os.path.samestat(created, os.stat(path, follow_symlinks=False)):
                os.unlink(path)
        except FileNotFoundError:
            pass
        raise
    else:
        os.close(fd)
    finally:
        if directory is not None:
            os.close(directory)
    return signed


def load_signed_plan(data: bytes, key: bytes, key_id: str = EXAMPLE_KEY_ID) -> dict:
    _need(type(data) is bytes, "plan_json")
    try:
        plan = record.loads(data.decode("ascii"))
    except (ValueError, RecursionError):
        raise PlanError("plan_json") from None
    if not isinstance(plan, dict) or not signature_ok(plan, key, key_id):
        raise PlanError("plan_signature")
    return validate_plan(plan)


def primary_outcomes(plan: dict, receipts) -> dict:
    """Check coverage even for the projected rows used by comparison_rows."""
    planned = {attempt_key(entry) for entry in plan["primary_attempts"]}
    outcomes = {}
    for row in receipts:
        if (type(row) is not dict or not _is_plain(row) or not _valid_attempt(row)
                or type(row.get("passed")) is not bool):
            raise AuditError("receipt_semantics")
        if row.get("attempt_kind") == "rerun":
            continue
        if row.get("attempt_kind") != "primary":
            raise AuditError("attempt_kind")
        key = attempt_key(row)
        if key in outcomes:
            raise AuditError("primary_duplicate")
        outcomes[key] = row["passed"]
    if planned - outcomes.keys():
        raise AuditError("primary_missing")
    if outcomes.keys() - planned:
        raise AuditError("primary_unplanned")
    return outcomes


def audit(plan: dict, receipts) -> None:
    """Refuse receipts that do not match the plan exactly (AuditError with the reason code)."""
    validate_plan(plan)
    receipts = list(receipts)
    for receipt in receipts:
        if type(receipt) is not dict or set(receipt) != set(RECEIPT_KEYS):
            raise AuditError("receipt_keys")
    primary_outcomes(plan, receipts)
    allowed = {attempt_key(entry): entry["reason"] for entry in plan["reruns"]}
    seen = set()
    for receipt in receipts:
        if receipt["attempt_kind"] == "primary":
            if receipt["rerun_reason"] is not None:
                raise AuditError("primary_with_rerun_reason")
            continue
        reason = receipt["rerun_reason"]
        if not isinstance(reason, str) or not reason.strip():
            raise AuditError("rerun_reason_missing")
        key = attempt_key(receipt)
        if allowed.get(key) != reason or key in seen:
            raise AuditError("rerun_not_preregistered")
        seen.add(key)
    expected_digests = {(t["suite"], t["task_id"]): (t["task_digest"], t["recipe_digest"]) for t in plan["tasks"]}
    budgets = {}
    for receipt in receipts:
        try:
            validate_receipt(receipt)
        except (ValueError, TypeError) as err:
            raise AuditError("receipt_semantics") from err
        # The supervisor charges a timeout its whole budget; a shorter one would improve the arm's p99.
        if receipt["status"] == "timeout" and receipt["elapsed_ms"] < receipt["time_ms"]:
            raise AuditError("receipt_semantics")
        identity = (receipt["suite"], receipt["task_id"])
        pair = (receipt["task_digest"], receipt["recipe_digest"])
        if expected_digests.get(identity) != pair:
            raise AuditError("receipt_digest_mismatch")
        budget = (receipt["turn_cap"], receipt["time_ms"])
        if budgets.setdefault(identity, budget) != budget:
            raise AuditError("receipt_budget_mismatch")
        task = SimpleNamespace(suite=identity[0], id=identity[1], recipe_digest=pair[1])
        expected = f"{derive_seed(task, receipt['attempt_index'], 'primary'):016x}"
        if receipt["seed"] != expected or receipt["run_id"] != expected:
            raise AuditError("receipt_attempt_mismatch")
