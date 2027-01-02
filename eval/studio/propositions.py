"""Sealed system propositions and their exact rational scores.

A ``SystemProposition`` states, before any sample is drawn, which model is tested on which tasks, how
many attempts each task gets and what value of which metric would support the claim. Its seal is the
SHA-256 of a domain tag and the canonical JSON of every other field. ``write_once`` publishes it under
a name that must not exist yet, and ``load`` refuses a file whose bytes are not exactly what that seal
covers. The seal is a content hash, not a signature: whoever can replace the file can also seal a new
one, so a caller who recorded the seal elsewhere passes it as ``expected_seal``.

Scores are ``fractions.Fraction`` from end to end, using the frozen calculator ``eval/passk.py``:

* ``pass_at_1`` is c / n.
* ``pass_hat_k`` is C(c, k) / C(n, k), the protocol's unbiased estimate that k trials all pass.
* ``pass_hat_k_plugin`` is (c / n)^k. It is biased upward for k > 1 and is reported beside the
  unbiased value, under its own name, so the two are never mistaken for each other.
* ``pass_at_k`` is 1 - C(n - c, k) / C(n, k), the unbiased estimate that any of k trials passes.

n is always the planned number of attempts. A failed, timed out, errored or quarantined attempt stays
in n. An attempt with no sample at all makes its task and the whole proposition ``UNDECIDED``.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from fractions import Fraction
from pathlib import Path

from eval.competition.receipt import canonical_json, fraction_text
from eval.passk import Counts, pass_at_1, pass_at_k, pass_hat_k
from eval.record import loads

SCHEMA = "csl-system-proposition/1"
SCORE_SCHEMA = "csl-studio-score/1"
SEAL_DOMAIN = b"csl-system-proposition/1\x00"

E_PROPOSITION_TAMPERED = "E_PROPOSITION_TAMPERED"
E_PROPOSITION_INVALID = "E_PROPOSITION_INVALID"
E_PROPOSITION_EXISTS = "E_PROPOSITION_EXISTS"
E_SAMPLE_INVALID = "E_SAMPLE_INVALID"

SUPPORTED, NOT_SUPPORTED, UNDECIDED = "SUPPORTED", "NOT_SUPPORTED", "UNDECIDED"

PASS, FAIL, TIMEOUT, ERROR, QUARANTINED = "pass", "fail", "timeout", "error", "quarantined"
OUTCOMES = (PASS, FAIL, TIMEOUT, ERROR, QUARANTINED)

METRICS = ("pass_at_1", "pass_hat_k", "pass_hat_k_plugin", "pass_at_k")
DECIMAL_PLACES = 6
MAX_TASKS, MAX_ATTEMPTS, MAX_FILE_BYTES = 4096, 1024, 1 << 20

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FRACTION = re.compile(r"(0|[1-9][0-9]{0,17})/([1-9][0-9]{0,17})")
_TEXT = re.compile(r"[ -~]{1,2000}")


class PropositionError(RuntimeError):
    """A typed refusal; ``code`` is stable."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


def _need(ok: bool, detail: str) -> None:
    if not ok:
        raise PropositionError(E_PROPOSITION_INVALID, detail)


def _matches(pattern: re.Pattern, value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


@dataclass(frozen=True, slots=True)
class SystemProposition:
    """One claim about one model on one suite, fixed before the run."""

    proposition_id: str
    claim: str
    model_id: str
    suite_sha256: str
    task_ids: tuple[str, ...]
    attempts: int
    k: int
    threshold: Fraction
    metric: str = "pass_hat_k"
    schema: str = SCHEMA
    seal: str = field(init=False)

    def __post_init__(self) -> None:
        _need(self.schema == SCHEMA, "schema")
        for name in ("proposition_id", "model_id"):
            _need(_matches(_ID, getattr(self, name)), name)
        _need(_matches(_TEXT, self.claim), "claim must be 1 to 2000 printable ASCII characters")
        _need(_matches(_SHA256, self.suite_sha256), "suite_sha256")
        tasks = self.task_ids
        _need(type(tasks) is tuple and 1 <= len(tasks) <= MAX_TASKS and all(_matches(_ID, t) for t in tasks),
              "task_ids must be a tuple of task ids")
        _need(list(tasks) == sorted(set(tasks)), "task_ids must be unique and sorted")
        _need(_whole(self.attempts, 1, MAX_ATTEMPTS), "attempts")
        _need(_whole(self.k, 1, self.attempts), "k must be from 1 to attempts")
        _need(type(self.metric) is str and self.metric in METRICS, "metric")
        _need(type(self.threshold) is Fraction and 0 <= self.threshold <= 1, "threshold must be a Fraction in [0, 1]")
        _need(_matches(_FRACTION, fraction_text(self.threshold)), "threshold has too many digits")
        object.__setattr__(self, "seal", self.compute_seal())

    def body(self) -> dict:
        """Every sealed field as plain JSON values. The threshold is exact text, never a float."""
        return {
            "schema": self.schema,
            "proposition_id": self.proposition_id,
            "claim": self.claim,
            "model_id": self.model_id,
            "suite_sha256": self.suite_sha256,
            "task_ids": list(self.task_ids),
            "attempts": self.attempts,
            "k": self.k,
            "threshold": fraction_text(self.threshold),
            "metric": self.metric,
        }

    def compute_seal(self) -> str:
        return hashlib.sha256(SEAL_DOMAIN + canonical_json(self.body())).hexdigest()

    def verify(self, expected_seal: str | None = None) -> SystemProposition:
        """Refuse an object changed after it was sealed, or one that is not the sealed one expected."""
        try:
            current = self.compute_seal()
        except (TypeError, ValueError, AttributeError, RecursionError):
            raise PropositionError(E_PROPOSITION_TAMPERED, "a field no longer has its sealed type") from None
        if not (_matches(_SHA256, self.seal) and hmac.compare_digest(current, self.seal)):
            raise PropositionError(E_PROPOSITION_TAMPERED, "the fields do not match the seal")
        if expected_seal is not None and expected_seal != current:
            raise PropositionError(E_PROPOSITION_TAMPERED, "not the proposition with the expected seal")
        return self

    def to_dict(self) -> dict:
        self.verify()
        return {**self.body(), "seal": self.seal}

    def to_bytes(self) -> bytes:
        return canonical_json(self.to_dict()) + b"\n"

    @classmethod
    def from_bytes(cls, raw: bytes, *, expected_seal: str | None = None) -> SystemProposition:
        """Rebuild a proposition from its stored bytes, or refuse them. Any difference counts as tampering."""
        try:
            data = loads(raw.decode("ascii"))
            if type(data) is not dict or set(data) != {item.name for item in fields(cls)}:
                raise ValueError("fields")
            seal = data.pop("seal")
            if not _matches(_FRACTION, data["threshold"]) or type(data["task_ids"]) is not list:
                raise ValueError("threshold or task_ids")
            data["threshold"], data["task_ids"] = Fraction(data["threshold"]), tuple(data["task_ids"])
            rebuilt = cls(**data)
        except (ValueError, TypeError, AttributeError, PropositionError) as exc:
            raise PropositionError(E_PROPOSITION_TAMPERED, f"unreadable proposition ({exc})") from None
        if seal != rebuilt.seal:
            raise PropositionError(E_PROPOSITION_TAMPERED, "the stored seal does not match the stored fields")
        if rebuilt.to_bytes() != raw:
            raise PropositionError(E_PROPOSITION_TAMPERED, "the stored bytes are not the canonical form")
        return rebuilt.verify(expected_seal)

    def write_once(self, path: str | os.PathLike[str]) -> Path:
        """Publish the sealed bytes at ``path`` whole, or not at all. An existing name is never replaced."""
        return write_bytes_once(path, self.to_bytes())

    @classmethod
    def load(cls, path: str | os.PathLike[str], *, expected_seal: str | None = None) -> SystemProposition:
        return cls.from_bytes(read_regular_file(path), expected_seal=expected_seal)


def write_bytes_once(path: str | os.PathLike[str], payload: bytes) -> Path:
    """Write a synced temporary file exclusively, then give it its final name without replacing anything."""
    final = Path(path)
    part = final.with_name(f".{final.name}.{secrets.token_hex(8)}.part")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with open(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            # Each call refuses an existing target on its own system. POSIX rename would replace it.
            (os.rename if os.name == "nt" else os.link)(part, final)
        except FileExistsError:
            raise PropositionError(E_PROPOSITION_EXISTS, f"{final.name} already exists") from None
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(part)
    if os.name != "nt":
        folder = os.open(final.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    return final


def read_regular_file(path: str | os.PathLike[str]) -> bytes:
    """Read one bounded regular file, never through a symbolic link, a FIFO or a device."""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise PropositionError(E_PROPOSITION_TAMPERED, "not a regular file")
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    with open(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise PropositionError(E_PROPOSITION_TAMPERED, "not a regular file")
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise PropositionError(E_PROPOSITION_TAMPERED, "larger than any proposition")
    return raw


@dataclass(frozen=True, slots=True)
class Sample:
    """The outcome of one attempt. ``attempt`` counts from 0."""

    task_id: str
    attempt: int
    outcome: str

    def __post_init__(self) -> None:
        if (type(self.task_id) is not str or type(self.attempt) is not int or type(self.outcome) is not str
                or self.outcome not in OUTCOMES):
            raise PropositionError(E_SAMPLE_INVALID, "expected a task id, an int attempt and a known outcome")


def rounded_decimal(value: Fraction, places: int = DECIMAL_PLACES) -> str:
    """``value`` (never negative) to a fixed number of places, half to even, in integer arithmetic only."""
    whole, rest = divmod(round(value * 10 ** places), 10 ** places)
    return f"{whole}." + str(rest).rjust(places, "0")


def dual(value: Fraction | None) -> dict | None:
    """One value twice: the exact rational and its rounded decimal. None stays None, never 0."""
    return None if value is None else {"exact": fraction_text(value), "decimal": rounded_decimal(value)}


def metric_values(counts: Counts, k: int) -> dict[str, Fraction]:
    """Every metric for one task whose planned attempts all have a sample."""
    first = pass_at_1(counts)
    return {"pass_at_1": first, "pass_hat_k": pass_hat_k(counts, k), "pass_hat_k_plugin": first ** k,
            "pass_at_k": pass_at_k(counts, k)}


def _tally(proposition: SystemProposition, samples: Iterable[Sample]) -> dict[str, dict[int, str]]:
    seen: dict[str, dict[int, str]] = {task_id: {} for task_id in proposition.task_ids}
    for sample in samples:
        if type(sample) is not Sample or sample.task_id not in seen:
            raise PropositionError(E_SAMPLE_INVALID, "a sample of no task in the proposition")
        rows = seen[sample.task_id]
        if not 0 <= sample.attempt < proposition.attempts:
            raise PropositionError(E_SAMPLE_INVALID, f"{sample.task_id}: attempt {sample.attempt} was not planned")
        if sample.attempt in rows:  # a second result for one attempt would be a hidden retry
            raise PropositionError(E_SAMPLE_INVALID, f"{sample.task_id}: attempt {sample.attempt} appears twice")
        rows[sample.attempt] = sample.outcome
    return seen


def score(proposition: SystemProposition, samples: Iterable[Sample]) -> dict:
    """Score samples against a sealed proposition. The order of ``samples`` never matters."""
    proposition.verify()
    planned, k = proposition.attempts, proposition.k
    tasks, per_task, incomplete = [], [], []
    for task_id, rows in _tally(proposition, samples).items():
        outcomes = list(rows.values())
        passed, missing = outcomes.count(PASS), planned - len(rows)
        # An incomplete task has no value: counting its missing attempts either way would be a guess.
        values = None if missing else metric_values(Counts(planned, passed), k)
        if values is None:
            incomplete.append(task_id)
        else:
            per_task.append(values)
        tasks.append({
            "task_id": task_id,
            "planned": planned,
            "observed": len(rows),
            "missing": missing,
            "passed": passed,
            "outcomes": {name: outcomes.count(name) for name in OUTCOMES},
            "metrics": {name: dual(None if values is None else values[name]) for name in METRICS},
        })
    suite: dict[str, Fraction | None] = {
        name: None if incomplete else sum((v[name] for v in per_task), Fraction(0)) / len(per_task)
        for name in METRICS
    }
    decided = suite[proposition.metric]
    if decided is None:
        verdict = UNDECIDED
    else:
        verdict = SUPPORTED if decided >= proposition.threshold else NOT_SUPPORTED
    return {
        "schema": SCORE_SCHEMA,
        "proposition_seal": proposition.seal,
        "verdict": verdict,
        "metric": proposition.metric,
        "k": k,
        "threshold": dual(proposition.threshold),
        "value": dual(decided),
        "incomplete_tasks": incomplete,
        "totals": {name: sum(task[name] for task in tasks) for name in ("planned", "observed", "missing", "passed")},
        "suite": {name: dual(value) for name, value in suite.items()},
        "tasks": tasks,
    }
