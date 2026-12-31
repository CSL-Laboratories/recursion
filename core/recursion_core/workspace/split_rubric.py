"""CoT-stripped split-rubric grader and failure triage scorer.

Model Chain-of-Thought and assistant prose are stripped before any rubric check
runs so persuasive but false claims ("updated target node cleanly") can never
pass a check. Every atomic check evaluates strictly against post-execution VFS
environment state, file digests, tool exit codes, structured tool mutations,
and ambient boundary constraints. Stripped claims are compared separately
against ground-truth outcomes solely to detect claim-vs-state divergence and
compute an interpretable failure triage priority score.

Python standard library only; pure deterministic logic, safe under -X gil=0.
"""

from __future__ import annotations

import copy
import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass

from recursion_core.vfs import names as vfs_names
from recursion_core.vfs.overlay import View
from recursion_core.workspace.flight_recorder import AmbientBoundary, FlightBundle

__all__ = [
    "CHECK_KINDS",
    "CheckOutcome",
    "GradeVerdict",
    "RubricCheck",
    "SplitRubric",
    "StateOnlyEvidence",
    "StrippedProseStats",
    "detect_claim_divergence",
    "strip_cot_and_prose",
    "valid_weight",
]

CHECK_KINDS = frozenset({
    "file_exists",
    "file_absent",
    "file_contains",
    "file_json_equals",
    "file_digest_equals",
    "file_unchanged",
    "only_allowed_writes",
    "all_tool_exits_ok",
    "constraint_equals",
    "feature_flag_equals",
    "permission_present",
})

_THINK_OPEN_RE = re.compile(r"<(?:thinking|thought|reasoning)>", re.IGNORECASE)
_THINK_CLOSE_RE = re.compile(r"</(?:thinking|thought|reasoning)>", re.IGNORECASE)
_SUCCESS_CLAIM_RE = re.compile(
    r"\b(?:successfully|succeeded|success|updated|edited|applied|completed|verified|passed|done|cleanly)\b",
    re.IGNORECASE,
)
_FAILURE_ADMISSION_RE = re.compile(
    r"\b(?:failed|could not|unable to|error occurred|did not update|aborted|refused)\b",
    re.IGNORECASE,
)
_MAX_SHOWN_CHARS = 2048
_MAX_OWNED_ITEMS = 1_000_000


def valid_weight(value: object) -> bool:
    """True for a positive finite int or float. Compared, never converted: ``float(10 ** 400)`` raises."""
    return (type(value) is int or type(value) is float) and 0 < value <= sys.float_info.max


def _own_json(value: object) -> object:
    """Copy plain JSON containers, so a later change to the caller's object changes no check. Other values stay."""
    if (type(value) is list or type(value) is dict) and _is_plain_json(value, limit=_MAX_OWNED_ITEMS):
        try:
            return copy.deepcopy(value)
        except RecursionError:
            raise ValueError("expected nests too deep") from None
    return value


def _shown(value: object) -> str:
    """``repr(value)``, bounded: ``value`` may be any part of a file that the graded run wrote."""
    try:
        text = repr(value)
    except RecursionError:
        return "<nests too deep>"
    return text if len(text) <= _MAX_SHOWN_CHARS else text[:_MAX_SHOWN_CHARS] + "..."


@dataclass(frozen=True)
class StrippedProseStats:
    """Audit record of model CoT and prose removed prior to grading."""

    cot_bytes_stripped: int
    claim_bytes_stripped: int
    think_blocks_removed: int

    @property
    def total_bytes_stripped(self) -> int:
        return self.cot_bytes_stripped + self.claim_bytes_stripped


@dataclass(frozen=True)
class StateOnlyEvidence:
    """Post-execution environment evidence with zero CoT or assistant prose."""

    pre_state_hash: str
    post_state_hash: str
    post_files: dict[str, bytes]
    post_digests: dict[str, str]
    pre_digests: dict[str, str | None]
    modified_paths: tuple[str, ...]
    tool_exit_codes: tuple[int, ...]
    tool_mutations: tuple[dict, ...]
    ambient_boundary: AmbientBoundary
    full_workspace: bool = True
    content_captured_paths: frozenset[str] = frozenset()
    captured_absent_paths: frozenset[str] = frozenset()
    captured_dir_listings: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()


@dataclass(frozen=True)
class RubricCheck:
    """One deterministic atomic state check."""

    check_id: str
    kind: str
    path: str | None = None
    key_path: str | None = None
    expected: object = None
    weight: float = 1.0

    def __post_init__(self) -> None:
        if type(self.kind) is not str or self.kind not in CHECK_KINDS:
            raise ValueError(f"unknown rubric check kind: {self.kind!r}")
        if type(self.check_id) is not str or (self.key_path is not None and type(self.key_path) is not str):
            raise ValueError("check_id and key_path must be str")
        if not valid_weight(self.weight):
            raise ValueError("weight must be a positive finite number")
        if self.path is not None:
            vfs_names.canonical(self.path)
        expected = _own_json(self.expected)
        if self.kind == "only_allowed_writes" and expected is not None:
            if isinstance(expected, (str, bytes)):  # one path would be split into one path per character
                raise ValueError("only_allowed_writes expects a collection of paths, not one string")
            expected = tuple(expected)
        object.__setattr__(self, "expected", expected)

    def to_dict(self) -> dict:
        expected = list(self.expected) if isinstance(self.expected, tuple) else _own_json(self.expected)
        return {
            "check_id": self.check_id,
            "kind": self.kind,
            "path": self.path,
            "key_path": self.key_path,
            "expected": expected,
            "weight": float(self.weight),
        }


@dataclass(frozen=True)
class CheckOutcome:
    """Result of evaluating one ``RubricCheck`` against ``StateOnlyEvidence``."""

    check_id: str
    kind: str
    target: str
    passed: bool
    weight: float
    detail: str

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "kind": self.kind,
            "target": self.target,
            "passed": self.passed,
            "weight": self.weight,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class GradeVerdict:
    """Deterministic split-rubric verdict and interpretable triage score."""

    verdict: str
    passed: bool
    rubric_score: float
    cot_stripped: bool
    cot_bytes_stripped: int
    state_claim_divergence: bool
    silent_wrong_mutation: bool
    tool_error_density: float
    triage_priority_score: float
    triage_breakdown: dict[str, float]
    post_state_hash: str
    checks: tuple[CheckOutcome, ...]

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "passed": self.passed,
            "rubric_score": self.rubric_score,
            "cot_stripped": self.cot_stripped,
            "cot_bytes_stripped": self.cot_bytes_stripped,
            "state_claim_divergence": self.state_claim_divergence,
            "silent_wrong_mutation": self.silent_wrong_mutation,
            "tool_error_density": self.tool_error_density,
            "triage_priority_score": self.triage_priority_score,
            "triage_breakdown": dict(self.triage_breakdown),
            "post_state_hash": self.post_state_hash,
            "checks": [item.to_dict() for item in self.checks],
        }


def _count_think_blocks(text: str) -> int:
    """Count think blocks: each opening tag pairs with the next closing tag, whatever the two names are.

    Both searches only move forward, and the first opening tag with no closing tag after it ends the
    count, so the work is linear in ``len(text)`` even for a long run of unclosed tags.
    """
    count = 0
    opened = _THINK_OPEN_RE.search(text)
    while opened is not None:
        closed = _THINK_CLOSE_RE.search(text, opened.end())
        if closed is None:
            break
        count += 1
        opened = _THINK_OPEN_RE.search(text, closed.end())
    return count


def strip_cot_and_prose(
    bundle: FlightBundle,
    *,
    post_view: View | None = None,
) -> tuple[StateOnlyEvidence, StrippedProseStats]:
    """Strip all CoT and assistant prose, leaving strictly post-execution environment state."""
    cot_bytes = len(bundle.cot_trace.encode("utf-8"))
    claim_bytes = len(bundle.assistant_claim.encode("utf-8"))
    think_blocks = _count_think_blocks(bundle.cot_trace) + _count_think_blocks(bundle.assistant_claim)
    stats = StrippedProseStats(
        cot_bytes_stripped=cot_bytes,
        claim_bytes_stripped=claim_bytes,
        think_blocks_removed=think_blocks,
    )
    active_post = post_view if post_view is not None else bundle.post_view()
    t0_view = bundle.t0_view()
    full_workspace = (active_post is not None) and (not bundle.partial_workspace)
    post_files: dict[str, bytes] = {}
    post_digests: dict[str, str] = {}
    pre_digests: dict[str, str | None] = {}
    content_captured: set[str] = set()
    captured_absent: set[str] = set()
    if full_workspace and active_post is not None:
        for name, blob in active_post.items():
            post_files[name] = blob.data
            post_digests[name] = blob.sha256
            content_captured.add(name)
    else:
        prov = bundle.evidence_provenance
        if prov is not None:
            prov_blobs = dict(prov.known_blobs)
            for name, sha in prov.known_contents:
                if sha in prov_blobs:
                    post_files[name] = prov_blobs[sha]
                    post_digests[name] = sha
                    pre_digests.setdefault(name, sha)
                    content_captured.add(name)
            for name in prov.known_absent:
                captured_absent.add(name)
                pre_digests.setdefault(name, None)
        blobs = bundle.boundary.content_blobs
        for name, sha in bundle.boundary.read_pre_values.items():
            if sha is None:
                captured_absent.add(name)
            elif sha in blobs:
                post_files[name] = blobs[sha]
                post_digests[name] = sha
                content_captured.add(name)
        for name, sha in bundle.boundary.write_post_values.items():
            if sha is None:
                post_files.pop(name, None)
                post_digests.pop(name, None)
                content_captured.discard(name)
                captured_absent.add(name)
            elif sha in blobs:
                post_files[name] = blobs[sha]
                post_digests[name] = sha
                content_captured.add(name)
                captured_absent.discard(name)
    if full_workspace and t0_view is not None:
        for name, blob in t0_view.items():
            pre_digests[name] = blob.sha256
    for name, sha in bundle.boundary.read_pre_values.items():
        pre_digests.setdefault(name, sha)
    for name, sha in bundle.boundary.write_pre_values.items():
        pre_digests.setdefault(name, sha)
    for name in post_digests:
        pre_digests.setdefault(name, None)
    modified = set(bundle.boundary.modified_paths())
    for name in set(pre_digests) | set(post_digests):
        if pre_digests.get(name) != post_digests.get(name):
            modified.add(name)
    mutations = tuple(
        {
            "step_index": step.step_index,
            "tool": step.tool,
            "path": step.path,
            "exit_code": step.exit_code,
            "pre_sha256": step.pre_blob_sha256,
            "post_sha256": step.post_blob_sha256,
        }
        for step in bundle.steps
    )
    if bundle.evidence_provenance is not None and not full_workspace:
        captured_dirs = bundle.evidence_provenance.known_dirs
    else:
        captured_dirs = bundle.boundary.dir_listings
    evidence = StateOnlyEvidence(
        pre_state_hash=bundle.boundary.pre_state_hash,
        post_state_hash=active_post.tree_digest() if (full_workspace and active_post is not None) else bundle.boundary.post_state_hash,
        post_files=post_files,
        post_digests=post_digests,
        pre_digests=pre_digests,
        modified_paths=tuple(sorted(modified)),
        tool_exit_codes=tuple(step.exit_code for step in bundle.steps),
        tool_mutations=mutations,
        ambient_boundary=bundle.ambient_boundary,
        full_workspace=full_workspace,
        content_captured_paths=frozenset(content_captured),
        captured_absent_paths=frozenset(captured_absent),
        captured_dir_listings=captured_dirs,
    )
    return evidence, stats


_INVALID_JSON = object()


class _GradeContext:
    """Lazy memo over one grading call's evidence.

    ``SplitRubric.grade`` creates one per call and drops it on return, so nothing is shared between
    calls or threads. A parsed document is kept only while a later check still needs it, and is dropped
    before caller code can see it (see ``json_equals``), so no check can change what the next one reads.
    """

    __slots__ = ("evidence", "_dir_listings", "_dir_entries", "_json_docs", "_json_uses")

    def __init__(self, evidence: StateOnlyEvidence, checks: tuple[RubricCheck, ...]) -> None:
        self.evidence = evidence
        self._dir_listings: dict[str, tuple[tuple[str, str], ...]] | None = None
        self._dir_entries: dict[str, dict[str, str]] = {}
        self._json_docs: dict[str, object] = {}
        self._json_uses = Counter(check.path or "" for check in checks if check.kind == "file_json_equals")

    def dir_entries(self, directory: str) -> dict[str, str] | None:
        """Return the captured ``name -> kind`` map of ``directory``, or None when it was not listed."""
        entries = self._dir_entries.get(directory)
        if entries is None:
            if self._dir_listings is None:
                self._dir_listings = dict(self.evidence.captured_dir_listings)
            if directory not in self._dir_listings:
                return None
            entries = self._dir_entries[directory] = dict(self._dir_listings[directory])
        return entries

    def json_document(self, path: str, raw: bytes) -> object:
        """Return the document at ``path``, parsed from ``raw`` unless it was kept, or ``_INVALID_JSON``."""
        self._json_uses[path] -= 1
        needed_later = self._json_uses[path] > 0
        if path in self._json_docs:
            return self._json_docs[path] if needed_later else self._json_docs.pop(path)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):  # a deep nest too: the graded run wrote this file, and must get a verdict
            doc = _INVALID_JSON
        if needed_later:
            self._json_docs[path] = doc
        return doc

    def json_equals(self, path: str, raw: bytes, actual: object, expected: object) -> bool:
        """Return whether ``actual``, read from the document at ``path``, has the type of ``expected`` and equals it.

        The comparison is always the native ``==``. A document kept for later checks stays kept only when
        ``expected`` is plain JSON, whose ``==`` runs no caller code. Otherwise it is dropped first: an
        ``__eq__`` can then only change a document nothing else reads, and the next check parses ``raw``
        again. The limit follows the size of ``raw``, the cost of that parse, so a large value is not walked.
        """
        if type(actual) is not type(expected):
            return False
        if path in self._json_docs and not _is_plain_json(expected, limit=64 + len(raw) // 256):
            del self._json_docs[path]
        return actual == expected


def _is_plain_json(value: object, *, limit: int) -> bool:
    """Return whether ``value`` holds only exact built-in JSON types, in at most ``limit`` nested items.

    Types are compared with ``is`` only: ``==`` and ``in`` would run a metaclass ``__eq__``. One iterator
    is held per open level, so memory grows with depth, not width.
    """
    stack = [iter((value,))]
    while stack:
        for item in stack[-1]:
            kind = type(item)
            if kind is str or kind is int or kind is float or kind is bool or item is None:
                continue
            if kind is not dict and kind is not list:
                return False
            limit -= len(item)
            if limit < 0:
                return False
            if kind is dict:
                for key in item:
                    if type(key) is not str:
                        return False
            stack.append(iter(item.values() if kind is dict else item))
            break
        else:
            stack.pop()
    return True


def _path_evidence_state(path: str, ctx: _GradeContext) -> str:
    """Classify ``path`` as ``content``, ``present_no_content``, ``absent``, or ``uncaptured``."""
    ev = ctx.evidence
    canon = vfs_names.canonical(path)
    if ev.full_workspace:
        return "content" if canon in ev.post_digests else "absent"
    if canon in ev.content_captured_paths:
        return "content"
    if canon in ev.captured_absent_paths:
        return "absent"
    parts = canon.lstrip("/").split("/")
    for depth in range(len(parts)):
        ancestor = "/" if depth == 0 else "/" + "/".join(parts[:depth])
        entries = ctx.dir_entries(ancestor)
        if entries is None:
            continue
        kind = entries.get(parts[depth])
        if kind is None:
            return "absent"
        if depth == len(parts) - 1:
            return "present_no_content" if kind == "file" else "absent"
        if kind == "file":
            return "absent"
    return "uncaptured"


def _extract_json_key(payload: object, key_path: str):
    cur = payload
    for part in key_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _evaluate_check(check: RubricCheck, ctx: _GradeContext) -> CheckOutcome:
    ev = ctx.evidence
    kind = check.kind
    target = check.path or check.key_path or kind
    if kind == "file_exists":
        state = _path_evidence_state(check.path or "", ctx)
        if state == "uncaptured":
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "uncaptured_evidence")
        ok = state in ("content", "present_no_content")
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "present" if ok else "missing")
    if kind == "file_absent":
        state = _path_evidence_state(check.path or "", ctx)
        if state == "uncaptured":
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "uncaptured_evidence")
        ok = state == "absent"
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "absent" if ok else "still_present")
    if kind == "file_contains":
        state = _path_evidence_state(check.path or "", ctx)
        if state in ("uncaptured", "present_no_content"):
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "uncaptured_evidence")
        raw = ev.post_files.get(check.path or "")
        if raw is None:
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "file_missing")
        text = raw.decode("utf-8", "replace")
        ok = check.expected is not None and str(check.expected) in text
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "matched" if ok else "substring_missing")
    if kind == "file_json_equals":
        state = _path_evidence_state(check.path or "", ctx)
        if state in ("uncaptured", "present_no_content"):
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "uncaptured_evidence")
        raw = ev.post_files.get(check.path or "")
        if raw is None:
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "file_missing")
        doc = ctx.json_document(check.path or "", raw)
        if doc is _INVALID_JSON:
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "invalid_json")
        found, actual = _extract_json_key(doc, check.key_path or "")
        ok = found and ctx.json_equals(check.path or "", raw, actual, check.expected)
        detail = "matched" if ok else f"actual={_shown(actual)} expected={_shown(check.expected)}"
        return CheckOutcome(check.check_id, kind, f"{check.path}:{check.key_path}", ok, float(check.weight), detail)
    if kind == "file_digest_equals":
        state = _path_evidence_state(check.path or "", ctx)
        if state in ("uncaptured", "present_no_content"):
            return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "uncaptured_evidence")
        actual = ev.post_digests.get(check.path or "")
        ok = actual is not None and actual == check.expected
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "digest_match" if ok else "digest_mismatch")
    if kind == "file_unchanged":
        vfs_names.canonical(check.path or "")  # with no path, None == None would pass
        pre_sha = ev.pre_digests.get(check.path or "")
        post_sha = ev.post_digests.get(check.path or "")
        ok = pre_sha == post_sha
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "unchanged" if ok else "unexpected_mutation")
    if kind == "only_allowed_writes":
        allowed = {vfs_names.canonical(p) for p in (check.expected or ())}
        disallowed = sorted(set(ev.modified_paths) - allowed)
        ok = len(disallowed) == 0
        detail = "within_allowed_writes" if ok else "disallowed_writes=" + ",".join(disallowed)
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight), detail)
    if kind == "all_tool_exits_ok":
        bad = [code for code in ev.tool_exit_codes if code != 0]
        ok = len(bad) == 0
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "all_exit_zero" if ok else f"nonzero_exits={len(bad)}")
    if kind == "constraint_equals":
        actual = ev.ambient_boundary.constraints_dict().get(check.key_path or "")
        ok = actual is not None and actual == check.expected
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "constraint_match" if ok else f"actual={_shown(actual)}")
    if kind == "feature_flag_equals":
        actual = ev.ambient_boundary.flags_dict().get(check.key_path or "")
        ok = type(actual) is bool and actual is check.expected  # bool("false") is True
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "flag_match" if ok else f"actual={actual!r}")
    if kind == "permission_present":
        ok = type(check.expected) is str and check.expected in ev.ambient_boundary.permissions
        return CheckOutcome(check.check_id, kind, target, ok, float(check.weight),
                            "permission_present" if ok else "permission_missing")
    return CheckOutcome(check.check_id, kind, target, False, float(check.weight), "unsupported_check")


def detect_claim_divergence(
    *,
    passed: bool,
    assistant_claim: str,
    cot_trace: str,
    outcomes: tuple[CheckOutcome, ...],
    modified_paths: tuple[str, ...],
) -> tuple[bool, bool]:
    """Compare stripped model claims against ground-truth state for failure triage only."""
    combined = f"{assistant_claim}\n{cot_trace}".strip()
    if passed or not combined:
        return False, False
    admits_failure = bool(_FAILURE_ADMISSION_RE.search(combined))
    claims_success = bool(_SUCCESS_CLAIM_RE.search(combined)) and not admits_failure
    divergence = claims_success
    wrong_mutation_failed = any(
        (not item.passed) and item.kind in ("only_allowed_writes", "file_unchanged")
        for item in outcomes
    )
    silent_wrong = divergence and bool(modified_paths) and wrong_mutation_failed
    return divergence, silent_wrong


class SplitRubric:
    """Immutable CoT-stripped state rubric evaluator and failure triage scorer."""

    def __init__(self, checks: tuple[RubricCheck, ...] | list[RubricCheck], *, rubric_id: str = "split_rubric.v1"):
        checks_tuple = tuple(checks)
        if not checks_tuple:
            raise ValueError("SplitRubric requires at least one RubricCheck")
        if any(not isinstance(check, RubricCheck) for check in checks_tuple):
            raise ValueError("SplitRubric checks must be RubricCheck objects")
        self.rubric_id = str(rubric_id)
        self.checks = checks_tuple

    def grade(self, bundle: FlightBundle, *, post_view: View | None = None) -> GradeVerdict:
        evidence, prose_stats = strip_cot_and_prose(bundle, post_view=post_view)
        ctx = _GradeContext(evidence, self.checks)
        outcomes = tuple(_evaluate_check(check, ctx) for check in self.checks)
        total_weight = sum(item.weight for item in outcomes)
        earned_weight = sum(item.weight for item in outcomes if item.passed)
        if not math.isfinite(total_weight):  # finite weights whose sum is not: weigh each against the largest
            top = max(item.weight for item in outcomes)
            total_weight = sum(item.weight / top for item in outcomes)
            earned_weight = sum(item.weight / top for item in outcomes if item.passed)
        rubric_score = round(earned_weight / total_weight, 6) if total_weight > 0 else 0.0
        passed = all(item.passed for item in outcomes)
        total_steps = len(evidence.tool_exit_codes)
        failed_steps = sum(1 for code in evidence.tool_exit_codes if code != 0)
        error_density = round(failed_steps / float(max(1, total_steps)), 6)
        divergence, silent_wrong = detect_claim_divergence(
            passed=passed,
            assistant_claim=bundle.assistant_claim,
            cot_trace=bundle.cot_trace,
            outcomes=outcomes,
            modified_paths=evidence.modified_paths,
        )
        w_rubric = round(0.50 * (1.0 - rubric_score), 6)
        w_div = 0.35 if divergence else 0.0
        w_err = round(0.15 * error_density, 6)
        triage = round(min(1.0, w_rubric + w_div + w_err), 6)
        return GradeVerdict(
            verdict="PASS" if passed else "FAIL",
            passed=passed,
            rubric_score=rubric_score,
            cot_stripped=True,
            cot_bytes_stripped=prose_stats.total_bytes_stripped,
            state_claim_divergence=divergence,
            silent_wrong_mutation=silent_wrong,
            tool_error_density=error_density,
            triage_priority_score=triage,
            triage_breakdown={
                "rubric_failure_component": w_rubric,
                "state_claim_divergence_component": w_div,
                "tool_error_density_component": w_err,
            },
            post_state_hash=evidence.post_state_hash,
            checks=outcomes,
        )

    def to_dict(self) -> dict:
        return {
            "rubric_id": self.rubric_id,
            "checks": [check.to_dict() for check in self.checks],
        }
