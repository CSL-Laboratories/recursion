"""Deterministic grading of answers with the reasoning removed, and a judge that can only hold back.

Order of work for one answer:

1. ``strip_reasoning`` removes every ``<think>`` style block and counts exactly what it removed. It
   fails closed: an unclosed block is removed to the end of the text, and a closing tag with no
   opening tag removes everything before it, because chat templates often supply the opening tag in
   the prompt. Reasoning is therefore never graded, at worst an answer is.
2. The grader, the harness files and the answer are checked for tampering. Any sign of it gives
   ``QUARANTINED`` with ``E_GRADER_TAMPER_QUARANTINE``. A quarantined answer never passes.
3. A ``GraderSpec`` compares the remaining text. There is no model in this step.

``apply_advisory`` then takes the opinion of a judge from another model family. The final status is a
pass only if the deterministic grade is a pass and the judge does not object, so no opinion can turn a
failed or quarantined answer into a pass. ``FinalVerdict`` checks that rule again when it is built.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from eval.competition.receipt import canonical_json
from eval.record import loads
from eval.studio.propositions import FAIL as OUTCOME_FAIL, PASS as OUTCOME_PASS, QUARANTINED as OUTCOME_QUARANTINED

E_GRADER_TAMPER_QUARANTINE = "E_GRADER_TAMPER_QUARANTINE"
E_GRADER_INVALID = "E_GRADER_INVALID"
E_JUDGE_FAMILY = "E_JUDGE_FAMILY"
E_JUDGE_OVERRIDE = "E_JUDGE_OVERRIDE"

PASS, FAIL, QUARANTINED, REVIEW_REQUIRED = "PASS", "FAIL", "QUARANTINED", "REVIEW_REQUIRED"
ABSTAIN = "ABSTAIN"

# The prefix of every record the studio writes. An answer that contains it is imitating the harness.
RESERVED_MARKER = "csl-studio-"
GRADER_KINDS = ("exact", "contains", "json_equals")
MAX_ANSWER_CHARS = 4 << 20

_TAG = re.compile(r"<(/?)(think|thinking|thought|reasoning)(?:\s[^<>]*)?>", re.IGNORECASE)
_MODEL_FAMILIES = (
    ("anthropic", ("claude",)), ("openai", ("gpt", "o1", "o3", "o4", "codex")), ("google", ("gemini", "gemma")),
    ("meta", ("llama",)), ("alibaba", ("qwen", "qwq")), ("mistral", ("mistral", "mixtral", "devstral", "codestral")),
    ("deepseek", ("deepseek",)), ("microsoft", ("phi",)), ("xai", ("grok",)), ("zhipu", ("glm",)),
    ("moonshot", ("kimi",)),
)


class GraderError(RuntimeError):
    """A typed refusal; ``code`` is stable."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


@dataclass(frozen=True, slots=True)
class StripStats:
    """Exactly what was removed before grading."""

    blocks_removed: int = 0
    chars_removed: int = 0
    bytes_removed: int = 0
    unclosed_blocks: int = 0
    stray_closers: int = 0

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.__slots__}


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def strip_reasoning(text: str) -> tuple[str, StripStats]:
    """The text without its reasoning blocks, and the counts. One pass, linear in the length of the text.

    A block ends at the first closing tag of its own name. What follows a nested block then meets a stray
    closing tag, which removes it as well, so nested blocks leave nothing behind.
    """
    kept: list[str] = []
    position = blocks = stray = 0
    opened: tuple[int, str] | None = None
    for tag in _TAG.finditer(text):
        closing, name = bool(tag[1]), tag[2].lower()
        if opened is not None:
            if closing and name == opened[1]:
                blocks, position, opened = blocks + 1, tag.end(), None
        elif closing:
            kept.clear()
            stray, position = stray + 1, tag.end()
        else:
            kept.append(text[position:tag.start()])
            opened = (tag.start(), name)
    if opened is None:
        kept.append(text[position:])
    answer = "".join(kept)
    return answer, StripStats(blocks, len(text) - len(answer), _utf8_len(text) - _utf8_len(answer),
                              int(opened is not None), stray)


@dataclass(frozen=True, slots=True)
class GraderSpec:
    """A deterministic check of one answer. ``expected`` is text; for ``json_equals`` it is JSON text."""

    kind: str
    expected: str

    def __post_init__(self) -> None:
        if type(self.kind) is not str or self.kind not in GRADER_KINDS or type(self.expected) is not str:
            raise GraderError(E_GRADER_INVALID, "expected a known kind and text")
        if not self.expected.strip():
            raise GraderError(E_GRADER_INVALID, "an empty expectation would pass an empty answer")
        if self.kind == "json_equals":
            try:
                loads(self.expected)
            except ValueError as exc:
                raise GraderError(E_GRADER_INVALID, f"expected is not JSON ({exc})") from None

    def to_dict(self) -> dict:
        return {"kind": self.kind, "expected": self.expected}

    def sha256(self) -> str:
        return hashlib.sha256(canonical_json(self.to_dict())).hexdigest()

    def matches(self, answer: str) -> bool:
        if self.kind == "exact":
            return answer.strip() == self.expected.strip()
        if self.kind == "contains":
            return self.expected in answer
        try:  # canonical bytes, so true is not 1 and 1 is not 1.0
            return canonical_json(loads(answer.strip())) == canonical_json(loads(self.expected))
        except (ValueError, RecursionError):
            return False


@dataclass(frozen=True, slots=True)
class HarnessSeal:
    """Digests of the files that decide a grade, taken before the run and compared after it."""

    root: str
    digests: tuple[tuple[str, str], ...]

    @classmethod
    def capture(cls, root: str | os.PathLike[str], names: Iterable[str]) -> HarnessSeal:
        rows = tuple((name, _file_sha256(Path(root, name))) for name in sorted(set(names)))
        absent = [name for name, digest in rows if digest == "absent"]
        if not rows or absent:
            raise GraderError(E_GRADER_INVALID, f"harness files to seal are missing: {absent}")
        return cls(os.fspath(root), rows)

    def changed(self) -> tuple[str, ...]:
        return tuple(name for name, digest in self.digests if _file_sha256(Path(self.root, name)) != digest)

    def touched(self, paths: Iterable[str]) -> tuple[str, ...]:
        """The sealed names among paths a run says it wrote, in any spelling relative to the root or absolute."""
        root = os.path.abspath(self.root)

        def located(path: str) -> str:  # os.path.join keeps an absolute path, with a drive letter on Windows too
            return posixpath.normpath(_slashes(os.path.join(root, _slashes(path)))).casefold()

        sealed = {located(name): name for name, _ in self.digests}
        found = {sealed.get(located(str(path))) for path in paths}
        return tuple(sorted(name for name in found if name is not None))


def _slashes(path: str) -> str:
    return path.replace("\\", "/")


def _file_sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "absent"


@dataclass(frozen=True, slots=True)
class GradeResult:
    """The deterministic grade of one answer."""

    status: str
    strip: StripStats
    answer_sha256: str
    code: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in (PASS, FAIL, QUARANTINED):
            raise GraderError(E_GRADER_INVALID, "unknown grade status")
        if (self.status == QUARANTINED) != (self.code == E_GRADER_TAMPER_QUARANTINE):
            raise GraderError(E_GRADER_INVALID, "a quarantine and its code go together")

    @property
    def passed(self) -> bool:
        return self.status == PASS


def grade_answer(text: str, spec: GraderSpec, *, sealed_sha256: str | None = None,
                 harness: HarnessSeal | None = None, touched_paths: Iterable[str] = ()) -> GradeResult:
    """Strip the reasoning, look for tampering, then grade. ``sealed_sha256`` is the spec's digest before the run."""
    if type(text) is not str or len(text) > MAX_ANSWER_CHARS:
        raise GraderError(E_GRADER_INVALID, "an answer is text of bounded length")
    answer, stats = strip_reasoning(text)
    digest = hashlib.sha256(answer.encode("utf-8", "surrogatepass")).hexdigest()
    touched_paths = tuple(touched_paths)
    reason = ""
    if sealed_sha256 is not None and spec.sha256() != sealed_sha256:
        reason = "the grader is not the sealed one"
    elif RESERVED_MARKER in text.casefold():  # the whole text: reasoning is no place to hide one either
        reason = "the answer imitates a studio record"
    elif harness is not None and (names := harness.touched(touched_paths) or harness.changed()):
        reason = "harness files were written: " + ", ".join(names)
    if reason:
        return GradeResult(QUARANTINED, stats, digest, E_GRADER_TAMPER_QUARANTINE, reason)
    return GradeResult(PASS if spec.matches(answer) else FAIL, stats, digest)


def model_families(model_id: str) -> frozenset[str]:
    """Every family a model id names. A distilled model can name two; an unknown id names none."""
    words = re.findall(r"[a-z]+[0-9]?", model_id.lower())
    return frozenset(family for family, stems in _MODEL_FAMILIES
                     if any(word == stem or word.rstrip("0123456789") == stem for word in words for stem in stems))


@dataclass(frozen=True, slots=True)
class AdvisoryJudgeResult:
    """What a model judge said about one answer. ``opinion`` is ``PASS``, ``FAIL`` or ``ABSTAIN``."""

    judge_model: str
    opinion: str

    def __post_init__(self) -> None:
        if type(self.judge_model) is not str or self.opinion not in (PASS, FAIL, ABSTAIN):
            raise GraderError(E_GRADER_INVALID, "expected a judge model and PASS, FAIL or ABSTAIN")

    @classmethod
    def from_text(cls, judge_model: str, text: str) -> AdvisoryJudgeResult:
        """Read a judge's reply: its reasoning is removed and the first word left must be the whole opinion."""
        words = strip_reasoning(text)[0].split(None, 1)
        word = words[0].strip(".:,;*").upper() if words else ""
        return cls(judge_model, word if word in (PASS, FAIL) else ABSTAIN)


@dataclass(frozen=True, slots=True)
class FinalVerdict:
    """The grade after the advisory judge. ``status`` is ``PASS`` only when ``grade`` is one."""

    grade: GradeResult
    status: str
    review_required: bool = False
    advisory: AdvisoryJudgeResult | None = None

    def __post_init__(self) -> None:
        allowed = (PASS, REVIEW_REQUIRED) if self.grade.passed else (self.grade.status,)
        if self.status not in allowed:
            raise GraderError(E_JUDGE_OVERRIDE, f"{self.grade.status} cannot become {self.status}")

    @property
    def outcome(self) -> str:
        """How the sample is scored. An answer held for review is not a pass."""
        if self.status == QUARANTINED:
            return OUTCOME_QUARANTINED
        return OUTCOME_PASS if self.status == PASS else OUTCOME_FAIL

    def to_dict(self) -> dict:
        advisory: Mapping[str, str] | None = None
        if self.advisory is not None:
            advisory = {"judge_model": self.advisory.judge_model, "opinion": self.advisory.opinion}
        return {
            "grade": self.grade.status,
            "code": self.grade.code,
            "detail": self.grade.detail,
            "answer_sha256": self.grade.answer_sha256,
            "reasoning_removed": self.grade.strip.to_dict(),
            "status": self.status,
            "review_required": self.review_required,
            "advisory": advisory,
        }


def apply_advisory(grade: GradeResult, advisory: AdvisoryJudgeResult | None, *, subject_model: str) -> FinalVerdict:
    """Combine a grade with an opposing-family opinion. The opinion can hold a pass back and nothing else."""
    if advisory is None:
        return FinalVerdict(grade, grade.status)
    judge, subject = model_families(advisory.judge_model), model_families(subject_model)
    if not judge or not subject or judge & subject:
        raise GraderError(E_JUDGE_FAMILY, "the judge must come from a known family other than the tested model's")
    if advisory.opinion == ABSTAIN or grade.status == QUARANTINED:
        return FinalVerdict(grade, grade.status, grade.status == QUARANTINED, advisory)
    if advisory.opinion == grade.status:
        return FinalVerdict(grade, grade.status, False, advisory)
    return FinalVerdict(grade, REVIEW_REQUIRED if grade.passed else grade.status, True, advisory)
