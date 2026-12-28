"""The competition task protocol: a frozen task spec, the adapter contract and its parent-owned lifecycle.

An adapter gives a fresh ``Environment`` and a fresh ``Grader`` for every attempt and every replay. The parent
(``supervisor.py``) owns the lifecycle, in this order and no other:

    setup(workdir, clock) -> step(action) ... -> snapshot() -> grade(task, snapshot) -> teardown()  (always)

The grader sees only the parent-owned, immutable ``Snapshot`` taken after the last turn, and the expected
outcome it holds itself. It is never given the work folder, and a verdict file the agent may write inside
the work folder (``VERDICT_FILE``) is recorded as the agent's claim for audit, never used as a grade.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import random
import re
from pathlib import Path
from typing import Protocol

from eval.competition.safeio import confined, plain, regular_file

SUITES = ("terminal_bench", "swe_bench", "osworld", "ui_e2e")
GRADER_KINDS = ("file_state", "patch_text", "desktop_state", "ui_receipt")
VERDICT_FILE = "verdict.json"  # agent-writable: an audit claim, never a grade
SNAPSHOT_MAX_FILES = 256
SNAPSHOT_MAX_BYTES = 1 << 20
_HEX64 = re.compile(r"[0-9a-f]{64}")
_IDENT = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


@dataclasses.dataclass(frozen=True)
class TaskSpec:
    """One task, frozen. ``recipe_digest`` is the SHA-256 of the task's recipe (setup, files, grader)."""

    id: str
    suite: str
    version: str
    recipe_digest: str
    instruction: str
    time_ms: int
    turns: int
    grader_kind: str

    def __post_init__(self):
        for name in ("id", "suite", "version", "recipe_digest", "instruction", "grader_kind"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"TaskSpec.{name} must be a str")
        if not _IDENT.fullmatch(self.id):
            raise ValueError(f"TaskSpec.id is not a plain identifier: {self.id!r}")
        if self.suite not in SUITES:
            raise ValueError(f"TaskSpec.suite is not a known suite: {self.suite!r}")
        if self.grader_kind not in GRADER_KINDS:
            raise ValueError(f"TaskSpec.grader_kind is not a known kind: {self.grader_kind!r}")
        if not _HEX64.fullmatch(self.recipe_digest):
            raise ValueError("TaskSpec.recipe_digest must be 64 lowercase hex characters")
        for name in ("time_ms", "turns"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"TaskSpec.{name} must be a positive int")

    def to_json(self) -> dict:
        return dataclasses.asdict(self)

    def digest(self) -> str:
        data = json.dumps(self.to_json(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(data.encode("ascii")).hexdigest()


def recipe_digest(recipe: dict) -> str:
    """SHA-256 of a recipe's canonical JSON (sorted keys, no spaces, ASCII)."""
    data = json.dumps(recipe, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


@dataclasses.dataclass(frozen=True)
class Action:
    """One agent action: a tool call, or ``finish``. ``cost`` is integer cost units (micros)."""

    tool: str
    args: tuple = ()
    cost: int = 0

    def __post_init__(self):
        if type(self.cost) is not int or self.cost < 0:
            raise ValueError("action cost must be a non-negative int")

    @classmethod
    def finish(cls, cost: int = 0) -> "Action":
        return cls("finish", (), cost)

    @property
    def is_finish(self) -> bool:
        return self.tool == "finish"


@dataclasses.dataclass(frozen=True)
class Observation:
    ok: bool
    text: str


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """A parent-owned, immutable copy of the work folder after the last turn: sorted (path, bytes) pairs."""

    files: tuple

    @classmethod
    def capture(cls, workdir: Path) -> "Snapshot":
        root = Path(workdir)
        entries = []
        total = 0

        def fail(error):
            raise error

        for dirpath, dirs, names in os.walk(root, onerror=fail):
            dirs[:] = sorted(d for d in dirs if plain((Path(dirpath) / d).lstat()))
            for name in sorted(names):
                path = Path(dirpath) / name
                if not regular_file(path.lstat()):
                    continue  # a link could point outside the work folder; it is not state
                if len(entries) >= SNAPSHOT_MAX_FILES:
                    raise ValueError("snapshot_too_large")
                with confined(root, path.relative_to(root)) as stream:
                    data = stream.read(SNAPSHOT_MAX_BYTES - total + 1)
                total += len(data)
                entries.append((path.relative_to(root).as_posix(), data))
                if len(entries) > SNAPSHOT_MAX_FILES or total > SNAPSHOT_MAX_BYTES:
                    raise ValueError("snapshot_too_large")
        return cls(tuple(sorted(entries)))

    def get(self, name: str):
        for path, data in self.files:
            if path == name:
                return data
        return None

    def agent_claim(self):
        """What the agent's own verdict file says (True, False or None): audit only, never a grade."""
        data = self.get(VERDICT_FILE)
        if data is None:
            return None
        try:
            claim = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            return None
        value = claim.get("passed") if isinstance(claim, dict) else None
        return value if isinstance(value, bool) else None


class SimClock:
    """The attempt's clock in milliseconds. Fixtures advance it by fixed amounts, so receipts are byte-stable;
    a live adapter would advance it by measured time."""

    def __init__(self):
        self.ms = 0

    def advance(self, ms: int) -> None:
        if isinstance(ms, bool) or not isinstance(ms, int) or ms < 0:
            raise ValueError("clock advance must be a non-negative int")
        self.ms += ms


@dataclasses.dataclass(frozen=True)
class TurnContext:
    """What a policy is given each turn. ``history`` may be trimmed by the history-trim replay."""

    task: TaskSpec
    seed: int
    turn: int
    history: tuple

    def rng(self) -> random.Random:
        return random.Random(self.seed)


class Environment(Protocol):
    def setup(self, workdir: Path, clock: SimClock) -> None: ...

    def step(self, action: Action) -> Observation: ...

    def stop_writers(self) -> None: ...

    def teardown(self) -> None: ...


class Grader(Protocol):
    def grade(self, task: TaskSpec, snapshot: Snapshot) -> bool: ...


class Adapter(Protocol):
    suite: str

    def tasks(self) -> tuple: ...

    def new_environment(self, task: TaskSpec, *, repair_tools: bool) -> Environment: ...

    def new_grader(self, task: TaskSpec) -> Grader: ...


class Policy(Protocol):
    name: str

    def act(self, ctx: TurnContext) -> Action: ...
