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

from eval import record
from eval.competition.safeio import confined, plain, regular_file

SUITES = ("terminal_bench", "swe_bench", "osworld", "ui_e2e")
GRADER_KINDS = ("file_state", "patch_text", "desktop_state", "ui_receipt")
VERDICT_FILE = "verdict.json"  # agent-writable: an audit claim, never a grade
SNAPSHOT_MAX_FILES = 256
SNAPSHOT_MAX_BYTES = 1 << 20
JSON_INT_MAX = (1 << 53) - 1
TIME_MS_MAX = 7 * 24 * 60 * 60 * 1000  # a week: every platform's thread wait accepts it
_HEX64 = re.compile(r"[0-9a-f]{64}")
_IDENT = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


def strict_json(text: str):
    """Agent-written JSON; ValueError for a repeated field, a non-finite number or excessive nesting."""
    try:
        return record.loads(text)
    except RecursionError:
        raise ValueError("json_depth") from None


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
            if type(getattr(self, name)) is not str:
                raise TypeError(f"TaskSpec.{name} must be a str")
        if not _IDENT.fullmatch(self.id):
            raise ValueError(f"TaskSpec.id is not a plain identifier: {self.id!r}")
        if self.suite not in SUITES:
            raise ValueError(f"TaskSpec.suite is not a known suite: {self.suite!r}")
        if self.grader_kind not in GRADER_KINDS:
            raise ValueError(f"TaskSpec.grader_kind is not a known kind: {self.grader_kind!r}")
        if not _HEX64.fullmatch(self.recipe_digest):
            raise ValueError("TaskSpec.recipe_digest must be 64 lowercase hex characters")
        for name, high in (("time_ms", TIME_MS_MAX), ("turns", JSON_INT_MAX)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= high:
                raise ValueError(f"TaskSpec.{name} must be an int in 1..{high}")

    def to_json(self) -> dict:
        return dataclasses.asdict(self)

    def digest(self) -> str:
        data = json.dumps(self.to_json(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(data.encode("ascii")).hexdigest()


def recipe_digest(recipe: dict) -> str:
    """SHA-256 of a recipe's canonical JSON (sorted keys, no spaces, ASCII)."""
    data = json.dumps(recipe, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


@dataclasses.dataclass(frozen=True)
class Action:
    """One agent action: a tool call, or ``finish``. ``cost`` is integer cost units (micros)."""

    tool: str
    args: tuple = ()
    cost: int = 0

    def __post_init__(self):
        if type(self.cost) is not int or not 0 <= self.cost <= JSON_INT_MAX:
            raise ValueError("action cost must be a non-negative int of at most 53 bits")
        if type(self.args) is list:
            object.__setattr__(self, "args", tuple(self.args))
        # A bare string would be unpacked into one argument per character.
        if type(self.tool) is not str or type(self.args) is not tuple:
            raise TypeError("an action is a str tool and a tuple of arguments")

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

    def __post_init__(self):
        if type(self.ok) is not bool or type(self.text) is not str:
            raise TypeError("an observation is a bool and a str")


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """A parent-owned, immutable copy of the work folder after the last turn: sorted (path, bytes) pairs."""

    files: tuple

    def __post_init__(self):
        files = tuple(self.files) if type(self.files) is list else self.files
        if type(files) is not tuple or not all(
                type(item) is tuple and len(item) == 2 and type(item[0]) is str and type(item[1]) is bytes
                for item in files):
            raise TypeError("snapshot files must be (str, bytes) pairs")
        if len({path for path, _data in files}) != len(files):
            raise ValueError("snapshot paths must be unique")
        object.__setattr__(self, "files", files)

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
            claim = strict_json(data.decode("utf-8"))
        except ValueError:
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
