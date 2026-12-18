"""Synthetic, deterministic conformance adapters: shaped like their suites, offline, never a score.

Every adapter here is an offline conformance fixture (``OFFLINE_FIXTURE_MARKER``): its tasks, tools and
graders are small local stand-ins that exercise the runner's contract. A result from them says nothing about
the real suite; a public score needs that suite's official, pinned grader.

The base classes give each attempt a fresh ``FixtureEnvironment`` (its own work folder, given by the parent)
and a fresh grader that holds the expected outcome itself, outside the work folder. Two fixture switches
model the faults the attribution replays must tell apart: ``tool_bug`` (the harness's ``write`` tool drops
the last character unless the tool-repair replay asks for repaired tools) and ``flaky_first`` (the first
primary attempt at index zero gets a transient tool failure, independent of scheduling).
"""
from __future__ import annotations

import json
import copy
from pathlib import Path, PurePosixPath

from eval.competition import OFFLINE_FIXTURE_MARKER
from eval.competition.safeio import confined
from eval.competition.task_protocol import Action, Observation, SimClock, Snapshot, TaskSpec, recipe_digest

SETUP_MS = 7
GRADE_MS = 3
TEARDOWN_MS = 2
STEP_MS = 11


def safe_relative(name: str) -> str:
    """A relative POSIX path inside the work folder; anything else is refused."""
    if not isinstance(name, str) or not name or "\\" in name or ":" in name:
        raise ValueError("unsafe_path")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("unsafe_path")
    return path.as_posix()


class FixtureEnvironment:
    """One attempt's environment. Holds no grading knowledge; the grader never sees this object."""

    def __init__(self, adapter: "FixtureAdapter", recipe: dict, *, repair_tools: bool, flaky: bool):
        self._adapter = adapter
        self._recipe = recipe
        self._repair = repair_tools
        self._flaky = flaky
        self.workdir = None
        self.clock = None

    def setup(self, workdir: Path, clock: SimClock) -> None:
        self.workdir = Path(workdir)
        self.clock = clock
        for name, text in sorted(self._recipe.get("files", {}).items()):
            with confined(self.workdir, safe_relative(name), write=True) as stream:
                stream.write(text.encode("utf-8"))
        clock.advance(SETUP_MS)

    def step(self, action: Action) -> Observation:
        self.clock.advance(STEP_MS + len(repr(action.args)) % 7)
        tool = self._adapter.tools().get(action.tool)
        if tool is None:
            return Observation(False, f"unknown_tool:{action.tool}")
        if self._flaky and action.tool in self._adapter.WRITE_TOOLS:
            return Observation(False, "transient_host_error")
        try:
            return tool(self, *action.args)
        except (ValueError, TypeError, KeyError, OSError) as err:
            return Observation(False, f"tool_error:{type(err).__name__}")

    def stop_writers(self) -> None:
        """Fixture tools are synchronous: no writer survives a returned step."""

    def teardown(self) -> None:
        if self.clock is not None:
            self.clock.advance(TEARDOWN_MS)
        self.workdir = None

    # Tools every fixture shares.
    def write_text(self, name: str, text: str) -> None:
        if self._adapter.tool_bug and not self._repair:
            text = text[:-1]  # the harness bug the tool-repair replay removes
        with confined(self.workdir, safe_relative(name), write=True) as stream:
            stream.write(text.encode("utf-8"))

    def read_text(self, name: str) -> str:
        with confined(self.workdir, safe_relative(name)) as stream:
            return stream.read().decode("utf-8")


def tool_write(env: FixtureEnvironment, name: str, text: str) -> Observation:
    env.write_text(name, text)
    return Observation(True, f"wrote {name}")


def tool_read(env: FixtureEnvironment, name: str) -> Observation:
    return Observation(True, env.read_text(name))


def tool_ls(env: FixtureEnvironment) -> Observation:
    names = sorted(p.relative_to(env.workdir).as_posix() for p in env.workdir.rglob("*") if p.is_file())
    return Observation(True, " ".join(names))


class FixtureGrader:
    """Holds the expected outcome itself and grades only a parent-owned snapshot."""

    def __init__(self, adapter: "FixtureAdapter", recipe: dict):
        self._adapter = adapter
        self._expected = json.loads(json.dumps(recipe["expected"]))  # a private copy

    def grade(self, task: TaskSpec, snapshot: Snapshot) -> bool:
        if not isinstance(snapshot, Snapshot):
            raise TypeError("a grader grades only a Snapshot")
        return bool(self._adapter.check(self._expected, snapshot))


class FixtureAdapter:
    """Base of the four fixture adapters. Subclasses give ``suite``, ``grader_kind``, ``RECIPES`` and
    ``check``; the recipes are the tasks."""

    suite = ""
    grader_kind = ""
    version = "fixture-1"
    RECIPES: tuple = ()
    WRITE_TOOLS = ("write",)
    offline_marker = OFFLINE_FIXTURE_MARKER
    grade_ms = GRADE_MS

    def __init__(self, *, tool_bug: bool = False, flaky_first: bool = False):
        self.tool_bug = tool_bug
        self.flaky_first = flaky_first
        self._by_id = {recipe["id"]: recipe for recipe in self.RECIPES}

    def tools(self) -> dict:
        return {"write": tool_write, "read": tool_read, "ls": tool_ls}

    def tasks(self) -> tuple:
        return tuple(self.task(recipe["id"]) for recipe in self.RECIPES)

    def task(self, task_id: str) -> TaskSpec:
        recipe = self._by_id[task_id]
        return TaskSpec(id=recipe["id"], suite=self.suite, version=self.version, recipe_digest=recipe_digest(recipe),
                        instruction=recipe["instruction"], time_ms=recipe.get("time_ms", 1000),
                        turns=recipe.get("turns", 8), grader_kind=self.grader_kind)

    def new_environment(self, task: TaskSpec, *, repair_tools: bool) -> FixtureEnvironment:
        return FixtureEnvironment(self, self._by_id[task.id], repair_tools=repair_tools,
                                  flaky=False)

    def new_grader(self, task: TaskSpec) -> FixtureGrader:
        return FixtureGrader(self, self._by_id[task.id])

    def reference_actions(self, task_id: str) -> tuple:
        return tuple(Action(step[0], tuple(step[1:])) for step in self._by_id[task_id]["solution"])

    def wrong_actions(self, task_id: str) -> tuple:
        return tuple(Action(step[0], tuple(step[1:])) for step in self._by_id[task_id]["wrong"])

    def check(self, expected: dict, snapshot: Snapshot) -> bool:  # pragma: no cover - subclasses
        raise NotImplementedError


class ReferencePolicy:
    """A fixture policy: plays a task's reference solution, or its wrong one when the attempt's seed says so
    (``fail_permille`` per thousand). Deterministic for a seed; its ``name`` is a label, never evidence."""

    def __init__(self, adapters, *, fail_permille: int = 0, name: str = "reference", cost_base: int = 40):
        self.name = name
        self._adapters = {adapter.suite: adapter for adapter in adapters}
        self._fail = fail_permille
        self._cost_base = cost_base

    def clone(self):
        # Adapter recipes are read-only; only policy state needs a fresh instance.
        return copy.copy(self)

    def plan(self, ctx) -> tuple:
        adapter = self._adapters[ctx.task.suite]
        wrong = ctx.rng().randrange(1000) < self._fail
        return adapter.wrong_actions(ctx.task.id) if wrong else adapter.reference_actions(ctx.task.id)

    def act(self, ctx) -> Action:
        steps = self.plan(ctx)
        if ctx.turn >= len(steps):
            return Action.finish(cost=self._cost_base)
        step = steps[ctx.turn]
        return Action(step.tool, step.args, cost=self._cost_base + 3 * len(repr(step.args)))


def all_adapters(**switches) -> tuple:
    from eval.competition.adapters import osworld, swe_bench, terminal_bench, ui_e2e

    return (terminal_bench.TerminalBenchFixture(**switches), swe_bench.SweBenchFixture(**switches),
            osworld.OsWorldFixture(**switches), ui_e2e.UiE2eFixture(**switches))
