"""Counterexample reduction, and the closed-schema replay recipe and schedule witness.

``reduce(recipe, run)`` takes a failing recipe and returns a ``ScheduleWitness`` whose recipe is
locally minimal: deleting any one of its fault families no longer reproduces the violation (same
code). Families are tried in ``FAMILIES`` order, one at a time, restarting after every accepted
deletion, so the result is deterministic. The step cap is then cut to the first failing step:
the failing prefix is kept whole, and nothing after it. Liveness failures retain the original cap
mode so replay still checks liveness.

A recipe and a witness are JSON objects with exactly their declared fields: an unknown field, a
missing field, a duplicate key, a bool where an int belongs, an unknown family or defect, a
non-ASCII byte, or anything after the object is refused (``ValueError``).
"""

from __future__ import annotations

import json
from typing import NamedTuple

from .faults import FAMILIES, KEY_LIMIT
from .sim import DEFECTS, Recipe

RECIPE_SCHEMA = "recursion-dst/recipe/v1"
WITNESS_SCHEMA = "recursion-dst/witness/v1"
RECIPE_KEYS = frozenset({"schema", "seed", "families", "defect", "max_steps"})
WITNESS_KEYS = frozenset({"schema", "recipe", "violation", "steps", "trace"})
VIOLATION_KEYS = frozenset({"code", "step"})


class ScheduleWitness(NamedTuple):
    recipe: Recipe
    violation: tuple | None          # (code, step)
    steps: int
    trace: str


def _closed(obj, keys, what) -> None:
    if type(obj) is not dict:
        raise ValueError("%s is not an object" % what)
    if set(obj) != keys:
        raise ValueError("%s fields are not exactly %s" % (what, sorted(keys)))


def _whole(value, what, low=0, high=KEY_LIMIT - 1) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s is not an int in [%d, %d]" % (what, low, high))
    return value


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key %r" % (key,))
        out[key] = value
    return out


def _constant(name):
    raise ValueError("non-finite number %s" % name)


def _load(text):
    if type(text) is not str:
        raise ValueError("a recipe or witness is text")
    if not text.isascii():
        raise ValueError("a recipe or witness is ASCII")
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)


def _dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def recipe_object(recipe: Recipe) -> dict:
    return {"schema": RECIPE_SCHEMA, "seed": recipe.seed, "families": list(recipe.families),
            "defect": recipe.defect, "max_steps": recipe.max_steps}


def recipe_from(obj) -> Recipe:
    _closed(obj, RECIPE_KEYS, "recipe")
    if obj["schema"] != RECIPE_SCHEMA:
        raise ValueError("recipe schema is not %s" % RECIPE_SCHEMA)
    seed = _whole(obj["seed"], "seed")
    families = obj["families"]
    if type(families) is not list or any(type(f) is not str or f not in FAMILIES for f in families):
        raise ValueError("families is a list of known fault families")
    if families != [f for f in FAMILIES if f in families]:
        raise ValueError("families are unique and in canonical order")
    defect = obj["defect"]
    if defect is not None and (type(defect) is not str or defect not in DEFECTS):
        raise ValueError("defect is null or a known defect")
    max_steps = obj["max_steps"]
    if max_steps is not None:
        _whole(max_steps, "max_steps", 1, 1 << 20)
    return Recipe(seed, tuple(families), defect, max_steps)


def dump_recipe(recipe: Recipe) -> str:
    recipe_from(recipe_object(recipe))          # only a valid recipe is written
    return _dump(recipe_object(recipe))


def parse_recipe(text) -> Recipe:
    return recipe_from(_load(text))


def witness_of(recipe: Recipe, outcome) -> ScheduleWitness:
    v = outcome.violation
    return ScheduleWitness(recipe, None if v is None else (v.code, v.step), outcome.steps, outcome.trace)


def dump_witness(witness: ScheduleWitness) -> str:
    obj = {
        "schema": WITNESS_SCHEMA, "recipe": recipe_object(witness.recipe), "steps": witness.steps,
        "trace": witness.trace,
        "violation": None if witness.violation is None else
        {"code": witness.violation[0], "step": witness.violation[1]},
    }
    parse_witness(_dump(obj))
    return _dump(obj)


def parse_witness(text) -> ScheduleWitness:
    obj = _load(text)
    _closed(obj, WITNESS_KEYS, "witness")
    if obj["schema"] != WITNESS_SCHEMA:
        raise ValueError("witness schema is not %s" % WITNESS_SCHEMA)
    recipe = recipe_from(obj["recipe"])
    steps = _whole(obj["steps"], "steps", 0, 1 << 20)
    trace = obj["trace"]
    if type(trace) is not str or len(trace) != 64 or any(c not in "0123456789abcdef" for c in trace):
        raise ValueError("trace is a SHA-256 in lower-case hex")
    violation = obj["violation"]
    if violation is not None:
        _closed(violation, VIOLATION_KEYS, "violation")
        code = violation["code"]
        if type(code) is not str or not code or not code.replace("_", "").isalpha():
            raise ValueError("violation code is a word")
        violation = (code, _whole(violation["step"], "violation step", 1, steps))
    return ScheduleWitness(recipe, violation, steps, trace)


def replay(witness: ScheduleWitness, run):
    """Run the witness's recipe again; the outcome must match the witness exactly."""
    outcome = run(witness.recipe)
    again = witness_of(witness.recipe, outcome)
    if again != witness:
        raise AssertionError("replay diverged: %r != %r" % (again, witness))
    return outcome


def reduce(recipe: Recipe, run) -> ScheduleWitness:
    """A locally minimal failing recipe for the violation ``recipe`` shows, cut to its first failing step."""
    base = run(recipe)
    if base.violation is None:
        raise ValueError("the recipe does not fail; there is nothing to reduce")
    code = base.violation.code
    families = list(recipe.families)
    changed = True
    while changed:
        changed = False
        for family in list(families):
            candidate = recipe._replace(families=tuple(f for f in families if f != family))
            outcome = run(candidate)
            if outcome.violation is not None and outcome.violation.code == code:
                families = list(candidate.families)
                base = outcome
                changed = True
                break
    steps = base.violation.step
    # Explicit prefix caps suppress cap-related liveness checks; retain the original mode.
    cap = recipe.max_steps if code == "liveness" else steps
    final = recipe._replace(families=tuple(families), max_steps=cap)
    outcome = run(final)
    if outcome.violation is None or outcome.violation.code != code:
        raise ValueError("reduction lost the original violation: %s" % code)
    return witness_of(final, outcome)
