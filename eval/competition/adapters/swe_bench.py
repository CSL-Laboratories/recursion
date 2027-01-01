"""Repository-patch fixture adapter: an ``edit`` tool over a tiny source tree, graded on the patched text.

Offline conformance fixture only: the grader reads the patched text and never imports or executes it. It is
not the public software-engineering benchmark and gives no score for it.
"""
from __future__ import annotations

from eval.competition.adapters import FixtureAdapter, Observation
from eval.competition.task_protocol import Snapshot


def tool_edit(env, name: str, old: str, new: str) -> Observation:
    text = env.read_text(name)
    if text.count(old) != 1:
        return Observation(False, "edit_target_not_unique")
    env.write_text(name, text.replace(old, new, 1))
    return Observation(True, f"edited {name}")


class SweBenchFixture(FixtureAdapter):
    suite = "swe_bench"
    grader_kind = "patch_text"
    WRITE_TOOLS = ("write", "edit")
    RECIPES = (
        {"id": "swe-add", "instruction": "calc.add subtracts; make it add.",
         "files": {"calc.py": "def add(a, b):\n    return a - b\n"}, "turns": 5, "time_ms": 500,
         "expected": {"path": "calc.py", "contains": ["return a + b"], "absent": ["return a - b"]},
         "solution": [["read", "calc.py"], ["edit", "calc.py", "return a - b\n", "return a + b\n"]],
         "wrong": [["read", "calc.py"], ["edit", "calc.py", "return a - b\n", "return b - a\n"]]},
        {"id": "swe-bound", "instruction": "last() is off by one; return the final item.",
         "files": {"seq.py": "def last(xs):\n    return xs[len(xs)]\n"}, "turns": 5, "time_ms": 500,
         "expected": {"path": "seq.py", "contains": ["return xs[-1]"], "absent": ["xs[len(xs)]"]},
         "solution": [["read", "seq.py"], ["edit", "seq.py", "return xs[len(xs)]\n", "return xs[-1]\n"]],
         "wrong": [["read", "seq.py"], ["edit", "seq.py", "return xs[len(xs)]\n", "return xs[0]\n"]]},
    )

    def tools(self) -> dict:
        return {**super().tools(), "edit": tool_edit}

    def check(self, expected: dict, snapshot: Snapshot) -> bool:
        data = snapshot.get(expected["path"])
        if data is None:
            return False
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return False  # not a source file; replacement characters must not hide that
        if "\0" in text:
            return False
        return all(s in text for s in expected["contains"]) and not any(s in text for s in expected["absent"])
