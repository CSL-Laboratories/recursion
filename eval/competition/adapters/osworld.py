"""Desktop-state fixture adapter: a ``set`` tool over a JSON settings file, graded on the final state.

Offline conformance fixture only: no desktop, display or virtual machine is started. It is not the public
desktop-agent benchmark and gives no score for it.
"""
from __future__ import annotations

import json

from eval.competition.adapters import FixtureAdapter, Observation
from eval.competition.task_protocol import Snapshot, strict_json

STATE_FILE = "desktop_state.json"


def tool_set(env, key: str, value) -> Observation:
    state = strict_json(env.read_text(STATE_FILE))
    if key not in state:
        return Observation(False, "unknown_setting")
    state[key] = value
    env.write_text(STATE_FILE, json.dumps(state, sort_keys=True, allow_nan=False) + "\n")
    return Observation(True, f"set {key}")


class OsWorldFixture(FixtureAdapter):
    suite = "osworld"
    grader_kind = "desktop_state"
    WRITE_TOOLS = ("write", "set")
    RECIPES = (
        {"id": "os-dark-mode", "instruction": "Turn on the dark theme.",
         "files": {STATE_FILE: '{"font_pt": 11, "theme": "light"}\n'}, "turns": 4, "time_ms": 400,
         "expected": {"theme": "dark"},
         "solution": [["read", STATE_FILE], ["set", "theme", "dark"]],
         "wrong": [["read", STATE_FILE], ["set", "theme", "contrast"]]},
        {"id": "os-font-size", "instruction": "Set the font size to 14 points.",
         "files": {STATE_FILE: '{"font_pt": 11, "theme": "light"}\n'}, "turns": 4, "time_ms": 400,
         "expected": {"font_pt": 14},
         "solution": [["read", STATE_FILE], ["set", "font_pt", 14]],
         "wrong": [["read", STATE_FILE], ["set", "font_pt", 41]]},
    )

    def tools(self) -> dict:
        return {**super().tools(), "set": tool_set}

    def check(self, expected: dict, snapshot: Snapshot) -> bool:
        data = snapshot.get(STATE_FILE)
        if data is None:
            return False
        try:
            state = strict_json(data.decode("utf-8"))
        except ValueError:
            return False
        # 14.0 and True equal ints in Python; a setting of another JSON type is not the expected state.
        return isinstance(state, dict) and all(
            type(state.get(key)) is type(value) and state[key] == value for key, value in sorted(expected.items()))
