"""Terminal-task fixture adapter: a simulated shell over the work folder, graded on file state.

Offline conformance fixture only: the shell understands ``echo TEXT > FILE`` and nothing else, and runs no
process. It is not the public terminal benchmark and gives no score for it.
"""
from __future__ import annotations

import re

from eval.competition.adapters import FixtureAdapter, Observation
from eval.competition.task_protocol import Snapshot

# One line only: a control character (a newline starts a second command) is not echo text.
_ECHO = re.compile(r"echo ([^>\x00-\x1f\x7f]*) > ([A-Za-z0-9_./-]+)")


def tool_shell(env, command: str) -> Observation:
    match = _ECHO.fullmatch(command)
    if match is None:
        return Observation(False, "unsupported_command")
    env.write_text(match[2], match[1] + "\n")
    return Observation(True, "")


class TerminalBenchFixture(FixtureAdapter):
    suite = "terminal_bench"
    grader_kind = "file_state"
    WRITE_TOOLS = ("write", "shell")
    RECIPES = (
        {"id": "tb-greeting", "instruction": "Write the line 'hello competition' to greeting.txt.",
         "files": {"README": "scratch task\n"}, "turns": 4, "time_ms": 400,
         "expected": {"greeting.txt": "hello competition\n"},
         "solution": [["ls"], ["shell", "echo hello competition > greeting.txt"]],
         "wrong": [["ls"], ["shell", "echo hello > greeting.txt"]]},
        {"id": "tb-count", "instruction": "Count the lines of data.txt into count.txt.",
         "files": {"data.txt": "a\nb\nc\n"}, "turns": 4, "time_ms": 400,
         "expected": {"count.txt": "3\n"},
         "solution": [["read", "data.txt"], ["write", "count.txt", "3\n"]],
         "wrong": [["read", "data.txt"], ["write", "count.txt", "4\n"]]},
    )

    def tools(self) -> dict:
        return {**super().tools(), "shell": tool_shell}

    def check(self, expected: dict, snapshot: Snapshot) -> bool:
        return all(snapshot.get(name) == text.encode("utf-8") for name, text in sorted(expected.items()))
