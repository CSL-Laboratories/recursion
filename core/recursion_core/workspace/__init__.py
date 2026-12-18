"""Workspace lane: causal flight recorder, CoW checkpoints/diffs, split-rubric grading, and replay.

Modules:
* ``flight_recorder`` RAM-staged, SSD-budgeted causal boundary recorder over ``vfs.overlay`` and ``TBW1``;
* ``split_rubric``    CoT-stripped deterministic state-only rubric grader and triage scorer;
* ``replay``          O(1) t0 CoW reset, wrong-node deterministic replay, and ``rl_fixture.v1`` compiler;
* ``hooks``           daemon composition registrant wiring ``vfs`` and causal replay as a live service.
"""

from __future__ import annotations

__all__ = ("flight_recorder", "hooks", "replay", "split_rubric")
