"""Local model testing studio: sealed propositions, exact scores and a loopback model kernel.

Nothing here is product code and no run here is a benchmark claim. ``propositions`` seals what will
be tested before a run and scores it in exact rationals, ``grader_bridge`` grades answers with the
reasoning removed, and ``local_kernel`` runs a suite against a model served on this machine's
loopback interface. Standard library only; the two ``recursion_core`` modules the kernel asks are
imported on first use.
"""
from __future__ import annotations

import importlib

_EXPORTS = {
    "AdvisoryJudgeResult": "grader_bridge",
    "GradeResult": "grader_bridge",
    "GraderSpec": "grader_bridge",
    "PropositionError": "propositions",
    "Sample": "propositions",
    "ScriptedReply": "local_kernel",
    "StubModelServer": "local_kernel",
    "StudioTask": "local_kernel",
    "SystemProposition": "propositions",
    "apply_advisory": "grader_bridge",
    "grade_answer": "grader_bridge",
    "run_suite": "local_kernel",
    "score": "propositions",
    "strip_reasoning": "grader_bridge",
}
__all__ = sorted(_EXPORTS)


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f"{__name__}.{_EXPORTS[name]}"), name)
    return globals().setdefault(name, value)
