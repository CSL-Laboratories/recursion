"""Failure attribution from three same-seed diagnostic replays and an ordered label table (RULES_VERSION 1).

A failed primary attempt is replayed three times with its own seed, each in a fresh work folder:

* ``control``: unmodified. Same seed, same everything: a different outcome can only come from the
  environment, so it is the flakiness probe and is never skipped.
* ``tool_repair``: the harness's tools repaired (the adapter's ``repair_tools`` switch).
* ``history_trim``: the policy shown only its most recent observations.

The label is the first row of ``LABEL_TABLE`` whose rule holds over the outcomes alone (True, False, or None
for an infra failure). The policy's name, the task's name and any other label text are never evidence.

``mode="telemetry"`` asks the optional telemetry package, as a subprocess only
(``python -m recursion_telemetry.cli attribute --rules-version 1``, JSON on stdin and stdout), and falls
back to the local table when the package is absent or its answer is not a known label. Nothing here
imports it.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys

RULES_VERSION = 1
LABELS = ("env_flakiness", "harness_tool", "context_bloat", "model_reasoning", "unknown")
REPLAYS = ("control", "tool_repair", "history_trim")
TELEMETRY_MODULE = "recursion_telemetry"
TELEMETRY_TIMEOUT_S = 30


def _env_flakiness(o: dict) -> bool:
    return o["control"] is not None and o["control"] != o["primary"]


def _harness_tool(o: dict) -> bool:
    return o["control"] is False and o["tool_repair"] is True


def _context_bloat(o: dict) -> bool:
    return o["control"] is False and o["history_trim"] is True


def _model_reasoning(o: dict) -> bool:
    return o["control"] is False and o["tool_repair"] is False and o["history_trim"] is False


# Ordered: the first rule that holds names the cause; none holding is ``unknown``.
LABEL_TABLE = (
    ("env_flakiness", "the unmodified same-seed replay disagrees with the primary", _env_flakiness),
    ("harness_tool", "the replay fails unmodified and passes with repaired tools", _harness_tool),
    ("context_bloat", "the replay fails unmodified and passes with a trimmed history", _context_bloat),
    ("model_reasoning", "every same-seed replay fails, whatever was repaired", _model_reasoning),
)


def label_from(outcomes: dict) -> str:
    """The first matching row of LABEL_TABLE over the outcomes only, or ``unknown``."""
    if outcomes.get("primary") is not False:
        return "unknown"
    for label, _why, rule in LABEL_TABLE:
        if rule(outcomes):
            return label
    return "unknown"


def telemetry_label(outcomes: dict):
    """The optional telemetry CLI's label for these outcomes, or None when it is absent or answers badly."""
    if importlib.util.find_spec(TELEMETRY_MODULE) is None:  # finds, never imports
        return None
    import subprocess  # only this optional path starts a child

    request = json.dumps({"rules_version": RULES_VERSION, "outcomes": outcomes}, sort_keys=True).encode("utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    try:
        done = subprocess.run([sys.executable, "-m", TELEMETRY_MODULE + ".cli", "attribute", "--rules-version",
                               str(RULES_VERSION)], input=request, capture_output=True, text=False,
                              timeout=TELEMETRY_TIMEOUT_S, env=env, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    raw_out = done.stdout
    if isinstance(raw_out, (bytes, bytearray)):
        try:
            text_out = raw_out.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(raw_out, str):
        text_out = raw_out
    else:
        return None
    try:
        answer = json.loads(text_out)
    except (ValueError, RecursionError):  # malformed, or nested deeper than the decoder recurses
        return None
    if not isinstance(answer, dict) or type(answer.get("rules_version")) is not int or answer.get("rules_version") != RULES_VERSION:
        return None
    label = answer.get("label")
    return label if type(label) is str and label in LABELS else None


def attribute(primary_passed, run_replay, *, mode: str = "local") -> dict:
    """The attribution block of a receipt. ``run_replay(kind)`` runs one same-seed replay and returns its
    outcome (True, False, or None for an infra failure)."""
    if mode not in ("local", "telemetry"):
        raise ValueError(f"unknown attribution mode: {mode!r}")
    if primary_passed is True:
        return {"label": None, "replays": None, "rules_version": RULES_VERSION, "source": "not_needed"}
    control = run_replay("control")
    tool_repair = run_replay("tool_repair")
    history_trim = run_replay("history_trim")
    outcomes = {"primary": primary_passed, "control": control, "tool_repair": tool_repair,
                "history_trim": history_trim}
    label, source = label_from(outcomes), "local"
    if mode == "telemetry":
        answer = telemetry_label(outcomes)
        label, source = (answer, "telemetry") if answer is not None else (label, "local_fallback")
    replays = {kind: outcomes[kind] for kind in REPLAYS}
    return {"label": label, "replays": replays, "rules_version": RULES_VERSION, "source": source}
