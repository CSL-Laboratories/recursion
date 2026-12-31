"""UI end-to-end fixture adapter: projects ``ui_e2e_receipt.v1`` checks into a competition grade.

The environment holds a synthetic ``ui_e2e_receipt.v1``-shaped receipt (the shape of
``core/recursion_core/daemon/evidence_ui_harness.py``) whose checks start ``NOT_RUN``; ``run_check`` marks
one ``PASS`` and ``finalize`` recomputes its totals and verdict. The grader recomputes everything from the
check rows again and never trusts the stored totals or verdict alone. Offline conformance fixture only:
no browser or terminal is driven, and the receipt's commit and times are fixed placeholders.
"""
from __future__ import annotations

import json

from eval.competition import OFFLINE_FIXTURE_MARKER
from eval.competition.adapters import FixtureAdapter, Observation, safe_relative, tool_write
from eval.competition.task_protocol import JSON_INT_MAX, Snapshot, strict_json

RECEIPT_FILE = "ui_e2e_receipt.v1.json"
RECEIPT_SCHEMA = "ui_e2e_receipt.v1"
RECEIPT_FIELDS = ("schema", "harness_version", "recursion_commit", "gate", "platform", "python_tag", "browsers",
                  "started_at_utc", "ended_at_utc", "runtime_counters", "latency_ms", "checks", "totals", "verdict")
CHECK_FIELDS = ("id", "surface", "engine", "verdict", "code", "ms")
VERDICTS = ("PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE")
COUNTERS = ("console_errors", "page_errors", "unhandled_rejections", "csp_violations", "d48_blocked_requests",
            "axe_critical_serious")
_FIXED_TS = "1980-01-01T00:00:00.000Z"


def fixture_receipt(checks) -> dict:
    """A ``ui_e2e_receipt.v1``-shaped receipt with every given check NOT_RUN (offline placeholders)."""
    rows = [{"id": ident, "surface": surface, "engine": engine, "verdict": "NOT_RUN", "code": "result_absent",
             "ms": 0} for ident, surface, engine in checks]
    receipt = {"schema": RECEIPT_SCHEMA, "harness_version": "1.0.0", "recursion_commit": "0" * 40,
               "gate": "progress", "platform": "linux", "python_tag": "cp312", "browsers": ["chromium"],
               "started_at_utc": _FIXED_TS, "ended_at_utc": _FIXED_TS,
               "runtime_counters": {name: 0 for name in COUNTERS},
               "latency_ms": {"desktop_stop_confirm_p95": None, "gui_stop_under_load_max": None,
                              "pty_resize_max": None, "pty_stop_prompt_p95": None},
               "checks": rows, "totals": {}, "verdict": "incomplete"}
    receipt["totals"], receipt["verdict"] = recompute(receipt)
    return receipt


def recompute(receipt: dict) -> tuple:
    """Totals and verdict from the check rows and counters alone (the harness's green/red/incomplete rule)."""
    totals = {"pass": 0, "fail": 0, "not_run": 0, "not_applicable": 0}
    for row in receipt["checks"]:
        totals[row["verdict"].lower()] += 1
    if totals["fail"] or any(receipt["runtime_counters"][name] for name in COUNTERS):
        return totals, "red"
    return totals, ("incomplete" if totals["not_run"] else "green")


def project_ui_e2e_receipt(receipt) -> dict:
    """The competition projection of a receipt: its check rows in order, recomputed totals and verdict."""
    if type(receipt) is not dict or receipt.keys() != set(RECEIPT_FIELDS) or receipt["schema"] != RECEIPT_SCHEMA:
        return {"ok": False, "rows": (), "verdict": "invalid"}
    rows = receipt.get("checks")
    if type(rows) is not list or not 1 <= len(rows) <= 256:
        return {"ok": False, "rows": (), "verdict": "invalid"}
    for row in rows:
        if (type(row) is not dict or row.keys() != set(CHECK_FIELDS)
                or any(type(row[k]) is not str for k in CHECK_FIELDS if k != "ms")
                or row["verdict"] not in VERDICTS or type(row["ms"]) is not int
                or not 0 <= row["ms"] <= JSON_INT_MAX):
            return {"ok": False, "rows": (), "verdict": "invalid"}
    counters = receipt.get("runtime_counters")
    if (type(counters) is not dict or counters.keys() != set(COUNTERS)
            or any(type(v) is not int or not 0 <= v <= 1000000 for v in counters.values())):
        return {"ok": False, "rows": (), "verdict": "invalid"}
    totals, verdict = recompute(receipt)
    ok = (type(receipt["totals"]) is dict and totals == receipt["totals"]
          and all(type(n) is int for n in receipt["totals"].values()) and verdict == receipt.get("verdict"))
    return {"ok": ok, "rows": tuple(tuple(row[f] for f in CHECK_FIELDS) for row in rows), "verdict": verdict,
            "marker": OFFLINE_FIXTURE_MARKER}


def _load(env) -> dict:
    return strict_json(env.read_text(RECEIPT_FILE))


def _store(env, receipt: dict) -> None:
    env.write_text(RECEIPT_FILE, json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")


def tool_write_other(env, name: str, text: str) -> Observation:
    # Only run_check and finalize may change the synthetic check record.
    target = env.workdir / safe_relative(name)
    if target.exists() and target.samefile(env.workdir / RECEIPT_FILE):
        return Observation(False, "read_only_receipt")
    return tool_write(env, name, text)


def tool_run_check(env, ident: str) -> Observation:
    receipt = _load(env)
    for row in receipt["checks"]:
        if row["id"] == ident:
            row.update(verdict="PASS", code="ok", ms=5 + len(ident))
            _store(env, receipt)
            return Observation(True, f"{ident} PASS")
    return Observation(False, "unknown_check")


def tool_finalize(env) -> Observation:
    receipt = _load(env)
    receipt["totals"], receipt["verdict"] = recompute(receipt)
    _store(env, receipt)
    return Observation(True, receipt["verdict"])


class UiE2eFixture(FixtureAdapter):
    suite = "ui_e2e"
    grader_kind = "ui_receipt"
    WRITE_TOOLS = ("write", "run_check", "finalize")
    _GUI = (("U1.5", "gui", "chromium"), ("U2.6", "desktop", "webkit"))
    _TUI = (("U3.2", "tui", "pty"), ("U3.4", "tui", "pty"))
    RECIPES = (
        {"id": "ui-gui-stop", "instruction": "Run the GUI stop checks and finalize the receipt.",
         "files": {RECEIPT_FILE: json.dumps(fixture_receipt(_GUI), sort_keys=True, separators=(",", ":")) + "\n"},
         "turns": 5, "time_ms": 500, "expected": {"checks": ["U1.5", "U2.6"]},
         "solution": [["run_check", "U1.5"], ["run_check", "U2.6"], ["finalize"]],
         "wrong": [["run_check", "U1.5"], ["finalize"]]},
        {"id": "ui-tui-resize", "instruction": "Run the TUI resize checks and finalize the receipt.",
         "files": {RECEIPT_FILE: json.dumps(fixture_receipt(_TUI), sort_keys=True, separators=(",", ":")) + "\n"},
         "turns": 5, "time_ms": 500, "expected": {"checks": ["U3.2", "U3.4"]},
         "solution": [["run_check", "U3.2"], ["run_check", "U3.4"], ["finalize"]],
         "wrong": [["run_check", "U3.4"], ["finalize"]]},
    )

    def tools(self) -> dict:
        return {**super().tools(), "write": tool_write_other, "run_check": tool_run_check, "finalize": tool_finalize}

    def check(self, expected: dict, snapshot: Snapshot) -> bool:
        data = snapshot.get(RECEIPT_FILE)
        if data is None:
            return False
        try:
            projection = project_ui_e2e_receipt(strict_json(data.decode("utf-8")))
        except ValueError:
            return False
        required = [check for check in self._GUI + self._TUI if check[0] in expected["checks"]]
        rows = projection["rows"]
        return (projection["ok"] and projection["verdict"] == "green"
                and len(rows) == len(expected["checks"]) == len(required)
                and all(row[3] == "PASS" for row in rows)
                and sorted(row[:3] for row in rows) == sorted(required))
