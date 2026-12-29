"""UI-TEST-1: the cross-OS end-to-end harness of the human surfaces, and its receipt (ui_e2e_receipt.v1).

It runs two legs and edits no product file. The TUI leg is ``tui/tests/test_pty_e2e_harness.py``, run here as a
child that appends one result line per check (U3.1 to U3.7). The browser leg is ``desktop/tests/e2e/run_ui_e2e.mjs``:
Playwright over chromium and webkit against ``daemon/gui.py`` with ``gui/surface.py`` (U1.x) and against the
unmodified ``desktop/ui/`` (U2.x), with the checks of U4.x around both. The results are folded into one receipt,
which is checked against ``UI_E2E_RECEIPT_SCHEMA`` through the checkout's own ``conformance/rules.py`` and written
under ``--out``, a folder outside the checkout. A receipt that does not fit is refused and nothing is written.

What keeps a green receipt honest (UH-1 to UH-3):

* green needs every check run: ``fail == 0``, ``not_run == 0`` and every runtime counter 0;
* ``NOT_APPLICABLE`` holds only for a (check, platform) pair pinned in ``UI_PLATFORM_CAPS``; any other is a FAIL;
* a check whose pillar is not on master yet (``UI_STAGE_CAPS`` False) is NOT_RUN ``pillar_absent``; a pillar
  declared built whose surface still answers absent is a FAIL ``pillar_declared_but_absent``;
* a check the run was to give and did not is NOT_RUN ``result_absent`` (``pillar_absent`` where its platform's
  pillar, PLATFORM_STAGES, is not on master), never a silent gap;
* a check of a leg that ``--legs`` left out stays in the receipt as NOT_RUN ``leg_omitted``, so a partial run
  is never green and ``--gate ga`` turns it red;
* ``--gate ga`` turns an incomplete receipt red and enforces the latency budgets;
* the receipt's ``recursion_commit`` is the checkout's own HEAD: ``--commit`` (or ``RECURSION_COMMIT``) is read
  against ``git rev-parse HEAD`` of the checkout before either leg runs, and a run whose HEAD cannot be read, or
  whose commit names another one (a ``RECURSION_COMMIT`` left from an earlier run), is refused;
* ``--out`` is made absolute (``os.path.realpath``) before it is checked against the checkout and before either
  leg is given it, so every child writes to the very folder that was checked (UI-11).

The latency budgets are constants (UH-6): measured and recorded under ``--gate progress``, enforced under
``--gate ga`` only. No failure word is written next to a ``code`` key here: each comes from ``UI_FAIL_CODES`` or a
parameter (UI-5).

Not shipped: ``pyproject.toml`` leaves ``daemon/evidence_*`` out of the wheel and the sdist. Standard library only,
and no POSIX-only module is imported, so this module loads on Windows and under test_simulated_windows.py.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import sysconfig
import time
from pathlib import Path
from urllib.parse import urlsplit

HARNESS_VERSION = "1.0.0"
REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_ID = "ui_e2e_receipt.v1.json"
RECEIPT_NAME = "ui_e2e_receipt.v1.json"
E2E_DIR = REPO_ROOT / "desktop" / "tests" / "e2e"
PTY_TESTS = "recursion_core.tui.tests.test_pty_e2e_harness"
RESULTS_ENV = "RECURSION_UI_RESULTS"  # the file a leg appends its result lines to
PERF_ENV = "RECURSION_UI_PERF_BUDGET"  # "1": the PTY leg asserts its strict budgets too (UI-2)
LEG_TIMEOUT_S = 900

# UH-6: budgets in milliseconds, constants, never tuned by a run.
GUI_PAGE_MS = 2000
DESKTOP_STOP_CONFIRM_P95_MS = 50
DESKTOP_STOP_CONFIRM_TARGET_MS = 30
PTY_ALT_SCREEN_MS = 5000
PTY_STOP_PROMPT_P95_MS = 100
PTY_RESIZE_MS = 500
PTY_RESTORE_MS = 5000
LATENCY_BUDGETS = {"desktop_stop_confirm_p95": DESKTOP_STOP_CONFIRM_P95_MS, "gui_stop_under_load_max": GUI_PAGE_MS,
                   "pty_resize_max": PTY_RESIZE_MS, "pty_stop_prompt_p95": PTY_STOP_PROMPT_P95_MS}
LATENCY_OWNERS = {"desktop_stop_confirm_p95": "U2.6", "gui_stop_under_load_max": "U1.5", "pty_resize_max": "U3.2",
                  "pty_stop_prompt_p95": "U3.4"}

UI_E2E_RECEIPT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "ui_e2e_receipt.v1.json",
    "title": "ui_e2e_receipt.v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema", "harness_version", "recursion_commit", "gate", "platform",
        "python_tag", "browsers", "started_at_utc", "ended_at_utc",
        "runtime_counters", "latency_ms", "checks", "totals", "verdict",
    ],
    "properties": {
        "schema": {"const": "ui_e2e_receipt.v1"},
        "harness_version": {"type": "string", "pattern": "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}$", "maxLength": 11},
        "recursion_commit": {"type": "string", "pattern": "^[0-9a-f]{40}$", "minLength": 40, "maxLength": 40},
        "gate": {"enum": ["progress", "ga"]},
        "platform": {"enum": ["linux", "darwin", "win32"]},
        "python_tag": {"enum": ["cp312", "cp313", "cp314", "cp314t"]},
        "browsers": {
            "type": "array",
            "uniqueItems": True,
            "maxItems": 4,
            "items": {"enum": ["chromium", "webkit", "none"]},
        },
        "started_at_utc": {"$ref": "#/$defs/ts"},
        "ended_at_utc": {"$ref": "#/$defs/ts"},
        "runtime_counters": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "console_errors", "page_errors", "unhandled_rejections",
                "csp_violations", "d48_blocked_requests", "axe_critical_serious",
            ],
            "properties": {
                "console_errors": {"$ref": "#/$defs/count"},
                "page_errors": {"$ref": "#/$defs/count"},
                "unhandled_rejections": {"$ref": "#/$defs/count"},
                "csp_violations": {"$ref": "#/$defs/count"},
                "d48_blocked_requests": {"$ref": "#/$defs/count"},
                "axe_critical_serious": {"$ref": "#/$defs/count"},
            },
        },
        "latency_ms": {
            "type": "object",
            "additionalProperties": False,
            "required": ["desktop_stop_confirm_p95", "gui_stop_under_load_max", "pty_resize_max",
                         "pty_stop_prompt_p95"],
            "properties": {
                "desktop_stop_confirm_p95": {"type": ["integer", "null"], "minimum": 0, "maximum": 9007199254740991},
                "gui_stop_under_load_max": {"type": ["integer", "null"], "minimum": 0, "maximum": 9007199254740991},
                "pty_resize_max": {"type": ["integer", "null"], "minimum": 0, "maximum": 9007199254740991},
                "pty_stop_prompt_p95": {"type": ["integer", "null"], "minimum": 0, "maximum": 9007199254740991},
            },
        },
        "checks": {"type": "array", "minItems": 1, "maxItems": 256, "items": {"$ref": "#/$defs/check"}},
        "totals": {
            "type": "object",
            "additionalProperties": False,
            "required": ["pass", "fail", "not_run", "not_applicable"],
            "properties": {
                "pass": {"$ref": "#/$defs/count"},
                "fail": {"$ref": "#/$defs/count"},
                "not_run": {"$ref": "#/$defs/count"},
                "not_applicable": {"$ref": "#/$defs/count"},
            },
        },
        "verdict": {"enum": ["green", "red", "incomplete"]},
    },
    "allOf": [
        {
            "if": {"properties": {"totals": {"properties": {"fail": {"minimum": 1}}, "required": ["fail"]}},
                   "required": ["totals"]},
            "then": {"properties": {"verdict": {"const": "red"}}},
        },
        {
            "if": {
                "properties": {
                    "runtime_counters": {
                        "anyOf": [
                            {"properties": {"console_errors": {"minimum": 1}}},
                            {"properties": {"page_errors": {"minimum": 1}}},
                            {"properties": {"unhandled_rejections": {"minimum": 1}}},
                            {"properties": {"csp_violations": {"minimum": 1}}},
                            {"properties": {"d48_blocked_requests": {"minimum": 1}}},
                            {"properties": {"axe_critical_serious": {"minimum": 1}}},
                        ]
                    }
                },
                "required": ["runtime_counters"],
            },
            "then": {"properties": {"verdict": {"const": "red"}}},
        },
        {
            "if": {"properties": {"verdict": {"const": "green"}}, "required": ["verdict"]},
            "then": {"properties": {"totals": {"properties": {"fail": {"maximum": 0}, "not_run": {"maximum": 0}}}}},
        },
        {
            "if": {"properties": {"gate": {"const": "ga"}}, "required": ["gate"]},
            "then": {"properties": {"verdict": {"enum": ["green", "red"]}}},
        },
    ],
    "$defs": {
        "ts": {
            "type": "string",
            "x-instant": True,
            "pattern": "^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                       "\\.[0-9]{3}Z$",
            "minLength": 24,
            "maxLength": 24,
        },
        "count": {"type": "integer", "minimum": 0, "maximum": 1000000},
        "check": {
            "type": "object",
            "additionalProperties": False,
            "required": ["id", "surface", "engine", "verdict", "code", "ms"],
            "properties": {
                "id": {"type": "string", "pattern": "^U[1-4][.][0-9]{1,2}$", "maxLength": 6},
                "surface": {"enum": ["gui", "desktop", "tui", "cross"]},
                "engine": {"enum": ["chromium", "webkit", "pty", "plain", "conpty", "contract"]},
                "verdict": {"enum": ["PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE"]},
                "code": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$", "maxLength": 64},
                "ms": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
            },
        },
    },
}


def canonical_bytes(value) -> bytes:
    """The one serialization the schema's digest is taken over: sorted keys, no spaces, ASCII."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


SCHEMA_SHA256 = hashlib.sha256(canonical_bytes(UI_E2E_RECEIPT_SCHEMA)).hexdigest()

# The failure word of every check, keyed by check id (UI-5: one mapping, never a literal beside a "code" key).
UI_FAIL_CODES = {
    "U1.1": "gui_auth_bypass", "U1.2": "gui_overview_failed", "U1.3": "gui_o7_read_failed",
    "U1.4": "gui_action_failed", "U1.5": "gui_stop_starved", "U1.6": "gui_csrf_accepted",
    "U1.7": "gui_offline_dishonest", "U1.8": "gui_xss_or_crash",
    "U2.1": "desktop_inert_boot_failed", "U2.2": "desktop_start_failed", "U2.3": "desktop_runs_paging_failed",
    "U2.4": "desktop_stream_failed", "U2.5": "desktop_approval_failed", "U2.6": "desktop_stop_contract_broken",
    "U2.7": "desktop_route_plugin_failed", "U2.8": "desktop_offline_dishonest", "U2.9": "desktop_xss_or_bidi_leak",
    "U2.10": "desktop_unhandled_rejection", "U2.11": "desktop_mobile_overflow",
    "U3.1": "pty_alt_screen_restore_failed", "U3.2": "pty_resize_broken", "U3.3": "pty_key_safety_broken",
    "U3.4": "pty_flood_stop_frozen", "U3.5": "pty_approval_safety_broken", "U3.6": "tui_plain_cross_os_failed",
    "U3.7": "win_conpty_failed",
    "U4.1": "d48_browser_egress_attempt", "U4.2": "browser_runtime_error", "U4.3": "dom_aria_contract_broken",
    "U4.4": "approval_occluded_or_themed", "U4.5": "wcag_axe_violation", "U4.6": "a11y_geometry_or_focus_failed",
    "U4.7": "layout_regression",
}
# A check may report a narrower failure word of its own; any other reported word becomes its UI_FAIL_CODES word.
UI_ALT_FAIL_CODES = {"U2.6": ("desktop_stop_flood_slow",), "U1.6": ("gui_csrf_accepted",)}
CHECK_SURFACE = {**{f"U1.{n}": "gui" for n in range(1, 9)}, **{f"U2.{n}": "desktop" for n in range(1, 12)},
                 **{f"U3.{n}": "tui" for n in range(1, 8)}, **{f"U4.{n}": "cross" for n in range(1, 8)}}
PTY_ENGINE = {"U3.1": "pty", "U3.2": "pty", "U3.3": "pty", "U3.4": "pty", "U3.5": "pty", "U3.6": "plain",
              "U3.7": "conpty"}
BROWSER_ENGINES = ("chromium", "webkit")

# UH-2: the only (check, platform) pairs where NOT_APPLICABLE is the truth, each with its reason.
UI_PLATFORM_CAPS = {
    **{(f"U3.{n}", "win32"): "no_posix_pty_on_win32" for n in range(1, 6)},
    ("U3.4", "darwin"): "no_daemon_on_darwin",
    ("U3.5", "darwin"): "no_daemon_on_darwin",
    ("U3.7", "linux"): "conpty_is_win32_only",
    ("U3.7", "darwin"): "conpty_is_win32_only",
    **{(f"U1.{n}", "win32"): "no_device_door_on_win32" for n in range(1, 9)},
}

# UH-3: the pillars a check needs and whether each is on master at this head. A landing PR flips its own flag.
UI_STAGE_CAPS = {
    "EVRF_events_read_follow": False,
    "APPROVAL_desktop_surface": False,
    "APPROVAL_producer": False,
    "UI_3TIER_profiles": False,
    "DESKTOP_tauri_shell": False,
    "UI_A11Y_WCAG22": True,
    "RT4C_desktop_hardening": False,
    "RT7A_gui_threads": False,
    "RT7B_desktop_guards": False,
    "CHECK4_darwin_daemon": False,
    # The interactive terminal driver on win32, driven through a real pseudoconsole (CreatePseudoConsole) by U3.7.
    "TUI_win32_conpty_driver": False,
}
# A check whose whole oracle needs a pillar. A check with a pillar-free part runs that part; the legs read
# UI_STAGE_CAPS (passed to them as --stages) and leave a pillar's assertions out while its flag is False.
CHECK_STAGES = {"U2.2": "RT4C_desktop_hardening", "U2.3": "RT7B_desktop_guards", "U2.10": "UI_3TIER_profiles",
                "U4.5": "UI_A11Y_WCAG22", "U4.6": "UI_A11Y_WCAG22"}
# A (check, platform) pair whose whole oracle needs a pillar on that platform only. The bridge starts the loopback
# GUI on Linux only; on darwin it waits for the daemon there (CHECK4_darwin_daemon). While that flag is False the
# pair is NOT_RUN pillar_absent, whatever the leg reported; once it is True, a GUI that still answers absent is a FAIL
# pillar_declared_but_absent. win32 keeps its own NOT_APPLICABLE pin in UI_PLATFORM_CAPS.
# U3.7 on win32 waits the same way for TUI_win32_conpty_driver: tui/term.py refuses on win32 (it needs termios),
# so no pipe or --plain run may stand in for a ConPTY PASS. Until a lane drives the real driver through a
# pseudoconsole, the pair is NOT_RUN pillar_absent, whatever the leg reported.
PLATFORM_STAGES = {**{(f"U1.{n}", "darwin"): "CHECK4_darwin_daemon" for n in range(1, 9)},
                   ("U3.7", "win32"): "TUI_win32_conpty_driver"}

PILLAR_ABSENT = "pillar_absent"
PILLAR_DECLARED_BUT_ABSENT = "pillar_declared_but_absent"
NOT_APPLICABLE_UNLISTED = "not_applicable_unlisted"
RESULT_ABSENT = "result_absent"
LEG_OMITTED = "leg_omitted"  # a check of a leg that --legs left out (UH-1)
LEG_ABSENT = {"node": "node_absent", "playwright": "playwright_absent", "browser": "browser_absent"}
LEG_CRASHED = "leg_crashed"
OK_WORD = "ok"
CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VERDICTS = ("PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE")
VALID_GATES = ("progress", "ga")
VALID_ENGINES = frozenset({"chromium", "webkit", "pty", "plain", "conpty", "contract"})
_VERDICT_SEVERITY = {"FAIL": 3, "NOT_RUN": 2, "NOT_APPLICABLE": 1, "PASS": 0}
COUNTERS = ("console_errors", "page_errors", "unhandled_rejections", "csp_violations", "d48_blocked_requests",
            "axe_critical_serious")


class ReceiptRefused(ValueError):
    """The receipt does not fit ui_e2e_receipt.v1; it is not written."""


def _is_non_regular_stat(st) -> bool:
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) != 0 or not stat.S_ISREG(st.st_mode)


def _validate_gate(gate: object) -> str:
    if type(gate) is not str or gate not in VALID_GATES:
        raise ReceiptRefused(f"invalid gate {gate!r}")
    return gate


def _parse_counter(name: str, value: object) -> int:
    if type(value) is not int or value < 0:
        raise ReceiptRefused(f"invalid counter {name}: {value!r}")
    return value


def _parse_latency(name: str, value: object) -> int:
    bad_float = isinstance(value, float) and not math.isfinite(value)
    if type(value) is bool or not isinstance(value, (int, float)) or bad_float or value < 0:
        raise ReceiptRefused(f"invalid latency {name}: {value!r}")
    return math.ceil(value) if isinstance(value, float) else value


def _check_record(check_id: str, surface: str, engine: str, verdict: str, ms: int, pass_token: str = "ok") -> dict:
    """One check of the receipt. A PASS carries ``pass_token``; a FAIL carries the check's failure word (or a narrower
    one it may name); NOT_RUN and NOT_APPLICABLE carry their reason, given as ``pass_token``."""
    if verdict == "FAIL":
        verdict_code = pass_token if pass_token in UI_ALT_FAIL_CODES.get(check_id, ()) else UI_FAIL_CODES[check_id]
    else:
        verdict_code = pass_token
    return {"id": check_id, "surface": surface, "engine": engine, "verdict": verdict, "code": verdict_code,
            "ms": max(0, int(ms))}


def _word_check(check_id: str, engine: str, verdict: str, ms: int, word: str) -> dict:
    """A check whose word is one of the harness's own rule words (UH-2, UH-3), not the check's failure word."""
    return {"id": check_id, "surface": CHECK_SURFACE[check_id], "engine": engine, "verdict": verdict, "code": word,
            "ms": max(0, int(ms))}


def normalize(results, platform: str, stages: dict | None = None, *, allowed_engines=None) -> list:
    """Each reported result -> a receipt check, after UH-2 and UH-3. A result is a mapping with ``id``, ``engine``,
    ``verdict``, ``ms`` and ``word`` (its failure word, or why it did not run). Duplicate ``(id, engine)`` rows fold
    strictly fail-closed (FAIL > NOT_RUN > NOT_APPLICABLE > PASS), and unknown or unrequested engines are dropped."""
    stages = UI_STAGE_CAPS if stages is None else stages
    allowed = None if allowed_engines is None else frozenset(allowed_engines)
    ordered: dict[tuple[str, str], dict] = {}
    for result in results:
        if not isinstance(result, dict):
            continue
        check_id, engine, verdict = result.get("id"), result.get("engine"), result.get("verdict")
        if (type(check_id) is not str or type(engine) is not str or type(verdict) is not str
                or check_id not in UI_FAIL_CODES or verdict not in VERDICTS or engine not in VALID_ENGINES):
            continue
        expected_engine = PTY_ENGINE.get(check_id)
        if (expected_engine is not None and engine != expected_engine) or (
                expected_engine is None and engine not in BROWSER_ENGINES):
            continue
        if allowed is not None and engine not in allowed:
            continue
        raw_word = result.get("word")
        word = raw_word if type(raw_word) is str and raw_word else OK_WORD
        ms = result.get("ms") if type(result.get("ms")) is int and result.get("ms") >= 0 else 0
        if not CODE_RE.match(word):
            word = OK_WORD if verdict == "PASS" else UI_FAIL_CODES[check_id]
        pillar = CHECK_STAGES.get(check_id)
        platform_pillar = PLATFORM_STAGES.get((check_id, platform))
        if platform_pillar is not None and not stages.get(platform_pillar):
            record = _word_check(check_id, engine, "NOT_RUN", ms, PILLAR_ABSENT)
        elif platform_pillar is not None and (verdict == "NOT_APPLICABLE" or word == PILLAR_ABSENT):
            record = _word_check(check_id, engine, "FAIL", ms, PILLAR_DECLARED_BUT_ABSENT)
        elif verdict == "NOT_APPLICABLE":
            if (check_id, platform) in UI_PLATFORM_CAPS:
                record = _word_check(check_id, engine, verdict, ms, UI_PLATFORM_CAPS[(check_id, platform)])
            else:
                record = _word_check(check_id, engine, "FAIL", ms, NOT_APPLICABLE_UNLISTED)
        elif pillar is not None and not stages.get(pillar):
            record = _word_check(check_id, engine, "NOT_RUN", ms, PILLAR_ABSENT)
        elif pillar is not None and word == PILLAR_ABSENT:
            record = _word_check(check_id, engine, "FAIL", ms, PILLAR_DECLARED_BUT_ABSENT)
        else:
            record = _check_record(check_id, CHECK_SURFACE[check_id], engine, verdict, ms, word)
        key = (check_id, engine)
        prev = ordered.get(key)
        if prev is None or _VERDICT_SEVERITY[record["verdict"]] > _VERDICT_SEVERITY[prev["verdict"]]:
            ordered[key] = record
    return list(ordered.values())


def fill_missing(checks: list, expected, platform: str, stages: dict | None = None) -> list:
    """Every (check, engine) the run was to give and did not: NOT_APPLICABLE with its pinned reason where
    UI_PLATFORM_CAPS pins the pair, NOT_RUN ``pillar_absent`` where PLATFORM_STAGES ties the pair to a pillar not on
    master, else NOT_RUN ``result_absent``. Never a silent gap."""
    stages = UI_STAGE_CAPS if stages is None else stages
    seen = {(c["id"], c["engine"]) for c in checks}
    added = []
    for check_id, engine in expected:
        if (check_id, engine) in seen:
            continue
        reason = UI_PLATFORM_CAPS.get((check_id, platform))
        platform_pillar = PLATFORM_STAGES.get((check_id, platform))
        if reason:
            added.append(_word_check(check_id, engine, "NOT_APPLICABLE", 0, reason))
        elif platform_pillar is not None and not stages.get(platform_pillar):
            added.append(_word_check(check_id, engine, "NOT_RUN", 0, PILLAR_ABSENT))
        else:
            added.append(_word_check(check_id, engine, "NOT_RUN", 0, RESULT_ABSENT))
    return checks + added


def expected_checks(browsers) -> list:
    """The (check, engine) pairs one run gives: each browser check on each browser asked, and the TUI checks."""
    pairs = [(f"U{leg}.{n}", engine) for engine in browsers
             for leg, count in ((1, 8), (2, 11), (4, 7)) for n in range(1, count + 1)]
    return pairs + list(PTY_ENGINE.items())


def totals_of(checks) -> dict:
    keys = {"PASS": "pass", "FAIL": "fail", "NOT_RUN": "not_run", "NOT_APPLICABLE": "not_applicable"}
    totals = {"pass": 0, "fail": 0, "not_run": 0, "not_applicable": 0}
    for check in checks:
        totals[keys[check["verdict"]]] += 1
    return totals


def verdict_of(checks, counters: dict, gate: str) -> str:
    """UH-1: red on any failure or any runtime counter; green only with every check run; else incomplete, which
    ``--gate ga`` turns red."""
    totals = totals_of(checks)
    if totals["fail"] or any(counters.get(name, 0) for name in COUNTERS):
        return "red"
    if totals["not_run"] == 0:
        return "green"
    return "red" if gate == "ga" else "incomplete"


def enforce_latency(checks, latency: dict, gate: str, *, require_latency: bool = False) -> list:
    """Under ``--gate ga`` a measured latency over its budget fails the PASS check that measured it (UH-6)."""
    _validate_gate(gate)
    if gate != "ga":
        return list(checks)
    over = {LATENCY_OWNERS[name] for name, budget in LATENCY_BUDGETS.items()
            if (require_latency if latency.get(name) is None else _parse_latency(name, latency[name]) > budget)}
    narrower = {"U2.6": "desktop_stop_flood_slow"}
    return [_check_record(c["id"], c["surface"], c["engine"], "FAIL", c["ms"], narrower.get(c["id"], OK_WORD))
            if c["id"] in over and c["verdict"] == "PASS" else c for c in checks]


def d48_allowed(url: str, ports) -> bool:
    """UH-5: the only addresses a page may reach are http://127.0.0.1:<port>/ of the harness's own ports."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    return (parts.scheme == "http" and parts.hostname == "127.0.0.1" and parts.username is None
            and parts.password is None and port is not None and port in set(ports)
            and parts.netloc.split(":") == ["127.0.0.1", str(port)])


def utc_stamp(when: float | None = None) -> str:
    moment = datetime.datetime.fromtimestamp(time.time() if when is None else when, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def python_tag() -> str:
    tag = f"cp{sys.version_info[0]}{sys.version_info[1]}"
    return tag + ("t" if sysconfig.get_config_var("Py_GIL_DISABLED") else "")


def platform_word() -> str:
    return "win32" if sys.platform == "win32" else "darwin" if sys.platform == "darwin" else "linux"


def load_rules(root: Path = REPO_ROOT):
    """The checkout's own ``conformance/rules.py``, loaded by its path: it is not on ``sys.path`` (UI-12)."""
    path = Path(root) / "conformance" / "rules.py"
    spec = importlib.util.spec_from_file_location("recursion_conformance_rules_for_ui_e2e", path)
    if spec is None or spec.loader is None:
        raise ReceiptRefused(f"conformance/rules.py is not loadable at {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate(receipt: dict, rules=None) -> None:
    """UH-7: refuse a receipt that does not fit the schema (``rules.fits`` raises ValueError on a keyword it does
    not support, which is a refusal too)."""
    rules = load_rules() if rules is None else rules
    if not rules.fits(SCHEMA_ID, receipt, {SCHEMA_ID: UI_E2E_RECEIPT_SCHEMA}):
        raise ReceiptRefused("the receipt does not fit ui_e2e_receipt.v1")


def build_receipt(checks, *, commit: str, gate: str, browsers, counters: dict, latency: dict,
                  started: float, ended: float, platform: str | None = None, tag: str | None = None,
                  require_latency: bool = False) -> dict:
    _validate_gate(gate)
    clean_counters = {name: _parse_counter(name, counters.get(name, 0)) for name in COUNTERS}
    clean_latency = {
        name: None if latency.get(name) is None else _parse_latency(name, latency[name])
        for name in LATENCY_BUDGETS
    }
    checks = enforce_latency(list(checks), clean_latency, gate, require_latency=require_latency)
    return {
        "schema": "ui_e2e_receipt.v1",
        "harness_version": HARNESS_VERSION,
        "recursion_commit": commit,
        "gate": gate,
        "platform": platform or platform_word(),
        "python_tag": tag or python_tag(),
        "browsers": list(browsers) or ["none"],
        "started_at_utc": utc_stamp(started),
        "ended_at_utc": utc_stamp(ended),
        "runtime_counters": clean_counters,
        "latency_ms": clean_latency,
        "checks": checks,
        "totals": totals_of(checks),
        "verdict": verdict_of(checks, clean_counters, gate),
    }


def read_results(path: Path):
    """The result lines a leg wrote: (results, counters, latency). Corrupt JSON, non-object lines, symlink targets,
    and malformed counters or latencies are refused; counters add up, and a latency keeps its largest value."""
    results, counters, latency = [], {}, {}
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return results, counters, latency
    if _is_non_regular_stat(st):
        raise ReceiptRefused("results file is not a regular file")
    for lineno, line in enumerate(target.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError as exc:
            raise ReceiptRefused(f"corrupt result JSON at line {lineno}") from exc
        if not isinstance(item, dict):
            raise ReceiptRefused(f"result line {lineno} is not a JSON object")
        if "counters" in item:
            if not isinstance(item["counters"], dict):
                raise ReceiptRefused(f"invalid counters object at line {lineno}")
            for name in COUNTERS:
                if name in item["counters"]:
                    counters[name] = counters.get(name, 0) + _parse_counter(name, item["counters"][name])
        if "latency" in item:
            if not isinstance(item["latency"], dict):
                raise ReceiptRefused(f"invalid latency object at line {lineno}")
            for name, value in item["latency"].items():
                if name in LATENCY_BUDGETS and value is not None:
                    latency[name] = max(latency.get(name, 0), _parse_latency(name, value))
        if "id" in item and "verdict" in item:
            if (type(item["id"]) is not str or type(item["verdict"]) is not str
                    or ("engine" in item and type(item["engine"]) is not str)):
                raise ReceiptRefused(f"invalid result fields at line {lineno}")
            results.append(item)
    return results, counters, latency


def outside_checkout(out: Path, root: Path = REPO_ROOT) -> bool:
    """UI-11: the receipt and the logs are written outside the checkout, never into it."""
    out, root = Path(out).resolve(), Path(root).resolve()
    return out != root and root not in out.parents


def checkout_head(root: Path = REPO_ROOT) -> str | None:
    """The 40-hex commit checked out at ``root`` (``git rev-parse HEAD``), or None when it cannot be read: no git,
    no repository, an unborn HEAD, or a repository whose top folder is not ``root`` (a tree unpacked inside another
    checkout would give that one's HEAD). The caller's GIT_* variables are left out, so a GIT_DIR of an earlier
    shell cannot point the read at another repository."""
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
    try:
        done = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel", "--verify", "HEAD^{commit}"],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=60, check=False)
        lines = done.stdout.splitlines()
        if done.returncode != 0 or len(lines) != 2 or not COMMIT_RE.match(lines[1]):
            return None
        if not os.path.samefile(lines[0], root):
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return lines[1]


def absolute_dir(value) -> Path:
    """``--out`` as an absolute path with ``~`` expanded and its links followed, taken against the current folder
    once, here. The legs run with other working folders (the browser leg's is desktop/tests/e2e), so a relative
    path handed on as given would name a different folder in each child (UI-11)."""
    return Path(os.path.realpath(os.path.expanduser(os.fspath(value))))


def fresh_results(path: Path) -> Path:
    """A leg's results file, taken away before the leg starts. A reused ``--out`` then holds no line of an earlier
    run, so a leg that crashes or times out now leaves its checks absent, never a PASS read back from before."""
    path = Path(path)
    path.unlink(missing_ok=True)
    return path


def _record_pty_nonzero_exit(results: Path) -> None:
    """Record a fail-closed check failure when the PTY leg exits nonzero."""
    try:
        st = os.lstat(results)
    except FileNotFoundError:
        st = None
    if st is not None:
        if _is_non_regular_stat(st):
            return  # leave non-regular target untouched so read_results refuses cleanly
        for line in results.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                json.loads(line)
            except ValueError:
                return  # preserve corrupt line so read_results refuses cleanly
    row = {"id": "U3.6", "engine": "plain", "verdict": "FAIL", "word": UI_FAIL_CODES["U3.6"], "ms": 0}
    payload = (json.dumps(row, sort_keys=True) + "\n").encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(results, flags, 0o600)
    try:
        if _is_non_regular_stat(os.fstat(fd)):
            return
        os.write(fd, payload)
    finally:
        os.close(fd)


def _write_receipt_atomic(out: Path, receipt: dict) -> Path:
    """Write ``RECEIPT_NAME`` atomically via an exclusive no-follow temp file, refusing non-regular targets."""
    target = out / RECEIPT_NAME
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None and _is_non_regular_stat(st):
        raise ReceiptRefused("refused to overwrite non-regular receipt target")
    payload = (json.dumps(receipt, indent=1, sort_keys=True) + "\n").encode("ascii")
    tmp = out / f".{RECEIPT_NAME}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        try:
            view, written = memoryview(payload), 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


def run_pty_leg(out: Path, *, gate: str = "progress", timeout_s: int = LEG_TIMEOUT_S) -> Path:
    """Run the TUI leg's own test file as a child; it appends one line per check to the results file. Under
    ``--gate ga`` the child asserts its strict budgets too (``RECURSION_UI_PERF_BUDGET=1``: the Stop prompt p95 and
    the repaint after a resize, PTY_RESIZE_MS); under ``progress`` they are measured only (UH-6). Either way the
    child records both as latency lines (``pty_stop_prompt_p95``, ``pty_resize_max``), which ``enforce_latency``
    holds to their budgets at GA once more."""
    out = absolute_dir(out)
    results = fresh_results(out / "pty-results.jsonl")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPO_ROOT / "core"))
    env[RESULTS_ENV] = str(results)
    if gate == "ga":
        env[PERF_ENV] = "1"
    else:
        env.pop(PERF_ENV, None)
    done = None
    with open(out / "pty-steps.log", "wb") as log:
        try:
            done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "unittest", "-v", PTY_TESTS],
                                  cwd=str(REPO_ROOT), env=env, stdout=log, stderr=subprocess.STDOUT, timeout=timeout_s,
                                  check=False)
        except subprocess.TimeoutExpired:
            pass  # every check it did not report is filled in as absent
    if done is not None and done.returncode != 0:
        _record_pty_nonzero_exit(results)
    return results


def run_browser_leg(out: Path, browsers, *, screenshots: bool, gate: str, node: str | None = None,
                    timeout_s: int = LEG_TIMEOUT_S) -> tuple[Path, str | None]:
    """Run the Playwright leg; returns (results file, the reason it could not run or None). Node runs in
    desktop/tests/e2e, so it is given absolute paths only."""
    out = absolute_dir(out)
    results = fresh_results(out / "browser-results.jsonl")
    node = node or shutil.which("node")
    if node is None:
        return results, LEG_ABSENT["node"]
    args = [node, str(E2E_DIR / "run_ui_e2e.mjs"), "--python", sys.executable, "--out", str(out),
            "--results", str(results), "--browsers", ",".join(browsers), "--gate", gate,
            "--stages", json.dumps(UI_STAGE_CAPS, sort_keys=True)]
    if screenshots:
        args.append("--capture-screenshots")
    with open(out / "browser-steps.log", "wb") as log:
        try:
            done = subprocess.run(args, cwd=str(E2E_DIR), stdout=log, stderr=subprocess.STDOUT, timeout=timeout_s,
                                  check=False)
        except subprocess.TimeoutExpired:
            return results, None
    if done.returncode == 3:  # run_ui_e2e.mjs: playwright-core is not installed under desktop/tests/e2e
        return results, LEG_ABSENT["playwright"]
    if done.returncode != 0:
        return results, LEG_CRASHED
    return results, None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="evidence_ui_harness", description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, help="a folder outside the checkout for the receipt and the logs")
    parser.add_argument("--browsers", default="chromium,webkit")
    parser.add_argument("--gate", choices=("progress", "ga"), default="progress")
    parser.add_argument("--capture-screenshots", action="store_true")
    parser.add_argument("--commit", default=os.environ.get("RECURSION_COMMIT", ""),
                        help="the 40-hex commit of the checkout under test (or RECURSION_COMMIT)")
    parser.add_argument("--legs", default="pty,browser", help="pty, browser, or both (comma-separated)")
    args = parser.parse_args(argv)
    out = absolute_dir(args.out)  # before the folder rule and before either leg is given it
    if not outside_checkout(out, REPO_ROOT):
        print("refused: --out must be a folder outside the checkout (UI-11); nothing was run", file=sys.stderr)
        return 2
    browsers = [b for b in (part.strip() for part in args.browsers.split(",")) if b]
    if not browsers or any(b not in BROWSER_ENGINES for b in browsers) or len(set(browsers)) != len(browsers):
        print("refused: --browsers takes chromium and webkit, each once", file=sys.stderr)
        return 2
    if not COMMIT_RE.match(args.commit):
        print("refused: --commit (or RECURSION_COMMIT) must be the checkout's 40-hex commit", file=sys.stderr)
        return 2
    legs = {part.strip() for part in args.legs.split(",") if part.strip()}
    if not legs or not legs <= {"pty", "browser"}:
        print("refused: --legs takes pty and browser", file=sys.stderr)
        return 2
    # The receipt names the commit it tested, so that commit must be the checkout's own HEAD, read here before
    # either leg runs. A commit that is only well formed (a RECURSION_COMMIT left from an earlier run, a --commit of
    # another candidate) is refused, and so is every commit when the HEAD cannot be read.
    head = checkout_head(REPO_ROOT)
    if head is None or args.commit != head:
        seen = "could not be read (git rev-parse HEAD)" if head is None else f"is {head}"
        print(f"refused: --commit (or RECURSION_COMMIT) {args.commit} is not the checkout's HEAD, which {seen}; "
              "nothing was run", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    results, counters, latency = [], {}, {}
    try:
        if "pty" in legs:
            found, found_counters, measured = read_results(run_pty_leg(out, gate=args.gate))
            results += found
            for name, value in found_counters.items():
                counters[name] = counters.get(name, 0) + value
            for name, value in measured.items():
                latency[name] = max(latency.get(name, 0), value)
        if "browser" in legs:
            path, absent = run_browser_leg(out, browsers, screenshots=args.capture_screenshots, gate=args.gate)
            if absent is not None and absent != LEG_CRASHED:
                results += [{"id": check_id, "engine": engine, "verdict": "NOT_RUN", "word": absent, "ms": 0}
                            for check_id, engine in expected_checks(browsers) if engine in BROWSER_ENGINES]
            else:
                found, found_counters, measured = read_results(path)
                results += found
                for name, value in found_counters.items():
                    counters[name] = counters.get(name, 0) + value
                for name, value in measured.items():
                    latency[name] = max(latency.get(name, 0), value)
                if absent == LEG_CRASHED:
                    for engine in browsers:
                        results.append({"id": "U4.2", "engine": engine, "verdict": "FAIL",
                                        "word": UI_FAIL_CODES["U4.2"], "ms": 0})
        platform = platform_word()
        expected = expected_checks(browsers)
        # A leg that --legs left out keeps every check it would give, each NOT_RUN leg_omitted: a partial run is
        # never green, and --gate ga turns it red (UH-1), whatever the legs that ran gave.
        omitted = [_word_check(check_id, engine, "NOT_RUN", 0, LEG_OMITTED) for check_id, engine in expected
                   if ("browser" if engine in BROWSER_ENGINES else "pty") not in legs]
        allowed_engines = set(browsers) | set(PTY_ENGINE.values())
        checks = fill_missing(normalize(results, platform, allowed_engines=allowed_engines) + omitted, expected,
                              platform)
        receipt = build_receipt(checks, commit=args.commit, gate=args.gate, browsers=browsers, counters=counters,
                                latency=latency, started=started, ended=time.time(), platform=platform)
        validate(receipt)
        written = _write_receipt_atomic(out, receipt)
    except (ReceiptRefused, ValueError, OSError) as exc:
        print(f"refused: {exc}; no receipt written", file=sys.stderr)
        return 1
    totals = receipt["totals"]
    print(f"verdict={receipt['verdict']} pass={totals['pass']} fail={totals['fail']} not_run={totals['not_run']} "
          f"not_applicable={totals['not_applicable']} receipt={written}")
    return 1 if receipt["verdict"] == "red" else 0


if __name__ == "__main__":
    sys.exit(main())
