"""Admission: the one function that says whether a metered run may start.

``Admission.admit(ask) -> answer`` is asked before every attempt of a run on every road that can
start a metered engine: the route service (each attempt and each fallback), the evaluation harness's
direct arm, and the subscription spawns (own-loop children and route processes). It refuses by
default: nothing starts unless the answer is ``admitted``, and a road that starts a process without
an answer in hand is refused at the process call by ``require_admitted``.

The order of one answer:

1. The core reads the ask. An ask that is not an ``Ask`` on a known road is refused by the core and
   no plugin is asked.
2. Each registered check is asked in the order it was added, on a thread of its own, for at most the
   person's ``admission.check_time_bound_s``. A check admits only by returning ``True``; a text is
   its refusal, shown with its name. A check that raises, answers anything else or is not done in
   time refuses, with its name. The first refusal is the answer.
3. The core has the last word: a metered ask that no quota check admitted is refused unless the
   person's ``admission.without_quota_check`` says ``admit_metered``. The shipped default refuses.
   A plugin's ``True`` never turns a refusal of the core into an admission.

An admitted answer carries a token. ``scope(answer)`` holds it for the thread that starts the run, and
``require_admitted`` takes it once at the call that starts the process. A token is spent at its
first use, so one answer starts one process.

Registration is in process (``add_check``), the way the hooks seam registers lane code. The plugin
contract's host channel will carry the same call under its reserved name; until that call is built,
a plugin's check is added by code the daemon composes. Per call admission inside a run (an engine's
own retries and turns) is not asked here: the ask carries ``attempt`` so that a later per call ask
can be added where an engine reports usage while it runs.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from recursion_core import settings as settings_mod

ROW_TIME_BOUND = "admission.check_time_bound_s"
ROW_WITHOUT_QUOTA = "admission.without_quota_check"
REFUSE_METERED = "refuse_metered"
ADMIT_METERED = "admit_metered"

# The roads a run can start on. A new road is a new name here and a new place that asks.
ROADS = ("route_service", "eval_direct", "own_loop", "route_process")

BY_CORE = "core"
# Typed codes of a refusal. The route contract carries them inside a ``launch_refused`` detail.
ASK_INVALID = "admission_ask_invalid"
NO_QUOTA = "admission_no_quota_check"
REFUSED_BY_CHECK = "admission_refused_by_check"
CHECK_FAILED = "admission_check_failed"
CHECK_LATE = "admission_check_late"
MISSING = "admission_missing"
SPENT = "admission_spent"


class AdmissionRefused(Exception):
    """A process call found no admission it may use. Nothing was started."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


@dataclass(frozen=True)
class Ask:
    """One attempt of one run. ``connection`` is the route's connection key (or the engine where a
    road has none); ``attempt`` is 0 for the first route and n for the n-th fallback."""

    run_id: str
    road: str
    engine: str
    model: str
    connection: str
    tenant: str
    metered: bool
    attempt: int = 0
    deadline_s: float | None = None


_MINT = object()


class Token:
    """Proof that one ask was admitted. Made only by ``Admission.admit``; spent at its first use."""

    __slots__ = ("run_id", "road", "_spent", "_lock")

    def __init__(self, mint: object, run_id: str, road: str) -> None:
        if mint is not _MINT:
            raise TypeError("an admission token is made only by Admission.admit")
        self.run_id, self.road = run_id, road
        self._spent = False
        self._lock = threading.Lock()

    def spend(self) -> bool:
        with self._lock:
            if self._spent:
                return False
            self._spent = True
            return True


Check = Callable[[Ask], object]


def _row(rows: object, name: str) -> object:
    row = settings_mod.DECLARED[name]
    try:
        value = rows[name] if rows is not None else row.default
    except (KeyError, TypeError):
        value = row.default
    if row.type is float and isinstance(value, int) and not isinstance(value, bool):
        value = float(value)
    if not isinstance(value, row.type) or isinstance(value, bool) != (row.type is bool):
        return row.default
    if row.choices is not None and value not in row.choices:
        return row.default
    if row.floor is not None and value < row.floor:
        return row.default
    return value


def _answer(admitted: bool, code: str | None, reason: str, by: str, token: Token | None = None) -> dict:
    return {"admitted": admitted, "code": code, "reason": reason, "by": by, "token": token}


class Admission:
    """The checks and the person's rows for one composition. ``rows`` is the loaded settings (or any
    mapping of row names); a row that is missing or not a value keeps its shipped default."""

    def __init__(self, rows: Mapping | settings_mod.Loaded | None = None) -> None:
        self._rows = rows
        self._lock = threading.Lock()
        self._checks: tuple[tuple[str, Check, bool], ...] = ()

    def add_check(self, name: str, check: Check, *, quota: bool = False) -> None:
        """Register a check. ``quota`` says it answers for spend; only such a check's admission lets a
        metered run past the core's last word."""

        if not isinstance(name, str) or not name or not callable(check):
            raise ValueError("an admission check needs a name and a callable")
        with self._lock:
            if any(item[0] == name for item in self._checks):
                raise ValueError(f"an admission check named {name!r} is already registered")
            self._checks = (*self._checks, (name, check, bool(quota)))

    def checks(self) -> tuple[str, ...]:
        return tuple(item[0] for item in self._checks)

    def admit(self, ask: object) -> dict:
        """THE admission function. ``{"admitted", "code", "reason", "by", "token"}``; never raises."""

        if (not isinstance(ask, Ask) or ask.road not in ROADS or not isinstance(ask.metered, bool)
                or not isinstance(ask.run_id, str) or not ask.run_id):
            return _answer(False, ASK_INVALID, "the run was not described in a form the core reads, so it was "
                           "not started; this is a fault of the caller, not of the route", BY_CORE)
        bound = _row(self._rows, ROW_TIME_BOUND)
        quota_admitted = False
        for name, check, quota in self._checks:
            refusal = _ask_check(name, check, ask, bound)
            if refusal is not None:
                return refusal
            quota_admitted = quota_admitted or quota
        if ask.metered and not quota_admitted and _row(self._rows, ROW_WITHOUT_QUOTA) != ADMIT_METERED:
            return _answer(False, NO_QUOTA, "no quota plugin answered, so a paid route was not started; unmetered "
                           f"routes still run; install a quota plugin, or set {ROW_WITHOUT_QUOTA} = "
                           f'"{ADMIT_METERED}" in your settings file to start paid routes without one', BY_CORE)
        return _answer(True, None, "", BY_CORE, Token(_MINT, ask.run_id, ask.road))


def _ask_check(name: str, check: Check, ask: Ask, bound: float) -> dict | None:
    box: dict = {}

    def call() -> None:
        try:
            box["answer"] = check(ask)
        except BaseException as exc:  # noqa: BLE001 - a check that raises refuses; nothing escapes it
            box["error"] = type(exc).__name__

    try:
        worker = threading.Thread(target=call, name=f"admission-check-{name}", daemon=True)
        worker.start()
    except RuntimeError as exc:
        return _answer(False, CHECK_FAILED, f"the admission check {name} could not be asked ({type(exc).__name__}), "
                       "so the run was not started; try again when the host has room", name)
    worker.join(bound)
    if worker.is_alive():
        return _answer(False, CHECK_LATE, f"the admission check {name} did not answer within {bound:g} s, so the "
                       f"run was not started; ask the plugin's maker, or raise {ROW_TIME_BOUND}", name)
    if "error" in box:
        return _answer(False, CHECK_FAILED, f"the admission check {name} failed ({box['error']}), so the run was "
                       "not started; ask the plugin's maker, or remove the plugin", name)
    answer = box.get("answer")
    if answer is True:
        return None
    if isinstance(answer, str) and answer:
        return _answer(False, REFUSED_BY_CHECK, f"{name}: {answer}", name)
    return _answer(False, CHECK_FAILED, f"the admission check {name} gave no answer the core reads (True, or a "
                   "reason to refuse), so the run was not started; ask the plugin's maker", name)


_local = threading.local()


class scope:
    """``with scope(answer):`` holds an admitted answer's token for the process this thread starts."""

    def __init__(self, answer: Mapping) -> None:
        token = answer.get("token") if isinstance(answer, Mapping) and answer.get("admitted") is True else None
        self._token = token if isinstance(token, Token) else None
        self._before = None

    def __enter__(self) -> Token | None:
        self._before = getattr(_local, "token", None)
        _local.token = self._token
        return self._token

    def __exit__(self, *_: object) -> None:
        _local.token = self._before


def require_admitted(road: str, *, run_id: str | None = None) -> Token:
    """Called at the line that starts a process. Takes this thread's admission once, or refuses."""

    token = getattr(_local, "token", None)
    if not isinstance(token, Token) or token.road != road or (run_id is not None and token.run_id != run_id):
        raise AdmissionRefused(MISSING, "this run has no admission on record, so it was not started; every metered "
                               "run starts through the admission function")
    if not token.spend():
        raise AdmissionRefused(SPENT, "this run's admission was already used to start a process, so a second "
                               "one was not started; a new attempt asks again")
    return token
