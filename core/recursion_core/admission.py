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
   person's ``admission.without_quota_check`` says ``admit_metered``. A paid run is refused until the
   person has allowed paid runs once; the refusal names the connection, says that nothing was started
   or charged, and gives the one step that allows paid runs. A plugin's ``True`` never turns a refusal
   of the core into an admission.

Only the plugin the person named in ``admission.quota_check`` may register a check that answers for
spend (``quota=True``); a registration of that kind from any other plugin is refused. With the row
empty, no plugin answers for spend and the core's own rule decides.

A row that is not a value (a wrong type, a number that is not finite or is past its floor or ceiling, a
text that is not one of its choices) is named in ``notes()`` and the safe value is in force: for
``admission.without_quota_check`` that is refusing, whatever the shipped default.

An admitted answer carries a token. The function keeps every token it made, by identity and with the ask
it answers, for as long as the token lives. ``read_answer(answer, ask)`` is what a road reads: admitted
only for an answer that says ``True`` and carries a token the function made for that very ask and that no
road has taken yet; the road then holds it. ``scope(answer)`` holds it for the thread that starts the run,
and ``require_admitted(road, run_id=)`` spends it once at the call that starts the process, only for the
road and the run it was made for. So a subclass (none can be made), a copy, a token restored or built by
hand, another run's, another road's and a spent one all fail for one reason: none is the object the
function made for this run.

Registration is in process (``add_check``), the way the hooks seam registers lane code. The plugin
contract's host channel will carry the same call under its reserved name; until that call is built,
a plugin's check is added by code the daemon composes. Per call admission inside a run (an engine's
own retries and turns) is not asked here: the ask carries ``attempt`` so that a later per call ask
can be added where an engine reports usage while it runs.
"""

from __future__ import annotations

import os
import re
import shlex
import threading
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from recursion_core import settings as settings_mod

ROW_TIME_BOUND = "admission.check_time_bound_s"
ROW_WITHOUT_QUOTA = "admission.without_quota_check"
ROW_QUOTA_CHECK = "admission.quota_check"
REFUSE_METERED = "refuse_metered"
ADMIT_METERED = "admit_metered"
ROWS = (ROW_TIME_BOUND, ROW_WITHOUT_QUOTA, ROW_QUOTA_CHECK)
# The value in force for a row that is not a value: the safe one, never the shipped default.
SAFE = {ROW_WITHOUT_QUOTA: REFUSE_METERED, ROW_QUOTA_CHECK: ""}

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
FAILED = "admission_failed"


class AdmissionRefused(Exception):
    """A process call found no admission it may use. Nothing was started."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


@dataclass(frozen=True)
class Ask:
    """One attempt of one run. ``connection`` is the route's connection key (``kind:id``, or the engine
    where a road has none); ``attempt`` is 0 for the first route and n for the n-th fallback."""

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
    """Proof that one ask was admitted. Made only by ``Admission.admit``, which keeps it by identity; spent
    at its first use. Its fields are for reading only: what it answers is the ask the function kept."""

    __slots__ = ("run_id", "road", "_spent", "_lock", "__weakref__")

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("an admission token cannot be subclassed: only the token Admission.admit made and kept "
                        "starts a run")

    def __init__(self, mint: object, run_id: str, road: str) -> None:
        if mint is not _MINT:
            raise TypeError("an admission token is made only by Admission.admit")
        self.run_id, self.road = run_id, road
        self._spent = False
        self._lock = threading.Lock()

    def spend(self) -> bool:
        """Mark the token used: True only the first time, and only for a token the function made."""

        with _MINTED_LOCK:
            row = _row(self)
            if row is None or row[2] == _USED:
                return False
            row[2] = _USED
            self._spent = True
            return True


# The tokens the function made: id -> [weak reference, the ask it answers, its state]. A row lives as long as
# its token (a token nobody holds any more is gone, and so is its row). Only the very object has a row.
_MINTED: dict[int, list] = {}
_MINTED_LOCK = threading.RLock()  # a weak reference's callback may run inside a section that holds it
_LIVE, _HELD, _USED = "live", "held", "used"


def _forget(ref: weakref.ref, key: int) -> None:
    with _MINTED_LOCK:
        row = _MINTED.get(key)
        if row is not None and row[0] is ref:
            del _MINTED[key]


def _mint(ask: Ask) -> Token:
    token = Token(_MINT, ask.run_id, ask.road)
    key = id(token)
    with _MINTED_LOCK:
        _MINTED[key] = [weakref.ref(token, lambda ref, key=key: _forget(ref, key)), ask, _LIVE]
    return token


def _row(token: object) -> list | None:
    """The function's own row for ``token`` (the caller holds the lock), or None for anything it did not make."""

    if type(token) is not Token:
        return None
    row = _MINTED.get(id(token))
    if row is None or row[0]() is not token:
        return None
    return row


_NOT_THIS_RUN = ("this run has no admission of its own on record (the answer handed back was not made for this "
                 "run on this road), so it was not started; every metered run starts through the admission function")
_TAKEN = ("this run's admission was already taken by a start, so a second start was not made; a new attempt "
          "asks again")


Check = Callable[[Ask], object]


def _answer(admitted: bool, code: str | None, reason: str, by: str, token: Token | None = None) -> dict:
    return {"admitted": admitted, "code": code, "reason": reason, "by": by, "token": token}


_UNREAD = object()  # a row the mapping would not give: not a value of any row


def _rows_in_force(rows: object) -> tuple[dict, tuple[str, ...]]:
    """The value in force of each admission row, and a note for each row that was not a value."""

    values = {name: settings_mod.DECLARED[name].default for name in ROWS}
    notes: list[str] = []
    if rows is None:
        return values, ()
    if isinstance(rows, settings_mod.Loaded):
        for name in ROWS:
            values[name] = rows[name]
        # The loader already named what it skipped; a row of ours it could not take refuses here.
        doubt = [str(note) for note in rows.notes
                 if (note.code == settings_mod.UNREADABLE and note.warns)
                 or (note.code == settings_mod.UNKNOWN_KEY and "admission" in note.detail)
                 or (note.code == settings_mod.OUT_OF_RANGE and note.detail.startswith(tuple(SAFE)))]
        if doubt:
            values.update(SAFE)
        return values, tuple(doubt)
    if not isinstance(rows, Mapping):
        values.update(SAFE)
        return values, (f"the admission rows are a {type(rows).__name__}, not a mapping of rows; the safe values "
                        f"are in force ({ROW_WITHOUT_QUOTA} refuses, {ROW_QUOTA_CHECK} is empty)",)
    for name in ROWS:
        row = settings_mod.DECLARED[name]
        try:
            if name not in rows:
                continue
            found = rows[name]
        except Exception:  # noqa: BLE001 - a mapping that cannot be read keeps the safe value
            found = _UNREAD
        if row.type is float and isinstance(found, int) and not isinstance(found, bool):
            found = float(found)
        if settings_mod._fits(row, found):
            values[name] = found
            continue
        kept = SAFE.get(name, row.default)
        values[name] = kept
        notes.append(f"{name}: found {settings_mod._shown(found)}; allowed: {settings_mod._allowed(row)}; "
                     f"{settings_mod._shown(kept)} stays in force")
    return values, tuple(notes)


class Admission:
    """The checks and the person's rows for one composition. ``rows`` is the loaded settings (or any
    mapping of row names); a row that is missing keeps its shipped default, and a row that is not a value
    keeps the safe value (named in ``notes()``)."""

    def __init__(self, rows: Mapping | settings_mod.Loaded | None = None) -> None:
        self._rows = rows
        self._values, self._notes = _rows_in_force(rows)
        self._lock = threading.Lock()
        self._checks: tuple[tuple[str, Check, bool], ...] = ()

    def notes(self) -> tuple[str, ...]:
        """What of the admission rows was not taken, each naming the row and the value in force."""

        return self._notes

    def value(self, name: str) -> object:
        return self._values[name]

    def add_check(self, name: str, check: Check, *, quota: bool = False) -> None:
        """Register a check. ``quota`` says it answers for spend: only the plugin the person named in
        ``admission.quota_check`` may say so, and only such a check's yes lets a metered run past the
        core's last word."""

        if not isinstance(name, str) or not name or not callable(check):
            raise ValueError("an admission check needs a name and a callable")
        named = self._values[ROW_QUOTA_CHECK]
        if quota and name != named:
            now = f"that row names {named}" if named else "that row is empty"
            raise ValueError(f"the admission check {name} asked to answer for spend, but only the plugin named in "
                             f"{ROW_QUOTA_CHECK} of your settings file may, and {now}; {name} was not registered; "
                             f'to make {name} your quota check, write quota_check = "{name}" under [admission] '
                             "in your settings file")
        with self._lock:
            if any(item[0] == name for item in self._checks):
                raise ValueError(f"an admission check named {name!r} is already registered")
            self._checks = (*self._checks, (name, check, bool(quota)))

    def checks(self) -> tuple[str, ...]:
        return tuple(item[0] for item in self._checks)

    def admit(self, ask: object) -> dict:
        """THE admission function. ``{"admitted", "code", "reason", "by", "token"}``; never raises."""

        try:
            return self._admit(ask)
        except Exception as exc:  # noqa: BLE001 - a fault of the function itself refuses; nothing starts
            return _answer(False, FAILED, f"the admission function met a fault of its own ({type(exc).__name__}), "
                           "so the run was not started and nothing was charged; this is a fault of the core, "
                           "not of the route or of a plugin", BY_CORE)

    def _admit(self, ask: object) -> dict:
        if (type(ask) is not Ask or ask.road not in ROADS or not isinstance(ask.metered, bool)
                or not isinstance(ask.run_id, str) or not ask.run_id):
            return _answer(False, ASK_INVALID, "the run was not described in a form the core reads, so it was "
                           "not started; this is a fault of the caller, not of the route", BY_CORE)
        bound = self._values[ROW_TIME_BOUND]
        quota_admitted = False
        for name, check, quota in self._checks:
            refusal = _ask_check(name, check, ask, bound)
            if refusal is not None:
                return refusal
            quota_admitted = quota_admitted or quota
        if ask.metered and not quota_admitted and self._values[ROW_WITHOUT_QUOTA] != ADMIT_METERED:
            return _answer(False, NO_QUOTA, self._first_paid_run_words(ask), BY_CORE)
        return _answer(True, None, "", BY_CORE, _mint(ask))

    def _first_paid_run_words(self, ask: Ask) -> str:
        kind, _, ident = str(ask.connection).partition(":")
        named = f'your connection "{ident}" ({kind})' if ident else f'"{ask.connection}"'
        step, undo = _the_one_step(self._rows)
        return (f"This run would be charged to {named}, and paid runs have not been allowed yet. Nothing was "
                "started and nothing was charged: no quota plugin answered, so a paid route was not started; "
                f"unmetered routes still run. {step} You are asked this once: from then on paid runs start "
                "without asking and draw on the connection's allowance or key, with nothing counting the spend "
                f"until a quota plugin is named in {ROW_QUOTA_CHECK}. To keep refusing paid runs, do nothing: they "
                f"stay refused, and unmetered routes still run. {undo}")


_LINE = f'without_quota_check = "{ADMIT_METERED}"'
_HEADER = re.compile(r"^[ \t]*\[[ \t]*admission[ \t]*\]", re.MULTILINE)


def _the_one_step(rows: object) -> tuple[str, str]:
    """The step that allows paid runs, as a command and as an edit of the file, for the file as it is now."""

    undo = "To refuse paid runs again later, delete that line."
    path = rows.path if isinstance(rows, settings_mod.Loaded) else None
    if path is None:
        return (f"To allow paid runs (the setting {ROW_WITHOUT_QUOTA}), add the line `{_LINE}` under "
                "`[admission]` in your settings file (`python -m recursion_core.settings` prints where it is; a "
                "new file begins with the line `version = 1` and is your own, chmod 600)."), undo
    unread = [note.detail for note in rows.notes if note.code == settings_mod.UNREADABLE and note.warns]
    if unread:
        return (f"Your settings file cannot be used: {unread[0]}; so paid runs stay refused. Correct it as that "
                f"says, then add the line `{_LINE}` under `[admission]` (the setting {ROW_WITHOUT_QUOTA})."), undo
    q = shlex.quote(path)
    doc, why = settings_mod._read(Path(path))
    if why is not None:  # it changed since the settings were read
        return (f"Your settings file {path} {why}; correct it, then add the line `{_LINE}` under `[admission]` "
                f"(the setting {ROW_WITHOUT_QUOTA})."), undo
    if doc is None:
        lines = ("version = 1", "[admission]", _LINE)
        command = (f"mkdir -p {shlex.quote(os.path.dirname(path))} && printf 'version = 1\\n\\n[admission]\\n"
                   f"{_LINE}\\n' > {q} && chmod 600 {q}")
        edit = (f"create {path} as a file of your own (chmod 600) with these three lines: "
                + ", ".join(f"`{line}`" for line in lines))
    elif "admission" not in doc:
        command = f"printf '\\n[admission]\\n{_LINE}\\n' >> {q}"
        edit = f"add these two lines at the end of {path}: `[admission]`, `{_LINE}`"
    elif isinstance(doc["admission"], Mapping) and "without_quota_check" in doc["admission"]:
        command = (r"sed -i 's/^\([[:blank:]]*\(admission\.\)\{0,1\}without_quota_check[[:blank:]]*=[[:blank:]]*\)"
                   rf'.*/\1"{ADMIT_METERED}"/' + f"' {q}")
        edit = f'change the value of without_quota_check in {path} to `"{ADMIT_METERED}"`'
        undo = 'To refuse paid runs again later, set that value back to "refuse_metered".'
    elif _HEADER.search(_text(path)):
        command = rf"sed -i '/^[[:blank:]]*\[[[:blank:]]*admission[[:blank:]]*\]/a {_LINE}' {q}"
        edit = f"add the line `{_LINE}` under `[admission]` in {path}"
    else:
        command = rf"sed -i '/^[[:blank:]]*version[[:blank:]]*=/a admission.{_LINE}' {q}"
        edit = f"add the line `admission.{_LINE}` under `version = 1` in {path}"
    return (f"To allow paid runs (the setting {ROW_WITHOUT_QUOTA}), run this once: `{command}`; or, if you edit "
            f"the file yourself, {edit}."), undo


def _text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ""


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


def read_answer(answer: object, ask: Ask | None = None) -> dict:
    """What a road reads from an admission's answer (or from the fault it raised): admitted only when the
    answer says ``True`` and carries a token the function made and has not seen taken; with ``ask`` (every
    road gives the ask it built), only a token made for that very ask, which the road then holds. Another
    run's, another road's or a taken token refuses as ``admission_missing`` or ``admission_spent``; a
    refusal comes back with its code and reason as it came; anything else is refused as
    ``admission_failed``, and nothing starts."""

    try:
        if isinstance(answer, BaseException):
            return _answer(False, FAILED, f"the admission function failed ({type(answer).__name__}), so the run "
                           "was not started and nothing was charged", BY_CORE)
        if isinstance(answer, Mapping):
            said = answer.get("admitted")
            token = answer.get("token")
            if said is True and type(token) is Token:
                refused = _claim(token, ask)
                return dict(answer) if refused is None else refused
            code, reason = answer.get("code"), answer.get("reason")
            if said is False and isinstance(code, str) and code and isinstance(reason, str):
                return dict(answer)
    except Exception:  # noqa: BLE001 - an answer that cannot be read is no admission
        pass
    return _answer(False, FAILED, "the admission function gave no answer the core reads (admitted True with its "
                   "token, or a refusal with its code and reason), so the run was not started and nothing was "
                   "charged", BY_CORE)


def _claim(token: Token, ask: Ask | None) -> dict | None:
    """None when ``token`` is one the function made (for ``ask``, when given) and is not taken; the refusal
    otherwise. With ``ask``, the road that read it holds it from now on."""

    with _MINTED_LOCK:
        row = _row(token)
        if row is None or (ask is not None and not (type(ask) is Ask and row[1] == ask)):
            return _answer(False, MISSING, _NOT_THIS_RUN, BY_CORE)
        if row[2] != _LIVE:
            return _answer(False, SPENT, _TAKEN, BY_CORE)
        if ask is not None:
            row[2] = _HELD
    return None


_local = threading.local()


class scope:
    """``with scope(answer):`` holds an admitted answer's token for the process this thread starts."""

    def __init__(self, answer: Mapping) -> None:
        token = answer.get("token") if isinstance(answer, Mapping) and answer.get("admitted") is True else None
        self._token = token if type(token) is Token else None
        self._before = None

    def __enter__(self) -> Token | None:
        self._before = getattr(_local, "token", None)
        _local.token = self._token
        return self._token

    def __exit__(self, *_: object) -> None:
        _local.token = self._before


def require_admitted(road: str, *, run_id: str | None = None) -> Token:
    """Called at the line that starts a process. Spends this thread's admission once, or refuses: only a
    token the function made, for this road (and this run, when ``run_id`` is given) by the ask it kept."""

    token = getattr(_local, "token", None)
    with _MINTED_LOCK:
        row = _row(token)
        if row is None or row[1].road != road or (run_id is not None and row[1].run_id != run_id):
            raise AdmissionRefused(MISSING, "this run has no admission on record, so it was not started; every "
                                   "metered run starts through the admission function")
        if row[2] == _USED:
            raise AdmissionRefused(SPENT, "this run's admission was already used to start a process, so a second "
                                   "one was not started; a new attempt asks again")
        row[2] = _USED
        token._spent = True
    return token
