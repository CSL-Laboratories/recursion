"""The routing decision: ``decide(config, detection, task)``, a pure function with no history input.

The order (grill Q45, ported from the vault prototype 20261107-csl729-routing-config-q45-01, section 3):

1. A hand pick on the task wins over every rule and the default. If its engine is not routable the
   task is REFUSED with the reason; it is never sent anywhere else.
2. Otherwise the first rule that matches the task and whose engine is routable. A matching rule whose
   engine is not routable is listed as a skipped candidate with its reason, and the next rule is
   tried (``undetected_rule: skip``), or the task is refused (``undetected_rule: refuse``).
3. Otherwise the default. If its engine is not routable the task is refused; no other engine is
   ever picked in its place.

``detection`` is plain data: ``{"engines": {"<engine>": {"routable": bool, "reason": <code or null>}}}``.
An engine absent from it is ``not_detected``. The snapshot is validated as a whole before any entry is
read: one malformed entry makes the whole snapshot unusable, and every task is refused with
``detection_malformed`` (a missing one: ``detection_unavailable``). An engine the snapshot marks
routable but ``routes.json`` does not configure is ``route_not_configured``. (This slice takes the
snapshot as an argument; ``detect.py``, which builds it from the loaded routes, the breaker and the
key store, is the next slice.)

The task carries ``task_kind`` (a string), ``tags`` (a list of strings) and ``hand_pick``
(``{engine, model}``, model null for the one routes.json configures), the words of the control schema's
``route.explain`` params; any other key is ignored. A decision reads nothing else: no clock, no file,
no earlier result. A limit or an error an engine returned can never change the next decision.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from recursion_core.routing.config import ENGINES, Config, _model_ok

REASONS = ("hand_pick", "config", "default")   # common.v1 route_decision.reason
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")     # common.v1 code_word
_MISSING = object()


class _Refuse(Exception):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(code)
        self.code, self.reason = code, reason


def _is_str(value: object) -> bool:
    return issubclass(type(value), str)


def _is_list(value: object) -> bool:
    return issubclass(type(value), list)


def _is_dict(value: object) -> bool:
    return issubclass(type(value), dict)


def _entry_ok(engine: object, entry: object) -> bool:
    if not _is_str(engine) or engine not in ENGINES or not isinstance(entry, Mapping):
        return False
    routable, reason = entry.get("routable"), entry.get("reason")
    if type(routable) is not bool:
        return False
    if routable:
        return reason is None
    return _is_str(reason) and _CODE.fullmatch(reason) is not None


def _snapshot_once(engines: Mapping) -> tuple[dict | None, str | None, bool]:
    try:
        rows = dict.copy(engines) if type(engines) is dict else dict(engines)
    except (KeyError, RuntimeError):
        return None, "detection_malformed", False
    plain_rows = all(type(row) is dict for row in rows.values())
    out: dict[str, dict] = {}
    for eng, row in rows.items():
        try:
            if type(row) is dict:
                snap_row = dict.copy(row)
                entry = {"routable": snap_row.get("routable"), "reason": snap_row.get("reason")}
            else:
                entry = {"routable": row.get("routable"), "reason": row.get("reason")} if isinstance(row, Mapping) else None
        except (KeyError, RuntimeError):
            return None, "detection_malformed", False
        if not _entry_ok(eng, entry):
            return None, "detection_malformed"
        out[eng] = entry
    if not plain_rows:
        return out, None, False
    try:
        same_rows = all(
            dict.get(row, "routable") == out[eng]["routable"]
            and dict.get(row, "reason") == out[eng]["reason"]
            for eng, row in rows.items()
        )
        if same_rows and (type(engines) is not dict or dict.copy(engines) == rows):
            return out, None, False
    except (KeyError, RuntimeError):
        return None, "detection_malformed", False
    return None, "detection_malformed", True


def snapshot(detection: object) -> tuple[dict | None, str | None]:
    """``(engine -> {"routable", "reason"}, None)`` for a well-formed snapshot, or ``(None, code)``.

    Well formed: a mapping whose ``engines`` is a mapping from known engine ids to entries, each with a
    boolean ``routable``, a ``reason`` that is null (or absent) exactly when the entry is routable and
    otherwise a typed code. Other keys are allowed and ignored.
    """
    if not isinstance(detection, Mapping):
        return None, "detection_unavailable"
    try:
        engines = detection.get("engines", _MISSING)
    except (KeyError, RuntimeError):
        return None, "detection_malformed"
    if engines is _MISSING:
        return None, "detection_unavailable"
    if not isinstance(engines, Mapping):
        return None, "detection_malformed"
    for _ in range(4):
        result = _snapshot_once(engines)
        if len(result) == 2:
            return result
        out, err, retry = result
        if not retry:
            return out, err
    return None, "detection_malformed"


def _state(config: Config, entries: dict | None, err: str | None, engine: str) -> str | None:
    """None when ``engine`` is routable, else the typed reason it is not."""
    if entries is None:
        return err
    entry = entries.get(engine)
    if entry is None:
        return "not_detected"
    if not entry["routable"]:
        return entry.get("reason") or "detection_malformed"
    if config._routes.get(engine) is None:
        return "route_not_configured"
    return None


def _same_str(a: object, b: object) -> bool:
    if a is None or b is None:
        return a is b
    return _is_str(a) and _is_str(b) and str.__eq__(a, b)


def _same_str_list(a: list, b: list) -> bool:
    return (
        len(a) == len(b)
        and all(_is_str(x) and _is_str(y) and str.__eq__(x, y)
                for x, y in zip(a, b))
    )


def _task(task: object) -> tuple[str | None, frozenset, dict | None]:
    if not isinstance(task, Mapping):
        raise _Refuse("bad_task", "task")
    is_dict = _is_dict(task)
    for _ in range(4):
        try:
            # Snapshot dicts together. Other mappings may have unrelated keys we cannot read.
            fields = dict.copy(task) if is_dict else task
            kind = fields.get("task_kind")
            tags_ref = fields.get("tags")
            hand = fields.get("hand_pick")
            if kind is not None and not _is_str(kind):
                raise _Refuse("bad_task", "task_kind")
            is_list = _is_list(tags_ref)
            tags = list.copy(tags_ref) if type(tags_ref) is list else (
                tags_ref.copy() if is_list else tags_ref
            )
            if not is_dict:
                break
            after = dict.copy(task)
            if hand is None and after.get("hand_pick") is not None:
                raise _Refuse("bad_hand_pick", "hand_pick changed")
            # Finish all verification reads before any equality comparison so no element hook can interleave.
            checked = raw = None
            if is_list:
                checked = list.copy(tags_ref) if type(tags_ref) is list else tags_ref.copy()
                raw = checked if type(tags_ref) is list else list.copy(tags_ref)
            after2 = dict.copy(task)
        except (KeyError, RuntimeError):
            raise _Refuse("bad_task", "task changed") from None
        same_tags = True
        if is_list:
            if type(tags) is not list or not all(_is_str(t) for t in tags):
                raise _Refuse("bad_task", "tags")
            same_tags = (
                type(checked) is list and type(raw) is list
                and _same_str_list(checked, tags) and _same_str_list(raw, tags)
            )
        if (same_tags
                and _same_str(after.get("task_kind"), kind)
                and _same_str(after2.get("task_kind"), kind)
                and after.get("tags") is tags_ref and after2.get("tags") is tags_ref
                and after.get("hand_pick") is hand and after2.get("hand_pick") is hand):
            break
    else:
        raise _Refuse("bad_task", "task changed")
    if kind is not None:
        if not (_is_str(kind) and kind):
            raise _Refuse("bad_task", "task_kind")
        kind = str.__add__("", kind)
    if tags is not None and not (type(tags) is list and all(_is_str(t) and str.__len__(t) > 0 for t in tags)):
        raise _Refuse("bad_task", "tags")
    if hand is None:
        # Do not silently route by rule if a hand pick arrived while we copied the tags.
        try:
            if task.get("hand_pick") is not None:
                raise _Refuse("bad_hand_pick", "hand_pick changed")
        except (KeyError, RuntimeError):
            raise _Refuse("bad_hand_pick", "hand_pick changed") from None
        return kind, frozenset(str.__add__("", t) for t in (tags or ())), None
    if not isinstance(hand, Mapping):
        raise _Refuse("bad_hand_pick", "hand_pick must be {engine, model}")
    try:
        hand = dict(hand)
    except (KeyError, RuntimeError):
        raise _Refuse("bad_hand_pick", "hand_pick changed") from None
    engine, model = hand.get("engine"), hand.get("model")
    if set(hand) - {"engine", "model"} or not _is_str(engine) or engine not in ENGINES:
        raise _Refuse("bad_hand_pick", "hand_pick must be {engine, model}")
    if model is not None and not _model_ok(model):
        raise _Refuse("bad_hand_pick", "hand_pick.model")
    return kind, frozenset(), {"engine": engine, "model": model}


def _matches(rule, kind: str | None, tags: frozenset) -> bool:
    if rule.task_kind is not None and kind not in rule.task_kind:
        return False
    if rule.tags_all is not None and not rule.tags_all <= tags:
        return False
    return True


def _configured_model(config: Config, engine: str) -> str | None:
    entry = config._routes.get(engine)
    route = entry.get("route") if isinstance(entry, Mapping) else None
    model = route.get("model") if isinstance(route, Mapping) else None
    return model if _is_str(model) and model else None


def decide(config: Config, detection: object, task: object) -> dict:
    """One decision for one task. Pure: the same three inputs always give the same answer.

    Routed::

        {"ok": True, "reason": "hand_pick" | "config" | "default", "rule": <rule id or None>,
         "engine", "model", "login", "vendor", "connection": {"kind", "id"},
         "candidates": [{"source", "engine", "model", "skipped": None | <code>}], "hand_pick"}

    Refused (nothing may be launched)::

        {"ok": False, "code", "reason", "engine", "rule", "candidates", "hand_pick"}

    ``candidates`` lists every route that was considered, in order: a matching rule passed over, then
    the one chosen (``skipped: None``). ``model`` is the route's own model, or the one routes.json
    configures for the engine when the route names none.
    """
    entries, err = snapshot(detection)
    candidates: list[dict] = []
    try:
        kind, tags, hp = _task(task)
    except _Refuse as bad:
        return {"ok": False, "code": bad.code, "reason": bad.reason, "engine": None, "rule": None,
                "candidates": candidates, "hand_pick": None}

    def model_of(model: str | None, engine: str) -> str | None:
        return model if model is not None else _configured_model(config, engine)

    def chosen(reason: str, rule: str | None, source: str, engine: str, model: str | None) -> dict:
        lg = config.logins[config.engine_login[engine]]
        candidates.append({"source": source, "engine": engine, "model": model, "skipped": None})
        return {"ok": True, "reason": reason, "rule": rule, "engine": engine, "model": model, "login": lg.id,
                "vendor": lg.vendor, "connection": {"kind": lg.kind, "id": lg.connection_id},
                "candidates": candidates, "hand_pick": hp}

    def refused(code: str, why: str, engine: str, rule: str | None) -> dict:
        return {"ok": False, "code": code, "reason": why, "engine": engine, "rule": rule,
                "candidates": candidates, "hand_pick": hp}

    if hp is not None:
        eng, model = hp["engine"], model_of(hp["model"], hp["engine"])
        if eng not in config.engine_login:
            candidates.append({"source": "hand_pick", "engine": eng, "model": model, "skipped": "no_login"})
            return refused("hand_pick_engine_without_login", "no_login", eng, None)
        why = _state(config, entries, err, eng)
        if why is not None:
            # The hand pick wins: it is honoured or refused, never replaced.
            candidates.append({"source": "hand_pick", "engine": eng, "model": model, "skipped": why})
            return refused("hand_pick_engine_unavailable", why, eng, None)
        return chosen("hand_pick", None, "hand_pick", eng, model)

    for rule in config.rules:
        if not _matches(rule, kind, tags):
            continue
        eng, model = rule.route.engine, model_of(rule.route.model, rule.route.engine)
        why = _state(config, entries, err, eng)
        if why is None:
            return chosen("config", rule.id, f"rule:{rule.id}", eng, model)
        candidates.append({"source": f"rule:{rule.id}", "engine": eng, "model": model, "skipped": why})
        if config.undetected_rule == "refuse":
            return refused("rule_engine_unavailable", why, eng, rule.id)

    eng, model = config.default.engine, model_of(config.default.model, config.default.engine)
    why = _state(config, entries, err, eng)
    if why is None:
        return chosen("default", None, "default", eng, model)
    candidates.append({"source": "default", "engine": eng, "model": model, "skipped": why})
    return refused("default_engine_unavailable", why, eng, None)


def route_decision(decision: Mapping) -> dict | None:
    """The control schema's ``route_decision`` (common.v1: chosen, reason, candidates, hand_pick) for a routed
    decision, or None for a refusal. This is what the run record keeps and the ``route.decision`` event
    carries; the start path that stores it is a later slice."""
    if not decision.get("ok"):
        return None
    return {
        "chosen": {"engine": decision["engine"], "model": decision["model"],
                   "connection": dict(decision["connection"])},
        "reason": decision["reason"],
        "candidates": [{"engine": c["engine"], "model": c["model"], "skipped": c["skipped"]}
                       for c in decision["candidates"]],
        "hand_pick": None if decision["hand_pick"] is None else dict(decision["hand_pick"]),
    }
