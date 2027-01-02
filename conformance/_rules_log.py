"""What is read from a log: instants, transcripts, Tasks, starts and pages. Loaded by ``rules.py`` alone."""
from __future__ import annotations

import datetime
import hashlib
import re

rules = None    # the live names of the rules.py that loaded this file, which binds them here for that load alone

_INSTANT = re.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z")   # [0-9], no digit class


def milliseconds(timestamp: str) -> int:
    """A timestamp of these records as milliseconds since the start of 1970, or refuse.

    The pattern in the schemas takes any day from 01 to 31 in any month. A date that does not exist
    (2026-02-31) is refused here, with ``timestamp``.

    The real-instant check validates the seconds spelling as well as the calendar date. A :60 spelling
    is accepted only for an actual UTC leap second supported by the timestamp profile; it is not
    normalized from an arbitrary minute into its successor. Otherwise it is refused as timestamp. THE
    PROFILE OF THESE RECORDS SUPPORTS NO LEAP SECOND: seconds are 00 to 59, so every :60 is refused, on
    a day that had a leap second as on any other. The check stands on its own: the hour is 00 to 23, the
    minute and the second 00 to 59, and the text has exactly this shape, whatever a pattern said before.
    """
    try:
        # The exact spelling, digit for digit: the ten ASCII digits and no other character a language calls one.
        if rules._INSTANT.fullmatch(timestamp) is None:
            raise ValueError(timestamp)
        year, month, date = int(timestamp[0:4]), int(timestamp[5:7]), int(timestamp[8:10])
        hour, minute, second, milli = int(timestamp[11:13]), int(timestamp[14:16]), int(timestamp[17:19]), int(timestamp[20:23])
        if hour > 23 or minute > 59 or second > 59:
            raise ValueError(timestamp)
        days = datetime.date(year, month, date).toordinal() - datetime.date(1970, 1, 1).toordinal()
        return ((days * 24 + hour) * 60 + minute) * 60000 + second * 1000 + milli
    except (ValueError, AttributeError, TypeError):
        raise rules.Refused("timestamp") from None


_STATE_FROM = {"turn.ended": "outcome", "approval.answered": "state", "stop.result": "code", "steer.queued": "state",
               "interrupt": "outcome"}
_TEXT_FROM = {"engine.output": "text", "turn.started": "text", "tool.result": "text", "result": "detail"}


def _plain(text) -> bool:
    return text is None or all(ch in "\t\n" or " " <= ch <= "~" for ch in text)


def transcript_fields(events: list) -> list:
    """What each line of a transcript must carry because its event says so: one dict for each event of a
    log, in order, the log's first event first.

    ``seq``, ``event_type``, ``source`` and ``trust`` are the event's. ``time_rel_ms`` is the event's
    time minus the time of the log's first event, in milliseconds, and never less than the line before
    it: when the clock steps back, a line keeps the value of the line before, so the time of a
    transcript never runs backwards and is never negative. ``state`` is the state word the event
    reports: for state.changed the entity's state in the post-image (for a run the stored record's, or
    the daemon row's when there is no stored record); for turn.ended its outcome; for approval.answered
    its state; for stop.result its code; for steer.queued its state; for interrupt its outcome; null
    for every other type.

    ``text`` is given only where the text is the event's own: the payload's text for engine.output,
    turn.started and tool.result, the detail of a result, and the rendered lines of an
    approval.requested joined by line feeds. Text that came from an engine goes through the core's
    sanitizer, whose rule is not part of these records, so this function gives the text of such an
    event only when it is plain (printable ASCII, tabs and line feeds), which a sanitizer leaves as it
    is. For every other type the text is a sentence of the core's renderer and is not given here; nor
    are ``speech`` and ``focus``.
    """
    lines, first, last = [], None, 0
    for event in events:
        at = rules.milliseconds(event["time"])
        first = at if first is None else first
        last = max(last, at - first)
        kind, payload = event["type"], event["payload"]
        if kind == "state.changed":
            image = payload["post_image"]
            if payload["entity"] == "run":
                image = image["control_record"] or image["daemon_row"]
            state = image["state"]
        else:
            state = payload[rules._STATE_FROM[kind]] if kind in rules._STATE_FROM else None
        line = {"seq": event["seq"], "time_rel_ms": last, "event_type": kind, "source": event["source"],
                "trust": event["trust"], "state": state}
        if kind == "approval.requested":
            line["text"] = "\n".join(item["text"] for item in payload["rendered"])
        elif kind in rules._TEXT_FROM and rules._plain(payload[rules._TEXT_FROM[kind]]):
            line["text"] = payload[rules._TEXT_FROM[kind]]
        lines.append(line)
    return lines


def transcript_problems(events: list, lines: list) -> list:
    """Where the lines are not the projection of the events: ``"<line number>:<field>"`` for each field a
    line carries that is not what its event says, ``"count"`` when there is not one line for each event,
    ``"refused:<code>"`` when an event's time is not a moment that exists."""
    try:
        fields = rules.transcript_fields(events)
    except rules.Refused as refusal:
        return ["refused:" + refusal.code]
    problems = [] if len(lines) == len(fields) else ["count"]
    for number, (line, wanted) in enumerate(zip(lines, fields), 1):
        problems += [f"{number}:{key}" for key, value in wanted.items() if line.get(key) != value]
    return problems


# ----------------------------------------------------------------------------------------- the Task
def _log_times(events: list, entity: str, entity_id: str, of_turn: str | None = None) -> tuple:
    """created_at and updated_at of the Task of one entity (a run or a turn), from the log as it is
    retained: created_at is null, because no event of this version establishes a creation and its time
    (see below), and updated_at is the time of the latest state.changed OF THAT run or turn, or null where
    the log holds none.

    Which entity a state.changed is of is said in its payload: ``entity`` and ``entity_id`` (event.v1.json,
    state.changed). Where the event is filed, the ``turn_id`` beside its payload, says under which turn it
    was logged and not what changed. Both are asked for a turn: the event is filed under that turn
    (``of_turn``, as before) AND its payload names that turn. So a change of the run or of the session that
    is filed under a turn is not a change of that turn and does not move its Task; and a change of a turn,
    of a session or of another run in a run's log does not move that run's.

    Task created_at comes from retained creation metadata or an event that establishes creation of that
    entity. Position 1 and absence of an earlier replay.gap are retention checks, not proof of creation.
    In particular, state.changed with reason snapshot describes an entity that already existed when
    logging began and is not its creation event; reconcile likewise does not establish creation. If no
    retained fact establishes the origin, created_at is null. updated_at may still use a later retained
    state change.

    A first state.changed with reason commit is an observation of a committed image, not by itself proof
    of creation or of its time. Coalesced or sampled observations, including coalesced null, cannot
    supply created_at from the event's write time. Use retained creation metadata or an event whose
    producer establishes creation and its timestamp as part of creating that entity. With no such
    retained fact, created_at is null. A continuous prefix and reason commit do not replace this
    requirement; updated_at may still use the retained observation time.

    No record of this version carries creation metadata of its own in the timestamp form, and no event
    type of this version is written by its producer as part of creating a run or a turn. So created_at
    is null for every Task here, whatever the log holds, until a later version gives one of the two.
    """
    mine = [event for event in events if of_turn is None or event.get("turn_id") == of_turn]
    changed = [event["time"] for event in mine if event["type"] == "state.changed"
               and event["payload"]["entity"] == entity and event["payload"]["entity_id"] == entity_id]
    return None, (changed[-1] if changed else None)


def task_of_run(view: dict, events: list = (), pending_approval_ids: list = ()) -> dict:
    """What the Task of a run started without a session must say, from the run's view and its log.

    The Task has no store of its own: these fields are derived each time, so they survive a restart.
    Starting, running, a Stop pending and an unobservable unit are ``working`` (``input_required``
    while an approval is pending), and a Stop that was asked and is not confirmed sets
    ``cancel_requested`` (the view says ``stop_pending``, or carries a stop record, or both). ``working``
    for an unobservable unit means that no terminal outcome is known, not that progress was observed. ``stopped`` is ``cancelled``: only a confirmed Stop is. A run that ended with
    a result is ``completed`` when the result carries no code and says ok, and ``failed`` with the
    result's code when it carries one. (The route contract writes ok exactly when there is no code. A
    result that breaks that is never ``completed``: one that says ok and carries a code is ``failed``
    with that code, and one that says error and carries none is ``failed`` with the code
    ``result_invalid``.) The Task's ``result_ref`` is the run id, and the whole result stays in run.status. A run
    that ended with NO result kept is ``failed`` with the code ``result_unavailable``. A start that
    never launched is ``failed`` with the code ``start_failed``; its detail is the code of the record's
    ``start_error`` when the record carries one, and null when it does not (the reason is not durable
    until the lane that owns Stop writes it). A run lost at a reboot is ``failed`` with the code
    ``lost_reboot``. A Task of a run has no turn outcome and does not expire.
    """
    state, run_id, result = view["state"], view["run_id"], view.get("result")
    created_at, updated_at = rules._log_times(list(events), "run", run_id)
    task = {"task_id": run_id, "source": "run", "session_id": None, "run_id": run_id, "turn_id": None,
            "outcome": None, "cancel_requested": False, "pending_approval_ids": [], "expires_at": None,
            "created_at": created_at, "updated_at": updated_at, "result": None}
    if state in ("starting", "running", "stop_pending", "unknown"):
        task["pending_approval_ids"] = list(pending_approval_ids)
        task["status"] = "input_required" if pending_approval_ids else "working"
        # Either sign of a Stop that was asked and is not confirmed: the state, or the stop record.
        task["cancel_requested"] = state == "stop_pending" or view.get("stop") is not None
    elif state == "stopped":
        task["status"] = "cancelled"
    elif state == "ended" and result is not None:
        ok = result["code"] is None and result["status"] == "ok"
        task["status"] = "completed" if ok else "failed"
        task["result"] = {"code": None if ok else (result["code"] or "result_invalid"), "detail": result["detail"],
                          "result_ref": run_id}
    elif state == "ended":
        task["status"] = "failed"
        task["result"] = {"code": "result_unavailable", "detail": None, "result_ref": None}
    elif state == "start_failed":
        kept = view.get("start_error")
        task["status"] = "failed"
        task["result"] = {"code": "start_failed", "detail": kept["code"] if kept else None, "result_ref": None}
    elif state == "lost_reboot":
        task["status"] = "failed"
        task["result"] = {"code": "lost_reboot", "detail": None, "result_ref": None}
    else:
        raise rules.Refused("state")
    return task


def task_of_turn(session: dict, turn_id: str, events: list = (), pending_approval_ids: list = ()) -> dict:
    """What the Task of a session's turn must say, from the session record and its log.

    It is never derived from the latest result of a run that several turns share: the result is the
    turn's own and so is the expiry. Queued and running are ``working`` (``input_required`` while an
    approval is pending for it); ``ended`` is ``completed``, with the turn's outcome so that a caller
    can tell done from waiting; ``failed`` is ``failed``; ``interrupted`` and ``stopped`` are
    ``cancelled``. Cancelling a turn's Task is an interrupt of that turn, not a Stop: the worker may
    live on. ``cancel_requested`` is true while the session's Stop is pending and the turn has not ended.
    """
    turn = next((item for item in session["turns"] if item["turn_id"] == turn_id), None)
    if turn is None:
        raise rules.Refused("turn_unknown")
    created_at, updated_at = rules._log_times(list(events), "turn", turn_id, of_turn=turn_id)
    live = turn["state"] in ("queued", "running")
    status = {"queued": "working", "running": "working", "ended": "completed", "failed": "failed",
              "interrupted": "cancelled", "stopped": "cancelled"}[turn["state"]]
    if live and pending_approval_ids:
        status = "input_required"
    return {"task_id": turn_id, "source": "turn", "session_id": session["session_id"], "run_id": turn["run_id"],
            "turn_id": turn_id, "status": status, "outcome": turn["outcome"],
            "cancel_requested": live and session["state"] == "stop_pending",
            "pending_approval_ids": list(pending_approval_ids) if live else [], "expires_at": turn["expires_at"],
            "created_at": created_at, "updated_at": updated_at, "result": turn["result"]}


def task_problems(wanted: dict, task: dict) -> list:
    """The fields of a Task that are not what its source says, by name. What the rule does not decide
    (the message for a person, the advice on when to ask again) is not compared."""
    return [key for key, value in wanted.items() if task.get(key) != value]


# -------------------------------------------------------------------------- the identity of a start
INTENT_VERSION = 1


def start_intent_text(request: dict, declared) -> str:
    """The exact preimage of a start intent, version 1: the text, as RFC 8785 writes it, of ONE object:
    ``engine`` as the request supplied it, or null when it names none; ``prompt_sha256``, the SHA-256 of
    the prompt's UTF-8 bytes; and each extension that the start path's registry DECLARED and that is
    present and not null in the validated request. An extension nobody declared, one that is absent and
    one that is null are all left out. It is taken from what the client sent, before any registrant
    normalises or routes the request, and never from a registrant's output."""
    intent = {"engine": request.get("engine"),
              "prompt_sha256": hashlib.sha256(request["prompt"].encode("utf-8")).hexdigest()}
    for field in declared:
        if request.get(field) is not None:
            intent[field] = request[field]
    rules.check_value(intent)
    return rules.text_of(intent)


def start_key_of(request: dict, declared) -> dict | None:
    """The ``start_key`` a start stores, or None for a request with no ``client_key`` (it stores no identity).

    ``declared`` is None when no lane has registered on the start path: the identity is then the legacy
    three members and nothing else, exactly as today. Otherwise it is the collection of declared
    extension fields (the sessions lane's ``session_id`` and ``turn_id`` are declared, internal ones),
    and the key also carries ``intent_version`` and ``intent_sha256``, the SHA-256 of the UTF-8 bytes of
    ``start_intent_text``.
    """
    key = request.get("client_key")
    if not isinstance(key, str):
        return None
    start_key = {"client_key": key, "engine": request.get("engine"),
                 "prompt_sha256": hashlib.sha256(request["prompt"].encode("utf-8")).hexdigest()}
    if declared is not None:
        start_key["intent_version"] = rules.INTENT_VERSION
        start_key["intent_sha256"] = hashlib.sha256(rules.start_intent_text(request, declared).encode("utf-8")).hexdigest()
    return start_key


def start_retry(stored: dict, request: dict, declared) -> str:
    """How a keyed request compares with the ``start_key`` already stored under its tenant and key:
    ``"retry"`` or ``"client_key_reused"``. The lookup comes before any registrant runs.

    A stored key with an intent: an equal ``intent_sha256`` is a retry, anything else is refused. A
    stored LEGACY key (no intent): a request with no declared extension present is compared on the three
    legacy members, as today, and one with a declared extension present is refused, because what the
    first request launched cannot be established. A stored key with an intent, read where the start
    path is off (``declared`` is None), never equals a legacy key: refused, and nothing is launched.
    """
    mine = rules.start_key_of(request, declared)
    if "intent_version" in stored:
        return "retry" if mine.get("intent_sha256") == stored["intent_sha256"] else "client_key_reused"
    legacy = {key: mine[key] for key in ("client_key", "engine", "prompt_sha256")}
    present = declared is not None and any(request.get(field) is not None for field in declared)
    return "retry" if legacy == stored and not present else "client_key_reused"


# ------------------------------------------------------------------------------- a page of a log
def cursor_answer(cursor: dict, log: dict | None, epoch: int) -> dict:
    """What a read is answered before any event is looked at. ``log`` is None for a log that does not
    exist, else ``{"high_water": <the last position of the log, 0 when it is empty>}``; ``epoch`` is the
    daemon's.

    A first read uses epoch 1 and seq 0: epoch 1 is the bootstrap token, not a claim that the client saw
    the log before. An unknown log is ``session_unknown``. A cursor from a FUTURE epoch is
    ``request_invalid`` (cursor_epoch_ahead). A seq beyond the high-water mark is ``request_invalid``
    (cursor_ahead); a seq AT the mark is a valid empty read, or a follow that waits. An older epoch
    reads on along the same sequence and the answer carries the current epoch with ``epoch_advanced``
    true; an equal epoch gives false. ``epoch_advanced`` is true exactly when a successful continuation
    replaces an older requested epoch with the current one; it is not an instruction to start again
    from zero.
    """
    if log is None:
        return {"code": "session_unknown", "session_id": cursor["session_id"]}
    if cursor["epoch"] > epoch:
        return {"code": "request_invalid", "detail": "cursor_epoch_ahead"}
    if cursor["seq"] > log["high_water"]:
        return {"code": "request_invalid", "detail": "cursor_ahead"}
    return {"code": "ok", "epoch_advanced": cursor["epoch"] < epoch}


def gap_problem(event: dict) -> bool:
    """True when a replay.gap event is not a span: ``from`` is at most ``to``, and the event's own seq is ``to``."""
    payload = event["payload"]
    return not (1 <= payload["from"] <= payload["to"] == event["seq"])


PROJECTION_DEFAULT = "transcript"       # what a read that names no projection asks for: the lines, not the events


def page_problems(params: dict, page: dict) -> list:
    """Where an answered page is not the answer to the request it was asked with; empty when it is.

    ``params`` is the request's (its ``cursor``, and its ``projection`` when it names one); ``page`` is
    the 'ok' answer of events.read or events.follow.

    A successful events.read or events.follow response uses the projection explicitly requested by the
    caller. Validate that equality before checking the returned page. When projection is omitted, the
    method must document one default and test it. When projection is omitted, events.read and
    events.follow return transcript; raw events require projection raw explicitly
    (``PROJECTION_DEFAULT``). Both projections preserve the authorized log's positions, gaps and cursor
    rules, and a transcript is produced only from a validated raw page. A page in another projection
    than the one asked for is ``projection``, and nothing else is looked at: it is not the answer to
    this request.

    The cursor's session_id names the one log asked for. Every event or line returned belongs to it
    (``log``). Only positions strictly after ``cursor.seq`` are returned, in order, and none is skipped:
    each position is an event or a line of its own, or lies inside a replay.gap that starts at the next
    missing position and whose own seq is the last position it stands for (``order``; ``gap`` for a
    span that runs backwards or carries the wrong seq). A projection does not silently filter positions.
    The answer's cursor is the last position represented, or the request's own position for an empty
    page, and its log never changes (``cursor``). Its epoch is the request's or a later one, and
    ``epoch_advanced`` says exactly whether it is later (``epoch``).

    A transcript line carries neither its log nor the first position of a gap, so a page of lines can
    only be checked for order here. ``transcript_page_problems`` is the producer's side of it.
    """
    cursor = params["cursor"]
    if page["projection"] != params.get("projection", rules.PROJECTION_DEFAULT):
        return ["projection"]
    problems = []
    raw = page["projection"] == "raw"
    items = page["events"] if raw else page["lines"]
    position = cursor["seq"]
    for item in items:
        gap = (item["type"] if raw else item["event_type"]) == "replay.gap"
        if raw and item["session_id"] != cursor["session_id"] and "log" not in problems:
            problems.append("log")
        if raw and gap:
            if rules.gap_problem(item) and "gap" not in problems:
                problems.append("gap")
            ok = item["payload"]["from"] == position + 1 and item["seq"] >= position + 1
        elif gap:
            ok = item["seq"] >= position + 1        # a line carries the span's last position, not its first
        else:
            ok = item["seq"] == position + 1
        if not ok and "order" not in problems:
            problems.append("order")
        position = max(position, item["seq"]) if isinstance(item["seq"], int) else position
    answered = page["cursor"]
    if answered["session_id"] != cursor["session_id"] or answered["seq"] != position:
        problems.append("cursor")
    if answered["epoch"] < cursor["epoch"] or page["epoch_advanced"] != (answered["epoch"] > cursor["epoch"]):
        problems.append("epoch")
    return problems


def transcript_page_problems(params: dict, raw_page: dict, page: dict) -> list:
    """Where a transcript page is not the projection of the raw page it was made from; empty when it is.

    A transcript page is produced only from a raw page whose log identity, sequence continuity and gap
    bounds have already been validated. A transcript line's missing log and gap-start fields do not
    waive those producer checks.

    ``params`` is the request's, and it asks for the transcript; ``raw_page`` is the raw page of the
    same read (the same cursor, asked raw); ``page`` is the transcript page given for it. ``source``:
    the raw page is not itself a right answer to that cursor (``page_problems`` finds something in it:
    an event of another log, a position skipped, a gap that does not start at the next missing position
    or carries the wrong seq), so no transcript page may be made from it. ``lines``: there is not one
    line for each event of the raw page, in order, with the event's seq and type. ``<line number>:<field>``
    (the form of ``transcript_problems``): a line carries, in that field, something else than its event
    says. ``envelope``: the transcript page's cursor, ``more`` or ``epoch_advanced`` is not the raw page's.
    Then whatever ``page_problems`` finds in the transcript page itself.

    WHAT A LINE IS HELD TO, from the page's own events (``transcript_fields``): its ``source``, its
    ``trust``, its ``state``, and its ``text`` wherever the text is the event's own and plain. So a line of
    engine output that is given another text, or is relabelled as the core's and trusted, is found here.
    WHAT ONE PAGE CANNOT SAY, and is therefore not compared: ``time_rel_ms``, which counts from the time of
    the log's FIRST event and never runs backwards over the whole log; a page that does not begin at
    position 1 holds neither that first time nor the lines before its own, so the value is held only for a
    page whose first event is at position 1. The text of a type whose text is a sentence of the core's
    renderer, engine text that is not plain (the sanitizer's rule is not part of these records),
    ``speech`` and ``focus`` are the renderer's, and no rule here gives them.
    """
    asked_raw = dict(params, projection="raw")
    if raw_page.get("projection") != "raw" or rules.page_problems(asked_raw, raw_page):
        return ["source"]
    problems = []
    lines, events = page.get("lines"), raw_page["events"]
    if (not isinstance(lines, list) or len(lines) != len(events)
            or any(line.get("seq") != event["seq"] or line.get("event_type") != event["type"] for line, event in zip(lines, events))):
        problems.append("lines")
    else:
        # One line for each event: each is held to what its event says. The time is held only where this
        # page holds the log's first event (position 1); see the text above for why.
        whole = bool(events) and events[0]["seq"] == 1
        problems += [found for found in rules.transcript_problems(events, lines) if whole or not found.endswith(":time_rel_ms")]
    if any(page.get(member) != raw_page.get(member) for member in ("cursor", "more", "epoch_advanced")):
        problems.append("envelope")
    return problems + [found for found in rules.page_problems(params, page) if found not in problems]
