"""Workspace projections and bounded records. The bridge owns locking and client calls."""


def engine_rows(routes, routed, meta, maturity):
    first = dict.fromkeys(routed)
    for route in routes:
        if type(route) is dict and isinstance(name := route.get("engine"), str):
            if name in first and first[name] is None:
                first[name] = route
    rows = []
    for name in routed:
        label, family, family_label = meta.get(name, (name, "other", "Other"))
        route = first.get(name)
        row = {"name": name, "label": label, "family": family, "family_label": family_label,
               "maturity": maturity.get(name), "source": "catalogue", "configured": False,
               "route_id": None, "blocker": None}
        if route is not None:
            blocker = route.get("blocker")
            row.update(source="route", configured=route.get("configured") is True,
                       route_id=route.get("id") if type(route.get("id")) is str else None,
                       blocker=blocker[:240] if type(blocker) is str and blocker else None)
        rows.append(row)
    return rows


def record_state(entry, run, poll, live_states, grace):
    state = entry["state"] = run.get("state") if type(run.get("state")) is str else "unknown"
    observed = run.get("observed") if type(run.get("observed")) is dict else {}
    # Exit can precede result.json. Allow the first status read plus three retries.
    awaiting_result = (state in ("ended", "unknown") and type(run.get("result")) is not dict
                       and "result_publish_failed" not in (run.get("detail"), observed.get("detail"))
                       and observed.get("state") not in ("lost_reboot", "failed", "start_failed"))
    if state in live_states or state in ("started", "start_unconfirmed"):
        entry.pop("result_polls_left", None)
    elif awaiting_result:
        # A list refresh neither spends retries nor reopens a completed wait.
        remaining = entry.get("result_polls_left", grace + 1)
        entry["result_polls_left"] = remaining - 1 if poll and remaining else remaining
    else:
        entry["result_polls_left"] = 0
    return state, state in live_states or bool(entry.get("result_polls_left"))


def _unlink(children, entry):
    parent = entry.get("parent_run_id")
    if children and parent in children:
        siblings = children[parent]
        siblings.pop(entry["run_id"], None)
        if not siblings:
            del children[parent]


def note_run(runs, children, run_id, fields, now, limit):
    entry = runs.get(run_id)
    if entry is None:
        entry = runs[run_id] = {"run_id": run_id, "parent_run_id": None, "role": "run",
                                "session_id": None, "engine": None, "state": None, "title": "", "started_at": now}
    else:
        _unlink(children, entry)
        runs.move_to_end(run_id)
    for key, value in fields.items():
        if value is not None:
            entry[key] = value
    if children is not None and (parent := entry.get("parent_run_id")) is not None:
        children.setdefault(parent, {})[run_id] = None
    while len(runs) > limit:
        _unlink(children, runs.popitem(last=False)[1])
    return entry


def bridged_view(session, runs, live_states):
    view = session.copy()
    view.pop("_turn_seq", None)
    turns = view.pop("turns")
    view["turns"] = rows = []
    live = False
    for source in turns:
        turn = source.copy()
        turn.pop("_from_result", None)
        seen = runs.get(turn.get("run_id") or "", turn)
        turn["state"] = seen.get("state")
        if turn["state"] in live_states or seen.get("result_polls_left"):
            live = True
        rows.append(turn)
    view["state"] = "live" if live else "idle"
    return view


def context_prompt(session, prompt, limit):
    parts, used = [], len(prompt)
    for turn in reversed(session["turns"]):
        piece = "User: %s\nAssistant: %s" % (turn.get("prompt", ""), turn.get("answer") or "(no answer read)")
        if used + len(piece) > limit:
            break
        parts.append(piece)
        used += len(piece)
    if not parts:
        return prompt, 0
    head = ("Earlier turns of this conversation (Recursion workspace session %s):\n\n"
            % session["session_id"])
    parts.reverse()
    return "".join((head, "\n\n".join(parts), "\n\nUser (this turn): ", prompt)), len(parts)


def ingest(streams, run_id, output, factory, limit):
    slot = streams.get(run_id)
    if slot is None:
        slot = streams[run_id] = [factory(), 0]
        while len(streams) > limit:
            streams.popitem(last=False)
    else:
        streams.move_to_end(run_id)
    acc, before = slot
    streamed = acc.ingest(output)
    slot[1] = streamed["lines"]
    return streamed, slot[1] - before
