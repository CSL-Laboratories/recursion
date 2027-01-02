"""The models that keep state: a queued message, an approval request. Loaded by ``rules.py`` alone."""
from __future__ import annotations

import copy

rules = None    # the live names of the rules.py that loaded this file, which binds them here for that load alone

# ------------------------------------------------------------------------- the delivery of a queue item
BINDING_KEYS = ("delivery_id", "item_id", "session_id", "run_id", "worker_incarnation", "target_turn_id", "how")
# What a binding's 'how' may be for each 'delivery' an item can ask for.
HOW_OF = {"next_turn": ("new_turn",), "steer": ("mid_turn", "new_turn")}


class DeliveryModel:
    """One queued message, and everything that can happen to it, one happening at a time.

    ``step(happening, facts)`` changes the item, or refuses with a code and changes nothing.

    ``begin`` (facts: the BINDING). The daemon COMMITS, in one write and before anything is written
    toward the engine: the item as ``delivering``, a delivery id that is never used again, and the full
    target binding: the delivery, the item, the log, the run, the worker's incarnation, the turn the
    input is aimed at and how (``new_turn``, whose turn id is allocated before the dispatch, or
    ``mid_turn``). Only this transition owns the write. Only a ``queued`` item can begin
    (``not_queued``), so seeing ``delivering``, retrying a callback or replaying a command never sends
    again. A binding that does not name this item and its log, or is not whole, is refused (``binding``).
    So is one whose ``how`` the item's own ``delivery`` does not allow: a message for the next turn
    (``next_turn``) is never written into the turn in progress, so its ``how`` is ``new_turn``; a
    ``steer`` goes into the turn in progress (``mid_turn``) or, where the driver cannot take input in
    the middle of a turn, begins the next one (``new_turn``).

    ``written`` (facts: delivery_id, and for a write into a turn in progress what its steer.sent event
    carries: the item, the log, the run and the turn). The write returned. It changes nothing in the
    item: a crash before the write and a crash after it leave the same ``delivering`` item. There is AT
    MOST ONE write for one binding: a second is refused (``already_written``); one that names another
    delivery, another item, another log, another run or another turn, or names no delivery at all, is
    ``delivery_mismatch``. A structured steer.sent write observation belongs to the durable delivery
    binding's item, delivery, log, run and target turn. Preserve every one of those identities when
    adapting the event to the delivery rule. A mismatch is delivery_mismatch and changes neither the
    item nor its binding nor the recorded write. A local write-return notification that carries only
    delivery_id remains associated with its already-owned binding; it does not replace validation of a
    structured event.

    ``accepted`` (facts: the acceptance as the engine's typed event carries it: delivery_id, session_id,
    run_id, turn_id, how). The core checks every one of them against the durable binding. All equal: the
    item is ``delivered`` and carries the turn that took it. Any difference (another delivery, another
    log, another run, another turn, the other ``how``) is ``delivery_mismatch`` and changes nothing.
    Nothing else makes an item ``delivered``.

    ``restart`` (the daemon starts again): an item still ``delivering`` has no acceptance and becomes
    ``outcome_unknown``, whichever ``how`` its binding says. Its delivery outcome is unknown and the
    message may not have been sent; it is not sent again by itself.

    ``turn_ended`` (facts: turn_id). A turn_ended notification carries the ended turn's identity. If an
    item is still delivering and that identity equals its durable binding's target_turn_id, atomically
    quarantine it as outcome_unknown and record the outcome-unknown event, for both new_turn and
    mid_turn deliveries. Ending a different turn changes nothing. A subsequent acceptance is retained
    as evidence and does not promote the quarantined item automatically. A notification that names no
    turn is refused (``turn``) and changes nothing.

    An acceptance that only arrives after the item became ``outcome_unknown`` is refused
    (``not_delivering``) and the item stays as it is, but the acceptance is KEPT, in ``evidence``, for
    a later reconciliation that proves the binding: it is never dropped and never promotes the item
    by itself.

    ``edit`` (facts: text and/or delivery) and ``cancel``: only while ``queued`` (``not_queued``); an
    edit raises the revision. The edited item is made as a whole and checked before it replaces the
    item: an edit that names neither field, a text that is not text or is empty, and a delivery that is
    not one of the two are refused (``edit``) and nothing changes, the revision included.

    Every refusal leaves item, binding and write state unchanged; an acceptance refused after quarantine
    is additionally retained as evidence.
    """

    def __init__(self, item: dict) -> None:
        self.item = copy.deepcopy(item)
        self.binding: dict | None = None
        self.written = False
        self.evidence: list = []

    def step(self, happening: str, facts: dict | None = None) -> None:
        facts = facts or {}
        item, state, binding = self.item, self.item["state"], self.binding
        if happening == "begin":
            if state != "queued":
                raise rules.Refused("not_queued")
            if (set(facts) != set(rules.BINDING_KEYS) or facts["item_id"] != item["item_id"]
                    or facts["session_id"] != item["session_id"] or facts["how"] not in rules.HOW_OF.get(item["delivery"], ())
                    or not all(isinstance(facts[key], str) and facts[key] for key in rules.BINDING_KEYS)):
                raise rules.Refused("binding")
            self.binding, self.written = dict(facts), False
            item.update(state="delivering", delivery_id=facts["delivery_id"])
        elif happening == "written":
            if state != "delivering":
                raise rules.Refused("not_delivering")
            if (facts.get("delivery_id") != binding["delivery_id"] or facts.get("item_id", binding["item_id"]) != binding["item_id"]
                    or facts.get("session_id", binding["session_id"]) != binding["session_id"]
                    or facts.get("run_id", binding["run_id"]) != binding["run_id"]
                    or facts.get("turn_id", binding["target_turn_id"]) != binding["target_turn_id"]):
                raise rules.Refused("delivery_mismatch")
            if self.written:
                raise rules.Refused("already_written")
            self.written = True
        elif happening == "accepted":
            if state != "delivering":
                if state == "outcome_unknown":
                    self.evidence.append(dict(facts))      # kept for reconciliation; never dropped
                raise rules.Refused("not_delivering")
            if any(facts.get(theirs) != binding[ours] for theirs, ours in (
                    ("delivery_id", "delivery_id"), ("session_id", "session_id"), ("run_id", "run_id"),
                    ("turn_id", "target_turn_id"), ("how", "how"))):
                raise rules.Refused("delivery_mismatch")
            item.update(state="delivered", turn_id=binding["target_turn_id"])
        elif happening == "restart":
            if state == "delivering":
                item.update(state="outcome_unknown")
        elif happening == "turn_ended":
            ended = facts.get("turn_id")
            if not isinstance(ended, str) or not ended:
                raise rules.Refused("turn")
            if state == "delivering" and ended == binding["target_turn_id"]:      # whichever 'how' the binding says
                item.update(state="outcome_unknown")
        elif happening in ("edit", "cancel"):
            if state != "queued":
                raise rules.Refused("not_queued")
            if happening == "cancel":
                item.update(state="cancelled")
            else:
                changes = {key: facts[key] for key in ("text", "delivery") if key in facts}
                if (not changes or not isinstance(changes.get("text", "text"), str) or not changes.get("text", "text")
                        or not isinstance(changes.get("delivery", "steer"), str)
                        or changes.get("delivery", "steer") not in rules.HOW_OF):
                    raise rules.Refused("edit")
                item.update(changes, revision=item["revision"] + 1)
        else:
            raise rules.Refused("happening")


# ------------------------------------------------------------------- approval.open and approval.answer
# The members of an effect that say WHOSE effect it is and what it is bound to. A change of content keeps them.
TARGET_MEMBERS = {"engine_tool": ("kind", "engine", "session_id", "run_id"), "plugin_effect": ("schema", "plugin_id", "run_id")}
EFFECT_SHAPE = {"engine_tool": "approval.v1.json#/$defs/engine_tool_effect", "plugin_effect": "approval.v1.json#/$defs/plugin_effect"}
BINDING_SHAPE = "approval.v1.json#/$defs/binding"


class ApprovalModel:
    """One approval request, and everything that can happen to it, one happening at a time.

    ``revision`` counts changes to the request's CONTENT: its effect, its rendered lines, its deadline.
    It starts at 1. A showing does not change it and neither does an answer: the state of the request
    changes, its content does not. An opening carries the revision that was shown, so when the content
    changes, the revision rises and everyone must look again before an answer is taken. Content may
    change ONLY WHILE PENDING; once the request is resolved its effect, its lines and its deadline are
    immutable.

    ``call(principal, method, params, at)`` is approval.open or approval.answer; ``at`` is the server's
    current time. The order of checks for approval.answer: the caller is an owner or a device (else
    scope_refused); a request that lacks a field, or whose answer is neither 'approve' nor 'deny', is
    'request_invalid' naming the field, keeps no receipt and changes nothing; the same command id with
    the same params returns the first answer, and with other
    params is 'conflict' (command_id_reused): such a replay is HISTORICAL, it reports what was answered
    and never carries an effect out again; then, before either fresh operation (approval.open as well as
    approval.answer) reads any member of the retained record, the record's published shape is validated:
    a restored record that is not the shape of an approval raises ``Refused("record_invalid")``, the
    core's own refusal and not an answer of either method (the method table gains no code), and keeps no
    receipt and changes neither record, binding nor receipts, while a replay of a kept receipt stays
    historical and is answered as before; then, before a fresh answer is taken, the current time is
    compared with expires_at under the same serialisation as the request's state: at or after the
    deadline a pending request becomes 'expired' with no answer, answerer or answer time, and the
    fresh answer is 'conflict' (already_resolved); a request that is no longer pending is 'conflict'
    (already_resolved); a revision that is not the current one is 'conflict' (stale_revision); a caller
    with no opening on that surface at the current revision is 'prompt_not_shown'; a digest that is not
    the request's is 'conflict' (digest_mismatch). Only then is the answer taken.

    ``change(effect=..., expires_at=...)`` is the core changing the content of a pending request: the
    digest and the lines are made again from the effect and the revision rises by one. Refused
    (``resolved``) once the request is no longer pending. Build a proposed approval revision in a
    separate candidate. Validate the complete candidate's shape, canonical digest, rendered lines and
    envelope/effect identity before committing it. A failure is a typed refusal and leaves the prior
    record, revision and binding unchanged. Only a valid candidate replaces the pending record. Changing
    content is not permission to change the target through an inconsistent envelope.

    Complete validation means both the published approval and private-binding shapes and the semantic
    rules; approval_problems alone is not complete validation. Normalize an engine-tool effect before
    this validation. A proposed effect must first fit the existing source's effect shape; a malformed
    effect is refused as effect. Only a valid proposed effect is compared with the retained target; a
    changed target is refused as target. Validate the whole candidate before replacing the record.
    Before consumption, an invalid approval record is refused as record_invalid, and an invalid retained
    or supplied private binding is refused as binding_mismatch, without changing record, binding,
    receipts or consumption state. An approved or consumed record must carry answer approve and the
    required answerer and answer time. Restoration is not permission to execute malformed durable data.

    Before consumption reads state or any other required member, validate the approval record's shape; an
    invalid record is record_invalid. Before change reads the retained state, source, effect or revision,
    validate the structural prerequisites needed to build and compare its candidate. A missing or wrongly
    typed prerequisite is record_invalid, not a host exception. These refusals leave record, revision,
    binding, receipts and consumption state unchanged. State-specific refusals apply to structurally valid
    state values. A change validates the retained state's shape before branching, and validates a pending
    record's complete shape before reading its source, effect or revision to build a candidate.

    The refusals of a change, in the order they are looked for: ``record_invalid`` (a retained state that
    is missing or is not a state of the published shape); ``resolved`` (a state other than pending);
    ``record_invalid`` (a pending record that is not the published shape of an approval: a member
    missing, of another type or outside its list, so that the candidate cannot be built from it);
    ``nothing_to_change`` (neither an effect
    nor a deadline); ``effect`` (not the shape of an effect of the request's source: a member more or
    less, a value outside its list, its pattern or its range, an effect of the other source);
    ``target`` (a well-shaped effect that is bound to another run, session or engine, or comes from
    another plugin, than the effect it replaces); the renderer's own code for an effect that cannot be
    drawn whole (``too_many_lines``, ``too_large`` and the like); ``timestamp`` (a deadline that is not
    a real instant); ``record_invalid`` (the candidate as a whole is not the shape of an approval: checked
    although the record it was made from was checked whole, so that lines the renderer drew outside the
    published shape are never committed); and, for whatever else does
    not agree inside the candidate, the first word ``approval_problems`` gives for it. After validating a
    proposed effect's source and shape, change preserves engine/session/run for engine_tool and
    plugin_id/run for plugin_effect; a different retained target is refused as target without changing
    the record, revision or binding. Malformed effects are effect; inconsistency already present
    between record and effect is envelope.

    ``consume(revision, digest, binding)`` is the core carrying the effect out. It consumes exactly the
    approved ``(approval_id, revision, digest)`` and the private engine binding the daemon keeps for
    it, ONCE: 'approved' becomes 'consumed'. Anything else is refused and changes nothing:
    ``not_approved`` (pending, denied, expired, vetoed), ``already_consumed``, ``approval_mismatch``
    (another revision or digest), ``binding_mismatch`` (not the binding kept for this approval, or a
    binding that does not name this approval's own target), ``record_invalid`` (the record does not
    agree with itself: see below). A cached successful answer never authorises another revision or
    another dispatch.

    THE BINDING. For an engine-tool approval, the private binding's approval_id, run_id and engine must
    equal the approved record's approval_id, the record/effect run_id, and the effect's engine. These
    equalities are checked after recovery as well as on first consumption. A mismatch returns
    binding_mismatch and changes neither approval state nor consumption state. Equality with an
    internally retained binding object alone is insufficient. Consumption still requires the exact
    approved revision and digest and occurs at most once. A PLUGIN'S EFFECT has no pending request of
    an engine, so the daemon keeps no binding for it and none is offered: it is consumed once against
    its approval, revision and digest, and a binding kept or offered for it is ``binding_mismatch``.

    WHAT IS CARRIED OUT IS A RECORD THAT AGREES WITH ITSELF. A model is made from a record (a new
    request, or one read back from where it is durable), and the numbers of an engine's call are
    normalised as it is made, so 1.0 written by another serialiser is the whole number again and minus
    zero is zero before anything is digested, drawn or carried out. Consumption checks the whole record
    once more, its published shape (``fits``) and what must agree inside it (``approval_problems``), and
    refuses one that is not the shape of an approval (an approved record that says deny, or has no
    answerer or no answer time; a form of lines this version does not have), that holds a number which
    is not normalised, or whose digest, lines or envelope are not its effect's (``record_invalid``):
    successful parsing of a call's text is not the only boundary. The binding kept and the binding
    offered are held to the published shape of a binding as well (``binding_mismatch``).

    The approval model owns copies of every retained principal and restored receipt, including nested
    answers. Mutation of an object supplied by a caller after an operation returns cannot alter an
    opening, an answerer, a receipt or a later replay. Returned records and answers remain copies.

    ``binding`` and ``receipts`` are durable beside the record: a model made again from the three (a
    restart) answers and consumes exactly as the first would have.
    """

    def __init__(self, record: dict, binding: dict | None = None, receipts: dict | None = None) -> None:
        self.record = copy.deepcopy(record)
        if self.record.get("source") == "engine_tool" and isinstance(self.record.get("effect"), dict):
            self.record["effect"] = rules.normalised(self.record["effect"])       # creating or restoring: the bound form
        self.binding = copy.deepcopy(binding)
        self.receipts: dict = copy.deepcopy(receipts or {})

    _NEEDS = {"approval.open": ("command_id", "approval_id", "surface"),
              "approval.answer": ("command_id", "approval_id", "surface", "expected_revision", "digest", "answer")}

    def call(self, principal: dict, method: str, params: dict, at: str) -> dict:
        if method not in self._NEEDS:
            raise rules.Refused("method")
        rules.milliseconds(at)                    # the server's own clock; a time that is not a moment is refused whole
        if (not isinstance(principal, dict) or principal.get("kind") not in ("owner", "device")
                or not isinstance(principal.get("id"), str) or not principal["id"]):
            return {"code": "scope_refused", "detail": "approve"}
        # A request that is not whole is refused before any receipt is looked up or kept, and changes nothing. An
        # answer is 'approve' or 'deny' and nothing else: no other word is ever read as either.
        for field in self._NEEDS[method]:
            value = params.get(field) if isinstance(params, dict) else None
            whole = (type(value) is int and value >= 1) if field == "expected_revision" else (isinstance(value, str) and bool(value))
            if not whole or (field == "answer" and value not in ("approve", "deny")):
                return {"code": "request_invalid", "detail": field}
        receipt_key = (method, params.get("command_id"))
        payload = rules.text_of({key: value for key, value in params.items() if key != "command_id"})
        if receipt_key in self.receipts:
            first_payload, first_answer = self.receipts[receipt_key]
            if first_payload == payload:
                return copy.deepcopy(first_answer)
            return {"code": "conflict", "detail": "command_id_reused"}
        if not rules.fits("approval.v1.json", self.record):   # a fresh operation reads only a record that is an approval
            raise rules.Refused("record_invalid")
        answer = self._open(principal, params, at) if method == "approval.open" else self._answer(principal, params, at)
        self.receipts[receipt_key] = (payload, copy.deepcopy(answer))
        return answer

    def _open(self, principal: dict, params: dict, at: str) -> dict:
        record = self.record
        if params.get("approval_id") != record["approval_id"]:
            return {"code": "approval_unknown", "approval_id": params.get("approval_id")}
        shown = {"principal": copy.deepcopy(principal), "surface": params["surface"], "revision": record["revision"], "at": at}
        already = any((o["principal"], o["surface"], o["revision"]) == (principal, params["surface"], record["revision"])
                      for o in record["opened_by"])
        if record["state"] == "pending" and not already:
            record["opened_by"].append(shown)
        return {"code": "ok", "approval": copy.deepcopy(record)}

    def _answer(self, principal: dict, params: dict, at: str) -> dict:
        record = self.record
        if params.get("approval_id") != record["approval_id"]:
            return {"code": "approval_unknown", "approval_id": params.get("approval_id")}
        refusal = {"approval_id": record["approval_id"]}
        if record["state"] == "pending" and rules.milliseconds(at) >= rules.milliseconds(record["expires_at"]):
            record.update(state="expired")          # nobody answered in time: answer, answerer and time stay null
        if record["state"] != "pending":
            return {"code": "conflict", "detail": "already_resolved", **refusal}
        if params["expected_revision"] != record["revision"]:
            return {"code": "conflict", "detail": "stale_revision", "current_revision": record["revision"], **refusal}
        if not any((o["principal"], o["surface"], o["revision"]) == (principal, params["surface"], record["revision"])
                   for o in record["opened_by"]):
            return {"code": "prompt_not_shown", **refusal}
        if params["digest"] != record["digest"]:
            return {"code": "conflict", "detail": "digest_mismatch", **refusal}
        record.update(state="approved" if params["answer"] == "approve" else "denied", answered_by=copy.deepcopy(principal),
                      answer=params["answer"], answered_at=at)
        return {"code": "ok", "approval": copy.deepcopy(record)}

    def change(self, effect: dict | None = None, expires_at: str | None = None) -> None:
        record = self.record
        # The retained record is read only once what is read of it is known to be there: its state first, and a
        # pending record whole, before its source, effect or revision is read to build a candidate.
        if "state" not in record or not rules.fits("approval.v1.json#/properties/state", record["state"]):
            raise rules.Refused("record_invalid")
        if record["state"] != "pending":
            raise rules.Refused("resolved")
        if not rules.fits("approval.v1.json", record):
            raise rules.Refused("record_invalid")
        if effect is None and expires_at is None:
            raise rules.Refused("nothing_to_change")
        candidate = copy.deepcopy(record)           # nothing below touches the record until the candidate is whole
        source = record["source"]
        if effect is not None:
            if not isinstance(effect, dict):
                raise rules.Refused("effect")
            new = rules.normalised(copy.deepcopy(effect)) if source == "engine_tool" else copy.deepcopy(effect)
            # Its own shape first: what is not an effect of this source is 'effect', whatever else is true of it.
            if source not in rules.EFFECT_SHAPE or not rules.fits(rules.EFFECT_SHAPE[source], new):
                raise rules.Refused("effect")
            # Only then the target, which is not content: what the core itself put in the effect stays what it was.
            if any(new.get(member) != record["effect"].get(member) for member in rules.TARGET_MEMBERS.get(source, ())):
                raise rules.Refused("target")
            try:
                lines = rules.approval_lines(source, new)             # the renderer's own refusal, by its code
                candidate.update(effect=new, digest=rules.digest_of(source, new), rendered=lines)
            except (KeyError, TypeError):
                raise rules.Refused("effect") from None
        if expires_at is not None:
            rules.milliseconds(expires_at)                            # 'timestamp' for a deadline that is not a moment
            candidate["expires_at"] = expires_at
        candidate["revision"] = record["revision"] + 1
        if not rules.fits("approval.v1.json", candidate):         # the whole candidate, before it replaces anything
            raise rules.Refused("record_invalid")
        problems = rules.approval_problems(candidate)
        if problems:
            raise rules.Refused(problems[0])
        self.record = candidate

    def consume(self, revision: int, digest: str, binding: dict | None) -> None:
        record = self.record
        if not rules.fits("approval.v1.json", record):    # its shape before its state or any other member is read
            raise rules.Refused("record_invalid")
        if record["state"] == "consumed":
            raise rules.Refused("already_consumed")
        if record["state"] != "approved":
            raise rules.Refused("not_approved")
        if rules.approval_problems(record):               # and what must agree inside it, before it is carried out
            raise rules.Refused("record_invalid")
        if type(revision) is not int:               # True == 1 and 1.0 == 1 in Python; the core refuses both
            raise rules.Refused("approval_mismatch")
        if (revision, digest) != (record["revision"], record["digest"]):
            raise rules.Refused("approval_mismatch")
        if record["source"] == "engine_tool":
            kept, effect = self.binding, record["effect"]
            # The binding kept, the binding offered, and each identity member against the approval itself. (The
            # record's own run is its effect's: a record where they differ was refused just above.)
            if (not isinstance(kept, dict) or binding != kept or not rules.fits(rules.BINDING_SHAPE, kept)
                    or binding.get("approval_id") != record["approval_id"]
                    or binding.get("run_id") != effect["run_id"]
                    or binding.get("engine") != effect["engine"]):
                raise rules.Refused("binding_mismatch")
        elif self.binding is not None or binding is not None:
            raise rules.Refused("binding_mismatch")       # a plugin's effect has no engine request to bind
        record["state"] = "consumed"
