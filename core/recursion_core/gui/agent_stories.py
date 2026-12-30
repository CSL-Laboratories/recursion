"""Source-bound agent stories and quiet-window delivery for the supervisory GUI."""

from __future__ import annotations

from collections import OrderedDict, deque
from copy import deepcopy
import hashlib
import inspect
import json
import math
import re

from recursion_core.approvals.effect_card import EffectCardError, narration_forged, validate_gain_cost_options
from recursion_core.gui.jhm3_monitor import E_JHM3_AFFECT_LABEL_REFUSED, has_affect_label
from recursion_core.gui.supervisory_rungs import (
    E_CARD_BANNED_AFFORDANCE, E_UX_ALARM_BUDGET, PlaneBSource, SupervisoryError, SupervisoryRungError, check_card_payload_affordances, locked,
)

RING_SPECS = {
    "needs_you": {"color": "#d94800", "glyph": "!", "label": "Needs you"},
    "eureka": {"color": "#e0a100", "glyph": "", "label": "Breakthrough"},
    "unseen": {"color": "#3f74ab", "glyph": "", "label": "New"},
    "seen": {"color": "#dedae2", "glyph": "", "label": "Seen"},
}
ARCHETYPES = ("digest_list", "live_progress", "evidence_converge_eureka", "source_quote_in_place",
              "conflict_overlap_decision", "verify_check")
HELPERS_CAPTION = "Helpers post here. I read between steps, so nobody interrupts me."
MAX_HELPERS = 8
MAX_STORY_BYTES = 16_384
MAX_BANNER_BYTES = 16_384
MAX_REPLY_CHARS = 16_384
MAX_NESTING = 64
MAX_TIME_S = 4_102_444_800.0
_PRINCIPAL = re.compile(r"(?:agent|human):[a-z0-9][a-z0-9._-]{0,63}")
_DCOPY = dict.copy

E_STORY_STATE_UNBOUND = "E_STORY_STATE_UNBOUND"
E_STORY_SYNTHESIS_UNBACKED = "E_STORY_SYNTHESIS_UNBACKED"
E_BANNER_QUIET_WINDOW = "E_BANNER_QUIET_WINDOW"
E_EFFECT_CARD_NARRATION_FORGED = "E_EFFECT_CARD_NARRATION_FORGED"
E_CARD_UNSOURCED_FIELD = "E_CARD_UNSOURCED_FIELD"


class AgentStoryError(SupervisoryError):
    def __init__(self, code: str, detail: str = "", *, downgraded_story=None):
        self.downgraded_story = downgraded_story
        super().__init__(code, detail)


def calm_exception_header(needs_you_count: int) -> str:
    if needs_you_count == 0:
        return "Nothing needs you"
    return "One thing needs you" if needs_you_count == 1 else f"{needs_you_count} things need you"


def _text(value):
    return type(value) is str and bool(value.strip())


def _exact(value, *types):
    """Compare types by identity: a metaclass __eq__ can make a tuple membership test lie."""
    kind = type(value)
    return any(kind is t for t in types)


def _seconds(value, ceiling):
    return _exact(value, int, float) and 0 <= value <= ceiling


def nested_beyond(value, levels) -> bool:
    """True when containers nest past ``levels``. Call it on data already known to serialize small."""
    row = [value]
    for _ in range(levels):
        row = [child for item in row if isinstance(item, (dict, list, tuple))
               for child in (item.values() if isinstance(item, dict) else item)]
    return any(isinstance(item, (dict, list, tuple)) for item in row)


def _clone_value(value):
    kind = type(value)
    if value is None or kind is str or kind is int or kind is bool or kind is float: return value
    if kind is dict: return {k: _clone_value(v) for k, v in value.items()}
    if kind is list: return [_clone_value(item) for item in value]
    return tuple(_clone_value(item) for item in value) if kind is tuple else deepcopy(value)


def _clone_story(story):
    if story is None: return None
    out, body, kind = _DCOPY(story), story["body"], story["archetype"]
    if kind == "digest_list": out["body"] = {"items": list(map(_DCOPY, body["items"]))}
    elif kind in ("live_progress", "source_quote_in_place", "verify_check"): out["body"] = _DCOPY(body)
    elif kind == "evidence_converge_eureka":
        out["body"] = {"finding_ref": body["finding_ref"], "sources": list(map(_DCOPY, body["sources"]))}
    else: out["body"] = _clone_value(body)
    for field in ("synthesis_links", "helpers"):
        if field in out: out[field] = list(map(_DCOPY, out[field]))
    return out


def _project_story(sid, story, pins, resolved, read):
    out = _clone_story(story)
    if sid in pins: out["pinned"] = pins[sid]
    if sid in resolved: out["ring_state"] = "seen"
    if sid in read:
        out["read"] = True
        if out["ring_state"] == "unseen": out["ring_state"] = "seen"
    return out


def decision_refs(story):
    return story.get("blocking_decision_ref"), story["body"].get("effect_card_ref")


def banner_identity(banner: dict) -> str:
    sid = banner.get("story_id")
    return sid if _text(sid) else banner["id"]


def _open_decision(story):
    ref, closed = story.get("blocking_decision_ref"), ("closed", "resolved", "answered")
    if story.get("decision_open") is False or story.get("decision_state") in closed:
        return False
    if type(ref) is dict:
        return bool(ref) and ref.get("open", True) and not ref.get("resolved") and (
            ref.get("state", ref.get("status")) not in closed)
    return _text(ref)


def first_jump_target(stories: list[dict]) -> dict | None:
    def candidates():
        for story in stories:
            ring = story["ring_state"]
            if ring == "needs_you" and _open_decision(story):
                yield 0, story
            elif (ring == "eureka" and not story.get("read") and not story.get("seen")
                  and story.get("unread") is not False):
                yield 1, story
            elif ring == "unseen":
                yield 2, story

    return min(candidates(), key=lambda pair: (pair[0], pair[1]["created_at_ms"], pair[1]["id"]),
               default=(None, None))[1]


def _require(ok, detail, code=E_STORY_STATE_UNBOUND):
    if not ok:
        raise AgentStoryError(code, detail)


def _shape(obj, required, optional=""):
    fields = set(required.split())
    return type(obj) is dict and fields <= obj.keys() <= fields.union(optional.split())


def _check_helpers(helpers):
    _require(type(helpers) is list and len(helpers) <= MAX_HELPERS, "invalid helper count")
    for helper in helpers:
        _require(_shape(helper, "helper_id fate") and _text(helper["helper_id"])
                 and helper["fate"] in ("skipped", "used", "shown_to_you"), "invalid helper")


def _contains(records, ref, field):
    return _exact(records, dict, set, frozenset, list, tuple) and (
        ref in records or any(type(item) is dict and item.get(field) == ref for item in records))


def _check_links(story, project_events):
    links, code = story.get("synthesis_links", []), E_STORY_SYNTHESIS_UNBACKED
    _require(type(links) is list and len(links) <= 4, "invalid synthesis links", code)
    for link in links:
        _require(_shape(link, "to_project_id basis_event_id", "target_basis_event_id"), "invalid link", code)
        target, basis = link["to_project_id"], link["basis_event_id"]
        other = link.get("target_basis_event_id", basis if project_events is not None else None)
        _require(_text(target) and _text(basis) and _text(other), "missing event citation", code)
        if project_events is not None:
            _require(type(project_events) is dict
                     and _contains(project_events.get(story["project_id"]), basis, "event_id")
                     and _contains(project_events.get(target), other, "event_id"), "unbacked link", code)


def _check_quote(body, source_reader):
    code = E_CARD_UNSOURCED_FIELD
    _require(_shape(body, "source_ref line_start line_end quote_digest"), "invalid quote", code)
    start, end, ref, digest = body["line_start"], body["line_end"], body["source_ref"], body["quote_digest"]
    _require(_text(ref) and type(start) is int and type(end) is int and 1 <= start <= end
             and _text(digest) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid quote span", code)
    if source_reader is None:
        return
    try:
        # A range reader returns the exact quoted bytes. A document reader supplies
        # the whole source, from which we select a one-based inclusive span.
        try:
            inspect.signature(source_reader).bind(ref, start, end)
        except (ValueError, TypeError):
            data = source_reader(ref)
            lines = data if isinstance(data, (list, tuple)) else data.splitlines(keepends=True)
            if end > len(lines):
                raise ValueError
            data = lines[start - 1:end]
        else:
            data = source_reader(ref, start, end)
        if isinstance(data, (list, tuple)):
            parts = [part.encode("utf-8") if type(part) is str else part for part in data]
            data = b"\n".join(part.rstrip(b"\r\n") for part in parts)
        if type(data) is str:
            data = data.encode("utf-8")
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
    except Exception as exc:
        raise AgentStoryError(code, "source unavailable") from exc
    _require(actual == digest, "quote digest mismatch", code)


def _check_options(story, body):
    models = [story, body]
    models.extend(obj["effect_card"] for obj in (story, body) if type(obj.get("effect_card")) is dict)
    options = body.get("options")
    unbound = not options or not _text(body.get("effect_card_ref"))
    _require(not narration_forged(*models), "card digest mismatch", E_EFFECT_CARD_NARRATION_FORGED)
    for obj in models:
        if (unbound and obj.keys() & {"narration", "prose", "prose_state"}
                or obj.get("canonical_options", options) != options or obj.get("options", options) != options
                or "canonical_card_digest" in obj and obj["canonical_card_digest"] != obj.get("card_digest")):
            raise AgentStoryError(E_EFFECT_CARD_NARRATION_FORGED, "card digest mismatch")

    _require(type(options) is not str, "card digest mismatch", E_EFFECT_CARD_NARRATION_FORGED)
    gate = body.get("gate", {})
    _require(_shape(body, "effect_card_ref options", "gate narration") and type(gate) is dict
             and ("kind" not in gate or gate["kind"] is None or _text(gate["kind"]))
             and _text(body["effect_card_ref"]), "invalid decision options", E_CARD_UNSOURCED_FIELD)
    try:
        validate_gain_cost_options(options)
    except EffectCardError as exc:
        raise AgentStoryError(exc.code, exc.detail) from exc


def _evidence(body):
    return (_shape(body, "sources finding_ref") and _text(body["finding_ref"])
            and type(body["sources"]) is list and bool(body["sources"])
            and all(_shape(s, "span_ref") and _text(s["span_ref"]) for s in body["sources"]))


def _check_body(story, source_reader):
    kind, body = story["archetype"], story["body"]
    if kind == "digest_list":
        _require(_shape(body, "items") and type(body["items"]) is list and len(body["items"]) <= 7, "invalid digest")
        for item in body["items"]:
            _require(_shape(item, "event_id label") and _text(item["event_id"])
                     and _text(item["label"]), "invalid digest item")
    elif kind == "live_progress":
        _require(_shape(body, "done total unit") and _text(body["unit"])
                 and all(type(body[k]) is int and body[k] >= 0 for k in ("done", "total")), "invalid progress")
    elif kind == "evidence_converge_eureka":
        _require(_evidence(body), "invalid evidence")
    elif kind == "source_quote_in_place":
        _check_quote(body, source_reader)
    elif kind == "conflict_overlap_decision":
        _check_options(story, body)
    else:
        _require(_shape(body, "check_id predicate_ref", "result") and _text(body["check_id"])
                 and _text(body["predicate_ref"]) and _exact(body.get("result"), str, type(None)), "invalid verification")


def _check_binding(story, convergence_records):
    ring, body = story["ring_state"], story["body"]
    if ring == "needs_you":
        bound = _text(story.get("blocking_decision_ref")) and _open_decision(story)
    elif ring == "eureka":
        bound = story["archetype"] == "evidence_converge_eureka" and _evidence(body) and (
            convergence_records is None or _contains(convergence_records, body["finding_ref"], "finding_ref"))
    else:
        return
    if not bound:
        downgraded = dict(deepcopy(story), ring_state="unseen")
        raise AgentStoryError(E_STORY_STATE_UNBOUND, "unbound ring", downgraded_story=downgraded)


def _check_payload(payload):
    try:
        _require(not has_affect_label(payload), "affect field", E_JHM3_AFFECT_LABEL_REFUSED)
        check_card_payload_affordances(payload)
    except SupervisoryRungError as exc:
        raise AgentStoryError(E_CARD_BANNED_AFFORDANCE, exc.detail) from exc
    except TypeError as exc:
        raise AgentStoryError(E_STORY_STATE_UNBOUND, "invalid value") from exc


def story_from_storm_overlap(overlap: dict, *, story_id: str, project_id: str, author_principal: str,
                             created_at_ms: int, source_event_id: str, effect_card_ref: str | None = None,
                             options: list[dict] | None = None, blocking_decision_ref: str | None = None,
                             on_plane_b=None) -> dict:
    """A STORM overlap is informational unless a sourced card supplies its choices."""
    groups = ("overlapping_contracts", "overlapping_paths", "overlapping_symbols")
    try:
        _require(type(overlap) is dict, "invalid overlap")
        _check_payload(overlap)
        _require(overlap.keys() == {"contract_id", *groups} and _text(overlap["contract_id"])
                 and _text(source_event_id), "invalid overlap source")
        for key in groups:
            _require(type(overlap[key]) is list and all(map(_text, overlap[key])), key)
        story = dict(id=story_id, project_id=project_id, author_principal=author_principal, created_at_ms=created_at_ms)
        if effect_card_ref is None and options is None:
            _require(blocking_decision_ref is None, "decision without a card")
            items = [dict(event_id=source_event_id, label="Overlap for " + overlap["contract_id"])]
            for key in groups:
                if values := overlap[key]:
                    label = f"{key.removeprefix('overlapping_')} ({len(values)}): {values[0]}"
                    items.append(dict(event_id=source_event_id, label=label))
            story.update(archetype="digest_list", ring_state="unseen", body={"items": items})
        else:
            _require(_text(effect_card_ref) and type(options) is list
                     and _exact(blocking_decision_ref, str, type(None)), "incomplete overlap decision")
            story.update(archetype="conflict_overlap_decision", ring_state="needs_you",
                         blocking_decision_ref=blocking_decision_ref or effect_card_ref,
                         body={"effect_card_ref": effect_card_ref, "options": options})
    except AgentStoryError as exc:
        if on_plane_b is not None:
            on_plane_b({"code": exc.code, "detail": exc.detail})
        raise
    return validate_story(story, on_plane_b=on_plane_b)


def validate_story(story: dict, *, convergence_records=None, project_events=None, source_reader=None,
                   require_source=False, on_plane_b=None) -> dict:
    try:
        _require(type(story) is dict, "invalid story")
        stamp = story.get("created_at_ms")
        _require(type(stamp) is int and 0 <= stamp <= 9007199254740991, "invalid creation time")
        _check_payload(story)
        story = _clone_value(story)
        try:
            size = len(json.dumps(story, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError, RecursionError) as exc:
            raise AgentStoryError(E_STORY_STATE_UNBOUND, "story is not JSON data") from exc
        _require(size <= MAX_STORY_BYTES, "story exceeds size limit")
        for field, pattern in (("id", r"st_[0-9a-f]{16}"), ("project_id", r"[a-z0-9_.-]{1,64}"),
                               ("author_principal", r"agent:[a-z0-9][a-z0-9._-]{0,63}")):
            _require(_text(story.get(field)) and re.fullmatch(pattern, story[field]), field)
        _require(story.get("archetype") in ARCHETYPES and type(story.get("body")) is dict
                 and _text(story.get("ring_state")) and story["ring_state"] in RING_SPECS, "invalid story type")
        _check_binding(story, convergence_records)
        _require(_exact(story.get("blocking_decision_ref"), str, type(None))
                 and type(story.get("pinned", False)) is bool and type(story.get("read", False)) is bool,
                 "invalid story state")
        if require_source and story["archetype"] == "source_quote_in_place":
            _require(callable(source_reader), "source unavailable", E_CARD_UNSOURCED_FIELD)
        _check_body(story, source_reader)
        _require(_shape(story, "id project_id author_principal archetype body ring_state created_at_ms",
                        "pinned read blocking_decision_ref synthesis_links helpers"), "invalid story fields")
        _check_links(story, project_events)
        _check_helpers(story.get("helpers", []))
        return story
    except AgentStoryError as exc:
        event = {"code": exc.code, "detail": exc.detail}
        if exc.code == E_EFFECT_CARD_NARRATION_FORGED:
            body = story["body"]
            event.update(approve_disabled=True, card_digest_mismatch=True,
                         card_digest=body.get("card_digest", story.get("card_digest", body.get("effect_card_ref"))))
        if on_plane_b is not None:
            on_plane_b(event)
        raise


class AgentStoryFeed(PlaneBSource):
    error = AgentStoryError

    def __init__(self, blackboard=None, *, on_plane_b=None, max_open_decisions_per_author: int | None = None):
        super().__init__(on_plane_b=on_plane_b)
        self._published, self._pins, self._resolved, self._read = {}, {}, set(), set()
        self._resolved_history = OrderedDict()
        self._max_open_per_author = max_open_decisions_per_author
        self._owns_blackboard = blackboard is None
        self.blackboard = [] if blackboard is None else blackboard
        self.bookmarks, self._bookmark_order, self.user_replies = set(), deque(), []

    @property
    def stories(self):
        with self._lock:
            entries = tuple(self._published.items())
            pins = self._pins.copy()
            resolved = self._resolved.copy()
            read = self._read.copy()
        return [_project_story(sid, story, pins, resolved, read) for sid, story in entries]

    def _copy(self, sid):
        story = self._published.get(sid)
        if story is None:
            return None
        return _project_story(sid, story, self._pins, self._resolved, self._read)

    @locked
    def resolved_ids(self) -> frozenset[str]:
        return frozenset(self._resolved) | frozenset(self._resolved_history)

    @locked
    def card_gate_for(self, card_ref: str) -> str | None:
        if not _text(card_ref): return None
        found = set()
        for story in self._published.values():
            body = story.get("body")
            if card_ref in decision_refs(story) and type(body) is dict:
                gate = body.get("gate")
                for raw in (gate.get("kind") if type(gate) is dict else gate, body.get("gate_kind")):
                    if type(raw) is str and raw.strip():
                        norm = raw.strip().lower()
                        if norm in ("security", "merge"): return norm
                        found.add(norm)
        return next(iter(found)) if len(found) == 1 else None

    @locked
    def get(self, sid):
        return self._copy(sid)

    @locked
    def mark_read(self, sid) -> bool:
        story = self._published.get(sid)
        if (story is None or sid in self._read or story["ring_state"] not in ("unseen", "eureka")
                or story["ring_state"] == "eureka" and story.get("read")):
            return False
        self._read.add(sid)
        return True

    @locked
    def open(self, sid):
        self.mark_read(sid)
        return self._copy(sid)

    @locked
    def pin(self, sid, pinned):
        if type(pinned) is not bool:
            self._refuse(E_STORY_STATE_UNBOUND, "invalid pin state")
        if sid not in self._published:
            return False
        self._pins[sid] = pinned
        return True

    @locked
    def resolve_decision_ids(self, sid=None, *, decision_ref=None) -> tuple[str, ...]:
        matches = {k for k, s in self._published.items() if s["ring_state"] == "needs_you"
                   and (k == sid or decision_ref is not None and decision_ref in decision_refs(s))}
        new = sorted(matches - self._resolved)
        self._resolved.update(new)
        for resolved_sid in new:
            self._resolved_history[resolved_sid] = True
            self._resolved_history.move_to_end(resolved_sid)
            while len(self._resolved_history) > 1024:
                self._resolved_history.popitem(last=False)
        return tuple(new)

    def resolve_decision(self, sid=None, *, decision_ref=None):
        return bool(self.resolve_decision_ids(sid, decision_ref=decision_ref))

    def publish(self, story, *, downgrade_on_unbound=False, max_open_per_author: int | None = None, **ctx):
        callback = ctx.pop("on_plane_b", None)

        def report(event):
            self._emit(event)
            if callback is not None and callback != self._on_plane_b:
                callback(deepcopy(event))

        try:
            validated = validate_story(story, on_plane_b=report, **ctx)
        except AgentStoryError as exc:
            if downgrade_on_unbound is not True or exc.downgraded_story is None:
                raise
            validated = validate_story(exc.downgraded_story, on_plane_b=report, **ctx)
        sid = validated["id"]
        author_cap = self._max_open_per_author if max_open_per_author is None else max_open_per_author
        with self._lock:
            prior = self._published.get(sid)
            if prior is not None:
                # Python equality conflates booleans and numbers in gain/cost values.
                if json.dumps(prior, sort_keys=True) == json.dumps(validated, sort_keys=True):
                    return self._copy(sid)
                detail = "story id conflict"
            else:
                if author_cap is not None and validated["ring_state"] == "needs_you":
                    author = validated["author_principal"]
                    open_by_author = sum(
                        1 for k, s in self._published.items()
                        if s["author_principal"] == author and s["ring_state"] == "needs_you" and k not in self._resolved
                    )
                    if open_by_author >= author_cap:
                        detail = "author open decision capacity reached"
                    else:
                        detail = None
                else:
                    detail = None
                if detail is None:
                    if len(self._published) >= 512:
                        oldest = next((k for k, s in self._published.items()
                                       if (s["ring_state"] != "needs_you" or k in self._resolved)
                                       and not self._pins.get(k, s.get("pinned"))), None)
                        if oldest is not None:
                            del self._published[oldest]
                            self._pins.pop(oldest, None)
                            self._resolved.discard(oldest)
                            self._read.discard(oldest)
                    if len(self._published) < 512:
                        self._published[sid] = validated
                        return _clone_story(validated)
                    detail = "open decision capacity reached"
        report(dict(code=E_STORY_STATE_UNBOUND, detail=detail))
        raise AgentStoryError(E_STORY_STATE_UNBOUND, detail)

    def post_to_blackboard(self, post, *, entry_type="fact", author=None, lease=None, parent_ids=(), taint_labels=0):
        if isinstance(self.blackboard, list):
            with self._lock:
                self.blackboard.append(deepcopy(post))
                if self._owns_blackboard:
                    del self.blackboard[:-512]
            return post
        resolved_author = author or getattr(lease, "author", None) or (post.get("author") if type(post) is dict else None)
        if lease is None or not _text(resolved_author) or not _PRINCIPAL.fullmatch(resolved_author):
            self._refuse(E_STORY_STATE_UNBOUND, "blackboard author and lease required")
        return self.blackboard.append(entry_type, resolved_author, deepcopy(post), lease=lease,
                                      parent_ids=parent_ids, taint_labels=taint_labels)

    @locked
    def bookmark(self, story_id):
        if not _text(story_id):
            self._refuse(E_STORY_STATE_UNBOUND, "invalid story id")
        if story_id not in self.bookmarks:
            self.bookmarks.add(story_id)
            self._bookmark_order.append(story_id)
            if len(self._bookmark_order) > 1024:
                self.bookmarks.remove(self._bookmark_order.popleft())

    @locked
    def reply(self, story_id, text, author_principal):
        if (not all(_text(value) for value in (story_id, text, author_principal))
                or not _PRINCIPAL.fullmatch(author_principal)):
            self._refuse(E_STORY_STATE_UNBOUND, "invalid reply")
        if len(text) > MAX_REPLY_CHARS:
            self._refuse(E_STORY_STATE_UNBOUND, "reply exceeds size limit")
        if story_id not in self._published:
            self._refuse(E_STORY_STATE_UNBOUND, "unknown story")
        message = {"kind": "user_message", "is_approval": False, "story_id": story_id,
                   "text": text, "author": author_principal}
        self.user_replies.append(message)
        del self.user_replies[:-512]
        return dict(message)

    def helpers_mini_topology(self, helpers):
        try:
            _check_helpers(helpers)
        except AgentStoryError as exc:
            self._refuse(exc.code, exc.detail)
        return {"caption": HELPERS_CAPTION, "nodes": deepcopy(helpers), "count": len(helpers)}


class QuietWindowScheduler(PlaneBSource):
    error = AgentStoryError
    capacity = 2
    refill_per_hr = 6.0

    def __init__(self, *, on_plane_b=None, clock=None):
        super().__init__(on_plane_b=on_plane_b)
        self._clock = clock
        self.tokens, self._last_s, self._serial = self.capacity, None, 0
        self._queue, self._digests, self.shown = OrderedDict(), OrderedDict(), OrderedDict()
        self.header_needs_you = []

    @property
    @locked
    def queue(self):
        return [_clone_value(item) for item in self._queue.values()]

    @property
    @locked
    def digest_stories(self):
        return [_clone_value(item) for item in self._digests.values()]

    @locked
    def header_needs_you_snapshot(self):
        return [_clone_value(item) for item in self.header_needs_you]

    @locked
    def retire_header(self, item_id: str | None) -> bool:
        if not _text(item_id):
            return False
        before = len(self.header_needs_you)
        self.header_needs_you = [item for item in self.header_needs_you if banner_identity(item) != item_id]
        return len(self.header_needs_you) < before

    @staticmethod
    def _store(index, key, item, limit=256):
        index[key] = item
        if len(index) > limit:
            index.popitem(last=False)

    @staticmethod
    def is_busy(ui_state: dict) -> bool:
        return any(ui_state.get(key) for key in ("sheet_open", "typing", "story_held",
                                                 "inspecting_card", "scrolled_in_diff"))

    def _available(self, now_s, ui_state):
        ceiling = MAX_TIME_S
        if self._clock is not None:
            current = self._clock()
            if not _seconds(current, MAX_TIME_S):
                self._refuse(E_BANNER_QUIET_WINDOW, "invalid scheduling sample")
            if now_s is None:
                now_s = current
            ceiling = current
        if (type(ui_state) is not dict or not _seconds(now_s, ceiling)
                or self._last_s is not None and now_s < self._last_s):
            self._refuse(E_BANNER_QUIET_WINDOW, "invalid scheduling sample")
        elapsed = 0 if self._last_s is None else now_s - self._last_s
        return now_s, min(self.capacity, self.tokens + elapsed * self.refill_per_hr / 3600)

    def _show(self, item, now_s, available):
        self.tokens, self._last_s = available - 1, now_s
        item["state"] = "SHOWN"
        self._store(self.shown, item["id"], item, 64)
        return deepcopy(item)

    @locked
    def enqueue(self, banner: dict, *, ui_state: dict, now_s: float | None = None) -> dict:
        now_s, available = self._available(now_s, ui_state)
        if type(banner) is not dict or "project_id" in banner and not _text(banner["project_id"]):
            self._refuse(E_BANNER_QUIET_WINDOW, "invalid banner")
        try:
            size = len(json.dumps(banner, allow_nan=False))
        except (TypeError, ValueError, RecursionError):
            self._refuse(E_BANNER_QUIET_WINDOW, "invalid banner")
        if size > MAX_BANNER_BYTES:
            self._refuse(E_BANNER_QUIET_WINDOW, "banner exceeds size limit")
        if nested_beyond(banner, MAX_NESTING):
            self._refuse(E_BANNER_QUIET_WINDOW, "banner nested too deeply")
        if any(name in banner and type(banner[name]) is not str for name in ("title", "text")):
            self._refuse(E_BANNER_QUIET_WINDOW, "invalid banner text")
        for opt in ("story_id", "banner_id"):
            if opt in banner and banner[opt] is not None and not _text(banner[opt]):
                self._refuse(E_BANNER_QUIET_WINDOW, "invalid banner id")
        key = banner.get("id", banner.get("banner_id", banner.get("story_id")))
        if key is None:
            # A blocking update can precede creation of its story.
            self._serial += 1
            key = f"banner-{self._serial}"
        if not _text(key):
            self._refuse(E_BANNER_QUIET_WINDOW, "invalid banner id")
        item = dict(deepcopy(banner), id=key, count=1, state="QUEUED")
        busy = self.is_busy(ui_state)
        if not busy and available >= 1:
            return self._show(item, now_s, available)
        if banner.get("blocking") or banner.get("needs_you") or banner.get("ring_state") == "needs_you":
            item["state"] = "HEADER_COUNT"
            # A repeat updates its own entry in place, so it never evicts another pending decision.
            ident = banner_identity(item)
            for index, held in enumerate(self.header_needs_you):
                if banner_identity(held) == ident:
                    item["count"] = held["count"] + 1
                    self.header_needs_you[index] = item
                    return deepcopy(item)
            self.header_needs_you.append(item)
            del self.header_needs_you[:-256]
            return deepcopy(item)
        project = item.get("project_id")
        if busy:
            if project in self._queue:
                self._queue[project]["count"] += 1
            else:
                self._store(self._queue, project, item)
            self._refuse(E_BANNER_QUIET_WINDOW, "banner queued")
        digest = self._digests.setdefault(project, dict(project_id=project, archetype="digest_list", ring_state="unseen",
                                                        count=0, body={"items": []}))
        if len(self._digests) > 256:
            self._digests.popitem(last=False)
        digest["count"] += 1
        rows = digest["body"]["items"]
        rows.append({"event_id": item.get("event_id", key), "label": item.get("title", item.get("text", key))})
        del rows[:-7]
        self._refuse(E_UX_ALARM_BUDGET, "banner added to digest")

    admit = enqueue

    @locked
    def _transition(self, banner_id, state):
        if not _text(banner_id) or banner_id not in self.shown or self.shown[banner_id]["state"] != "SHOWN":
            self._refuse(E_BANNER_QUIET_WINDOW, "banner is not shown")
        item = self.shown.pop(banner_id)
        item["state"] = state
        return deepcopy(item)

    def expand(self, banner_id):
        return self._transition(banner_id, "EXPANDED")

    def dismiss(self, banner_id):
        return self._transition(banner_id, "DISMISSED")

    @locked
    def flush(self, ui_state, now_s=None):
        now_s, available = self._available(now_s, ui_state)
        promoted = []
        if not self.is_busy(ui_state):
            while self._queue and available >= 1:
                _, item = self._queue.popitem(last=False)
                promoted.append(self._show(item, now_s, available))
                available = self.tokens
        return promoted
