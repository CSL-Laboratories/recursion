"""The workspace's live bridge over the GUI's ``ControlClient``: engines, sessions, runs, widgets, Stop.

Engine, session and run operations go through the client, as the operator page's do: the route inventory
(``client.routes``), the page methods (``client.control``, seam S11: ``session.*`` and ``run.*``)
and the run Stop (``client.stop_run``). Answers come back as the control API gave them, with the
workspace's own reading beside them, never in their place. Supervisory views stay local to the bridge.

Engines. The nine routed engines of the catalogue (``routes.engines.ROUTED``) are always listed. An
engine with a route in the daemon's inventory carries that route; one without is listed from the
catalogue and labelled so (``source: "catalogue"``, not configured). Nothing is invented: a start
on an unconfigured engine is sent and the daemon's own refusal is shown.

Sessions. When the daemon answers ``session.*`` (a sessions lane is composed), the workspace shows
its sessions as they are. When it answers ``method_unknown`` or ``unsupported``, or the page path is
not attached, the workspace BRIDGES: it keeps a bounded session record of its own (``mode:
"bridged"``) and runs each turn as one ``run.start``, with the earlier turns of that session given
to the engine as context in the prompt. The record lists every turn with its run id, so the state
stays visible and every turn can be read (``run.status``) and stopped like any run.

Subagents. A subagent is a run started for a parent run, usually on another engine family. The
lineage (parent -> children, with each run's last seen state) is kept beside the runs.

Stop goes only through ``client.stop_run`` and shows the state the control API reported: a Stop
that is ``pending`` reads pending. Threads: one lock guards the bridge's records; no call to the
client is made while it is held.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from collections import OrderedDict, deque

from ..approvals import effect_card, principal_registry
from ..fleet.blackboard import BlackboardError
from ..routes.engines import MATURITY, ROUTED
from . import agent_stories, jhm3_monitor, mobile_bridge, supervisory_rungs
from ._bridge_state import (
    LIVE_STATES, TERMINAL_STATES, RunStateTracker, answer_finality_rank, build_stop_response,
    is_authoritative_stop_code, is_authoritative_stop_state, is_live_state, is_terminal_state,
    normalize_state, reconcile_envelope, reconcile_run_view, stop_reply_mismatch,
)
from .client import ControlError
from .workspace_stream import StreamAccumulator, usage_of
from .workspace_widgets import WorkspaceWidgets, extract_documents

__all__ = ["ENGINE_META", "SCHEMA", "BadInput", "WorkspaceBridge"]

SCHEMA = "recursion.workspace.v1"
TENANT = "workspace"
ENGINE_META = {
    "claude_code": ("Claude Code", "anthropic", "Anthropic"), "codex": ("Codex", "openai", "OpenAI"),
    "opencode": ("OpenCode", "multi", "Multi-provider"), "antigravity": ("Antigravity", "google", "Google"),
    "grok": ("Grok", "xai", "xAI"), "gemini_cli": ("Gemini CLI", "google", "Google"),
    "cursor": ("Cursor", "cursor", "Cursor"), "pi": ("Pi", "multi", "Multi-provider"),
    "hermes": ("Hermes", "nous", "Nous"),
}
UNSUPPORTED = frozenset({"method_unknown", "unsupported"})
MAX_PROMPT = 32768
MAX_CONTEXT = 98304
MAX_ANSWER_KEPT = 8192
MAX_SESSIONS = 64
MAX_TURNS = 128
MAX_RUNS = 512
MAX_TRACE = 32768
MAX_OPEN_DECISIONS_PER_AUTHOR = 64
_KEY = re.compile(r"[A-Za-z0-9._:-]{8,128}", re.ASCII)
_RUN = re.compile(r"[A-Za-z0-9_.:-]{1,128}", re.ASCII)
_SESSION = re.compile(r"ses-[A-Za-z0-9_-]{1,60}", re.ASCII)
_STORY = re.compile(r"st_[0-9a-f]{16}")
_PROJECT = re.compile(r"[a-z0-9_.-]{1,64}")
_REF = re.compile(r"[!-~]{1,128}")


class BadInput(ValueError):
    """A dispatch the bridge refuses before anything is sent. ``code`` names the field."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _text(params, name, limit, *, required=True):
    value = params.get(name)
    if value is None and not required: return None
    if type(value) is not str or not value.strip() or len(value) > limit: raise BadInput(name)
    try: value.encode("utf-8")
    except UnicodeEncodeError: raise BadInput(name) from None
    return value


def _engine(params, name="engine"):
    value = params.get(name)
    if type(value) is not str or value not in ENGINE_META: raise BadInput(name)
    return value


def _ident(params, name, pattern, *, required=True):
    value = params.get(name)
    if value is None and not required: return None
    if type(value) is not str or not pattern.fullmatch(value): raise BadInput(name)
    return value


def _key(params):
    value = params.get("client_key")
    if value is None: return "ws-" + secrets.token_hex(12)
    if type(value) is not str or not _KEY.fullmatch(value): raise BadInput("client_key")
    return value


def _run_id_of(answer):
    run = answer.get("run") if type(answer.get("run")) is dict else {}
    for value in (answer.get("run_id"), run.get("run_id")):
        if type(value) is str and _RUN.fullmatch(value): return value
    return None


def _first_line(text, limit=80):
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line if len(line) <= limit else line[:limit - 3] + "..."


def _bounded(value, limit=MAX_TRACE):
    try: size = len(json.dumps(value, sort_keys=True))
    except (TypeError, ValueError): return {"withheld": "not JSON data"}
    return value if size <= limit else {"withheld": "record larger than %d bytes" % limit}


class WorkspaceBridge:
    def __init__(self, client, *, clock=None, device_book=None, on_plane_b=None, blackboard=None,
                 default_human_principal=None, convergence_records=None, project_events=None, source_reader=None,
                 principals=None, signoff_verifier=None, plane_b_ledger=None, plane_b_signers=None,
                 on_close_connection=None, audit_decisions=False, require_mobile_connection=False,
                 max_open_decisions_per_author=MAX_OPEN_DECISIONS_PER_AUTHOR) -> None:
        self._client, self._clock = client, time.time if clock is None else clock
        self._elapsed = time.monotonic if clock is None else clock
        if plane_b_ledger is not None:
            sink = jhm3_monitor.make_plane_b_ledger_sink(plane_b_ledger, plane_b_signers)
            listener = on_plane_b

            def on_plane_b(event):
                sink(event)
                if listener is not None:
                    listener(event)
        self._on_plane_b, self._signoff_verifier = on_plane_b, signoff_verifier
        self._audit_decisions = bool(audit_decisions)
        self._require_mobile_connection = bool(require_mobile_connection)
        self._max_open_per_author = max_open_decisions_per_author
        self._decision_audit = deque(maxlen=512)
        self._audit_seq, self._audit_next_emit, self._audit_pending = 0, 1, {}
        self._audit_queue, self._audit_draining, self._audit_errors, self._audit_delivered = deque(), False, {}, 0
        self._lock = threading.RLock()
        self._hem05_lock = threading.RLock()
        self._hem05_events = threading.local()
        self._sessions, self._runs, self._streams = OrderedDict(), OrderedDict(), OrderedDict()
        self._tracker = RunStateTracker(self._lock, max_runs=MAX_RUNS)
        self._run_epochs = self._tracker.epochs
        self._resolved_refs: OrderedDict = OrderedDict()
        self._widgets = WorkspaceWidgets()
        self._default_human_principal = default_human_principal
        self._provenance = dict(convergence_records=set() if convergence_records is None else convergence_records,
                                project_events={} if project_events is None else project_events,
                                source_reader=source_reader, require_source=True)
        self._principals = principal_registry.PrincipalRegistry(on_plane_b=on_plane_b) if principals is None else principals
        self._rungs = supervisory_rungs.SupervisoryRungController(on_plane_b=on_plane_b, clock=self._elapsed)
        self._stories = agent_stories.AgentStoryFeed(blackboard=blackboard, on_plane_b=on_plane_b)
        self._quiet_window = agent_stories.QuietWindowScheduler(on_plane_b=on_plane_b, clock=self._elapsed)
        self._mobile = mobile_bridge.MobileBridge(
            device_book, on_plane_b=on_plane_b, on_close_connection=on_close_connection,
            card_gate_resolver=self._stories.card_gate_for, require_connection=require_mobile_connection)
        self._jhm3 = jhm3_monitor.Jhm3Monitor(on_plane_b=on_plane_b)

        def _hem05_emit(event):
            pending = getattr(self._hem05_events, "pending", None)
            if pending is not None:
                pending.append(event)
            elif self._on_plane_b is not None:
                self._on_plane_b(event)

        self._hem05 = effect_card.SupervisoryHem05Gate(on_plane_b=_hem05_emit)

    def _deliver_refusal_events(self, events, *, suppress_errors=False):
        if self._on_plane_b is None: return
        for event in events:
            try: self._on_plane_b(event)
            except Exception:
                if not suppress_errors: raise

    def _call_hem05(self, fn, *, assign_seq=False):
        pending, prev, failed = [], getattr(self._hem05_events, "pending", None), False
        self._hem05_events.pending = pending
        try:
            with self._hem05_lock:
                out = fn(int(self._elapsed() * 1000))
                if not assign_seq: return out
                self._audit_seq += 1
                return out, self._audit_seq
        except BaseException:
            failed = True
            raise
        finally:
            self._hem05_events.pending = prev
            if pending:
                if prev is not None: prev.extend(pending)
                else:
                    flush = lambda evs=pending, sup=failed: self._deliver_refusal_events(evs, suppress_errors=sup)
                    if not principal_registry.defer_post_consume(flush): flush()

    def _drain_audit_queue(self) -> None:
        with self._lock:
            if self._audit_draining or not self._audit_queue: return
            self._audit_draining = True
        first_base = None
        try:
            while True:
                with self._lock:
                    if not self._audit_queue:
                        self._audit_draining = False
                        break
                    entry = self._audit_queue.popleft()
                err = None
                try: self._on_plane_b(dict(entry))
                except Exception as exc: err = type(exc).__name__
                except BaseException as exc:
                    if isinstance(exc, (KeyboardInterrupt, SystemExit)): raise
                    err = type(exc).__name__
                    if first_base is None: first_base = exc
                with self._lock:
                    self._audit_delivered = max(self._audit_delivered, entry["seq"])
                    if err is not None:
                        self._audit_errors[entry["seq"]] = err
                        if len(self._audit_errors) > 512: self._audit_errors.pop(next(iter(self._audit_errors)))
        except BaseException:
            with self._lock: self._audit_draining = False
            raise
        if first_base is not None: raise first_base

    def _finish_audit(self, seq: int, audit: dict | None) -> tuple[str | None, bool]:
        if principal_registry.defer_post_consume(lambda: self._finish_audit(seq, audit)):
            return None, bool(audit is not None and self._audit_decisions and self._on_plane_b is not None)
        with self._lock:
            self._audit_pending[seq] = audit
            while self._audit_next_emit in self._audit_pending:
                item = self._audit_pending.pop(self._audit_next_emit)
                self._audit_next_emit += 1
                if item is not None:
                    self._decision_audit.append(item)
                    if self._audit_decisions and self._on_plane_b is not None: self._audit_queue.append(item)
        self._drain_audit_queue()
        with self._lock:
            return (self._audit_errors.pop(seq, None),
                    bool(audit is not None and self._audit_decisions and self._on_plane_b is not None
                         and seq > self._audit_delivered))

    def _mobile_conn_id(self, params, authenticated_conn_id):
        if self._require_mobile_connection and authenticated_conn_id is None:
            raise BadInput(mobile_bridge.E_BRIDGE_DEVICE_STATE_UNAVAILABLE)
        conn_id = params.get("conn_id")
        if authenticated_conn_id is not None:
            if conn_id is not None and conn_id != authenticated_conn_id:
                raise BadInput(mobile_bridge.E_BRIDGE_DEVICE_STATE_UNAVAILABLE)
            return authenticated_conn_id
        return conn_id

    def _require_registered_agent(self, author):
        if self._principals.trusted_proposers() and self._principals.get_agent(author) is None:
            self._principals.refuse("E_CARD_AGENT_APPROVER", "registered agent required")

    def _banner_sets(self, stories=None):
        stories = self._stories.stories if stories is None else stories
        story_needs, pending_refs, resolved_refs, resolved = set(), set(), set(), self._stories.resolved_ids()
        for s in stories:
            refs = [r for r in agent_stories.decision_refs(s) if type(r) is str and r.strip()]
            if s["ring_state"] == "needs_you": story_needs.add(s["id"]); pending_refs.update(refs)
            elif s["id"] in resolved: resolved_refs.update(refs)
        with self._lock: remembered = frozenset(self._resolved_refs)
        return story_needs, pending_refs, (resolved | resolved_refs | remembered) - pending_refs

    def _retire_resolved(self, sids, extra=()) -> None:
        refs = [r for sid in sids if (st := self._stories.get(sid)) for r in agent_stories.decision_refs(st)]
        ref_targets = tuple(dict.fromkeys(r for r in (*refs, *extra) if type(r) is str and r.strip()))
        if ref_targets:
            with self._lock:
                for ref in ref_targets:
                    self._resolved_refs[ref] = True; self._resolved_refs.move_to_end(ref)
                    if len(self._resolved_refs) > 1024: self._resolved_refs.popitem(last=False)
        pending = self._banner_sets()[1]
        for ref in dict.fromkeys((*sids, *ref_targets)):
            if ref not in pending: self._quiet_window.retire_header(ref)

    def _supervisory(self, op, params, *, authenticated_conn_id=None) -> dict:
        if op == "supervisory.observe":
            return {"code": "ok", **self._rungs.observe(**params)}
        if op == "supervisory.quiet.schedule":
            item = self._quiet_window.admit(**params)
            if item.get("state") == "HEADER_COUNT" and (ident := agent_stories.banner_identity(item)) in self._banner_sets()[2]:
                self._quiet_window.retire_header(ident)
            return {"code": "ok", **item}
        if op == "supervisory.mobile.action":
            call = dict(params)
            conn_id = self._mobile_conn_id(params, authenticated_conn_id)
            if conn_id is not None: call["conn_id"] = conn_id
            return {"code": "ok", **self._mobile.handle_phone_action(**call)}
        if op == "supervisory.story.storm_overlap":
            self._require_registered_agent(params.get("author_principal"))
            story = agent_stories.story_from_storm_overlap(**params, on_plane_b=self._on_plane_b)
            return dict(code="ok", story=self._stories.publish(
                story, max_open_per_author=self._max_open_per_author, **self._provenance))
        if op == "supervisory.jhm3.verdict":
            params = params.copy()
            if not params.keys() <= {"merged_changes", "surviving_changes", "changed_lines", "rework_lines", "reviewed",
                                     "injected", "detected", "operator_alarms_per_hr", "agent_escalations_per_hr",
                                     "agents_active", "canary_outcomes"}:
                raise BadInput("params")
            return {"code": "ok", **self._jhm3.evaluate_verdict(**params)}
        if op == "supervisory.mobile.project":
            conn_id = self._mobile_conn_id(params, authenticated_conn_id)
            target = self._mobile.peek_device(params.get("device_id"), "read", conn_id=conn_id)
            return {"code": "ok", **self._mobile.project_for_phone(
                target, self._stories.stories, cards=params.get("cards", ()), conn_id=conn_id)}
        if op == "supervisory.snapshot":
            stories = self._stories.stories
            story_needs, pending_refs, resolved_ids = self._banner_sets(stories)
            pending_banners = [b for b in self._quiet_window.header_needs_you_snapshot()
                               if agent_stories.banner_identity(b) not in resolved_ids]
            count = len(story_needs) + len({agent_stories.banner_identity(b) for b in pending_banners} - story_needs - pending_refs)
            return dict(code="ok", rung=self._rungs.snapshot(), header=agent_stories.calm_exception_header(count),
                        stories=stories, exception_header_visible=True, header_needs_you=pending_banners,
                        quiet_queue=self._quiet_window.queue, quiet_digests=self._quiet_window.digest_stories)
        if op == "supervisory.pin":
            rung = self._rungs.unpin() if params.get("rung") is None else self._rungs.pin(params["rung"])
            return dict(code="ok", rung=rung, exception_header_visible=True)
        if op == "supervisory.story.publish":
            if "story" not in params:
                raise BadInput("story")
            if type(params["story"]) is dict:
                self._require_registered_agent(params["story"].get("author_principal"))
            return dict(code="ok", story=self._stories.publish(
                params["story"], max_open_per_author=self._max_open_per_author, **self._provenance))
        if op in ("supervisory.story.open", "supervisory.story.pin", "supervisory.story.resolve", "supervisory.feed.save"):
            sid = _ident(params, "story_id", _STORY)
            if op == "supervisory.feed.save":
                self._stories.bookmark(sid)
                return dict(code="ok", story_id=sid, saved=True)
            if op == "supervisory.story.open":
                return dict(code="ok", story_id=sid, story=self._stories.open(sid))
            if op == "supervisory.story.resolve":
                if self._principals.trusted_approvers() or self._default_human_principal is not None:
                    self._principals.refuse("E_CARD_AGENT_APPROVER", "verified card decision required")
                resolved_sids = self._stories.resolve_decision_ids(sid)
                self._retire_resolved(resolved_sids)
                return dict(code="ok", story_id=sid, resolved=bool(resolved_sids))
            pinned = params.get("pinned")
            if type(pinned) is not bool:
                raise BadInput("pinned")
            return dict(code="ok", story_id=sid, pinned=pinned, updated=self._stories.pin(sid, pinned))
        if op == "supervisory.story.reply":
            author = params.get("author_principal", self._default_human_principal)
            if not (author and author == self._default_human_principal or self._principals.get_human(author)
                    or self._principals.get_agent(author)):
                raise BadInput("E_CARD_AGENT_APPROVER")
            return {"code": "ok", **self._stories.reply(params.get("story_id"), params.get("text"), author)}
        if op == "supervisory.feed.post":
            pid = _ident(params, "project_id", _PROJECT)
            if type(params.get("body")) is not dict:
                raise BadInput("body")
            self._stories.post_to_blackboard(params["body"], lease=params.get("lease"), author=params.get("author"),
                                             entry_type=params.get("entry_type", "fact"))
            return dict(code="ok", project_id=pid, posted=True)
        if op in ("supervisory.card.visible", "supervisory.card.decide"):
            visible = op == "supervisory.card.visible"
            pid, decision = params.get("principal_id"), params.get("decision")
            rec = self._principals.get_human(pid)
            if rec is None and not ((visible or decision == "deny") and self._default_human_principal is not None
                                    and pid == self._default_human_principal):
                self._principals.refuse("E_CARD_AGENT_APPROVER", "registered human required")
            binding = dict(principal_id=pid, card_digest=params.get("card_digest"), params_digest=params.get("params_digest"))
            if any(type(d) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", d)
                   for d in (binding["card_digest"], binding["params_digest"])):
                self._principals.refuse("E_CARD_DIGEST_MISMATCH", "invalid card or parameter digest")
            if visible:
                self._call_hem05(lambda now_ms: self._hem05.record_visible(**binding, now_ms=now_ms))
                return {"code": "ok"}
            sid = _ident(params, "story_id", _STORY, required=False)
            decision_id = _ident(params, "decision_id", _REF, required=False)
            card_id = _ident(params, "card_id", _REF, required=False)
            story = self._stories.get(sid)
            if story:
                blocking_ref, card_ref = agent_stories.decision_refs(story)
                pairs = ((blocking_ref, decision_id), (card_ref, card_id))
                digest = binding["card_digest"]
                conflict = any((ref.startswith("sha256:") and ref != digest) or (expected is not None and ref != expected)
                               for ref, expected in pairs if ref)
                matched = any(ref in (digest, expected) for ref, expected in pairs if ref)
                if conflict or ((blocking_ref or card_ref) and not matched):
                    self._principals.refuse("E_CARD_DIGEST_MISMATCH", "story references a different card")
            seq_holder: list[int] = []

            def decide():
                out, seq = self._call_hem05(lambda now_ms: self._hem05.decide(
                    **binding, decision=decision, now_ms=now_ms, dwell_ms=params.get("dwell_ms"),
                    reread_scrolled=params.get("reread_scrolled", False), reread_suffix=params.get("reread_suffix"),
                    typed_digest_suffix=params.get("typed_digest_suffix", "")), assign_seq=True)
                seq_holder.append(seq)
                return out

            signed_deny = decision == "deny" and (
                params.get("signoff") is not None or params.get("sig_b64u") is not None)
            if decision == "approve" or signed_deny:
                signed = params.get("signoff", params)
                if type(signed) is not dict:
                    self._principals.refuse("E_CARD_AGENT_APPROVER", "invalid sign-off")
                fields = ("sig_b64u", "nonce", "user_presence_attested", "issued_at_ms", "ttl_ms", "message")
                try:
                    result = self._principals.verify_human_signoff(
                        **binding, decision=decision, now_ms=int(self._clock() * 1000), verifier=self._signoff_verifier,
                        before_commit=decide, **{k: signed[k] for k in fields if k in signed})["outcome"]
                except BaseException:
                    if seq_holder:
                        self._finish_audit(seq_holder[-1], None)
                    raise
            else:
                result = decide()
            seq = seq_holder[-1]
            try:
                resolved_sids = self._stories.resolve_decision_ids(sid, decision_ref=binding["card_digest"])
                self._retire_resolved(resolved_sids, (binding["card_digest"],))
                result["story_resolved"] = bool(resolved_sids)
                audit = dict(code="E_CARD_DECIDED", seq=seq, principal_id=pid, card_digest=binding["card_digest"],
                             params_digest=binding["params_digest"], decision=decision, state=result.get("state"),
                             story_resolved=result["story_resolved"], signed=bool(decision == "approve" or signed_deny))
            except BaseException:
                self._finish_audit(seq, None)
                raise
            audit_error, audit_pending = self._finish_audit(seq, audit)
            response = {"code": "ok", **result}
            if audit_error is not None: response.update(audit_delivery_failed=True, audit_error=audit_error)
            elif audit_pending: response["audit_delivery_pending"] = True
            return response
        raise BadInput("op")

    # -- the control API ---------------------------------------------------------------------
    def _control(self, method, params) -> dict:
        try:
            return self._client.control(method, params)
        except ControlError as exc:
            if exc.refused == "not_found":
                return {"code": "unsupported", "detail": "page_methods_not_attached"}
            if exc.refused is not None:
                return {"code": "unavailable", "detail": exc.refused}
            if exc.code in ("method_invalid", "params_invalid"):
                return {"code": "request_invalid", "detail": exc.code}
            return {"code": "outcome_unknown", "detail": exc.code}

    def engines(self) -> dict:
        try:
            routes, live, detail = self._client.routes(), True, "control API attached"
        except ControlError as exc:
            routes, live, detail = [], False, exc.code
        rows = []
        for name in ROUTED:
            label, family, family_label = ENGINE_META.get(name, (name, "other", "Other"))
            route = next((r for r in routes if type(r) is dict and r.get("engine") == name), None)
            row = {"name": name, "label": label, "family": family, "family_label": family_label,
                   "maturity": MATURITY.get(name), "source": "catalogue", "configured": False,
                   "route_id": None, "blocker": None}
            if route is not None:
                blocker = route.get("blocker")
                row.update(source="route", configured=route.get("configured") is True,
                           route_id=route.get("id") if type(route.get("id")) is str else None,
                           blocker=blocker[:240] if type(blocker) is str and blocker else None)
            rows.append(row)
        return {"live": live, "detail": detail, "engines": rows}

    # -- records -----------------------------------------------------------------------------
    def _note_run(self, run_id, *, read_gen=None, authoritative=False, **fields):
        with self._lock:
            entry = self._runs.setdefault(run_id, {"run_id": run_id, "parent_run_id": None, "role": "run",
                                                   "session_id": None, "engine": None, "state": None,
                                                   "title": "", "started_at": self._clock()})
            incoming = fields.pop("state", None)
            entry.update({k: v for k, v in fields.items() if v is not None})
            effective = self._tracker.reconcile_locked(
                run_id, incoming, self._runs, self._sessions, read_gen=read_gen, authoritative=authoritative)
            if effective is not None:
                entry["state"] = effective
                self._tracker.sync_turn_locked(run_id, entry, effective, self._sessions)
            self._runs.move_to_end(run_id)
            if run_id in self._run_epochs:
                self._run_epochs.move_to_end(run_id)
            self._tracker.trim_runs_locked(self._runs)
            return effective

    def lineage(self) -> list:
        with self._lock: rows = [dict(r) for r in self._runs.values()]
        for row in rows: row["family"] = ENGINE_META.get(row.get("engine"), ("", "other", ""))[1]
        return rows

    def _bridged_view(self, session) -> dict:
        turns = [dict(t) for t in session["turns"]]
        with self._lock:
            for turn in turns:
                rid = turn.get("run_id") or ""
                committed = self._tracker.committed_state_locked(rid, self._runs, self._sessions) if rid else None
                if committed is not None:
                    turn["state"] = committed
        live = any(is_live_state(t.get("state")) for t in turns)
        return {**{k: v for k, v in session.items() if k not in ("turns", "_turn_seq")}, "turns": turns,
                "state": "live" if live else "idle"}

    def _bridged(self, session_id):
        with self._lock:
            session = self._sessions.get(session_id)
            return None if session is None else {**session, "turns": [dict(t) for t in session["turns"]]}

    def sessions(self) -> dict:
        answer = self._control("session.list", {"limit": 100})
        with self._lock:
            kept = [{**s, "turns": [dict(t) for t in s["turns"]]} for s in reversed(self._sessions.values())]
        bridged = [self._bridged_view(s) for s in kept]
        if answer.get("code") == "ok" and type(answer.get("sessions")) is list:
            live = [{**s, "mode": "live"} for s in answer["sessions"] if type(s) is dict]
            return {"mode": "live", "detail": "the daemon's sessions", "sessions": bridged + live}
        mode = "bridged" if answer.get("code") in UNSUPPORTED else "unavailable"
        return {"mode": mode, "detail": "%s: %s" % (answer.get("code"), answer.get("detail")),
                "sessions": bridged}

    def runs(self, limit=50) -> dict:
        read_gen = self._tracker.begin_read()
        try:
            answer = self._control("run.list", {"limit": limit})
            runs = answer.get("runs") if type(answer.get("runs")) is list else []
            out_runs = []
            for run in runs:
                if type(run) is not dict: continue
                item, rid, raw_norm = run, run.get("run_id"), normalize_state(run.get("state"))
                if isinstance(rid, str):
                    with self._lock:
                        in_runs = rid in self._runs
                        prior = self._tracker.lookup_prior_locked(rid, self._runs, self._sessions)
                        if in_runs or prior is not None:
                            eff = self._tracker.reconcile_locked(
                                rid, run.get("state"), self._runs, self._sessions,
                                read_gen=read_gen, persist=in_runs, touch_lru=False)
                            if eff is not None:
                                entry = self._runs.get(rid)
                                if entry is not None: entry["state"] = eff
                                self._tracker.sync_turn_locked(rid, entry, eff, self._sessions, gen=read_gen)
                            item = reconcile_run_view(run, eff or "unknown")
                        elif raw_norm is not None or "state" in run:
                            item = reconcile_run_view(run, raw_norm or "unknown")
                out_runs.append(_bounded(item, 4096))
        finally:
            self._tracker.end_read(read_gen)
        return {"code": answer.get("code"), "detail": answer.get("detail"), "runs": out_runs}

    def bootstrap(self) -> dict:
        engines = self.engines()
        return {"schema": SCHEMA, "connection": {"live": engines["live"], "detail": engines["detail"]},
                "engines": engines["engines"], "sessions": self.sessions(), "runs": self.runs(),
                "lineage": self.lineage(), "families": sorted({m[1] for m in ENGINE_META.values()}),
                "limits": {"prompt": MAX_PROMPT, "sessions": MAX_SESSIONS, "turns": MAX_TURNS},
                "stop": {"path": "/api/workspace/stop", "confirm": "explicit"}}

    # -- starts ------------------------------------------------------------------------------
    def _start_run(self, engine, prompt, key, *, title, session_id=None, parent=None, role="run") -> dict:
        read_gen = self._tracker.begin_read()
        try:
            answer = self._control("run.start", {"tenant": TENANT, "engine": engine, "prompt": prompt,
                                                 "client_key": key})
            run_id = _run_id_of(answer)
            if run_id is not None:
                run_obj = answer.get("run") if type(answer.get("run")) is dict else None
                raw_state = normalize_state(run_obj.get("state")) if run_obj is not None else None
                incoming = raw_state if raw_state is not None else normalize_state(answer.get("code"))
                effective = self._note_run(run_id, engine=engine, session_id=session_id, parent_run_id=parent,
                                           role=role, title=_first_line(title), state=incoming, read_gen=read_gen)
                if effective is not None:
                    answer = reconcile_envelope(answer, effective)
        finally:
            self._tracker.end_read(read_gen)
        return {"code": answer.get("code"), "detail": answer.get("detail"), "run_id": run_id,
                "answer": _bounded(answer, 8192)}

    def _context_prompt(self, session, prompt) -> tuple[str, int]:
        parts, used, count = [], len(prompt), 0
        for turn in reversed(session["turns"]):
            piece = "User: %s\nAssistant: %s" % (turn.get("prompt", ""), turn.get("answer") or "(no answer read)")
            if used + len(piece) > MAX_CONTEXT: break
            parts.insert(0, piece)
            used, count = used + len(piece), count + 1
        if not parts: return prompt, 0
        head = "Earlier turns of this conversation (Recursion workspace session %s):\n\n" % session["session_id"]
        return head + "\n\n".join(parts) + "\n\nUser (this turn): " + prompt, count

    def session_start(self, params) -> dict:
        engine, prompt, key = _engine(params), _text(params, "prompt", MAX_PROMPT), _key(params)
        answer = self._control("session.start", {"command_id": key, "tenant": TENANT, "engine": engine, "prompt": prompt})
        if answer.get("code") not in UNSUPPORTED:
            return {"code": answer.get("code"), "mode": "live", "answer": _bounded(answer)}
        session = {"session_id": "ses-ws" + secrets.token_hex(8), "mode": "bridged", "engine": engine,
                   "family": ENGINE_META[engine][1], "title": _first_line(prompt), "created_at": self._clock(),
                   "turns": [], "_turn_seq": 0, "bridged_because": "%s: %s" % (answer.get("code"), answer.get("detail"))}
        with self._lock:
            self._sessions[session["session_id"]] = session
            while len(self._sessions) > MAX_SESSIONS: self._sessions.popitem(last=False)
        return self._bridged_turn(session["session_id"], engine, prompt, key)

    def _bridged_turn(self, session_id, engine, prompt, key) -> dict:
        with self._lock:
            kept = self._sessions.get(session_id)
            if kept is None: raise BadInput("session_id")
            if len(kept["turns"]) >= MAX_TURNS: return {"code": "request_invalid", "detail": "turn_limit", "mode": "bridged"}
            kept["_turn_seq"] = kept.get("_turn_seq", len(kept["turns"])) + 1
            snapshot = {**kept, "turns": [dict(t) for t in kept["turns"]]}
            turn = {"turn_id": "turn-ws%d" % kept["_turn_seq"], "run_id": None, "engine": engine, "prompt": prompt,
                    "context_turns": 0, "answer": None, "started_at": self._clock(), "state": "starting"}
            kept["turns"].append(turn)
            self._sessions.move_to_end(session_id)
        try:
            full, context = self._context_prompt(snapshot, prompt)
            started = self._start_run(engine, full, key, title=prompt, session_id=session_id, role="turn")
        except BaseException:
            with self._lock:
                kept = self._sessions.get(session_id)
                if kept is not None and turn in kept["turns"]: kept["turns"].remove(turn)
            raise
        with self._lock:
            rid = started["run_id"]
            turn["run_id"], turn["context_turns"] = rid, context
            committed = self._tracker.committed_state_locked(rid, self._runs, self._sessions) if rid is not None else None
            turn["state"] = committed if committed is not None else started["code"]
            if committed is not None:
                started["answer"] = reconcile_envelope(started["answer"], committed)
            if session_id in self._sessions: self._sessions.move_to_end(session_id)
            turn_copy = dict(turn)
            kept_now = self._sessions.get(session_id)
            view = None if kept_now is None else {**kept_now, "turns": [dict(t) for t in kept_now["turns"]]}
        return {"code": started["code"], "detail": started["detail"], "mode": "bridged",
                "run_id": started["run_id"], "turn": turn_copy, "answer": started["answer"],
                "session": self._bridged_view(view) if view is not None else None}

    def session_turn(self, params) -> dict:
        session_id, prompt, key = _ident(params, "session_id", _SESSION), _text(params, "prompt", MAX_PROMPT), _key(params)
        if self._bridged(session_id) is not None: return self._bridged_turn(session_id, _engine(params), prompt, key)
        revision = params.get("expected_revision")
        if type(revision) is not int or revision < 1: raise BadInput("expected_revision")
        answer = self._control("session.turn", {"command_id": key, "session_id": session_id, "text": prompt,
                                                "expected_revision": revision})
        return {"code": answer.get("code"), "mode": "live", "answer": _bounded(answer)}

    def session_status(self, params) -> dict:
        session_id = _ident(params, "session_id", _SESSION)
        kept = self._bridged(session_id)
        if kept is not None: return {"code": "ok", "mode": "bridged", "session": self._bridged_view(kept)}
        answer = self._control("session.status", {"session_id": session_id})
        return {"code": answer.get("code"), "mode": "live", "answer": _bounded(answer)}

    def run_start(self, params) -> dict:
        engine, prompt, key = _engine(params), _text(params, "prompt", MAX_PROMPT), _key(params)
        parent = _ident(params, "parent_run_id", _RUN, required=False)
        session_id = _ident(params, "session_id", _SESSION, required=False)
        return self._start_run(engine, prompt, key, title=prompt, session_id=session_id, parent=parent,
                               role="subagent" if parent is not None else "run")

    def subagent(self, params) -> dict:
        if params.get("parent_run_id") is None: raise BadInput("parent_run_id")
        return self.run_start(params)

    def _ingest_stream(self, run_id: str, output) -> dict:
        with self._lock:
            slot = self._streams.get(run_id)
            if slot is None:
                slot = [StreamAccumulator(), 0]
                self._streams[run_id] = slot
                while len(self._streams) > MAX_RUNS: self._streams.popitem(last=False)
            else:
                self._streams.move_to_end(run_id)
            acc, before = slot
            streamed = acc.ingest(output)
            slot[1], delta = streamed["lines"], max(0, streamed["lines"] - before)
        if delta > 0: self._widgets.note_run_updates(run_id, count=delta)
        return streamed

    # -- reads -------------------------------------------------------------------------------
    def run_status(self, params) -> dict:
        run_id = _ident(params, "run_id", _RUN)
        read_gen = self._tracker.begin_read(run_id=run_id)
        try:
            answer = self._control("run.status", {"run_id": run_id})
            run = answer.get("run") if type(answer.get("run")) is dict else None
            if answer.get("code") != "ok" or run is None:
                return {"code": answer.get("code"), "detail": answer.get("detail"), "run_id": run_id}
            streamed = self._ingest_stream(run_id, run.get("output"))
            result = run.get("result") if type(run.get("result")) is dict else None
            text, widgets = (self._widgets.widgets_for(result, params.get("viewport"), session_id=run_id)
                             if result else ("", []))
            if not text:
                text, widgets = ((extract_documents(streamed["text"])[0], widgets) if widgets else
                                 self._widgets.widgets_for({"text": streamed["text"]}, params.get("viewport"),
                                                           session_id=run_id))
            raw_state = normalize_state(run.get("state"))
            engine = run.get("engine") if isinstance(run.get("engine"), str) else None
            state = self._note_run(run_id, state=raw_state, read_gen=read_gen, engine=engine) or "unknown"
            done = not is_live_state(state)
            if done and text:
                rank = answer_finality_rank(run, result, raw_state)
                self._keep_answer(run_id, text, read_gen=read_gen, finality_rank=rank)
            trace = reconcile_run_view({k: v for k, v in run.items() if k != "output"}, state)
            if result is not None: trace["result"] = {k: v for k, v in result.items() if k != "text"}
            obs_dict = trace.get("observed") if type(trace.get("observed")) is dict else {}
            return {"code": "ok", "run_id": run_id, "state": state, "live": not done, "text": text,
                    "tools": streamed["tools"], "widgets": widgets, "usage": usage_of(result, streamed),
                    "result": None if result is None else {k: result.get(k) for k in ("status", "code", "detail")},
                    "observed": obs_dict.get("state"), "stream_lines": streamed["lines"],
                    "trace": _bounded(trace), "lineage": self._lineage_of(run_id)}
        finally:
            self._tracker.end_read(read_gen, run_id=run_id)

    def _keep_answer(self, run_id, text, *, read_gen: int = 0, finality_rank: int = 0) -> None:
        with self._lock:
            self._tracker.keep_answer_locked(
                run_id, text, self._sessions, read_gen=read_gen, finality_rank=finality_rank, max_kept=MAX_ANSWER_KEPT)

    def _lineage_of(self, run_id) -> dict:
        with self._lock:
            entry = dict(self._runs.get(run_id) or {})
            children = [r["run_id"] for r in self._runs.values() if r.get("parent_run_id") == run_id]
        return {"parent_run_id": entry.get("parent_run_id"), "role": entry.get("role"), "children": children}

    # -- Stop --------------------------------------------------------------------------------
    def stop(self, run_id) -> dict:
        """The run Stop through ``client.stop_run``; the state shown is the one the control API reported."""
        try:
            data = self._client.stop_run(run_id)
        except ControlError as exc:
            if exc.code == "run_id_invalid": return {"code": "refused", "sent": False, "detail": exc.code, "state": None}
            if exc.refused is not None: return {"code": "refused", "sent": True, "detail": exc.refused, "state": None}
            return {"code": "unknown", "sent": True, "detail": exc.code, "state": None,
                    "note": "The control API did not answer; check the run before assuming it stopped."}
        mismatch = stop_reply_mismatch(data, run_id, _bounded)
        if mismatch is not None: return mismatch
        raw_state, code_ok = normalize_state(data.get("state")), is_authoritative_stop_code(data)
        if code_ok and raw_state is not None and is_authoritative_stop_state(raw_state):
            state = self._note_run(run_id, state=raw_state, authoritative=True) or raw_state
            reconciled = reconcile_envelope(data, state)
        else:
            with self._lock: known = self._tracker.committed_state_locked(run_id, self._runs, self._sessions)
            if known is not None and is_terminal_state(known):
                state, reconciled = known, reconcile_envelope(data, known)
            else:
                state, reconciled = (("unknown" if raw_state == "unknown" else None) if not code_ok else raw_state), data
        if code_ok or (state is not None and is_terminal_state(state)): self._stop_surface_for_run(run_id)
        return build_stop_response(data, run_id, state=state, code_ok=code_ok, reconciled=reconciled, bounded_fn=_bounded)

    def _stop_surface_for_run(self, run_id: str) -> None:
        self._widgets.stop_run_surfaces(run_id)

    def surface_compile(self, params) -> dict:
        session_id, target, scroll_y = _ident(params, "session_id", _RUN, required=False), params.get("target"), params.get("scroll_y")
        resume = params.get("resume", False)
        if type(resume) is not bool: raise BadInput("resume")
        return self._widgets.compile(params.get("doc"), params.get("viewport"), target="canvas2d" if target is None else target,
                                     session_id=session_id, scroll_y=0 if scroll_y is None else scroll_y, resume=resume)

    # -- the dispatch table ------------------------------------------------------------------
    def dispatch(self, op, params, *, authenticated_conn_id=None) -> dict:
        if type(params) is not dict: raise BadInput("params")
        if type(op) is str and op.startswith("supervisory."):
            try: return self._supervisory(op, params, authenticated_conn_id=authenticated_conn_id)
            except principal_registry.PrincipalRegistryError as exc:
                if self._on_plane_b is not None and self._on_plane_b != getattr(self._principals, "on_plane_b", None):
                    self._on_plane_b(dict(code=exc.code, detail=exc.detail))
                raise BadInput(exc.code) from exc
            except (supervisory_rungs.SupervisoryError, BlackboardError, effect_card.EffectCardError) as exc:
                raise BadInput(exc.code) from exc
            except TypeError as exc: raise BadInput("params") from exc
        if op == "run.stop":
            if params.get("confirm") != "explicit": raise BadInput("confirm")
            return self.stop(_ident(params, "run_id", _RUN))
        if op == "surface.compile": return self.surface_compile(params)
        table = {
            "bootstrap": lambda p: self.bootstrap(), "engines": lambda p: self.engines(),
            "session.list": lambda p: self.sessions(), "session.start": self.session_start,
            "session.turn": self.session_turn, "session.status": self.session_status,
            "run.list": lambda p: self.runs(), "run.start": self.run_start, "run.status": self.run_status,
            "subagent.spawn": self.subagent, "lineage": lambda p: {"code": "ok", "lineage": self.lineage()},
            "surface.compile": self.surface_compile,
        }
        handler = table.get(op) if type(op) is str else None
        if handler is None: raise BadInput("op")
        return handler(params)
