"""Local supervisory measurements and non-compensatory JHM3 verdicts."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
import hashlib
import json
import re

from recursion_core.events.plane_a_telemetry import E_DWPD_CEILING, NullTelemetry, PlaneAError

from recursion_core.gui.supervisory_rungs import (
    E_JHM3_UT_CEILING, E_UX_ALARM_BUDGET, ISA182_ALARM_BUDGET_PER_HR, UT_CEILING, PlaneBSource, SupervisoryError, _number,
    locked,
)

ALLOWED_EVENT_FIELDS = frozenset({"event_kind", "ts_ms", "dwell_ms", "rung", "gate_class", "decision"})
AFFECT_FIREWALL_RE = re.compile(r"reactions?|emoji|sentiment|affect|mood|emotion|feeling", re.IGNORECASE)
CANARY_RATE_MIN, CANARY_RATE_MAX = 0.02, 0.04
DWPD_TARGET, DWPD_HARD_CAP = 0.0045, 0.01
MAX_VERDICT_COUNT = 1_000_000
MAX_CANARY_OUTCOMES = 10_000
MAX_VERDICT_AGENTS = 1024
MAX_TIME_S = 4_102_444_800.0

E_JHM3_AFFECT_LABEL_REFUSED = "E_JHM3_AFFECT_LABEL_REFUSED"
E_PLANE_A_DWPD = "E_PLANE_A_DWPD"
E_PERF_EFFECT_CARD = "E_PERF_EFFECT_CARD"

# Only fixed numeric categories reach pa_event. Other labels share the generic bucket.
_KINDS = {"card_view": 2, "card_dwell": 3, "decision": 4, "rung_change": 5, "story_view": 6}
_PREDICATE_TYPE = "https://csl.dev/attestations/supervisory-plane-b/v1"


class Jhm3MonitorError(SupervisoryError):
    pass


def _nonnegative(value):
    return _number(value) and value >= 0


def has_affect_label(value, depth=0):
    if depth > 100:
        return True
    if type(value) is dict:
        return any(type(k) is not str or AFFECT_FIREWALL_RE.search(k) or has_affect_label(v, depth + 1)
                   or k.lower() in ("event_kind", "payload_type") and type(v) is str and AFFECT_FIREWALL_RE.search(v)
                   for k, v in value.items())
    elif type(value) is tuple or type(value) is list:
        return any(has_affect_label(item, depth + 1) for item in value)
    return False


def _encode_bounded(value):
    raw = json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(raw) > 262144:
        raise Jhm3MonitorError("E_PLANE_B_OVERSIZE", "supervisory attestation")
    return raw


def build_plane_b_envelope(event: dict, signers, *, predicate_type: str = _PREDICATE_TYPE) -> dict:
    from recursion_core.events.plane_b_ledger import IN_TOTO_PAYLOAD_TYPE, sign_dsse_envelope

    if type(predicate_type) is not str or not predicate_type.strip():
        raise ValueError("invalid predicate type")
    if type(event) is not dict or has_affect_label(event):
        raise Jhm3MonitorError(E_JHM3_AFFECT_LABEL_REFUSED, "invalid ledger event")
    raw = _encode_bounded(event)
    predicate = json.loads(raw)
    if has_affect_label(predicate):
        raise Jhm3MonitorError(E_JHM3_AFFECT_LABEL_REFUSED, "invalid ledger event")
    subject = {"name": "supervisory-event.json", "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}
    payload = _encode_bounded({"_type": "https://in-toto.io/Statement/v1", "subject": [subject],
                               "predicateType": predicate_type, "predicate": predicate})
    envelope = sign_dsse_envelope(IN_TOTO_PAYLOAD_TYPE, payload, signers)
    _encode_bounded(envelope)  # The ledger also caps the base64-encoded envelope.
    return envelope


def make_plane_b_ledger_sink(ledger, signers, *, predicate_type: str = _PREDICATE_TYPE):
    append = getattr(ledger, "append_entry", None) or ledger.append_ledger
    keys = tuple(signers)

    return lambda event: append(build_plane_b_envelope(event, keys, predicate_type=predicate_type))


class Jhm3Monitor(PlaneBSource):
    error = Jhm3MonitorError

    def __init__(self, telemetry=None, *, on_plane_b=None, ut_ceiling=UT_CEILING,
                 dwpd_hard_cap=DWPD_HARD_CAP, split_plane_loader=None):
        super().__init__(on_plane_b=on_plane_b)
        if not _nonnegative(ut_ceiling):
            self._refuse(E_JHM3_UT_CEILING, "invalid utilization ceiling")
        if not _nonnegative(dwpd_hard_cap):
            self._refuse(E_PLANE_A_DWPD, "invalid write ceiling")
        self._ut_ceiling, self._dwpd_hard_cap = ut_ceiling, dwpd_hard_cap
        self._split_plane_loader = split_plane_loader
        self.telemetry = NullTelemetry(dwpd_ceiling=dwpd_hard_cap) if telemetry is None else telemetry
        self.local_annotations, self._digests = OrderedDict(), OrderedDict()
        self.deferred_stories, self.active_stories, self._alarm_times = [], [], []

    @property
    @locked
    def shelved_digests(self):
        return deepcopy(list(self._digests.values()))

    @locked
    def record_ui_local_annotation(self, item_id: str, emoji_label: str) -> dict:
        if type(item_id) is not str or not item_id or type(emoji_label) is not str:
            self._refuse(E_JHM3_AFFECT_LABEL_REFUSED, "invalid local annotation")
        self.local_annotations[item_id] = emoji_label
        if len(self.local_annotations) > 1024:
            self.local_annotations.popitem(last=False)
        return {"item_id": item_id, "emoji_label": emoji_label, "local_only": True}

    def record_telemetry_event(self, payload: dict) -> dict:
        if type(payload) is not dict or has_affect_label(payload) or not payload.keys() <= ALLOWED_EVENT_FIELDS:
            self._refuse(E_JHM3_AFFECT_LABEL_REFUSED, "unexpected telemetry field")
        kind = payload.get("event_kind", 1)
        if type(kind) is str and kind.strip():
            kind = _KINDS.get(kind, 1)
        ts_ms, dwell_ms = payload.get("ts_ms"), payload.get("dwell_ms")
        if (type(kind) is not int or not 1 <= kind <= 64
                or type(ts_ms) is not int or not 0 <= ts_ms <= 9007199254740991
                or dwell_ms is not None and (type(dwell_ms) is not int or not 0 <= dwell_ms < 2**63)
                or any(not (value is None or type(value) is str or type(value) is int or type(value) is bool)
                       for value in (payload[key] for key in ("rung", "gate_class", "decision") if key in payload))):
            self._refuse(E_PERF_EFFECT_CARD, "invalid measurement")
        fields = {"ts_ms": ts_ms, "kind": kind, "dwell_ms": dwell_ms}
        try:
            self.telemetry.record("pa_event", **fields)
        except PlaneAError as exc:
            if exc.code == E_DWPD_CEILING:
                self._refuse(E_PLANE_A_DWPD, "write ceiling reached")
            self._refuse(E_PERF_EFFECT_CARD, "measurement refused")
        return {"recorded": True, "table": "pa_event", **fields}

    def check_dwpd(self, projected_dwpd: float) -> dict:
        if not _nonnegative(projected_dwpd) or projected_dwpd >= self._dwpd_hard_cap:
            self._refuse(E_PLANE_A_DWPD, "write budget exceeded", hard_cap=self._dwpd_hard_cap)
        return {"projected_dwpd": projected_dwpd, "within_target": projected_dwpd <= DWPD_TARGET}

    def seed_canary(self, card_id: str, *, reviewed_count: int, injected_count: int) -> dict | None:
        """Use the review denominator including this slot. Never round past the cap."""
        if (type(reviewed_count) is not int or type(injected_count) is not int
                or not 0 <= injected_count <= reviewed_count or type(card_id) is not str or not card_id):
            self._refuse(E_PERF_EFFECT_CARD, "invalid canary sample")
        if (not reviewed_count or injected_count / reviewed_count >= CANARY_RATE_MIN
                or (injected_count + 1) / reviewed_count > CANARY_RATE_MAX):
            return None
        return {"card_id": card_id, "canary": True, "executable": False, "effect": None, "plane": "plane_a_only"}

    @locked
    def record_alarm(self, ts_s: float, project_id: str, summary: str) -> dict:
        if (not _nonnegative(ts_s) or ts_s > MAX_TIME_S
                or self._alarm_times and ts_s < self._alarm_times[-1]
                or type(project_id) is not str or not project_id or type(summary) is not str):
            self._refuse(E_UX_ALARM_BUDGET, "invalid alarm sample")
        window = [stamp for stamp in self._alarm_times if stamp > ts_s - 3600]
        if len(window) >= ISA182_ALARM_BUDGET_PER_HR:
            digest = self._digests.setdefault(project_id, dict(project_id=project_id, archetype="digest_list",
                                                               ring_state="unseen", count=0, summaries=[]))
            if len(self._digests) > 256:
                self._digests.popitem(last=False)
            digest["count"] += 1
            digest["summaries"].append(summary)
            del digest["summaries"][:-7]
            self._refuse(E_UX_ALARM_BUDGET, "alarm shelved", active_count=len(window))
        self._alarm_times = window + [ts_s]
        return {"ts_s": ts_s, "project_id": project_id, "summary": summary, "active_count": len(self._alarm_times)}

    @locked
    def check_utilization(self, ut_ratio: float, stories: list[dict] = (), *, rung: str = "R4_mission_board") -> dict:
        if (not _nonnegative(ut_ratio) or type(stories) is not list and type(stories) is not tuple
                or any(type(story) is not dict for story in stories)):
            self._refuse(E_JHM3_UT_CEILING, "invalid utilization sample")
        active, deferred = {}, {}
        for index, story in enumerate(stories):
            key = story.get("id")
            if key is not None and type(key) is not str and type(key) is not int:
                self._refuse(E_JHM3_UT_CEILING, "invalid story id")
            key = (index,) if key is None else key
            if ut_ratio > self._ut_ceiling and story.get("ring_state") != "needs_you" and not story.get("blocking"):
                if key not in active:
                    deferred[key] = story
            else:
                deferred.pop(key, None)
                active[key] = story
        self.active_stories, self.deferred_stories = (deepcopy(list(d.values())[-512:]) for d in (active, deferred))
        if ut_ratio > self._ut_ceiling:
            self._refuse(E_JHM3_UT_CEILING, "non-blocking stories deferred", rung=rung,
                         ut_ratio=ut_ratio, deferred_count=len(deferred), active_count=len(active))
        return {"rung": rung, "ut_ratio": ut_ratio, "active_stories": deepcopy(self.active_stories), "deferred_count": 0}

    def evaluate_verdict(self, *, merged_changes, surviving_changes, changed_lines, rework_lines,
                         reviewed, injected, detected, operator_alarms_per_hr, agent_escalations_per_hr,
                         agents_active=None, canary_outcomes=None, s_min=0.90, r_max=0.15, aor_min=0.70,
                         survival_horizon_s=604800.0, alpha_aor=0.05) -> dict:
        try:
            if self._split_plane_loader is not None:
                split_plane = self._split_plane_loader()
            else:
                from recursion_core.events import split_plane
            if split_plane is None:
                raise ImportError
        except ImportError:
            return {"f1": False, "f2": False, "f3": False, "passed": False, "aor_lcb": 0.0,
                    "reasons": ["F2", "split_plane_unavailable"]}

        if (any(type(count) is not int or not 0 <= count <= MAX_VERDICT_COUNT
                for count in (reviewed, injected, detected))
                or detected > injected):
            self._refuse(E_PERF_EFFECT_CARD, "invalid verdict inputs")

        try:
            kind = type(agent_escalations_per_hr)
            if kind is not list and kind is not tuple or len(agent_escalations_per_hr) > MAX_VERDICT_AGENTS:
                raise ValueError("invalid escalation rates")
            rates = tuple(agent_escalations_per_hr)
            outcomes = None
            if canary_outcomes is not None:
                kind = type(canary_outcomes)
                if kind is not list and kind is not tuple or len(canary_outcomes) > MAX_CANARY_OUTCOMES:
                    raise ValueError("invalid canary outcomes")
                outcomes = tuple(canary_outcomes)
            metrics = split_plane.Jhm3Metrics(
                merged_changes=merged_changes, surviving_changes=surviving_changes,
                changed_lines=changed_lines, rework_lines=rework_lines, reviewed=reviewed,
                injected=injected, detected=detected, operator_alarms_per_hr=operator_alarms_per_hr,
                agent_escalations_per_hr=rates, agents_active=agents_active,
                canary_outcomes=outcomes,
            )
            thresholds = split_plane.Jhm3Thresholds(s_min=s_min, r_max=r_max, aor_min=aor_min,
                                                    survival_horizon_s=survival_horizon_s, alpha_aor=alpha_aor)
            with_lcb = getattr(split_plane, "evaluate_jhm3_with_lcb", None)
            if callable(with_lcb):
                result, lower = with_lcb(metrics, thresholds)
            else:
                result, lower = split_plane.evaluate_jhm3(metrics, thresholds), None
            if lower is None:
                lower = split_plane.anytime_bernoulli_lcb(detected, injected, alpha=alpha_aor, outcomes=outcomes)
        except (ValueError, TypeError, ArithmeticError):
            self._refuse(E_PERF_EFFECT_CARD, "invalid verdict inputs")
        # Report the failing factors, keeping the evaluator's private diagnostic
        # codes out of the GUI vocabulary even for an unconfigured threshold.
        factors = {"f1": result.f1, "f2": result.f2, "f3": result.f3}
        return dict(factors, passed=all(factors.values()), aor_lcb=lower,
                    reasons=[key.upper() for key, passed in factors.items() if not passed])
