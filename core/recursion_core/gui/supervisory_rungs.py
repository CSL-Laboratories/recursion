"""Lease-driven supervisory views. A pin changes presentation only."""

from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from functools import wraps
import json
import re
import sys
import threading

RUNG_ORDER = ("R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board")
RUNG_MAX_N = dict(zip(RUNG_ORDER, (1, 5, 20, 50)))
UP_HYSTERESIS_S, DOWN_HYSTERESIS_S = 120.0, 600.0
R3_TARGET_NODES, R3_HARD_NODE_CAP = 12, 15
ISA182_ALARM_BUDGET_PER_HR, R4_ESCALATION_PER_AGENT_HR = 6.0, 0.12
UT_CEILING, UT_SHED_HOLD_S = 0.70, 900.0
MAX_TIME_S = 4_102_444_800.0
_MAX_FLOAT = sys.float_info.max
_MAX_CLUSTER_EVENT_BYTES = 65_536

E_UX_NODE_CAP = "E_UX_NODE_CAP"
E_UX_ALARM_BUDGET = "E_UX_ALARM_BUDGET"
E_JHM3_UT_CEILING = "E_JHM3_UT_CEILING"
E_CARD_BANNED_AFFORDANCE = "E_CARD_BANNED_AFFORDANCE"

_REQUIRED = {"rung", "n_agents", "visible_nodes", "alarm_rate_per_hr", "pinned"}
_BANNED = re.compile(r"whatif|heatmap|logprobs?", re.IGNORECASE)
_AFFECT_RE = re.compile(r"reactions?|emoji|sentiment|affect|mood|emotion|feeling", re.IGNORECASE)


class SupervisoryError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


class SupervisoryRungError(SupervisoryError):
    pass


def _number(value):
    # Exact comparisons, never float(value): NaN, the infinities and an int past the float range
    # (accepted, it would raise OverflowError in later float arithmetic) are all refused here.
    return (type(value) is int or type(value) is float) and -_MAX_FLOAT <= value <= _MAX_FLOAT


def _has_affect_payload(value, depth=0):
    if depth > 100:
        return True
    if type(value) is dict:
        return any(type(k) is not str or _AFFECT_RE.search(k) or _has_affect_payload(v, depth + 1)
                   or k.lower() in ("event_kind", "payload_type") and type(v) is str and _AFFECT_RE.search(v)
                   for k, v in value.items())
    if type(value) is list or type(value) is tuple:
        return any(_has_affect_payload(item, depth + 1) for item in value)
    return False


def _cluster_safe_for_plane_b(clustered):
    if _has_affect_payload(clustered):
        return False
    try:
        raw = json.dumps(clustered, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")
        return len(raw) <= _MAX_CLUSTER_EVENT_BYTES and not _has_affect_payload(json.loads(raw))
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        return False


def validate_rung_state(state: dict) -> dict:
    """Validate supervisory-rung.v1 without inferring a rung from a transient N."""
    if type(state) is not dict or not _REQUIRED <= state.keys() <= _REQUIRED | {"escalations_per_agent_hr"}:
        raise SupervisoryRungError(E_UX_NODE_CAP, "invalid rung state fields")
    if state["rung"] not in RUNG_ORDER or type(state["pinned"]) is not bool:
        raise SupervisoryRungError(E_UX_NODE_CAP, "invalid rung or pin")
    for key, cap in (("n_agents", RUNG_MAX_N[RUNG_ORDER[-1]]), ("visible_nodes", R3_HARD_NODE_CAP)):
        if type(state[key]) is not int or not 0 <= state[key] <= cap:
            raise SupervisoryRungError(E_UX_NODE_CAP, key)
    for key, cap in (("alarm_rate_per_hr", ISA182_ALARM_BUDGET_PER_HR),
                     ("escalations_per_agent_hr", R4_ESCALATION_PER_AGENT_HR)):
        value = state.get(key, 0)
        if not _number(value) or not 0 <= value <= cap:
            raise SupervisoryRungError(E_UX_ALARM_BUDGET, key)
    return dict(state)


def checked_snapshot(value, forbidden, depth=0):
    """Copy only the keys and values actually screened, including nested sequences."""
    if depth > 100:
        raise ValueError("invalid nesting")
    if type(value) is dict:
        result = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("invalid key")
            checked_snapshot(key, forbidden, depth + 1)
            result[key] = checked_snapshot(item, forbidden, depth + 1)
        return result
    if type(value) is list or type(value) is tuple:
        return [checked_snapshot(item, forbidden, depth + 1) for item in value]
    if type(value) is str:
        if match := forbidden.search(value):
            raise ValueError(match.group().lower())
    elif value is not None and type(value) is not bool and not _number(value):
        raise ValueError("invalid value")
    return value


def check_card_payload_affordances(payload: dict, *, on_plane_b=None) -> list[dict]:
    """Check keys and string values, including nested option and assumption data."""
    try:
        if type(payload) is not dict:
            raise ValueError("invalid card payload")
        assumptions = payload.get("plan_assumptions", [])
        if type(assumptions) is not list or len(assumptions) > 32 or any(type(a) is not dict for a in assumptions):
            raise ValueError("invalid plan assumptions")
        return checked_snapshot(payload, _BANNED).get("plan_assumptions", [])
    except ValueError as exc:
        if on_plane_b is not None:
            on_plane_b({"code": E_CARD_BANNED_AFFORDANCE, "detail": str(exc)})
        raise SupervisoryRungError(E_CARD_BANNED_AFFORDANCE, str(exc)) from exc


def cluster_nodes(nodes: list[dict], *, target: int = R3_TARGET_NODES,
                  hard_cap: int = R3_HARD_NODE_CAP) -> list[dict]:
    """Preserve input priority, folding the tail into one expandable cluster."""
    if type(target) is not int or type(hard_cap) is not int or min(target, hard_cap) < 1:
        raise SupervisoryRungError(E_UX_NODE_CAP, "positive node limits required")
    if type(nodes) is not list or any(type(node) is not dict for node in nodes):
        raise SupervisoryRungError(E_UX_NODE_CAP, "invalid nodes")
    limit = min(target, hard_cap, R3_HARD_NODE_CAP)
    if len(nodes) <= limit:
        return list(nodes)
    members = nodes[limit - 1:]
    return nodes[:limit - 1] + [{"kind": "cluster", "count": len(members), "members": members}]


def _lease_snapshot(source):
    if callable(source):
        source = source()
    if hasattr(source, "_leases"):
        # Blackboard has no public snapshot method. Copy under its writer lock.
        with source._lock:
            return tuple(source._leases.values())
    if isinstance(source, (dict, str, bytes, bytearray)):
        raise TypeError
    return source


def _lease_fields(item):
    if type(item) is dict:
        return item
    optional = ("last_seen_s", "last_seen_ms", "revoked", "active", "live")
    fields = {key: value for key in optional if (value := getattr(item, key, None)) is not None}
    return dict(fields, author=item.author, expires_at_ms=item.expires_at_ms)


def _lease_time(lease, keys):
    for key in keys:
        if key in lease:
            stamp = lease[key]
            if not _number(stamp) or not 0 <= stamp <= 9007199254740991:
                raise SupervisoryRungError(E_UX_NODE_CAP, "invalid lease timestamp")
            return stamp / 1000 if key.endswith("_ms") else stamp
    return None


def _direction(index, n_agents):
    if n_agents > RUNG_MAX_N[RUNG_ORDER[index]]:
        return 1
    return -1 if index and n_agents <= RUNG_MAX_N[RUNG_ORDER[index - 1]] else 0


def locked(method):
    """Publish diagnostics only after the outermost state change releases its lock."""
    @wraps(method)
    def call(self, *args, **kwargs):
        with ExitStack() as callbacks, self._lock:
            outer = self._callbacks
            self._callbacks = outer or callbacks
            try:
                return method(self, *args, **kwargs)
            finally:
                self._callbacks = outer
    return call


class PlaneBSource:
    def __init__(self, *, on_plane_b=None):
        self._lock, self._callbacks = threading.RLock(), None
        self._on_plane_b, self.plane_b_events = on_plane_b, []

    @locked
    def _emit(self, event: dict):
        self.plane_b_events.append(deepcopy(event))
        del self.plane_b_events[:-512]
        if self._on_plane_b is not None:
            self._callbacks.callback(self._on_plane_b, deepcopy(event))

    def _refuse(self, code, detail, **fields):
        self._emit({"code": code, "detail": detail, **fields})
        raise self.error(code, detail)


class SupervisoryRungController(PlaneBSource):
    """A single telemetry clock drives adjacent transitions independently of pinning."""

    error = SupervisoryRungError
    exception_header_visible = True
    auto_paused = False

    def __init__(self, *, initial_rung="R1_chat", lease_window_s=60.0, on_plane_b=None, clock=None):
        super().__init__(on_plane_b=on_plane_b)
        if initial_rung not in RUNG_ORDER or not _number(lease_window_s) or lease_window_s <= 0:
            self._refuse(E_UX_NODE_CAP, "invalid rung or lease window")
        self._lease_window_s, self._index = lease_window_s, RUNG_ORDER.index(initial_rung)
        self._clock = clock
        self._pin = self._last_s = self._since_s = self._high_ut_since = None
        self._pending = self._n_agents = self._visible_nodes = 0
        self._alarm_rate = self._escalations = 0.0
        self.shed_load_cue = False

    @property
    @locked
    def telemetry_rung(self):
        return RUNG_ORDER[self._index]

    @property
    @locked
    def active_rung(self):
        return self._pin or self.telemetry_rung

    def count_live_leases(self, leases, now_s: float) -> int:
        """Count recent renewals or leases still live on the blackboard's clock."""
        try:
            leases = [_lease_fields(item) for item in _lease_snapshot(leases)]
        except Exception:
            self._refuse(E_UX_NODE_CAP, "lease snapshot unavailable")
        if not _number(now_s) or not 0 <= now_s <= MAX_TIME_S:
            self._refuse(E_UX_NODE_CAP, "invalid lease snapshot")
        agents = set()
        for lease in leases:
            agent = lease.get("agent_id", lease.get("agent", lease.get("author")))
            if type(agent) is not str or not agent.strip():
                self._refuse(E_UX_NODE_CAP, "missing agent")
            try:
                seen = _lease_time(lease, ("last_seen_s", "last_heartbeat_s", "heartbeat_s", "renewed_at_s",
                                           "last_lease_s", "lease_at_s", "issued_at_s", "ts_s", "last_seen_ms",
                                           "heartbeat_ms", "renewed_at_ms", "issued_at_ms", "ts_ms"))
                expiry = _lease_time(lease, ("expires_at_s", "lease_until_s", "lease_expires_s", "expires_s",
                                             "expires_at_ms", "lease_until_ms"))
            except SupervisoryRungError as exc:
                self._refuse(exc.code, exc.detail)
            if seen is None and expiry is None:
                self._refuse(E_UX_NODE_CAP, "missing lease time")
            if (lease.get("revoked") or lease.get("revoked_at_s") is not None or expiry is not None and expiry < now_s
                    or lease.get("active", True) is not True or lease.get("live", True) is not True
                    or agent == lease.get("author") and not agent.startswith("agent:")):
                continue
            if seen is None or now_s - self._lease_window_s <= seen <= now_s:
                agents.add(agent)
        if len(agents) > RUNG_MAX_N[RUNG_ORDER[-1]]:
            self._refuse(E_UX_NODE_CAP, "too many live agents", requested=len(agents), cap=50)
        return len(agents)

    @locked
    def observe(self, n_agents: int, now_s: float | None = None, *, alarm_rate_per_hr: float = 0.0,
                escalations_per_agent_hr: float = 0.0, ut_ratio: float = 0.0) -> dict:
        if type(n_agents) is not int or not 0 <= n_agents <= RUNG_MAX_N[RUNG_ORDER[-1]]:
            self._refuse(E_UX_NODE_CAP, "invalid agent count")
        ceiling = MAX_TIME_S
        if self._clock is not None:
            current = self._clock()
            if not _number(current) or not 0 <= current <= MAX_TIME_S:
                self._refuse(E_UX_NODE_CAP, "invalid observation time")
            if now_s is None:
                now_s = current
            ceiling = current
        if not _number(now_s) or not 0 <= now_s <= ceiling or self._last_s is not None and now_s < self._last_s:
            self._refuse(E_UX_NODE_CAP, "invalid observation time")
        if any(not _number(v) or v < 0 for v in (alarm_rate_per_hr, escalations_per_agent_hr)):
            self._refuse(E_UX_ALARM_BUDGET, "invalid alarm sample")
        if not _number(ut_ratio) or ut_ratio < 0:
            self._refuse(E_JHM3_UT_CEILING, "invalid utilization")

        self._last_s, self._n_agents = now_s, n_agents
        direction = _direction(self._index, n_agents)
        if direction != self._pending:
            self._pending, self._since_s = direction, now_s
        hold = UP_HYSTERESIS_S if direction > 0 else DOWN_HYSTERESIS_S
        if direction and now_s - self._since_s >= hold:
            self._index += direction
            # A large jump starts a fresh hold at the new rung.
            self._pending = _direction(self._index, n_agents)
            self._since_s = now_s

        if self.telemetry_rung != RUNG_ORDER[-1] or ut_ratio <= UT_CEILING:
            self._high_ut_since = None
            self.shed_load_cue = False
        elif self._high_ut_since is None:
            self._high_ut_since = now_s
        elif not self.shed_load_cue and now_s - self._high_ut_since >= UT_SHED_HOLD_S:
            self.shed_load_cue = True
            self._emit({"code": E_JHM3_UT_CEILING, "shed_load_cue": True, "auto_paused": False})
        self._alarm_rate = min(alarm_rate_per_hr, ISA182_ALARM_BUDGET_PER_HR)
        self._escalations = min(escalations_per_agent_hr, R4_ESCALATION_PER_AGENT_HR)
        if (self._alarm_rate, self._escalations) != (alarm_rate_per_hr, escalations_per_agent_hr):
            self._emit(dict(code=E_UX_ALARM_BUDGET, over_budget=True, alarm_rate_per_hr=alarm_rate_per_hr,
                            escalations_per_agent_hr=escalations_per_agent_hr))
            return dict(self.snapshot(), alarm_budget_exceeded=True)
        return self.snapshot()

    @locked
    def pin(self, rung: str) -> dict:
        if rung not in RUNG_ORDER:
            self._refuse(E_UX_NODE_CAP, "unknown rung")
        self._pin = rung
        return self.snapshot()

    @locked
    def unpin(self) -> dict:
        self._pin = None
        return self.snapshot()

    @locked
    def render_semantic_zoom(self, nodes: list[dict], *, tier: str = "fleet") -> dict:
        if type(nodes) is not list or any(type(node) is not dict for node in nodes):
            self._refuse(E_UX_NODE_CAP, "invalid nodes")
        if len(nodes) > R3_HARD_NODE_CAP:
            clustered = cluster_nodes(nodes)
            extra = dict(requested=len(nodes), cap=R3_HARD_NODE_CAP, cluster_count=len(clustered))
            candidate = dict(code=E_UX_NODE_CAP, detail="too many visible nodes", **extra, clustered=clustered)
            if _cluster_safe_for_plane_b(candidate):
                extra["clustered"] = clustered
            else:
                extra["clustered_withheld"] = True
            self._refuse(E_UX_NODE_CAP, "too many visible nodes", **extra)
        if tier not in ("fleet", "project", "diff"):
            self._refuse(E_UX_NODE_CAP, "unknown tier")
        self._visible_nodes = len(nodes)
        return {"tier": tier, "nodes": list(nodes), "visible_nodes": len(nodes), "clustered": False}

    @locked
    def snapshot(self) -> dict:
        return validate_rung_state(dict(rung=self.active_rung, n_agents=self._n_agents, visible_nodes=self._visible_nodes,
            alarm_rate_per_hr=self._alarm_rate, escalations_per_agent_hr=self._escalations, pinned=self._pin is not None))
