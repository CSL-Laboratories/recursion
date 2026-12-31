"""S1 widgets in the workspace: agent-emitted documents compiled through the S1 IR and the render planner.

An agent emits an S1 widget document (``surface_ir.DOC_VERSION``) as plain JSON: in its answer
text inside a fenced block whose info string is ``s1`` or ``s1.widgets``, or as a ``surface``
value of its result. ``compile_widgets`` and ``WorkspaceWidgets`` take one such document through
three shipped modules:

1. ``surface_ir.admit_document`` admits it (exact JSON types, the S1 text profile that refuses
   markup, script schemes, controls and S0 chrome words, WCAG contrast and target floors);
2. ``surface_ir.render_desktop`` projects it into inert nodes (tag, textContent, data-* and aria);
3. ``surface_render_plan.compile_surface_plan`` lowers it into a bounded ``canvas2d`` or
   ``webgpu`` draw plan, ``surface_render_plan.diff_render_plans`` computes the incremental
   damage patch against the session's previous compiled plan, and ``tui.frame_budget.FrameScheduler``
   paces, coalesces, and stop-fences viewport patches against the 120 Hz slot budget
   (``SLOT_NS_120HZ`` and ``OPS_BUDGET_120HZ``).

What comes back is JSON-ready data and nothing else: the nodes are re-checked here against a fixed
tag and attribute allowlist (an unknown tag or attribute is dropped, never passed on), text stays
text for the client's ``textContent``, and the plan and incremental ``render_patch`` are inert
geometry with ASCII text runs. A refused document is answered with the module's own path-only
reason (``AdmissionError`` names a path, never the refused text) or the planner's code. Nothing
here opens a file or a socket.
"""

from __future__ import annotations

from collections import OrderedDict
from functools import lru_cache
import hashlib
import re
import threading
import time

from ..tui.frame_budget import FRAME_HZ, INPUT_ECHO, SLOT_NS_120HZ, STOP_CONFIRM, VIEWPORT, FrameScheduler
from ._surface_project import (
    admit_document_with_digest, compile_surface_plan_admitted, diff_render_plans_fast,
    render_desktop_admitted, render_plain_admitted,
)
from .surface_ir import DOC_VERSION, MAX_WIRE_BYTES, AdmissionError
from .surface_render_plan import (
    OPS_BUDGET_120HZ, DamagePatch, RenderPlan, RenderPlanRefused, Viewport, diff_render_plans,
)
_DEFAULT_DIFF_RENDER_PLANS = diff_render_plans

__all__ = [
    "DEFAULT_SESSION_ID", "MAX_DOCS", "MAX_PLAN_SESSIONS", "WorkspaceWidgets",
    "compile_widgets", "extract_documents", "widgets_for",
]

MAX_DOCS = 4                     # documents compiled out of one answer
MAX_NODE_DEPTH = 6               # render_desktop nests section > table > tr > td at most
MAX_NODES = 2048
MAX_PLAN_SESSIONS = 64           # bounded LRU of per-session previous RenderPlan + FrameScheduler
MAX_STOPPED_FENCES = 512         # durable stop-fence memory (parity with WorkspaceBridge.MAX_RUNS)
MAX_SCHEDULER_HISTORY = 64       # bounded FrameScheduler deque history per session (~12 KB)
DEFAULT_SESSION_ID = "default"
DEFAULT_VIEWPORT = (720, 900, 1000)
_TAGS = frozenset({"section", "h2", "p", "table", "tr", "th", "td", "li", "blockquote", "button",
                   "figure", "figcaption", "output", "option"})
_DATA_ATTR = re.compile(r"data-[a-z][a-z0-9-]{0,31}", re.ASCII)
_ARIA = frozenset({"live", "label"})
_FENCE_OPEN = re.compile(r"```[ \t]*s1(?:\.widgets)?[ \t]*\r?\n")
_FENCE_CLOSE = re.compile(r"\r?\n[ \t]*```")
_PATH_REASON = re.compile(r"[$A-Za-z0-9_.\[\]]{1,160}", re.ASCII)
_SESSION_KEY = re.compile(r"[A-Za-z0-9_.:-]{1,128}", re.ASCII)
_MAX_COALESCE_BATCH = 64


_KNOWN_DATA_ATTRS = frozenset({
    "data-widget", "data-type", "data-key", "data-provenance", "data-action",
    "data-min-w", "data-min-h", "data-bar", "data-artifact", "data-sha256",
    "data-kind", "data-min", "data-max", "data-step", "data-index",
})


def _clean_node(
    node, depth, budget,
    _tags=_TAGS, _known=_KNOWN_DATA_ATTRS, _aria_ok=_ARIA, _max_depth=MAX_NODE_DEPTH, _data_re=_DATA_ATTR,
) -> dict | None:
    if type(node) is not dict or depth > _max_depth or budget[0] <= 0:
        return None
    tag = node.get("tag")
    if type(tag) is not str or tag not in _tags:
        return None
    budget[0] -= 1
    text = node.get("textContent")
    raw_attrs = node.get("attrs")
    if raw_attrs and type(raw_attrs) is dict:
        attrs = {}
        for key, value in raw_attrs.items():
            tv = type(value)
            if type(key) is not str or (tv is not str and tv is not int):
                continue
            if key in _known or (key == "type" and value == "button") or _data_re.fullmatch(key):
                attrs[key] = value
    else:
        attrs = {}
    raw_aria = node.get("aria")
    if raw_aria and type(raw_aria) is dict:
        aria = {k: v for k, v in raw_aria.items() if k in _aria_ok and type(v) is str}
    else:
        aria = {}
    raw_kids = node.get("children")
    if raw_kids and type(raw_kids) is list:
        kids = []
        nd = depth + 1
        for k in raw_kids:
            cleaned = _clean_node(k, nd, budget)
            if cleaned is not None:
                kids.append(cleaned)
    else:
        kids = []
    return {"tag": tag, "text": text if type(text) is str else "", "attrs": attrs, "aria": aria, "children": kids}


def _viewport(viewport) -> Viewport:
    width, height, dpr = DEFAULT_VIEWPORT
    if type(viewport) is dict:
        w, h, d = viewport.get("width"), viewport.get("height"), viewport.get("dpr_milli")
        width = min(max(w, 320), 1600) if type(w) is int else width
        height = min(max(h, 240), 4096) if type(h) is int else height
        dpr = min(max(d, 1000), 3000) if type(d) is int else dpr
    return Viewport(width, height, dpr)


def _reason(exc: Exception) -> str:
    """The module's reason, kept only when it is a path with a fixed message (never refused text)."""
    text = str(exc)
    path, sep, rest = text.partition(": ")
    if sep and _PATH_REASON.fullmatch(path) and rest.isascii() and len(rest) <= 120:
        if "<" not in rest and ">" not in rest:
            return "%s: %s" % (path, rest)
    return "document refused"


@lru_cache(maxsize=256)
def _namespaced_key(namespace: str, ident: str, slot: int | None = None) -> str:
    """Fixed-length collision-resistant LRU key separating surface compiles from run slots."""
    raw = "%s\x00%s" % (namespace, ident) if slot is None else "%s\x00%s\x00%d" % (namespace, ident, slot)
    digest = hashlib.sha256(raw.encode("ascii")).hexdigest()[:32]
    return "%s:%s" % (namespace, digest)


def _patch_dict(patch: DamagePatch) -> dict:
    return {
        "full": patch.full,
        "reason": patch.reason,
        "regions": [list(r) for r in patch.regions],
        "region_count": len(patch.regions),
        "width": patch.width,
        "height": patch.height,
        "prev_digest": patch.prev_digest,
        "curr_digest": patch.curr_digest,
    }


def _fits_120hz(body: dict | None, budget_ops: int = OPS_BUDGET_120HZ) -> bool:
    return body is not None and (1 + max(1, body["estimated_ops"])) <= min(OPS_BUDGET_120HZ, budget_ops)


def _frame_budget_dict(body: dict | None, scheduler: FrameScheduler, *, scheduled: bool) -> dict:
    return {
        "hz": FRAME_HZ,
        "slot_ns": scheduler.period_ns,
        "ops_budget": scheduler.budget_ops,
        "estimated_ops": body["estimated_ops"] if body is not None else 0,
        "fits_120hz_budget": _fits_120hz(body, scheduler.budget_ops),
        "scheduled": scheduled,
        "epoch": scheduler.active,
        "frame_attempts": scheduler.attempts,
        "patches": scheduler.patches,
        "coalesced": scheduler.coalesced,
        "refused": scheduler.refused,
        "late_frames": scheduler.late,
    }


def _slot_available_ops(scheduler: FrameScheduler) -> int:
    """Remaining ops in ``scheduler``'s current 120 Hz slot, minus ops already queued ahead of the patch."""
    now_ns = scheduler._clock()
    slot = now_ns // scheduler.period_ns
    if scheduler._last_slot is None or slot > scheduler._last_slot:
        available = scheduler.budget_ops
    else:
        available = max(0, scheduler.budget_ops - scheduler._slot_spent)
    if scheduler.cost_ns_per_op:
        deadline = (slot + 1) * scheduler.period_ns
        time_ops = max(0, (deadline - now_ns) // scheduler.cost_ns_per_op)
        available = min(available, time_ops)
    queued_ahead = 0
    with scheduler._lock:
        for lane_name in (INPUT_ECHO, STOP_CONFIRM, VIEWPORT):
            for work in scheduler._lanes[lane_name]:
                if work.epoch <= scheduler._retired_up_to:
                    continue
                if lane_name == VIEWPORT and work.run == scheduler._patch:
                    continue  # already counted in the 1-op patch charge
                queued_ahead += max(0, work.total - work.offset)
    return max(0, available - queued_ahead)


class _DiffTask:
    """Zero-closure callback pair for ``_schedule_diff`` (avoids per-frame closure/cell GC pressure)."""

    __slots__ = ("curr_keyed", "op_charge", "op_key", "patch", "plan", "prev", "prev_keyed", "scheduler")

    def __init__(self, scheduler, op_key, op_charge, prev, prev_keyed, plan, curr_keyed) -> None:
        self.scheduler = scheduler
        self.op_key = op_key
        self.op_charge = op_charge
        self.prev = prev
        self.prev_keyed = prev_keyed
        self.plan = plan
        self.curr_keyed = curr_keyed
        self.patch: DamagePatch | None = None

    def reserve_ops(self, offset: int, count: int) -> None:
        if offset + count == self.op_charge:
            if diff_render_plans is _DEFAULT_DIFF_RENDER_PLANS:
                self.patch = diff_render_plans_fast(self.prev, self.prev_keyed, self.plan, self.curr_keyed)
            else:
                self.patch = diff_render_plans(self.prev, self.plan)

    def on_patch(self) -> None:
        self.scheduler.offer(VIEWPORT, self.op_key, self.op_charge, self.reserve_ops)


def _schedule_diff(prev_plan: RenderPlan | None, plan: RenderPlan, scheduler: FrameScheduler,
                   *, force_full: bool = False, prev_keyed=None, curr_keyed=None) -> tuple[DamagePatch | None, str | None]:
    """Run ``diff_render_plans`` inside ``scheduler``'s 120 Hz viewport lane.

    Enforces both the stop-epoch fence (returns ``(None, "STOPPED")`` when stopped) and the
    complete per-slot op charge (1 patch op + ``plan_ops`` draw charge) BEFORE publishing any
    patch, returning ``(None, "FRAME_BUDGET_EXHAUSTED")`` if the full charge does not fit.
    """
    op_charge = max(1, plan.estimated_ops)
    total_charge = 1 + op_charge
    with scheduler._lock:
        start_epoch = scheduler.active
    if start_epoch is None:
        scheduler.note_token()
        return None, "STOPPED"
    if total_charge > scheduler.budget_ops or _slot_available_ops(scheduler) < total_charge:
        if not scheduler.note_token():
            return None, "STOPPED"
        return None, "FRAME_BUDGET_EXHAUSTED"
    if not scheduler.note_token():
        return None, "STOPPED"
    effective_prev = None if force_full else prev_plan
    effective_prev_keyed = None if force_full else prev_keyed
    op_key = object()
    task = _DiffTask(scheduler, op_key, op_charge, effective_prev, effective_prev_keyed, plan, curr_keyed)
    scheduler.on_patch = task.on_patch
    try:
        scheduler.run_frame()
    finally:
        scheduler.on_patch = None
        if task.patch is None:
            with scheduler._lock:
                lane = scheduler._lanes[VIEWPORT]
                if any(w.key is op_key for w in lane):
                    kept = [w for w in lane if w.key is not op_key]
                    lane.clear()
                    lane.extend(kept)
    if task.patch is None:
        with scheduler._lock:
            if scheduler.active != start_epoch:
                return None, "STOPPED"
        return None, "FRAME_BUDGET_EXHAUSTED"
    return task.patch, None


def _compile_core(doc, viewport, target, scroll_y):
    try:
        admitted, doc_digest = admit_document_with_digest(doc)
        nodes = render_desktop_admitted(admitted)
        plain = render_plain_admitted(admitted)
    except AdmissionError as exc:
        return None, {"code": "refused", "stage": "admission", "detail": _reason(exc)}
    except (RecursionError, ValueError, TypeError):
        return None, {"code": "refused", "stage": "admission", "detail": "document refused"}
    chosen_target = "canvas2d" if target is None else target
    chosen_scroll = 0 if scroll_y is None else scroll_y
    try:
        plan, body, keyed = compile_surface_plan_admitted(
            admitted, _viewport(viewport), target=chosen_target, scroll_y=chosen_scroll, doc_digest=doc_digest,
        )
    except RenderPlanRefused as exc:
        return None, {"code": "refused", "stage": "plan", "detail": exc.code}
    return (admitted, nodes, plain, plan, body, keyed), None


def _build_answer(admitted, nodes, plain, body: dict, patch: DamagePatch,
                  scheduler: FrameScheduler, *, scheduled: bool) -> dict:
    budget = [MAX_NODES]
    cleaned = [c for c in (_clean_node(n, 0, budget) for n in nodes) if c is not None]
    return {
        "code": "ok", "version": DOC_VERSION, "digest": body["doc_digest"],
        "widgets": [{"id": w["id"], "type": w["type"]} for w in admitted["widgets"]],
        "nodes": cleaned, "plain": plain,
        "plan": {"schema": body["schema"], "target": body["target"], "viewport": body["viewport"],
                 "digest": body["plan_digest"], "commands": body["commands"], "counts": body["counts"],
                 "estimated_ops": body["estimated_ops"], "fits_120hz_budget": _fits_120hz(body, OPS_BUDGET_120HZ)},
        "render_patch": _patch_dict(patch),
        "frame_budget": _frame_budget_dict(body, scheduler, scheduled=scheduled),
    }


def _stopped_budget_dict(period_ns: int, budget_ops: int, *, refused: int = 1) -> dict:
    return {
        "hz": FRAME_HZ,
        "slot_ns": period_ns,
        "ops_budget": budget_ops,
        "estimated_ops": 0,
        "fits_120hz_budget": False,
        "scheduled": False,
        "epoch": None,
        "frame_attempts": 0,
        "patches": 0,
        "coalesced": 0,
        "refused": refused,
        "late_frames": 0,
    }


class _SessionSurface:
    __slots__ = ("lock", "prev_keyed", "prev_plan", "scheduler")

    def __init__(self, *, period_ns: int, budget_ops: int, clock) -> None:
        self.lock = threading.Lock()
        self.prev_plan: RenderPlan | None = None
        self.prev_keyed = None
        self.scheduler = FrameScheduler(
            period_ns=period_ns, clock=clock, budget_ops=budget_ops, quantum=budget_ops,
            history=MAX_SCHEDULER_HISTORY,
        )


class WorkspaceWidgets:
    """Thread-safe bounded LRU tracking per-session ``RenderPlan`` diffs and 120 Hz ``FrameScheduler``."""

    def __init__(self, *, max_sessions: int = MAX_PLAN_SESSIONS, period_ns: int = SLOT_NS_120HZ,
                 budget_ops: int = OPS_BUDGET_120HZ, max_stopped: int = MAX_STOPPED_FENCES,
                 clock=time.perf_counter_ns) -> None:
        if type(max_sessions) is not int or max_sessions < 1:
            raise ValueError("max_sessions must be a positive integer")
        if type(budget_ops) is not int or budget_ops < 2:
            raise ValueError("budget_ops must be an integer >= 2")
        if type(max_stopped) is not int or max_stopped < 1:
            raise ValueError("max_stopped must be a positive integer")
        if type(period_ns) is not int or period_ns < 1:
            raise ValueError("period_ns must be a positive integer")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self._max_sessions = max_sessions
        self._max_stopped = max_stopped
        self._period_ns = period_ns
        self._budget_ops = budget_ops
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _SessionSurface] = OrderedDict()
        # Durable stop fences survive LRU eviction and fence runs/sessions stopped before first widget.
        self._stopped_sessions: OrderedDict[str, list[int]] = OrderedDict()  # skey -> [retired_epoch, refused_count]
        self._stopped_runs: OrderedDict[str, list[int]] = OrderedDict()      # rkey -> [retired_epoch, refused_count]

    @staticmethod
    def _normalize_ident(session_id) -> str | None:
        key = DEFAULT_SESSION_ID if session_id is None else session_id
        if type(key) is not str or not _SESSION_KEY.fullmatch(key):
            return None
        return key

    def _get_or_create_unlocked(self, internal_key: str) -> _SessionSurface:
        """Caller MUST hold ``self._lock``."""
        entry = self._sessions.get(internal_key)
        if entry is None:
            entry = _SessionSurface(
                period_ns=self._period_ns, budget_ops=self._budget_ops, clock=self._clock,
            )
            self._sessions[internal_key] = entry
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
        else:
            self._sessions.move_to_end(internal_key)
        return entry

    def _entry(self, internal_key: str) -> _SessionSurface:
        with self._lock:
            return self._get_or_create_unlocked(internal_key)

    def _lookup(self, internal_key: str) -> _SessionSurface | None:
        with self._lock:
            return self._sessions.get(internal_key)

    def _acquire_surface(self, internal_key: str, *, fence_table: OrderedDict[str, list[int]],
                         fence_key: str, resume: bool) -> tuple[_SessionSurface | None, int | None, int | None]:
        """Atomically validate/clear the stop fence and acquire or create the surface LRU entry.

        Returns ``(entry, resumed_from_epoch, refused_count)``. When ``refused_count`` is not None,
        the fence is active and no new LRU entry was created.
        """
        with self._lock:
            if resume:
                rec = fence_table.pop(fence_key, None)
                resumed_from = None if rec is None else rec[0]
                return self._get_or_create_unlocked(internal_key), resumed_from, None
            rec = fence_table.get(fence_key)
            if rec is not None:
                rec[1] += 1
                fence_table.move_to_end(fence_key)
                return self._sessions.get(internal_key), None, rec[1]
            return self._get_or_create_unlocked(internal_key), None, None

    def _revalidate_fence(self, fence_table: OrderedDict[str, list[int]], fence_key: str) -> int | None:
        """Leaf-lock revalidation callable while holding ``entry.lock`` (strict lock order: entry -> self)."""
        with self._lock:
            rec = fence_table.get(fence_key)
            if rec is None:
                return None
            rec[1] += 1
            fence_table.move_to_end(fence_key)
            return rec[1]

    def _update_stopped_if_present(self, table: OrderedDict[str, list[int]], key: str, retired_epoch: int) -> None:
        """Update an existing fence record's retired epoch without ever recreating a cleared fence."""
        with self._lock:
            existing = table.get(key)
            if existing is not None:
                existing[0] = max(existing[0], retired_epoch)
                table.move_to_end(key)

    @staticmethod
    def _retired_epoch_of(scheduler: FrameScheduler) -> int | None:
        with scheduler._lock:
            return scheduler._retired_up_to or None

    def _retire_entry_under_lock(self, entry: _SessionSurface, fence_table: OrderedDict[str, list[int]],
                                 fence_key: str, *, record_refusal: bool) -> dict:
        """Retire ``entry`` while holding ``entry.lock``; never recreates a fence cleared by resume."""
        entry.prev_plan = None
        entry.prev_keyed = None
        retired = entry.scheduler.stop()
        if retired is None:
            retired = self._retired_epoch_of(entry.scheduler)
        if retired is not None:
            self._update_stopped_if_present(fence_table, fence_key, retired)
        if record_refusal:
            entry.scheduler.note_token()
        return {
            "code": "refused", "stage": "stop_fence", "detail": "STOPPED",
            "frame_budget": _frame_budget_dict(None, entry.scheduler, scheduled=False),
        }

    def _note_tokens(self, internal_key: str, count: int = 1, *,
                     fence_table: OrderedDict[str, list[int]],
                     fence_key: str) -> int:
        if type(count) is not int or count < 1:
            return 0
        entry, _, refused = self._acquire_surface(
            internal_key, fence_table=fence_table, fence_key=fence_key, resume=False,
        )
        if refused is not None or entry is None:
            return 0
        accepted = 0
        with entry.lock:
            if self._revalidate_fence(fence_table, fence_key) is not None:
                self._retire_entry_under_lock(entry, fence_table, fence_key, record_refusal=False)
                return 0
            for _ in range(min(count, _MAX_COALESCE_BATCH)):
                if entry.scheduler.note_token():
                    accepted += 1
        return accepted

    def note_update(self, session_id=None, *, count: int = 1) -> bool:
        """Queue/coalesce streaming viewport updates in the session's 120 Hz ``FrameScheduler``."""
        ident = self._normalize_ident(session_id)
        if ident is None:
            return False
        skey = _namespaced_key("s", ident)
        return self._note_tokens(skey, count, fence_table=self._stopped_sessions, fence_key=skey) > 0

    def note_run_updates(self, run_id: str, *, count: int = 1) -> int:
        """Coalesce incoming stream line notifications onto every active widget slot of ``run_id``."""
        ident = self._normalize_ident(run_id)
        if ident is None or type(count) is not int or count < 1:
            return 0
        rkey = _namespaced_key("r", ident)
        with self._lock:
            if rkey in self._stopped_runs:
                return 0
            entries = [e for idx in range(MAX_DOCS) if (e := self._sessions.get(_namespaced_key("r", ident, idx))) is not None]
        total = 0
        for entry in entries:
            with entry.lock:
                if self._revalidate_fence(self._stopped_runs, rkey) is not None:
                    self._retire_entry_under_lock(entry, self._stopped_runs, rkey, record_refusal=False)
                    return total
                for _ in range(min(count, _MAX_COALESCE_BATCH)):
                    if entry.scheduler.note_token():
                        total += 1
        return total

    def _record_stopped_unlocked(self, table: OrderedDict[str, list[int]], key: str, retired_epoch: int) -> int:
        """Caller MUST hold ``self._lock``."""
        existing = table.get(key)
        if existing is None:
            table[key] = [retired_epoch, 0]
            while len(table) > self._max_stopped:
                table.popitem(last=False)
        else:
            existing[0] = max(existing[0], retired_epoch)
            table.move_to_end(key)
        return table[key][0]

    def _record_stopped(self, table: OrderedDict[str, list[int]], key: str, retired_epoch: int) -> int:
        with self._lock:
            return self._record_stopped_unlocked(table, key, retired_epoch)

    def _stop_entry(self, entry: _SessionSurface) -> int | None:
        with entry.lock:
            entry.prev_plan = None
            entry.prev_keyed = None
            retired = entry.scheduler.stop()
            return retired if retired is not None else self._retired_epoch_of(entry.scheduler)

    def stop_session(self, session_id=None) -> int | None:
        """Durably engage the session's stop fence atomically before retiring its scheduler."""
        ident = self._normalize_ident(session_id)
        if ident is None:
            return None
        skey = _namespaced_key("s", ident)
        with self._lock:
            recorded = self._record_stopped_unlocked(self._stopped_sessions, skey, 1)
            entry = self._sessions.get(skey)
        if entry is not None:
            retired = self._stop_entry(entry)
            with self._lock:
                if retired is not None:
                    return self._record_stopped_unlocked(self._stopped_sessions, skey, retired)
                cur = self._stopped_sessions.get(skey)
                if cur is not None:
                    return cur[0]
        return recorded

    def resume_session(self, session_id=None) -> int | None:
        """Explicitly open a new epoch after a stop on ``session_id``."""
        ident = self._normalize_ident(session_id)
        if ident is None:
            return None
        skey = _namespaced_key("s", ident)
        with self._lock:
            rec = self._stopped_sessions.pop(skey, None)
            retired = None if rec is None else rec[0]
            entry = self._sessions.get(skey)
            if entry is None:
                if retired is None:
                    return None
                entry = self._get_or_create_unlocked(skey)
        with entry.lock:
            if self._revalidate_fence(self._stopped_sessions, skey) is not None:
                self._retire_entry_under_lock(entry, self._stopped_sessions, skey, record_refusal=False)
                return None
            if entry.scheduler.active is None:
                entry.scheduler.resume()
            if retired is not None:
                while entry.scheduler.active is not None and entry.scheduler.active <= retired:
                    entry.prev_plan = None
                    entry.prev_keyed = None
                    entry.scheduler.stop()
                    entry.scheduler.resume()
            return entry.scheduler.active

    def stop_run_surfaces(self, run_id: str) -> int:
        """Durably engage the stop fence for ``run_id`` atomically before retiring its slots."""
        ident = self._normalize_ident(run_id)
        if ident is None:
            return 0
        rkey = _namespaced_key("r", ident)
        with self._lock:
            self._record_stopped_unlocked(self._stopped_runs, rkey, 1)
            entries = [e for idx in range(MAX_DOCS) if (e := self._sessions.get(_namespaced_key("r", ident, idx))) is not None]
        stopped_slots = 0
        max_retired = 1
        for entry in entries:
            retired = self._stop_entry(entry)
            if retired is not None:
                stopped_slots += 1
                max_retired = max(max_retired, retired)
        if max_retired > 1:
            self._record_stopped(self._stopped_runs, rkey, max_retired)
        return max(1, stopped_slots)

    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def session_stats(self, session_id=None) -> dict | None:
        ident = self._normalize_ident(session_id)
        if ident is None:
            return None
        entry = self._lookup(_namespaced_key("s", ident))
        if entry is None:
            return None
        with entry.lock:
            return entry.scheduler.stats()

    def run_slot_stats(self, run_id: str, slot: int = 0) -> dict | None:
        ident = self._normalize_ident(run_id)
        if ident is None or type(slot) is not int or not 0 <= slot < MAX_DOCS:
            return None
        entry = self._lookup(_namespaced_key("r", ident, slot))
        if entry is None:
            return None
        with entry.lock:
            return entry.scheduler.stats()

    def _compile_key(self, internal_key: str, doc, viewport, target, scroll_y, *,
                     fence_table: OrderedDict[str, list[int]], fence_key: str, resume: bool) -> dict:
        compiled, refused = _compile_core(doc, viewport, target, scroll_y)
        if refused is not None:
            return refused
        admitted, nodes, plain, plan, body, keyed = compiled
        entry, resumed_from, refused_count = self._acquire_surface(
            internal_key, fence_table=fence_table, fence_key=fence_key, resume=resume,
        )
        if refused_count is not None or entry is None:
            if entry is not None:
                with entry.lock:
                    if self._revalidate_fence(fence_table, fence_key) is not None:
                        return self._retire_entry_under_lock(entry, fence_table, fence_key, record_refusal=True)
            budget = _stopped_budget_dict(self._period_ns, self._budget_ops, refused=refused_count or 1)
            return {"code": "refused", "stage": "stop_fence", "detail": "STOPPED", "frame_budget": budget}
        with entry.lock:
            if self._revalidate_fence(fence_table, fence_key) is not None:
                return self._retire_entry_under_lock(entry, fence_table, fence_key, record_refusal=True)
            if resume:
                if entry.scheduler.active is None:
                    entry.scheduler.resume()
                if resumed_from is not None:
                    while entry.scheduler.active is not None and entry.scheduler.active <= resumed_from:
                        entry.prev_plan = None
                        entry.prev_keyed = None
                        entry.scheduler.stop()
                        entry.scheduler.resume()
            if entry.scheduler.active is None:
                entry.scheduler.note_token()  # record refused offer on the retired stop fence
                return {
                    "code": "refused", "stage": "stop_fence", "detail": "STOPPED",
                    "frame_budget": _frame_budget_dict(None, entry.scheduler, scheduled=False),
                }
            force_full = entry.prev_plan is None or entry.scheduler._force_full
            patch, fail_reason = _schedule_diff(
                entry.prev_plan, plan, entry.scheduler, force_full=force_full,
                prev_keyed=entry.prev_keyed, curr_keyed=keyed,
            )
            if patch is None:
                stage = "stop_fence" if fail_reason == "STOPPED" else "frame_budget"
                return {
                    "code": "refused", "stage": stage, "detail": fail_reason,
                    "frame_budget": _frame_budget_dict(
                        body if fail_reason == "FRAME_BUDGET_EXHAUSTED" else None, entry.scheduler, scheduled=False),
                }
            if self._revalidate_fence(fence_table, fence_key) is not None:
                return self._retire_entry_under_lock(entry, fence_table, fence_key, record_refusal=True)
            answer = _build_answer(admitted, nodes, plain, body, patch, entry.scheduler, scheduled=True)
            entry.scheduler.take_full_repaint()  # The next diff starts from this plan only once it has an answer.
            entry.prev_plan = plan
            entry.prev_keyed = keyed
            return answer

    def compile(self, doc, viewport=None, *, target="canvas2d", session_id=None, scroll_y=0,
                resume: bool = False) -> dict:
        """Compile ``doc`` and diff it incrementally against ``session_id``'s previous ``RenderPlan``."""
        ident = self._normalize_ident(session_id)
        if ident is None:
            return {"code": "refused", "stage": "session", "detail": "INVALID_SESSION_ID"}
        if type(resume) is not bool:
            return {"code": "refused", "stage": "session", "detail": "INVALID_ARGUMENT"}
        skey = _namespaced_key("s", ident)
        return self._compile_key(
            skey, doc, viewport, target, scroll_y,
            fence_table=self._stopped_sessions, fence_key=skey, resume=resume,
        )

    def widgets_for(self, result, viewport=None, *, target="canvas2d", session_id=None) -> tuple[str, list]:
        """Extract and compile S1 widgets from a route result using collision-free run surface slots."""
        if type(result) is not dict:
            return "", []
        text, raw = extract_documents(result.get("text"))
        surface = result.get("surface")
        if type(surface) is dict:
            raw.insert(0, surface)
        elif type(surface) is list:
            raw[:0] = [s for s in surface if type(s) is dict]
        if not raw:
            return text, []
        ident = self._normalize_ident(session_id)
        if ident is None:
            return text, [{"code": "refused", "stage": "session", "detail": "INVALID_SESSION_ID"}
                          for _ in raw[:MAX_DOCS]]
        rkey = _namespaced_key("r", ident)
        out = []
        for idx, doc in enumerate(raw[:MAX_DOCS]):
            slot_key = _namespaced_key("r", ident, idx)
            out.append(self._compile_key(
                slot_key, doc, viewport, target, 0,
                fence_table=self._stopped_runs, fence_key=rkey, resume=False,
            ))
        return text, out


def compile_widgets(doc, viewport=None, *, target="canvas2d", prev_plan=None, scheduler=None,
                    scroll_y=0) -> dict:
    """One S1 document -> ``{"code": "ok", "nodes", "plan", "render_patch", "frame_budget", ...}``."""
    compiled, refused = _compile_core(doc, viewport, target, scroll_y)
    if refused is not None:
        return refused
    admitted, nodes, plain, plan, body, keyed = compiled
    if prev_plan is not None and type(prev_plan) is not RenderPlan:
        return {"code": "refused", "stage": "plan", "detail": "INVALID_PLAN"}
    if scheduler is not None and type(scheduler) is not FrameScheduler:
        return {"code": "refused", "stage": "plan", "detail": "INVALID_SCHEDULER"}
    sched = scheduler if scheduler is not None else FrameScheduler(
        period_ns=SLOT_NS_120HZ, clock=time.perf_counter_ns, budget_ops=OPS_BUDGET_120HZ,
        quantum=OPS_BUDGET_120HZ, history=MAX_SCHEDULER_HISTORY,
    )
    with sched._lock:
        start_epoch = sched.active
        force_full_flag = sched._force_full
    if start_epoch is None:
        sched.note_token()
        return {
            "code": "refused", "stage": "stop_fence", "detail": "STOPPED",
            "frame_budget": _frame_budget_dict(None, sched, scheduled=False),
        }
    if scheduler is None:
        force_full = prev_plan is None
    else:
        force_full = prev_plan is None or (force_full_flag and sched.attempts > 0)
    patch, fail_reason = _schedule_diff(prev_plan, plan, sched, force_full=force_full, curr_keyed=keyed)
    if patch is None:
        stage = "stop_fence" if fail_reason == "STOPPED" else "frame_budget"
        return {
            "code": "refused", "stage": stage, "detail": fail_reason,
            "frame_budget": _frame_budget_dict(
                body if fail_reason == "FRAME_BUDGET_EXHAUSTED" else None, sched, scheduled=False),
        }
    answer = _build_answer(admitted, nodes, plain, body, patch, sched, scheduled=True)
    with sched._lock:
        if sched.active != start_epoch:
            sched.refused += 1
            return {
                "code": "refused", "stage": "stop_fence", "detail": "STOPPED",
                "frame_budget": _frame_budget_dict(None, sched, scheduled=False),
            }
        sched._force_full = False
    return answer


def extract_documents(text) -> tuple[str, list]:
    """``text`` with its fenced S1 blocks taken out, and those blocks' raw JSON (at most ``MAX_DOCS``)."""
    if type(text) is not str or "```" not in text:
        return (text if type(text) is str else ""), []
    parts, docs = [], []
    cursor = keep_from = 0
    while len(docs) < MAX_DOCS:
        opener = _FENCE_OPEN.search(text, cursor)
        if opener is None:
            break
        closer = _FENCE_CLOSE.search(text, opener.end())
        if closer is None:
            break  # No later opener can close either. Never rescan this suffix.
        cursor = closer.end()
        if closer.start() - opener.end() <= MAX_WIRE_BYTES:
            parts.append(text[keep_from:opener.start()])
            docs.append(text[opener.end():closer.start()])
            keep_from = cursor
    parts.append(text[keep_from:])
    return "".join(parts).strip("\r\n"), docs


def widgets_for(result, viewport=None) -> tuple[str, list]:
    """The answer text of a route result and the compiled S1 widgets it carries (text blocks, ``surface``)."""
    if type(result) is not dict:
        return "", []
    text, raw = extract_documents(result.get("text"))
    surface = result.get("surface")
    if type(surface) is dict:
        raw.insert(0, surface)
    elif type(surface) is list:
        raw[:0] = [s for s in surface if type(s) is dict]
    return text, [compile_widgets(doc, viewport) for doc in raw[:MAX_DOCS]]
