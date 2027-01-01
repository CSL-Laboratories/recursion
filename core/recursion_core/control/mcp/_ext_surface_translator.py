"""Headless versioned protocol for agent-initiated dynamic widgets (``ext.surface.*``).

Trust. Only ``SurfaceTranslator.call`` is reachable by an agent, and it serves exactly four tools. Every
method after them is the host's, to be wired only to an authenticated human or the daemon. Document text
is data that whoever draws it must escape, and an ``approval`` node shows a decision but authorizes nothing.

State. An agent write is compare-and-swap on a surface's ``state_rev``; a human edit needs no revision and
always lands. Human edits reach the model only as ``surface.user_delta`` events marked as untrusted UI data
for the volatile tail of its context. Every transition happens under one lock that is never held across I/O
or a wait: a stalled audit sink cannot delay ``stop``, and nothing of an agent's lands once it has returned.
"""

from __future__ import annotations

import calendar
import copy
import functools
import hashlib
import json
import math
import re
import secrets
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

__all__ = ["CATALOG", "DEFAULT_RUN", "DOC_VERSION", "STATUS_CODES", "SurfaceLifecycleConfig", "SurfaceRefused",
           "SurfaceTranslator", "canonical_bytes", "widget_digest"]

DOC_VERSION = "s1.surface/1"
DEFAULT_RUN = "mcp-surface"  # a dispatched call carries no verified run, so all of them share this grant
MAX_DOC_BYTES, MAX_NODES, MAX_DEPTH, MAX_TEXT, MAX_INT = 16_384, 64, 8, 2048, 2**53 - 1
MAX_RETAINED, MAX_EFFECTS, LOG_MAX, COALESCE_S = 32, 256, 256, 0.150
MAX_DELTA_COST = 65_536  # keeps a resync reply far below the 1 MiB control frame

# Node kinds and the type of each field; ``inspect`` returns this table instead of static prompt text.
CATALOG: dict[str, dict[str, str]] = {
    "table": {"title": "text", "columns": "texts", "rows": "rows"},
    "progress": {"label": "text", "value": "number", "total": "number"},
    "approval": {"label": "text", "detail": "text", "decision": "pending", "deadline": "rfc3339|null"},
    "diff": {"path": "text", "added": "count", "removed": "count", "lines": "texts"},
    "metric": {"label": "text", "value": "number|null", "unit": "text", "as_of": "rfc3339"},
}
# Fields whose values may move without changing what a human confirmed; all the rest is the definition.
_DATA_FIELDS = frozenset({"rows", "value", "total", "decision", "added", "removed", "lines", "as_of", "measured"})
_ENVELOPE = {"v": DOC_VERSION, "ring": "S1", "title": "text", "nodes": "list of {kind, id, ...fields}"}
# The four tools: required arguments, optional arguments, and the keys every answer has.
_VERBS = {
    "ext.surface.inspect": ("", "", "code surfaces limits catalog"),
    "ext.surface.read": ("surface_id", "", "code document state_rev user_deltas"),
    "ext.surface.patch": ("surface_id base_rev", "document changes", "code status state_rev user_deltas"),
    "ext.surface.pin_request": ("surface_id base_rev", "", "code status pin_id"),
}
# Fine-grained ``status`` -> canonical top-level ``code``, each of which has a row in control/recovery.py.
STATUS_CODES = {status: code for code, names in {
    "ok": "OK CREATED UNCHANGED PENDING_HUMAN PINNED RESERVED COMMITTED SUCCEEDED FAILED",
    "conflict": "RESYNC_REQUIRED ALREADY_PINNED STALE QUARANTINED WIDGET_LIMIT EFFECT_LIMIT NOTHING_TO_UNDO",
    "request_invalid": "INVALID_REQUEST INVALID_DOCUMENT INVALID_PATCH INVALID_REV LOW_REUSE UNKNOWN_SURFACE "
                       "UNKNOWN_PIN UNKNOWN_TICKET",
    "scope_refused": "INVALID_HOST_RING measured_leaf_host_only decision_leaf_human_only run_not_granted "
                     "author_grant_severed",
    "unavailable": "STOPPED AUDIT_DEGRADED",
}.items() for status in names.split()}
AGENT, HUMAN, HOST = "agent", "human", "host"


class SurfaceRefused(ValueError):
    """A request that was not carried out. ``detail`` names a place in the input, never the refused text."""
    def __init__(self, status: str, detail: str = "") -> None:
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


def _reply(status: str, **fields: Any) -> dict[str, Any]:
    return {"code": STATUS_CODES[status], "status": status, **fields}


_IDENT = re.compile(r"[a-z][a-z0-9_]{0,39}", re.ASCII)
_STAMP = re.compile(r"(?!0000)([0-9]{4})-(0[1-9]|1[0-2])-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?"
                    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", re.ASCII)
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})  # controls, bidi and zero-width marks, surrogates
_SCALARS = (str, int, float, bool, type(None))


def canonical_bytes(value: Any) -> bytes:
    """Sorted-key compact UTF-8, the form the size limit and the digest are taken over."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def _bad(where: str, why: str) -> SurfaceRefused:
    return SurfaceRefused("INVALID_DOCUMENT", f"{where}: {why}")


def _snapshot(value: Any, budget: list[int], depth: int = 1) -> Any:
    """A private copy of exact JSON types, refused before it can cost more than the size limit allows."""
    kind = type(value)
    budget[0] -= 1 + (len(value) if kind in (str, dict, list) else 0)
    if budget[0] < 0 or (kind in (dict, list) and depth > MAX_DEPTH):
        raise _bad("document", f"larger than {MAX_DOC_BYTES} bytes or nested deeper than {MAX_DEPTH}")
    items = value.copy() if kind in (dict, list) else ()
    if kind is list:
        return [_snapshot(item, budget, depth + 1) for item in items]
    if kind is dict and all(type(key) is str for key in items):
        budget[0] -= sum(map(len, items))
        return {key: _snapshot(item, budget, depth + 1) for key, item in items.items()}
    if kind not in _SCALARS or (kind is int and abs(value) > MAX_INT) or (kind is float and not math.isfinite(value)):
        raise _bad("document", "a key or value is not plain JSON in the exact number range")
    return value


def _is_text(value: Any) -> bool:
    return type(value) is str and len(value) <= MAX_TEXT and (
        (value.isascii() and value.isprintable()) or not any(unicodedata.category(ch) in _HIDDEN for ch in value))


def _is_stamp(value: Any) -> bool:
    """RFC 3339 on a real calendar date: no February 30, hour 24, leap second or trailing newline."""
    match = _STAMP.fullmatch(value) if type(value) is str else None
    return match is not None and 1 <= int(match[3]) <= calendar.monthrange(int(match[1]), int(match[2]))[1]


_CHECKS: dict[str, Callable[[Any], bool]] = {
    "text": _is_text, "rfc3339": _is_stamp, "ident": lambda v: type(v) is str and _IDENT.fullmatch(v) is not None,
    "texts": lambda v: type(v) is list and all(map(_is_text, v)),
    "rows": lambda v: type(v) is list and all(
        type(row) is list and all(_is_text(c) if type(c) is str else type(c) in _SCALARS for c in row) for row in v),
    "number": lambda v: type(v) is int or type(v) is float,
    "count": lambda v: type(v) is int and v >= 0,
    "pending": lambda v: type(v) is str and v in ("pending", "approved", "denied"),
}


def _validate(doc: Any, *, author: bool) -> None:
    """Admit a snapshot of a whole document. ``author`` adds the limits on what an agent may assert."""
    nodes = doc.get("nodes") if type(doc) is dict else None
    if type(nodes) is not list or not 1 <= len(nodes) <= MAX_NODES or any(type(node) is not dict for node in nodes):
        raise _bad("/nodes", f"expected 1 to {MAX_NODES} objects")
    for holder in (doc, *nodes):
        ring = holder.get("ring")
        if type(ring) is str and unicodedata.normalize("NFKC", ring).strip().casefold() == "s0":
            raise SurfaceRefused("INVALID_HOST_RING", "S0 is the host's own ring, use S1")
        if author and "measured" in holder:
            raise SurfaceRefused("measured_leaf_host_only", "leave measured out")
    if doc.keys() != _ENVELOPE.keys() or doc["v"] != DOC_VERSION or doc["ring"] != "S1" or not _is_text(doc["title"]):
        raise _bad("document", f"expected exactly v {DOC_VERSION}, ring S1, title and nodes")
    seen: set[str] = set()
    for index, node in enumerate(nodes):
        where, kind, node_id = f"/nodes/{index}", node.get("kind"), node.get("id")
        if type(kind) is not str or kind not in CATALOG or not _CHECKS["ident"](node_id) or node_id in seen:
            raise _bad(where, f"expected a unique lowercase id and a kind of {', '.join(CATALOG)}")
        seen.add(node_id)
        fields = {**CATALOG[kind], **({"measured": "number|null"} if kind == "metric" and "measured" in node else {})}
        if node.keys() != fields.keys() | {"kind", "id"}:
            raise _bad(where, "expected exactly kind, id, " + ", ".join(CATALOG[kind]))
        for name, spec in fields.items():
            if not (_CHECKS[spec.removesuffix("|null")](node[name]) or (node[name] is None and spec.endswith("|null"))):
                raise _bad(f"{where}/{name}", "expected " + spec)
        if kind == "table" and any(len(row) != len(node["columns"]) for row in node["rows"]):
            raise _bad(where + "/rows", "a row does not match the columns")
        if kind == "progress" and not (0 <= node["value"] <= node["total"] and node["total"] > 0):
            raise _bad(where, "expected 0 <= value <= total")
        if author and node.get("decision", "pending") != "pending":
            raise SurfaceRefused("decision_leaf_human_only", where + "/decision")
    if len(canonical_bytes(doc)) > MAX_DOC_BYTES:
        raise _bad("document", f"larger than {MAX_DOC_BYTES} bytes")


def widget_digest(doc: dict[str, Any]) -> str:
    """SHA-256 of the definition: kinds, ids, titles, labels, columns and units, without the moving data."""
    nodes = [{key: value for key, value in node.items() if key not in _DATA_FIELDS} for node in doc["nodes"]]
    return hashlib.sha256(canonical_bytes({**doc, "nodes": nodes})).hexdigest()


def _leaves(doc: dict[str, Any]) -> dict[str, tuple[Any, Any, Any]]:
    """Every scalar leaf that may ever be replaced, as JSON pointer -> ``(holder, key, value)``."""
    out: dict[str, tuple[Any, Any, Any]] = {"/title": (doc, "title", doc["title"])}
    todo = [(node, field, node.get(field), f"/nodes/{i}/{field}") for i, node in enumerate(doc["nodes"])
            for field in (*CATALOG[node["kind"]], *(["measured"] if node["kind"] == "metric" else []))]
    while todo:
        holder, key, value, path = todo.pop()
        if type(value) is list:
            todo.extend((value, i, item, f"{path}/{i}") for i, item in enumerate(value))
        else:
            out[path] = (holder, key, value)
    return out


@dataclass(frozen=True, slots=True)
class SurfaceLifecycleConfig:
    """How much reuse makes a widget worth it, how many stay open, and for how many idle turns."""
    expected_reuse: int = 2
    max_ephemeral_widgets: int = 4
    idle_collapse_turns: int = 5

    def __post_init__(self) -> None:
        if any(type(value) is not int or not 1 <= value <= MAX_RETAINED for value in asdict(self).values()):
            raise ValueError(f"lifecycle settings are integers from 1 to {MAX_RETAINED}")


class _Surface:
    """``run_id`` is the author run's write grant, ``None`` once a pin severed it. ``log`` holds one dict per
    write: its new and old leaf values, its actor, and the revisions it spans."""
    def __init__(self, surface_id: str, doc: dict[str, Any], run_id: str, rev: int) -> None:
        self.surface_id, self.doc, self.rev, self.digest = surface_id, doc, rev, widget_digest(doc)
        self.run_id: str | None = run_id
        self.state, self.human_edited, self.turn, self.touched = "COLLAPSED", False, 0, 0
        self.pin: dict[str, Any] = {"ticket": None, "state": None, "binding": {}}
        self.log: list[dict[str, Any]] = []
        self.trimmed_rev = rev  # the log cannot explain any difference from before this revision

    def lifecycle(self) -> str:
        return "PINNED" if self.pin["state"] == "ACTIVE" else "QUARANTINED" if self.run_id is None else self.state

    def foldable(self) -> bool:
        """Nothing a human did or is deciding on would be hidden or lost."""
        return not (self.run_id is None or self.human_edited or self.pin["state"] == "PENDING")

    def undo_entry(self) -> dict[str, Any] | None:
        """The latest human edit that no later agent write of the same leaf has superseded."""
        covered: set[str] = set()
        for entry in reversed(self.log):
            if entry["actor"] != HUMAN:
                covered.update(entry["new"])
            elif entry["undoable"] and covered.isdisjoint(entry["new"]):
                return entry
        return None

    def shown(self) -> dict[str, Any]:
        return {"surface_id": self.surface_id, "lifecycle": self.lifecycle(), "state_rev": self.rev,
                "widget_digest": self.digest, "pin_state": self.pin["state"],
                "undo_target_rev": (self.undo_entry() or {}).get("last_rev")}


def _delta(surface_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    """A human edit as the model sees it: visible, untrusted, data only, outside any cached prefix."""
    return {"type": "surface.user_delta", "surface_id": surface_id, "principal": f"untrusted_ui:{surface_id}",
            "trust_boundary": "TOOL_DATA_ONLY", "visible": True, "cache_tier": "volatile_tail",
            "seq": entry["seq"], "first_rev": entry["first_rev"], "last_rev": entry["last_rev"],
            "patch": [{"op": "replace", "path": path, "value": value} for path, value in entry["new"].items()]}


def _locked(method: Callable[..., Any]) -> Callable[..., Any]:
    """Run one whole transition under the lock and answer its refusal as a reply."""
    @functools.wraps(method)
    def run(self: SurfaceTranslator, *args: Any, **kwargs: Any) -> Any:
        try:
            with self._mu:
                return method(self, *args, **kwargs)
        except SurfaceRefused as exc:
            return _reply(exc.status, detail=exc.detail)
    return run


class SurfaceTranslator:
    """One authoritative state per dynamic widget, shared by the agent's tools and the host."""
    def __init__(self, *, config: SurfaceLifecycleConfig | None = None, clock: Callable[[], float] = time.monotonic,
                 audit: Callable[[dict[str, Any]], Any] | None = None, audit_timeout_s: float = 2.0) -> None:
        if not (type(audit_timeout_s) in (int, float) and 0 < audit_timeout_s <= 60):
            raise ValueError("audit_timeout_s is a number in (0, 60]")
        self.config = SurfaceLifecycleConfig() if config is None else config
        self._clock, self._audit, self._audit_timeout_s = clock, audit, audit_timeout_s
        self._mu = threading.Lock()
        self._surfaces: dict[str, _Surface] = {}
        self._reserved, self._effects = {}, {}  # ticket -> {"ticket", "state", "binding"}
        self._epoch = self._tree = self._turn = self._tick = self._seq = 0
        self._lost_seq = self._rev_floor = self._audits_in_flight = 0
        self._stopped = self._audit_degraded = False

    # -- the agent's four tools ----------------------------------------------------------------------

    def call(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """Serve one dispatched tool call. This is the only entry an agent's request may reach."""
        if type(method) is not str or method not in _VERBS:
            return {"code": "method_unknown", "detail": "not a surface method"}
        required, optional, returns = map(str.split, _VERBS[method])
        args = dict(params) if isinstance(params, Mapping) else {"": None}
        if set(required) <= args.keys() <= {*required, *optional}:
            answer = getattr(self, "surface_" + method.rsplit(".", 1)[1])(**args)
        else:
            answer = _reply("INVALID_REQUEST", detail="a required argument is missing or an argument is unknown")
        return {**dict.fromkeys(returns), **answer}

    @_locked
    def surface_inspect(self) -> dict[str, Any]:
        return {"code": "ok", "surfaces": [s.shown() for s in self._surfaces.values()],
                "limits": {**asdict(self.config), "max_bytes": MAX_DOC_BYTES, "max_nodes": MAX_NODES}, "stopped": self._stopped,
                "catalog": copy.deepcopy(CATALOG), "envelope": dict(_ENVELOPE), "stop_epoch": self._epoch,
                "workspace_tree_epoch": self._tree, "audit_state": "AUDIT_DEGRADED" if self._audit_degraded else "AUDIT_OK"}

    @_locked
    def surface_read(self, surface_id: str) -> dict[str, Any]:
        """The whole surface, with the human edits made since an agent last wrote to it."""
        s = self._get(surface_id)
        since = max((e["last_rev"] for e in s.log if e["actor"] == AGENT), default=0)
        return {"code": "ok", "document": copy.deepcopy(s.doc), "user_deltas": self._deltas(s, since)[0],
                "trust_boundary": "TOOL_DATA_ONLY", "stop_epoch": self._epoch, **s.shown()}

    @_locked
    def surface_patch(self, surface_id: str, base_rev: int, *, document: Any = None, changes: Any = None,
                      run_id: str = DEFAULT_RUN) -> dict[str, Any]:
        """Create ``surface_id`` from a document at revision 0, or replace leaves of it at ``base_rev``."""
        if type(base_rev) is not int or (document is None) == (changes is None) or (base_rev == 0) != (changes is None):
            raise SurfaceRefused("INVALID_REQUEST", "expected document at base_rev 0, or changes at a later base_rev")
        if changes is None:
            return self._create(surface_id, _snapshot(document, [MAX_DOC_BYTES]), run_id)
        wanted, s = _snapshot(changes, [MAX_DOC_BYTES]), self._get(surface_id, running=True)
        if type(wanted) is not dict or not 1 <= len(wanted) <= MAX_NODES:
            raise SurfaceRefused("INVALID_PATCH", f"changes: expected 1 to {MAX_NODES} pointers with values")
        if s.run_id is None or s.run_id != run_id:
            raise SurfaceRefused("author_grant_severed" if s.run_id is None else "run_not_granted")
        status = self._write(s, wanted, AGENT, base_rev=base_rev)
        return self._resync(s, base_rev) if status == "STALE" else _reply(status, state_rev=s.rev, user_deltas=[])

    @_locked
    def surface_pin_request(self, surface_id: str, base_rev: int) -> dict[str, Any]:
        """Ask for a pin of exactly this widget state. Nothing changes until the host confirms it."""
        s = self._get(surface_id, running=True)
        if s.pin["state"] == "ACTIVE":
            raise SurfaceRefused("ALREADY_PINNED")
        if type(base_rev) is not int or base_rev != s.rev:
            return self._resync(s, base_rev)
        if s.pin["state"] != "PENDING" or s.pin["binding"] != self._bind(s):
            s.pin["state"] = "QUARANTINED"  # a confirmation of the replaced request must not land
            s.pin = {"ticket": secrets.token_hex(16), "state": "PENDING", "binding": self._bind(s)}
        return _reply("PENDING_HUMAN", pin_id=s.pin["ticket"], binding=dict(s.pin["binding"]))

    # -- the host's side; edits, undo and pin decisions only for an authenticated human channel ----------

    @_locked
    def apply_human_edit(self, surface_id: str, path: str, value: Any) -> dict[str, Any]:
        """Replace one leaf. Never refused for being stale; refused only if the document would be invalid."""
        s = self._get(surface_id)
        return {**_reply(self._write(s, _snapshot({path: value}, [MAX_DOC_BYTES]), HUMAN)), **s.shown()}

    @_locked
    def undo_human_edit(self, surface_id: str) -> dict[str, Any]:
        """Put back what the edit at ``undo_target_rev`` replaced; the undo is itself a human edit."""
        s = self._get(surface_id)
        entry = s.undo_entry()
        if entry is None:
            raise SurfaceRefused("NOTHING_TO_UNDO")
        status = self._write(s, entry["old"], HUMAN, undoable=False)
        entry["undoable"] = False
        return {**_reply(status), **s.shown()}

    @_locked
    def user_deltas(self, after: int = 0) -> dict[str, Any]:
        """Human edits queued after ``after``, again if one grew by coalescing. ``lost``: reread the surfaces."""
        events = [_delta(s.surface_id, e) for s in self._surfaces.values() for e in s.log
                  if e["actor"] == HUMAN and e["seq"] > after]
        return {"code": "ok", "events": sorted(events, key=lambda event: event["seq"]), "next_seq": self._seq,
                "lost": after < self._lost_seq}

    @_locked
    def pending_pins(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(s.pin) for s in self._surfaces.values() if s.pin["state"] == "PENDING"]

    def confirm_pin(self, pin_id: str) -> dict[str, Any]:
        """Activate a pending pin if the widget and workspace are still what was asked about."""
        with self._mu:
            pin = next((s.pin for s in self._surfaces.values() if pin_id and s.pin["ticket"] == pin_id), None)
        return _reply("UNKNOWN_PIN" if pin is None else self._fenced(pin, "pin_confirm", "PENDING", "ACTIVE") or "PINNED")

    @_locked
    def record_measured(self, surface_id: str, node_id: str, value: int | float | None) -> dict[str, Any]:
        """Set the ``measured`` leaf of a metric. No agent or human path can write it."""
        s = self._get(surface_id)
        index = next((i for i, node in enumerate(s.doc["nodes"]) if node["id"] == node_id), MAX_NODES)
        return {**_reply(self._write(s, _snapshot({f"/nodes/{index}/measured": value}, [MAX_DOC_BYTES]), HOST)), **s.shown()}

    @_locked
    def advance_workspace_tree(self) -> int:
        """The workspace tree changed: every pin made against the old one is quarantined."""
        self._tree += 1
        for s in self._surfaces.values():
            s.pin["state"] = s.pin["state"] and "QUARANTINED"
        return self._tree

    @_locked
    def advance_turn(self) -> list[str]:
        """Count one conversation turn and fold the widgets nobody wrote to for too many of them."""
        self._turn += 1
        idle = [s for s in self._surfaces.values() if s.lifecycle() == "EPHEMERAL" and s.pin["state"] != "PENDING"
                and self._turn - s.turn >= self.config.idle_collapse_turns]
        for s in idle:
            s.state = "COLLAPSED"
        return [s.surface_id for s in idle]

    @_locked
    def discard(self, surface_id: str) -> dict[str, Any]:
        """Forget a surface; nothing else removes one a human edited or pinned."""
        self._forget(self._get(surface_id))
        return _reply("OK")

    @_locked
    def reserve_effect(self, surface_id: str, base_rev: int) -> dict[str, Any]:
        """Bind one later effect to this exact surface state, workspace tree and stop epoch."""
        s = self._get(surface_id, running=True)
        if type(base_rev) is not int or base_rev != s.rev:
            raise SurfaceRefused("STALE")
        if len(self._reserved) + len(self._effects) >= MAX_EFFECTS:  # drop dead reservations and settled effects
            self._reserved = {key: e for key, e in self._reserved.items() if self._drift(e, "RESERVED") is None}
            self._effects = {key: e for key, e in self._effects.items() if e["state"] not in ("SUCCEEDED", "FAILED")}
            if len(self._reserved) + len(self._effects) >= MAX_EFFECTS:
                raise SurfaceRefused("EFFECT_LIMIT")
        ticket = secrets.token_hex(16)
        self._reserved[ticket] = {"ticket": ticket, "state": "RESERVED", "binding": self._bind(s)}
        return _reply("RESERVED", ticket=ticket)

    def commit_effect(self, ticket: str) -> dict[str, Any]:
        """Spend a reservation. Only on ``COMMITTED`` may the host perform the effect, and then settle it."""
        with self._mu:
            effect = self._reserved.pop(ticket, None)
        if effect is None:
            return _reply("UNKNOWN_TICKET")
        return _reply(self._fenced(effect, "effect_intent", "RESERVED", "DISPATCHED") or "COMMITTED", ticket=ticket)

    @_locked
    def settle_effect(self, ticket: str, outcome: str) -> dict[str, Any]:
        """Record what an effect really did. Allowed after Stop, and it resolves ``OUTCOME_UNKNOWN``."""
        effect = self._effects.get(ticket, {})
        if effect.get("state") not in ("DISPATCHED", "OUTCOME_UNKNOWN") or outcome not in ("SUCCEEDED", "FAILED"):
            raise SurfaceRefused("UNKNOWN_TICKET", "expected a dispatched ticket and SUCCEEDED or FAILED")
        effect["state"] = outcome
        return _reply(outcome)

    @_locked
    def effects(self) -> list[dict[str, Any]]:
        return copy.deepcopy(list(self._effects.values()))

    @_locked
    def stop(self) -> int:
        """Fence every agent write, pin and effect of this epoch. Never waits for the audit sink."""
        self._epoch, self._stopped = self._epoch + 1, True
        self._doubt_effects(self._audits_in_flight > 0)
        return self._epoch

    @_locked
    def resume(self, *, audit_restored: bool = False) -> int:
        """Accept agent writes again; what was reserved or requested before the Stop stays dead."""
        self._stopped = False
        self._audit_degraded &= not audit_restored
        return self._epoch

    # -- internals; all but _fenced and _deliver run with the lock held --------------------------------

    def _get(self, surface_id: Any, *, running: bool = False) -> _Surface:
        s = self._surfaces.get(surface_id) if type(surface_id) is str else None
        if s is None or (running and self._stopped):
            raise SurfaceRefused("UNKNOWN_SURFACE" if s is None else "STOPPED")
        return s

    def _bind(self, s: _Surface) -> dict[str, Any]:
        return {"surface_id": s.surface_id, "widget_digest": s.digest, "state_rev": s.rev,
                "workspace_tree_epoch": self._tree, "stop_epoch": self._epoch}

    def _drift(self, item: dict[str, Any], held: str) -> str | None:
        """Why a pin or effect in state ``held`` may not go on, the most serious reason first."""
        binding = item["binding"]
        s = self._surfaces.get(binding["surface_id"])
        if item["state"] != held:
            return "ALREADY_PINNED" if item["state"] == "ACTIVE" else "QUARANTINED"
        if self._stopped or binding["stop_epoch"] != self._epoch:
            return "STOPPED"
        if s is None or binding["widget_digest"] != s.digest or binding["workspace_tree_epoch"] != self._tree:
            return "QUARANTINED"
        return "STALE" if binding["state_rev"] != s.rev else "AUDIT_DEGRADED" if self._audit_degraded else None

    def _deltas(self, s: _Surface, base_rev: int) -> tuple[list[dict[str, Any]], bool]:
        """Human edits after ``base_rev``, oldest first, and whether they are not the whole difference."""
        out: list[dict[str, Any]] = []
        partial, cost = s.trimmed_rev > base_rev, 0
        for entry in reversed([e for e in s.log if e["last_rev"] > base_rev]):
            cost += 400 + sum(6 * len(value) for value in entry["new"].values() if type(value) is str)
            if entry["actor"] == HUMAN and cost <= MAX_DELTA_COST:
                out.append(_delta(s.surface_id, entry))
            else:
                partial = True
        return out[::-1], partial

    def _resync(self, s: _Surface, base_rev: Any) -> dict[str, Any]:
        if type(base_rev) is not int or not 0 <= base_rev < s.rev:
            raise SurfaceRefused("INVALID_REV", "base_rev was never a revision of this surface")
        deltas, partial = self._deltas(s, base_rev)
        return _reply("RESYNC_REQUIRED", state_rev=s.rev, user_deltas=deltas, read_required=partial,
                      detail="nothing was written: take in user_deltas, read if read_required, retry at state_rev")

    def _write(self, s: _Surface, changes: dict[str, Any], actor: str, *, base_rev: int | None = None,
               undoable: bool = True) -> str:
        """Apply leaf replacements to a copy, admit the copy whole, then make it the state."""
        doc, new, old = copy.deepcopy(s.doc), {}, {}
        leaves = _leaves(doc)
        for path, value in changes.items():
            field = path.split("/")[3:4]  # a leaf that is never this actor's is refused even at a stale base_rev
            if field == ["measured"] and actor != HOST:
                raise SurfaceRefused("measured_leaf_host_only", "changes")
            if field == ["decision"] and actor == AGENT:
                raise SurfaceRefused("decision_leaf_human_only", "changes")
            if path not in leaves or type(value) not in _SCALARS:
                raise SurfaceRefused("INVALID_PATCH", "changes: expected pointers to existing leaves, and scalars")
            holder, key, before = leaves[path]
            if type(before) is not type(value) or before != value:
                new[path], old[path], holder[key] = value, before, value
        if base_rev is not None and base_rev != s.rev:
            return "STALE"
        _validate(doc, author=False)
        if actor != HOST:
            self._open(s, force=actor == HUMAN)
        if not new:
            return "UNCHANGED"
        s.doc, s.digest, s.rev = doc, widget_digest(doc), s.rev + 1
        now, last, human = self._clock(), s.log[-1] if s.log else None, actor == HUMAN
        s.human_edited |= human
        self._seq += human
        if human and undoable and last and last["undoable"] and last["new"].keys() == new.keys() and (
                now - last["at"] <= COALESCE_S):
            last.update(seq=self._seq, last_rev=s.rev, new=new, at=now)
        else:
            s.log.append({"seq": self._seq, "first_rev": s.rev, "last_rev": s.rev, "actor": actor, "new": new,
                          "old": old, "at": now, "undoable": undoable and human})
            if len(s.log) > LOG_MAX:
                s.trimmed_rev = s.log[0]["last_rev"]
                self._lose([s.log.pop(0)])
        if s.pin["state"] and s.pin["binding"]["widget_digest"] != s.digest:
            s.pin["state"] = "QUARANTINED"
        return "OK"

    def _open(self, s: _Surface, *, force: bool) -> bool:
        """Count a use of ``s`` and show it, folding the stalest widget no human edited if the slots are full."""
        self._tick += 1
        s.turn, s.touched = self._turn, self._tick
        live = [other for other in self._surfaces.values() if other.lifecycle() == "EPHEMERAL"]
        if s.lifecycle() == "COLLAPSED" and len(live) >= self.config.max_ephemeral_widgets:
            stalest = sorted((other for other in live if other.foldable()), key=lambda other: other.touched)[:1]
            if not (stalest or force):
                return False
            for other in stalest:
                other.state = "COLLAPSED"
        s.state = "EPHEMERAL"
        return True

    def _lose(self, entries: Any) -> None:
        self._lost_seq = max([self._lost_seq, *(e["seq"] for e in entries if e["actor"] == HUMAN)])

    def _forget(self, s: _Surface) -> None:
        # Revisions never restart below a forgotten one, so a stale base_rev cannot match a reused name.
        self._rev_floor = max(self._rev_floor, s.rev)
        self._lose(s.log)
        del self._surfaces[s.surface_id]

    def _create(self, surface_id: Any, doc: Any, run_id: str) -> dict[str, Any]:
        if not _CHECKS["ident"](surface_id):
            raise SurfaceRefused("INVALID_REQUEST", "surface_id: expected a lowercase identifier")
        reuse = doc.pop("expected_reuse", self.config.expected_reuse) if type(doc) is dict else 0
        _validate(doc, author=True)
        if type(reuse) is not int or reuse < self.config.expected_reuse:
            raise SurfaceRefused("LOW_REUSE", "too few expected uses for a widget: answer in prose")
        if self._stopped:
            raise SurfaceRefused("STOPPED")
        if surface_id in self._surfaces:
            return self._resync(self._surfaces[surface_id], 0)
        made, full = _Surface(surface_id, doc, run_id, self._rev_floor + 1), len(self._surfaces) >= MAX_RETAINED
        spare = [s for s in self._surfaces.values() if s.foldable()]
        if (full and not spare) or not self._open(made, force=False):
            raise SurfaceRefused("WIDGET_LIMIT", "a human edited or is deciding on every open widget")
        if full:
            self._forget(min(spare, key=lambda s: (s.state == "EPHEMERAL", s.touched)))
        self._surfaces[surface_id] = made
        return _reply("CREATED", state_rev=made.rev, user_deltas=[])

    def _doubt_effects(self, degraded: bool) -> None:
        self._audit_degraded |= degraded
        for effect in self._effects.values():
            if effect["state"] == "DISPATCHED":
                effect["state"] = "OUTCOME_UNKNOWN"

    def _fenced(self, item: dict[str, Any], event: str, held: str, ready: str) -> str | None:
        """Check, audit without the lock, check again, commit. The status that refused it, or ``None``."""
        with self._mu:
            if refused := self._drift(item, held):
                return refused
            self._audits_in_flight += 1
            record = {"event": event, **copy.deepcopy(item)}
        delivered = self._deliver(record)
        with self._mu:
            self._audits_in_flight -= 1
            if not delivered:
                self._doubt_effects(True)
            if refused := self._drift(item, held):
                return refused
            item["state"] = ready
            if ready == "ACTIVE":  # the author run keeps no write access to a pinned widget
                self._surfaces[item["binding"]["surface_id"]].run_id = None
            else:
                self._effects[item["ticket"]] = item

    def _deliver(self, record: dict[str, Any]) -> bool:
        """Hand one record to the sink and wait a bounded time. The latch stops further calls to a dead one."""
        if self._audit is None:
            return True
        done, accepted = threading.Event(), []

        def send() -> None:
            try:
                self._audit(record)
                accepted.append(True)
            except BaseException:  # noqa: BLE001 - any failure of the sink is an unconfirmed record
                pass
            finally:
                done.set()

        try:
            threading.Thread(target=send, name="surface-audit", daemon=True).start()
        except RuntimeError:  # no thread can be started: unconfirmed as well
            done.set()
        return done.wait(self._audit_timeout_s) and bool(accepted)
