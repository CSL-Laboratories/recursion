"""The bridge from a code-mode widget kit to the live S1 surface IR (``surface_ir``).

A cell's ``emit_widget`` hands the host a small kit value. ``WidgetBridge.publish`` turns it into one
S1 document over the five live archetypes, or into no S1 document at all:

* ``table`` becomes a ``ComparisonTable`` (sort targets and action ids set by the host);
* ``metric`` becomes a ``DataChart`` whose ``baseline_zero`` and ``axis_break_shown`` the host sets;
* ``diff`` becomes a ``DiffAndFormCard`` whose ``controls`` and ``actions`` stay empty unless the
  host passes ``bindings``; only then are the kit's controls and the bound ActionButtons kept;
* ``approval`` never becomes S1: approval is S0, the host's own chrome, so the reply is a request
  for the host (``S0_APPROVAL_REQUESTED``) and no document is admitted or emitted;
* ``progress`` degrades to sanitized prose (``DEGRADED_TO_PROSE``) and emits nothing.

The Stop epoch is read before anything else: once ``authority.stop()`` has returned, ``publish`` and
``operate`` answer ``STOPPED`` with reason ``STOP_EPOCH`` and touch no surface state. Every document
is admitted with ``admit_document`` and its digest checked against ``document_digest`` before it is
emitted. ``operate`` passes the authority's reply through unchanged, so a caller too far behind still
gets ``RESYNC_REQUIRED`` with the whole current state and no write.

Standard library only.
"""

from __future__ import annotations

from ..tui.sanitize import sanitize
from .surface_ir import (ARCHETYPES, DOC_VERSION, SCOPE, ActionBinding, AdmissionError, SurfaceAuthority,
                         admit_document, displayable, document_digest)

__all__ = ["S0_APPROVAL", "PROSE", "THEME", "WidgetBridge"]

S0_APPROVAL = "S0_APPROVAL"
PROSE = "PROSE"
THEME = {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
         "large_pt": 18, "large_bold": False}
TARGET = {"width": 44, "height": 44}
MAX_PROSE_CHARS = 512
MAX_KIT_CHARS = 16384  # what a whole widget may take on the worker's wire
MAX_ID_CHARS = 64
MAX_COUNT_DIGITS = 18

# Kit kind to S1 archetype, or to a route that emits no S1 document.
_ROUTE = {
    "table": "ComparisonTable",
    "metric": "DataChart",
    "diff": "DiffAndFormCard",
    "approval": S0_APPROVAL,
    "progress": PROSE,
}
if not {route for route in _ROUTE.values() if route not in (S0_APPROVAL, PROSE)} <= set(ARCHETYPES):
    raise RuntimeError("a kit kind maps outside the live S1 archetypes")


def _text(value: str, limit=MAX_PROSE_CHARS) -> str:
    """Terminal-bound text: sanitized, then cut."""
    return sanitize(value)[:limit]


def _is_text(value) -> bool:
    """Exact text of a bounded length. Nothing else is turned into text: that can raise or run for long."""
    return type(value) is str and len(value) <= MAX_KIT_CHARS


def _is_identity(value) -> bool:
    """An id an approval can show whole. One that was cut or cleaned would name some other run or human."""
    return (type(value) is str and 0 < len(value) <= MAX_ID_CHARS and value.strip() == value
            and all(displayable(ch) for ch in value))


def _count(value: int) -> str:
    """A progress count in full, or its bound: ``str`` of a huge int is long, slow or refused."""
    return str(value) if value < 10 ** MAX_COUNT_DIGITS else f"10^{MAX_COUNT_DIGITS}+"


def _base(kit, archetype):
    return {"type": archetype, "id": kit["id"], "title": kit["title"], "live": kit.get("live", "off")}


def _cells(value) -> list:
    if type(value) is not list and type(value) is not tuple:
        raise TypeError("cells are a list")  # text or an object would come apart into cells of its own
    return list(value)


def _table(kit, bindings):
    columns = [{"id": c["id"], "label": c["label"], "kind": c["kind"], "action_id": "sort_" + c["id"],
                "target": dict(TARGET)} for c in kit["columns"]]
    rows = [{"id": r["id"], "cells": _cells(r["cells"]), "provenance": r["provenance"]} for r in kit["rows"]]
    return {**_base(kit, "ComparisonTable"), "columns": columns, "rows": rows,
            "sort_key": kit.get("sort_key", columns[0]["id"]), "direction": kit.get("direction", "asc")}


def _chart(kit, bindings):
    points = [{"label": p["label"], "value": p["value"]} for p in kit["points"]]
    return {**_base(kit, "DataChart"), "style": kit.get("style", "bar"), "unit": kit["unit"],
            "baseline_zero": True, "axis_break_shown": False, "points": points}


def _form(kit, bindings):
    controls, actions = [], []
    if bindings:
        controls = [{**c, "target": dict(TARGET)} for c in kit.get("controls", ())]
        labels = {a["action_id"]: a["label"] for a in kit.get("actions", ())}
        actions = [{"type": "ActionButton", "label": labels.get(b.action_id, b.action_id.replace("_", " ")),
                    "action_id": b.action_id, "target": dict(TARGET)} for b in bindings]
    return {**_base(kit, "DiffAndFormCard"), "added_lines": kit["added_lines"],
            "removed_lines": kit["removed_lines"], "reversibility": kit.get("reversibility", "unknown"),
            "controls": controls, "actions": actions}


_BUILD = {"ComparisonTable": _table, "DataChart": _chart, "DiffAndFormCard": _form}


def _reply(status, reason=None, **extra):
    return {"status": status, "reason": reason, "surface_id": None, "state_rev": None, **extra}


class WidgetBridge:
    """Publishes code-mode widget kits onto one ``SurfaceAuthority``."""

    def __init__(self, authority: SurfaceAuthority):
        if type(authority) is not SurfaceAuthority:
            raise TypeError("WidgetBridge takes a SurfaceAuthority")
        self._authority = authority

    def publish(self, widget: dict, *, run_id: str, human: str, expected_reuse, bindings=(),
                run_grant=()) -> dict:
        stopped = self._authority.stop_epoch
        if stopped:
            return _reply("STOPPED", "STOP_EPOCH", stop_epoch=stopped)
        kind = widget.get("kind") if type(widget) is dict else None
        route = _ROUTE.get(kind) if type(kind) is str else None
        if route is None:
            return _reply("INVALID", "UNKNOWN_KIND")
        bindings = tuple(bindings)
        if any(type(b) is not ActionBinding for b in bindings):
            raise ValueError("bindings are host ActionBinding values")
        if route == S0_APPROVAL:
            return self._approval(widget, run_id, human)
        if route == PROSE:
            return self._prose(widget)
        try:
            doc = {"version": DOC_VERSION, "scope": SCOPE, "theme": dict(THEME),
                   "widgets": [_BUILD[route](widget, bindings)]}
            snapshot = admit_document(doc)
            digest = document_digest(doc)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError, AdmissionError):
            return _reply("INVALID", "WIDGET_SHAPE")
        if document_digest(snapshot) != digest:
            return _reply("INVALID", "DIGEST_MISMATCH")
        reply = self._authority.emit(snapshot, expected_reuse, run_id=run_id, human=human,
                                     run_grant=run_grant, bindings=bindings)
        return {**reply, "archetype": route, "digest": digest}

    def operate(self, surface_id, expected_rev, action_id, value=None) -> dict:
        epoch = self._authority.stop_epoch
        if epoch:
            return _reply("STOPPED", "STOP_EPOCH", stop_epoch=epoch)
        return self._authority.operate(surface_id, expected_rev, action_id, value)

    @staticmethod
    def _approval(kit, run_id, human) -> dict:
        """S0 is the host's: hand it a request, admit and emit nothing."""
        allowed = {"kind", "id", "title", "summary", "actions", "live", "added_lines",
                   "removed_lines", "reversibility", "controls"}
        if set(kit) - allowed or any(not _is_text(kit[k]) for k in
                ("id", "title", "summary", "live", "reversibility") if k in kit):
            return _reply("INVALID", "WIDGET_SHAPE")
        if not _is_identity(run_id) or not _is_identity(human):
            return _reply("INVALID", "WIDGET_SHAPE")
        actions = kit.get("actions", [])
        if type(actions) is not list or any(type(a) is not dict or
                set(a) != {"action_id", "label"} or
                any(type(a[k]) is not str for k in ("action_id", "label")) for a in actions):
            return _reply("INVALID", "WIDGET_SHAPE")
        try:
            shape = {"type": "DiffAndFormCard", "id": kit.get("id", "approval"),
                     "title": "Approval", "live": kit.get("live", "off"),
                     "added_lines": kit.get("added_lines", 0),
                     "removed_lines": kit.get("removed_lines", 0),
                     "reversibility": kit.get("reversibility", "unknown"),
                     "controls": kit.get("controls", []),
                     "actions": [{"type": "ActionButton", **a, "target": dict(TARGET)} for a in actions]}
            admit_document({"version": DOC_VERSION, "scope": SCOPE, "theme": dict(THEME),
                            "widgets": [shape]})
        except (KeyError, TypeError, ValueError, AdmissionError):
            return _reply("INVALID", "WIDGET_SHAPE")
        actions = [a["action_id"] for a in actions]
        request = {"run_id": run_id, "human": human,
                   "title": _text(kit.get("title", ""), 128), "summary": _text(kit.get("summary", "")),
                   "action_ids": [_text(a, 40) for a in actions if type(a) is str]}
        return _reply("S0_APPROVAL_REQUESTED", "HOST_OWNED", owner="host", request=request)

    @staticmethod
    def _prose(kit) -> dict:
        done, total = kit.get("done"), kit.get("total")
        if type(done) is not int or type(total) is not int or not 0 <= done <= total:
            return _reply("INVALID", "WIDGET_SHAPE")
        title, unit = kit.get("title", "Progress"), kit.get("unit", "steps")
        if not _is_text(title) or not _is_text(unit):
            return _reply("INVALID", "WIDGET_SHAPE")
        prose = f"{_text(title, 128)}: {_count(done)} of {_count(total)} {_text(unit, 32)}"
        return _reply("DEGRADED_TO_PROSE", "PROGRESS_KIND", prose=prose)
