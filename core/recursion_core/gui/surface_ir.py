"""Bidirectional S1 workspace surfaces: a sealed consumer widget IR and the translator over it.

S0 is the host's own chrome (the approval sheet, Stop, trust badges). The host draws it outside
``#workspace`` and never from this module's data. S1 is everything here: declarative widgets an
agent emits as plain JSON values and a human edits through the host's client. No wire value is
script, markup, a URL the client follows on its own, or a callback.

Widget IR. ``admit_document`` accepts five archetypes (ComparisonTable, DataChart, CitationCard,
MediaPreviewCard, DiffAndFormCard) and returns a private snapshot or raises ``AdmissionError``.
Every value must be an exact JSON type (a ``str`` or ``int`` subclass is refused), every object
holds exactly its declared keys, and text passes one profile that is the same on every runtime:
the Unicode 3.2 tables the standard library pins (``unicodedata.ucd_3_2_0``), plus a list of
invisible characters those tables class as ordinary. Controls, format characters, bidi controls,
soft hyphens, zero-width characters, DEL, C1 (CSI, OSC) and unassigned code points are refused;
after NFKC folding, markup and script schemes are refused; S0 chrome words are refused in the
short chrome-like slots (titles, labels). Colors and target sizes are checked against WCAG 2.2 AA
with unrounded ratios and a 24 by 24 CSS px floor.

Translator. ``SurfaceAuthority`` keeps one state per surface, ordered by one lock. Agent and human
write the same leaves under compare-and-swap on ``state_rev``. A stale agent gets the exact
intervening patches; a human edit wins over intervening agent edits and loses only to another
human edit of the same leaf. Either side may pin a leaf; a human pin blocks the agent, an agent
pin never blocks the human. Every human edit becomes a ``surface.user_delta`` event stamped as
untrusted UI data for the model's volatile tail. A caller more than ``HISTORY_MAX`` edits behind
gets ``RESYNC_REQUIRED`` with the whole current state, one replace per leaf, never a partial
list of patches that could read as all of them.

Effectful actions (E2) are host bindings only. Their approval lines and any session hold bind the
surface's ``state_rev`` and the host's ``workspace_tree_epoch``, so a change to either needs a new
approval. A human refusal is a permanent veto for that widget digest and action, kept in a
ledger the host may back with a file. ``stop`` raises a terminal epoch under one small lock: no
I/O, no waiting on the audit sink, no iteration. Every agent write (a leaf patch, a new surface,
an approval request, an agent pin) checks that epoch and lands under the same lock, so none lands
once ``stop`` has returned; human edits stay open. A commit whose audit was in flight at Stop never
commits; the Stop marks the audit trail degraded, and an effect already dispatched but not
settled reads as ``OUTCOME_UNKNOWN``, never as undone. This is a local fence on this module's own
actions; the run Stop stays the control API's.

Standard library only. No threads are started and no sockets are opened.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import os
import re
import secrets
import stat
import threading
import time
import unicodedata
from bisect import bisect_right
from collections import deque
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal

from recursion_core.gui import _text_scan
from recursion_core.shown_address import shown_address

from ._surface_ir_authority import SurfaceAuthority
from ._surface_ir_contract import (
    ARCHETYPES, DOC_VERSION, FROZEN_TOOL_HEAD, HEAD_TOKEN_CAP, LARGE_MIN, MAX_BYTES,
    MAX_DEPTH, MAX_INT, MAX_NODES, MAX_WIRE_BYTES, NORMAL_MIN, SCOPE, TARGET_MAX,
    TARGET_MIN, TOOL_HEAD_SHA256, TOOL_HEAD_TOKENS, TOOL_RETURNS, UI_MIN, AdmissionError,
    _BADGES, _BASE, _COLOR, _COLUMN_KINDS, _CONTROL_KEYS, _EXTRA, _IDENT, _KIND,
    _LIVE, _MEDIA, _REVERSIBILITY, _SHA256, _STAMP, _THEME_KEYS, _TOOL_IN, _TOOLS,
    _URL, _bool, _budget, _canonical, _choice, _fields, _head_block, _ident, _int, _items, _linear,
    _number, _signature, _target, _theme, _unique, canonical_bytes, check_tool_args,
    contrast_ratio, document_digest, estimate_tokens, relative_luminance, stamp_index,
    validate_url,
)
from ._surface_ir_host import (
    ACTIVE, AGENT, AUDIT_DEGRADED, AUDIT_OK, DATA_CLASS, DISPATCHED, EVENTS_MAX, HISTORY_MAX,
    HUMAN, LINES_VERSION, OUTCOME_UNKNOWN, PINNED, REVOKED, SPOOL_MAX, ActionBinding,
    VetoLedger, _HOST_ID, _Surface, _Ticket, _host_id, _host_ids, _no_follow, _operate_reply,
    approval_lines,
)

__all__ = [
    "AdmissionError", "ActionBinding", "SurfaceAuthority", "VetoLedger",
    "admit_document", "loads_document", "canonical_bytes", "document_digest",
    "guard_text", "displayable", "escape_text", "validate_url", "stamp_index",
    "relative_luminance", "contrast_ratio", "render_plain", "render_desktop",
    "approval_lines", "check_tool_args", "estimate_tokens",
    "FROZEN_TOOL_HEAD", "TOOL_HEAD_SHA256", "TOOL_HEAD_TOKENS", "TOOL_RETURNS",
]

# ---------------------------------------------------------------------------------------------
# Text profile, identical on every supported runtime.

_UCD = unicodedata.ucd_3_2_0
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})
# Invisible or layout-changing code points the 3.2 tables class as letters, marks or spaces.
_INVISIBLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# Sorted half-open boundaries: an odd insertion index falls inside a range.
_INVISIBLE_BOUNDS = tuple(n for lo, hi in _INVISIBLE for n in (lo, hi + 1))
_UNSAFE = re.compile(r"<|javascript\s*:|vbscript\s*:|(?:^|[^a-z0-9_])on[a-z0-9_-]+\s*=", re.ASCII)
_WORD = re.compile(r"[a-z0-9]+", re.ASCII)
# Words only the host's S0 chrome may show. Refused in S1 titles, labels and badges.
S0_PHRASES = ("approved", "air gapped", "confined", "host verified", "sandboxed", "trusted host",
              "s0")
_S0_START = re.compile("|".join(re.escape(p.split()[0]) for p in S0_PHRASES))


def displayable(ch: str) -> bool:
    """True when one character may stand in S1 text as itself."""
    if ch == " ":
        return True
    cp = ord(ch)
    if cp < 0x20 or 0x7F <= cp <= 0x9F:
        return False
    if bisect_right(_INVISIBLE_BOUNDS, cp) % 2:
        return False
    return _UCD.category(ch) not in _REFUSED_CATEGORIES


def _s0_words(folded: str) -> bool:
    if not _S0_START.search(folded):
        return False
    words = " " + " ".join(_WORD.findall(folded)) + " "
    return any(" " + phrase + " " in words for phrase in S0_PHRASES)


def guard_text(value, path="text", *, max_len=1024, allow_empty=False, chrome=False):
    """Admit one S1 text value or raise. ``chrome`` marks a short slot that could pass for S0."""
    if type(value) is not str:
        raise AdmissionError(f"{path}: expected text")
    if not (0 if allow_empty else 1) <= len(value) <= max_len:
        raise AdmissionError(f"{path}: text length outside 1..{max_len}")
    if value.isascii() and value.isprintable():
        folded = value.casefold()
    else:
        if not _text_scan.all_displayable(value, displayable):
            raise AdmissionError(f"{path}: control, format, invisible or unassigned character")
        folded = _UCD.normalize("NFKC", value).casefold()
    # Each unsafe alternative requires one of these characters after normalization.
    if ("<" in folded or ":" in folded or "=" in folded) and _UNSAFE.search(folded):
        raise AdmissionError(f"{path}: markup or script text")
    if value and not value.strip(" "):
        raise AdmissionError(f"{path}: text with nothing visible")
    if chrome and _s0_words(folded):
        raise AdmissionError(f"{path}: S0 host chrome word in an S1 slot")
    return value


def escape_text(text: str, *, ascii_only: bool = False) -> str:
    """Visible, reversible escapes for anything not displayable (defense in depth on output)."""
    if type(text) is not str or type(ascii_only) is not bool:
        return _text_scan.escape_iterable(text, ascii_only, displayable)
    if len(text) <= 1:
        if not text or " " <= text <= "~":
            return "\\\\" if text == "\\" else text
        return _text_scan.escape_char(text, ascii_only, displayable)
    return _text_scan.escape_sparse(text, ascii_only, displayable)


# ---------------------------------------------------------------------------------------------
# The five archetypes.

_DOCUMENT_KEYS = frozenset({"version", "scope", "theme", "widgets"})
_WIDGET_KEYS = {kind: _BASE | fields for kind, fields in _EXTRA.items()}
_COLUMN_KEYS = frozenset({"id", "label", "kind", "action_id", "target"})
_ROW_KEYS = frozenset({"id", "cells", "provenance"})
_POINT_KEYS = frozenset({"label", "value"})
_BUTTON_KEYS = frozenset({"type", "label", "action_id", "target"})


def _cell(value, kind, path):
    if value is None:
        return
    if kind == "number":
        _number(value, path)
    elif kind == "boolean":
        _bool(value, path)
    else:
        guard_text(value, path, max_len=256)


def _table(w, path, actions):
    columns = _items(w["columns"], path + ".columns", 1, 16)
    column_ids = []
    for i, col in enumerate(columns):
        p = f"{path}.columns[{i}]"
        _fields(col, p, _COLUMN_KEYS)
        column_ids.append(_ident(col["id"], p + ".id"))
        guard_text(col["label"], p + ".label", max_len=64, chrome=True)
        _choice(col["kind"], p + ".kind", _COLUMN_KINDS)
        actions.append(_ident(col["action_id"], p + ".action_id"))
        _target(col["target"], p + ".target")
    _unique(column_ids, "column id")
    if type(w["sort_key"]) is not str or w["sort_key"] not in column_ids:
        raise AdmissionError(f"{path}.sort_key: names no column")
    _choice(w["direction"], path + ".direction", ("asc", "desc"))
    rows = _items(w["rows"], path + ".rows", 1, 64)
    for i, row in enumerate(rows):
        p = f"{path}.rows[{i}]"
        _fields(row, p, _ROW_KEYS)
        _ident(row["id"], p + ".id")
        validate_url(row["provenance"], p + ".provenance")
        cells = _items(row["cells"], p + ".cells", len(columns), len(columns))
        for j, (col, cell) in enumerate(zip(columns, cells)):
            _cell(cell, col["kind"], f"{p}.cells[{j}]")
    _unique((r["id"] for r in rows), "row id")


def _chart(w, path):
    style = _choice(w["style"], path + ".style", ("bar", "sparkline"))
    guard_text(w["unit"], path + ".unit", max_len=32)
    zero = _bool(w["baseline_zero"], path + ".baseline_zero")
    shown = _bool(w["axis_break_shown"], path + ".axis_break_shown")
    if zero == shown:
        raise AdmissionError(f"{path}: an axis that leaves zero must say so, and only then")
    if style == "bar" and not zero:
        raise AdmissionError(f"{path}: magnitude bars start at zero")
    points = _items(w["points"], path + ".points", 1, 64)
    for i, point in enumerate(points):
        p = f"{path}.points[{i}]"
        _fields(point, p, _POINT_KEYS)
        guard_text(point["label"], p + ".label", max_len=64)
        value = _number(point["value"], p + ".value", allow_none=True)
        if style == "bar" and value is not None and math.copysign(1.0, value) < 0:
            raise AdmissionError(f"{p}.value: negative magnitude on a bar")


def _citation(w, path, actions):
    guard_text(w["claim"], path + ".claim")
    validate_url(w["url"], path + ".url")
    if stamp_index(w["published_at"], path + ".published_at") > stamp_index(
            w["retrieved_at"], path + ".retrieved_at"):
        raise AdmissionError(f"{path}: retrieved before it was published")
    _choice(w["badge"], path + ".badge", _BADGES)
    if w["quote"] is not None:
        guard_text(w["quote"], path + ".quote")
    actions.append(_ident(w["action_id"], path + ".action_id"))
    _target(w["target"], path + ".target")


def _media(w, path):
    _choice(w["media_kind"], path + ".media_kind", _MEDIA)
    _ident(w["artifact_id"], path + ".artifact_id")
    guard_text(w["alt_text"], path + ".alt_text", max_len=512)
    _int(w["width_px"], path + ".width_px", 1, 65535)
    _int(w["height_px"], path + ".height_px", 1, 65535)
    if type(w["sha256"]) is not str or not _SHA256.fullmatch(w["sha256"]):
        raise AdmissionError(f"{path}.sha256: expected 64 lowercase hex digits")
    if w["caption"] is not None:
        guard_text(w["caption"], path + ".caption")


def check_control_value(control, value, path="value"):
    """One leaf value against its control. Used on admission and on every later patch."""
    kind = control["type"]
    if kind == "toggle":
        _bool(value, path)
    elif kind == "select":
        if type(value) is not str or value not in control["options"]:
            raise AdmissionError(f"{path}: not one of the options")
    elif kind == "text_input":
        guard_text(value, path, allow_empty=True)
    else:
        lo, hi, step = control["min"], control["max"], control["step"]
        _int(value, path, lo, hi)
        if (value - lo) % step:
            raise AdmissionError(f"{path}: off the stepper's lattice")
    return value


def _form(w, path, actions, controls_out):
    _int(w["added_lines"], path + ".added_lines", 0)
    _int(w["removed_lines"], path + ".removed_lines", 0)
    _choice(w["reversibility"], path + ".reversibility", _REVERSIBILITY)
    controls = _items(w["controls"], path + ".controls", 0, 16)
    for i, c in enumerate(controls):
        p = f"{path}.controls[{i}]"
        if type(c) is not dict or type(c.get("type")) is not str or c["type"] not in _CONTROL_KEYS:
            raise AdmissionError(f"{p}: unsupported control")
        _fields(c, p, _CONTROL_KEYS[c["type"]])
        _ident(c["id"], p + ".id")
        guard_text(c["label"], p + ".label", max_len=64, chrome=True)
        actions.append(_ident(c["action_id"], p + ".action_id"))
        _target(c["target"], p + ".target")
        if c["type"] == "select":
            for j, option in enumerate(_items(c["options"], p + ".options", 1, 32)):
                guard_text(option, f"{p}.options[{j}]", max_len=128)
            _unique(c["options"], "select option")
        elif c["type"] == "stepper":
            lo, hi = _int(c["min"], p + ".min"), _int(c["max"], p + ".max")
            step = _int(c["step"], p + ".step", 1)
            if lo >= hi or (hi - lo) % step:
                raise AdmissionError(f"{p}: stepper range is not a whole number of steps")
        check_control_value(c, c["value"], p + ".value")
        controls_out.append(c)
    buttons = _items(w["actions"], path + ".actions", 0, 8)
    for i, b in enumerate(buttons):
        p = f"{path}.actions[{i}]"
        _fields(b, p, _BUTTON_KEYS)
        if b["type"] != "ActionButton" or type(b["type"]) is not str:
            raise AdmissionError(f"{p}: unsupported action")
        guard_text(b["label"], p + ".label", max_len=64, chrome=True)
        actions.append(_ident(b["action_id"], p + ".action_id"))
        _target(b["target"], p + ".target")


def admit_document(doc) -> dict:
    """Admit an S1 widget document and return a private snapshot, or raise AdmissionError."""
    snapshot = json.loads(_canonical(doc, as_bytes=False))
    _fields(snapshot, "$", _DOCUMENT_KEYS)
    if snapshot["version"] != DOC_VERSION or snapshot["scope"] != SCOPE:
        raise AdmissionError("$: wrong version or a scope other than #workspace")
    _theme(snapshot["theme"], "$.theme")
    widgets = _items(snapshot["widgets"], "$.widgets", 1, 16)
    actions, controls = [], []
    for i, w in enumerate(widgets):
        path = f"$.widgets[{i}]"
        kind = w.get("type") if type(w) is dict else None
        if type(kind) is not str or kind not in _EXTRA:
            raise AdmissionError(f"{path}: not one of the five S1 archetypes")
        _fields(w, path, _WIDGET_KEYS[kind])
        _ident(w["id"], path + ".id")
        guard_text(w["title"], path + ".title", max_len=128, chrome=True)
        _choice(w["live"], path + ".live", _LIVE)
        if kind == "ComparisonTable":
            _table(w, path, actions)
        elif kind == "DataChart":
            _chart(w, path)
        elif kind == "CitationCard":
            _citation(w, path, actions)
        elif kind == "MediaPreviewCard":
            _media(w, path)
        else:
            _form(w, path, actions, controls)
    _unique((w["id"] for w in widgets), "widget id")
    _unique(actions, "action_id")
    _unique((c["id"] for c in controls), "control id")
    return snapshot


def _pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise AdmissionError("wire: duplicate JSON member")
    return result


def _float(token):
    value = float(token)
    if not math.isfinite(value) or Decimal(token) != Decimal(repr(value)):
        raise AdmissionError("wire: number that does not round-trip")
    return value


def _constant(token):
    raise AdmissionError("wire: non-finite JSON number")


def loads_document(data) -> dict:
    """Parse and admit untrusted UTF-8 wire JSON (duplicate keys and lossy numbers refused)."""
    if type(data) is not bytes and type(data) is not str:
        raise AdmissionError("wire: expected bytes or text")
    try:
        raw = data if type(data) is bytes else data.encode("utf-8")
    except UnicodeEncodeError:
        raise AdmissionError("wire: a lone surrogate, not Unicode text") from None
    if len(raw) > MAX_WIRE_BYTES:
        raise AdmissionError("wire: larger than the transport limit")
    try:
        text = raw.decode("utf-8")
        parsed = json.loads(text, object_pairs_hook=_pairs, parse_float=_float,
                            parse_constant=_constant)
    except AdmissionError:
        raise
    except (ValueError, RecursionError, ArithmeticError):
        # ValueError covers bad UTF-8, bad JSON and an integer past the runtime's digit limit.
        raise AdmissionError("wire: not valid UTF-8 JSON in range") from None
    return admit_document(parsed)


# ---------------------------------------------------------------------------------------------
# Projections. Both admit first; the terminal and desktop readings come from the same values.

def _reading(value, *, ascii_only=True) -> str:
    if value is None:
        return "Unknown"
    if type(value) is bool:
        return "yes" if value else "no"
    if type(value) is str:
        return '"' + escape_text(value, ascii_only=ascii_only).replace('"', '\\"') + '"'
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return str(value)
    return json.dumps(value, allow_nan=False)


def _leaf_values(doc, leaves):
    """Current leaf values: the admitted defaults, then the caller's leaves, each checked per control."""
    controls = {c["id"]: c for w in doc["widgets"] if w["type"] == "DiffAndFormCard" for c in w["controls"]}
    values = {cid: c["value"] for cid, c in controls.items()}
    if leaves is None:
        return values
    if type(leaves) is not dict:
        raise AdmissionError("leaves: expected an object")
    for key, value in leaves.items():
        if type(key) is not str or key not in controls:
            raise AdmissionError("leaves: unknown leaf")
        values[key] = check_control_value(controls[key], value, "leaves." + key)
    return values


def _ordered_rows(w):
    index = [c["id"] for c in w["columns"]].index(w["sort_key"])
    known = [r for r in w["rows"] if r["cells"][index] is not None]
    unknown = [r for r in w["rows"] if r["cells"][index] is None]
    known.sort(key=lambda r: r["cells"][index], reverse=w["direction"] == "desc")
    known.extend(unknown)
    return known


def _bar(value, top, width=20) -> int:
    if value is None or not top:
        return 0
    return round(width * value / top)


def render_plain(doc, leaves=None, *, ascii_only=True) -> str:
    """Terminal projection: every reading as text, every unknown as Unknown, no controls."""
    doc = admit_document(doc)
    values = _leaf_values(doc, leaves)
    out = []
    for w in doc["widgets"]:
        out.append(f"[{w['type']} {w['id']}] {escape_text(w['title'], ascii_only=ascii_only)}")
        if w["type"] == "ComparisonTable":
            out.append(" | ".join(escape_text(c["label"], ascii_only=ascii_only) for c in w["columns"]))
            for r in _ordered_rows(w):
                out.append(" | ".join(_reading(v, ascii_only=ascii_only) for v in r["cells"]))
                # Each row's admitted provenance is put into words through shown_address, like a
                # citation source, so a changed source changes the terminal reading too.
                shown = shown_address(r["provenance"], schemes=("https",), plain_path=True)
                out.append(f"row {r['id']} provenance: {shown}")
        elif w["type"] == "DataChart":
            if w["axis_break_shown"]:
                out.append("(axis does not start at zero)")
            top = max((abs(p["value"]) for p in w["points"] if p["value"] is not None), default=0)
            unit = escape_text(w["unit"], ascii_only=ascii_only)
            for p in w["points"]:
                bar = "#" * _bar(p["value"], top) if w["style"] == "bar" else ""
                out.append(f"{escape_text(p['label'], ascii_only=ascii_only)}: "
                           f"{_reading(p['value'])} {unit} {bar}".rstrip())
        elif w["type"] == "CitationCard":
            out.append(f"claim: {_reading(w['claim'], ascii_only=ascii_only)}")
            out.append(f"source status (widget claim): {w['badge']}")
            # The address is put into words through shown_address (CSL-238): an admitted plain https
            # address reads as given; a query or a path of another kind reads as its set words.
            source = shown_address(w["url"], schemes=("https",), plain_path=True)
            out.append(f"source: {source} published {w['published_at']} retrieved {w['retrieved_at']}")
            out.append(f"quote: {_reading(w['quote'], ascii_only=ascii_only)}")
        elif w["type"] == "MediaPreviewCard":
            out.append(f"{w['media_kind']} {w['artifact_id']} {w['width_px']}x{w['height_px']} "
                       f"sha256={w['sha256']}")
            out.append(f"alt: {_reading(w['alt_text'], ascii_only=ascii_only)}")
            out.append(f"caption: {_reading(w['caption'], ascii_only=ascii_only)}")
        else:
            out.append(f"diff +{w['added_lines']} -{w['removed_lines']} ({w['reversibility']})")
            for c in w["controls"]:
                out.append(f"{escape_text(c['label'], ascii_only=ascii_only)} = "
                           f"{_reading(values[c['id']], ascii_only=ascii_only)}")
            for b in w["actions"]:
                out.append(f"[action {b['action_id']}] {escape_text(b['label'], ascii_only=ascii_only)}")
    return "\n".join(out) + "\n"


def _node(tag, text="", *, attrs=None, aria=None, children=()):
    return {"tag": tag, "textContent": text, "attrs": dict(attrs) if attrs else {},
            "aria": dict(aria) if aria else {}, "scope": SCOPE, "children": list(children)}


def _bound(item):
    t = item["target"]
    return {"data-action": item["action_id"], "data-width": t["width"], "data-height": t["height"]}


def render_desktop(doc, leaves=None) -> list:
    """Desktop projection: inert nodes (tag, textContent, data-* attrs, aria) inside #workspace.

    A select carries its admitted options as ``option`` children, each read like its value, and
    a stepper its ``data-min``, ``data-max`` and ``data-step``, so a client can offer valid edits.
    """
    doc = admit_document(doc)
    values = _leaf_values(doc, leaves)
    nodes = []
    for w in doc["widgets"]:
        kids = [_node("h2", escape_text(w["title"]))]
        if w["type"] == "ComparisonTable":
            head = [_node("th", escape_text(c["label"]), attrs=_bound(c)) for c in w["columns"]]
            # Each row carries its admitted provenance as inert data, as a citation carries its url.
            rows = [_node("tr", children=[_node("td", _reading(v, ascii_only=False)) for v in r["cells"]],
                          attrs={"data-key": r["id"], "data-provenance": r["provenance"]})
                    for r in _ordered_rows(w)]
            kids.append(_node("table", children=[_node("tr", children=head), *rows]))
        elif w["type"] == "DataChart":
            if w["axis_break_shown"]:
                kids.append(_node("p", "(axis does not start at zero)"))
            top = max((abs(p["value"]) for p in w["points"] if p["value"] is not None), default=0)
            unit = escape_text(w["unit"])
            for p in w["points"]:
                attrs = {"data-bar": _bar(p["value"], top)} if w["style"] == "bar" else {}
                kids.append(_node("li", f"{escape_text(p['label'])}: {_reading(p['value'])} {unit}",
                                  attrs=attrs))
        elif w["type"] == "CitationCard":
            kids.append(_node("p", _reading(w["claim"], ascii_only=False)))
            kids.append(_node("p", f"source status (widget claim): {w['badge']}"))
            kids.append(_node("p", f"published {w['published_at']} retrieved {w['retrieved_at']}"))
            kids.append(_node("blockquote", _reading(w["quote"], ascii_only=False), aria={"label": "quote"}))
            kids.append(_node("button", w["url"], attrs={**_bound(w), "type": "button"},
                              aria={"label": "open source"}))
        elif w["type"] == "MediaPreviewCard":
            kids.append(_node("figure", attrs={"data-artifact": w["artifact_id"], "data-sha256": w["sha256"]},
                              aria={"label": escape_text(w["alt_text"])},
                              children=[_node("figcaption", _reading(w["caption"], ascii_only=False))]))
        else:
            kids.append(_node("p", f"diff +{w['added_lines']} -{w['removed_lines']} ({w['reversibility']})"))
            for c in w["controls"]:
                attrs = {**_bound(c), "data-key": c["id"], "data-kind": c["type"]}
                options = []
                if c["type"] == "stepper":
                    attrs.update({"data-min": c["min"], "data-max": c["max"], "data-step": c["step"]})
                elif c["type"] == "select":
                    options = [_node("option", _reading(o, ascii_only=False), attrs={"data-index": j})
                               for j, o in enumerate(c["options"])]
                kids.append(_node("output", _reading(values[c["id"]], ascii_only=False), attrs=attrs,
                                  aria={"label": escape_text(c["label"])}, children=options))
            for b in w["actions"]:
                label = escape_text(b["label"])
                kids.append(_node("button", label, attrs={**_bound(b), "type": "button"},
                                  aria={"label": label}))
        nodes.append(_node("section", attrs={"data-widget": w["id"], "data-type": w["type"]},
                           aria={"live": w["live"]}, children=kids))
    return nodes
