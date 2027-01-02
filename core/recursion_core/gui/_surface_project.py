"""Fast S1 projections, plan lowering, and damage diffing for already-admitted documents.

``workspace_widgets._compile_core`` admits untrusted documents once via ``surface_ir.loads_document``
or ``surface_ir.admit_document``. Operating directly on that fresh private admitted snapshot avoids
redundant ``admit_document`` re-validations, repeated ``json.loads(plan.wire)`` decodes, and
per-command ``json.dumps`` serialization inside ``diff_render_plans`` while remaining bit-for-bit
identical to ``surface_ir`` and ``surface_render_plan``.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import math
import re

from recursion_core.gui import _text_scan
from recursion_core.gui import surface_ir as _ir
from recursion_core.gui import surface_render_plan as _srp
from recursion_core.shown_address import shown_address

__all__ = [
    "admit_document_with_digest",
    "compile_surface_plan_admitted",
    "diff_render_plans_fast",
    "render_desktop_admitted",
    "render_plain_admitted",
]

# Fast prefilter matching any leading word of surface_ir.S0_PHRASES on lowercased ASCII text.
_S0_HINT_RE = re.compile(r"approved|air|confined|host|sandboxed|trusted|s0")
# Printable ASCII excluding '<' (0x3C), '>' (0x3E), and '\' (0x5C): surface_render_plan.text_span is identity.
_SAFE_SPAN_RE = re.compile(r"\A[\x20-\x3B\x3D\x3F-\x5B\x5D-\x7E]*\Z")

_CANON_ENCODE = json.JSONEncoder(
    sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
).encode
_ASCII_CANON_ENCODE = json.JSONEncoder(
    sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"),
).encode
_DOC_TOP_KEYS = frozenset({"version", "scope", "theme", "widgets"})
_TABLE_COL_KEYS = frozenset({"id", "label", "kind", "action_id", "target"})
_TABLE_ROW_KEYS = frozenset({"id", "cells", "provenance"})
_TABLE_DIRS = frozenset({"asc", "desc"})
_TARGET_KEYS = frozenset({"width", "height"})


@lru_cache(maxsize=32)
def _metrics_cached(dpr_milli: int):
    return _srp._Metrics(dpr_milli)


@lru_cache(maxsize=64)
def _validate_theme_tuple(
    bg: str, text: str, large_text: str, ui: str, large_pt: int, large_bold: bool,
) -> bool:
    _ir._theme(
        {
            "background": bg, "text": text, "large_text": large_text,
            "ui": ui, "large_pt": large_pt, "large_bold": large_bold,
        },
        "$.theme",
    )
    return True


@lru_cache(maxsize=256)
def _validate_url_cached(url: str) -> bool:
    _ir.validate_url(url, "url")
    return True


def _guard_text_fast(value, path: str, *, max_len: int = 1024, allow_empty: bool = False, chrome: bool = False):
    if type(value) is not str:
        raise _ir.AdmissionError(f"{path}: expected text")
    n = len(value)
    if n > max_len or (not allow_empty and n == 0):
        raise _ir.AdmissionError(f"{path}: text length outside 1..{max_len}")
    if _text_scan.PRINTABLE_ASCII.fullmatch(value) is None:
        return _ir.guard_text(value, path, max_len=max_len, allow_empty=allow_empty, chrome=chrome)
    folded = value.lower()
    if _ir._UNSAFE.search(folded):
        raise _ir.AdmissionError(f"{path}: markup or script text")
    if n and not value.strip(" "):
        raise _ir.AdmissionError(f"{path}: text with nothing visible")
    if chrome and _S0_HINT_RE.search(folded) is not None and _ir._s0_words(folded):
        raise _ir.AdmissionError(f"{path}: S0 host chrome word in an S1 slot")
    return value


def _table_fast(w: dict, path: str, actions: list) -> None:
    columns = _ir._items(w["columns"], path + ".columns", 1, 16)
    col_ids: list[str] = []
    for i, col in enumerate(columns):
        p = f"{path}.columns[{i}]"
        _ir._fields(col, p, _TABLE_COL_KEYS)
        cid = _ir._ident(col["id"], p + ".id")
        col_ids.append(cid)
        _guard_text_fast(col["label"], p + ".label", max_len=64, chrome=True)
        _ir._choice(col["kind"], p + ".kind", _ir._COLUMN_KINDS)
        actions.append(_ir._ident(col["action_id"], p + ".action_id"))
        tgt = col["target"]
        _ir._fields(tgt, p + ".target", _TARGET_KEYS)
        _ir._int(tgt["width"], p + ".target.width", _ir.TARGET_MIN, _ir.TARGET_MAX)
        _ir._int(tgt["height"], p + ".target.height", _ir.TARGET_MIN, _ir.TARGET_MAX)
    if len(col_ids) != len(set(col_ids)):
        raise _ir.AdmissionError("duplicate column id")
    if type(w["sort_key"]) is not str or w["sort_key"] not in col_ids:
        raise _ir.AdmissionError(f"{path}.sort_key: names no column")
    _ir._choice(w["direction"], path + ".direction", _TABLE_DIRS)
    rows = _ir._items(w["rows"], path + ".rows", 1, 64)
    ncols = len(columns)
    row_ids: list[str] = []
    for i, row in enumerate(rows):
        p = f"{path}.rows[{i}]"
        _ir._fields(row, p, _TABLE_ROW_KEYS)
        row_ids.append(_ir._ident(row["id"], p + ".id"))
        prov = row["provenance"]
        if type(prov) is str and len(prov) <= 256 and "?" not in prov and "@" not in prov:
            try:
                _validate_url_cached(prov)
            except _ir.AdmissionError:
                _ir.validate_url(prov, p + ".provenance")
        else:
            _ir.validate_url(prov, p + ".provenance")
        cells = _ir._items(row["cells"], p + ".cells", ncols, ncols)
        for j, (col, cell) in enumerate(zip(columns, cells)):
            if cell is None:
                continue
            kind = col["kind"]
            if kind == "number":
                _ir._number(cell, f"{p}.cells[{j}]")
            elif kind == "boolean":
                _ir._bool(cell, f"{p}.cells[{j}]")
            else:
                _guard_text_fast(cell, f"{p}.cells[{j}]", max_len=256)
    if len(row_ids) != len(set(row_ids)):
        raise _ir.AdmissionError("duplicate row id")


class _BudgetWalker:
    """Zero-closure, cycle-free single-pass S1 budget/type validator and deep copier."""

    __slots__ = ("budget", "nodes")

    def __init__(self) -> None:
        self.nodes = 0
        self.budget = 0

    def walk(self, value, depth: int):
        max_depth = _ir.MAX_DEPTH
        max_nodes = _ir.MAX_NODES
        max_bytes = _ir.MAX_BYTES
        max_int = _ir.MAX_INT
        isfinite = math.isfinite
        admission_err = _ir.AdmissionError
        if depth > max_depth:
            raise admission_err("document: nesting deeper than the S1 limit")
        t = type(value)
        if t is dict:
            self.nodes += 1
            if self.nodes > max_nodes or len(value) > max_bytes:
                raise admission_err("document: more nodes than the S1 limit")
            self.budget += 1
            if self.budget > max_bytes:
                raise admission_err("document: larger than the S1 byte limit")
            nd = depth + 1
            too_deep = nd > max_depth
            out = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise admission_err("document: a key that is not exact text")
                self.budget += len(key)
                if self.budget > max_bytes:
                    raise admission_err("document: larger than the S1 byte limit")
                if too_deep:
                    raise admission_err("document: nesting deeper than the S1 limit")
                ti = type(item)
                if ti is str:
                    self.budget += len(item) + 1
                elif ti is int:
                    if item > max_int or item < -max_int:
                        raise admission_err("document: integer outside the exact JSON range")
                    self.budget += 1
                elif item is None or ti is bool:
                    self.budget += 1
                elif ti is dict or ti is list:
                    out[key] = self.walk(item, nd)
                    continue
                elif ti is float:
                    if not isfinite(item):
                        raise admission_err("document: non-finite number")
                    self.budget += 1
                else:
                    raise admission_err("document: a value that is not an exact JSON type")
                if self.budget > max_bytes:
                    raise admission_err("document: larger than the S1 byte limit")
                out[key] = item
            return out
        if t is list:
            self.nodes += 1
            if self.nodes > max_nodes or len(value) > max_bytes:
                raise admission_err("document: more nodes than the S1 limit")
            self.budget += 1
            if self.budget > max_bytes:
                raise admission_err("document: larger than the S1 byte limit")
            nd = depth + 1
            if nd > max_depth and value:
                raise admission_err("document: nesting deeper than the S1 limit")
            out_list = []
            append = out_list.append
            for item in value:
                ti = type(item)
                if ti is str:
                    self.budget += len(item) + 1
                elif ti is int:
                    if item > max_int or item < -max_int:
                        raise admission_err("document: integer outside the exact JSON range")
                    self.budget += 1
                elif item is None or ti is bool:
                    self.budget += 1
                elif ti is dict or ti is list:
                    append(self.walk(item, nd))
                    continue
                elif ti is float:
                    if not isfinite(item):
                        raise admission_err("document: non-finite number")
                    self.budget += 1
                else:
                    raise admission_err("document: a value that is not an exact JSON type")
                if self.budget > max_bytes:
                    raise admission_err("document: larger than the S1 byte limit")
                append(item)
            return out_list
        if t is str:
            self.budget += len(value) + 1
        elif t is int:
            if value > max_int or value < -max_int:
                raise admission_err("document: integer outside the exact JSON range")
            self.budget += 1
        elif t is float:
            if not isfinite(value):
                raise admission_err("document: non-finite number")
            self.budget += 1
        elif value is None or t is bool:
            self.budget += 1
        else:
            raise admission_err("document: a value that is not an exact JSON type")
        if self.budget > max_bytes:
            raise admission_err("document: larger than the S1 byte limit")
        return value


def _validate_and_copy(doc) -> tuple[object, bytes]:
    """Single-pass S1 budget/type validation + private copy + canonical UTF-8 bytes (no json.loads roundtrip)."""
    snapshot = _BudgetWalker().walk(doc, 1)
    try:
        data = _CANON_ENCODE(snapshot).encode("utf-8")
    except UnicodeEncodeError:
        raise _ir.AdmissionError("document: a lone surrogate, not Unicode text") from None
    if len(data) > _ir.MAX_BYTES:
        raise _ir.AdmissionError("document: larger than the S1 byte limit")
    return snapshot, data


def _fast_text_span(value) -> str:
    if type(value) is str and _SAFE_SPAN_RE.match(value) is not None:
        return value
    return _srp.text_span(value)


class _FastCard(_srp._Card):
    """``surface_render_plan._Card`` using C-speed ASCII ``_fast_text_span`` with identical output."""

    def run(self, text, x=None, width=None, color="text", size=None, height=None):
        m = self.m
        x = m.pad if x is None else x
        width = self.inner if width is None else width
        span = _fast_text_span(text)
        span = span[:min(_srp.MAX_RUN_CHARS, max(0, width // m.char))]
        height = m.line if height is None else height
        if span:
            self.items.append(("text_run", [x, self.y, len(span) * m.char, height], color,
                               {"text": span, "size": m.body if size is None else size}))

    def wrapped(self, text):
        span = _fast_text_span(text)
        per = min(_srp.MAX_RUN_CHARS, max(1, self.inner // self.m.char))
        lines = [span[i:i + per] for i in range(0, len(span), per)] or [""]
        if len(lines) > _srp.MAX_WRAP_LINES:
            lines = lines[:_srp.MAX_WRAP_LINES]
            lines[-1] = lines[-1][:max(0, per - 3)] + "..."
        for line in lines:
            self._raw_run(line)
            self.y += self.m.line


def _layout_fast(w, width, m, theme):
    card = _FastCard(w, width, m, theme)
    card.run(w["title"], size=m.head, height=m.title)
    card.y += m.title
    kind = w["type"]
    if kind == "ComparisonTable":
        _srp._layout_table(card, w)
    elif kind == "DataChart":
        _srp._layout_chart(card, w)
    elif kind == "CitationCard":
        card.wrapped("claim: " + w["claim"])
        card.line("source status (widget claim): " + w["badge"])
        card.wrapped("source: " + shown_address(w["url"], schemes=("https",), plain_path=True))
        card.wrapped(f"published {w['published_at']} retrieved {w['retrieved_at']}")
        if w["quote"] is not None:
            card.wrapped("quote: " + w["quote"])
    elif kind == "MediaPreviewCard":
        card.line(f"{w['media_kind']} {w['artifact_id']} {w['width_px']}x{w['height_px']}")
        box_w = min(card.inner, m.preview)
        box_h = max(1, min(m.preview, box_w * w["height_px"] // w["width_px"]))
        if box_w:
            card.items.append(("fill_rect", [m.pad, card.y, box_w, box_h], "ui", {}))
        card.y += box_h + m.inset
        card.wrapped("alt: " + w["alt_text"])
        if w["caption"] is not None:
            card.wrapped("caption: " + w["caption"])
        card.line("sha256 " + w["sha256"][:16])
    else:
        added, removed = w["added_lines"], w["removed_lines"]
        total = added + removed
        added_w = card.inner * added // total if total else 0
        if card.inner:
            card.items.append(("diff_row", [m.pad, card.y, card.inner, max(1, m.line - m.inset)], "text",
                               {"added": added, "removed": removed, "added_w": added_w, "alt_color": "ui"}))
        card.y += m.line
        card.line(f"diff +{added} -{removed} ({w['reversibility']})")
        for c in w["controls"]:
            card.line(c["label"] + " = " + _srp._reading(c["value"]))
        for b in w["actions"]:
            card.line("action: " + b["label"])
    height = card.y + m.pad
    items = [("stroke_rect", [0, 0, width, height], "ui", {"line": m.stroke})] + card.items
    return height, items


def _fast_escape(text: str, *, ascii_only: bool = False) -> str:
    if _text_scan.CLEAN_ASCII.fullmatch(text) is not None:
        return text
    return _ir.escape_text(text, ascii_only=ascii_only)


def _fast_reading(value, *, ascii_only: bool = True) -> str:
    if value is None:
        return "Unknown"
    t = type(value)
    if t is bool:
        return "yes" if value else "no"
    if t is str:
        return '"' + _fast_escape(value, ascii_only=ascii_only).replace('"', '\\"') + '"'
    if t is int:
        return str(value)
    return json.dumps(value, allow_nan=False)


def _admitted_doc_digest(snapshot: dict) -> str:
    """Bit-identical ``surface_ir.document_digest`` without repeating ``_budget`` on an admitted snapshot."""
    return hashlib.sha256(_CANON_ENCODE(snapshot).encode("utf-8")).hexdigest()


def admit_document_with_digest(doc) -> tuple[dict, str]:
    """Admit ``doc`` via ``surface_ir`` rules and return ``(snapshot, doc_digest)`` with one ``canonical_bytes``."""
    if type(doc) is bytes or type(doc) is str:
        snapshot = _ir.loads_document(doc)
        return snapshot, _admitted_doc_digest(snapshot)
    snapshot, raw = _validate_and_copy(doc)
    _ir._fields(snapshot, "$", _DOC_TOP_KEYS)
    if snapshot["version"] != _ir.DOC_VERSION or snapshot["scope"] != _ir.SCOPE:
        raise _ir.AdmissionError("$: wrong version or a scope other than #workspace")
    theme = snapshot["theme"]
    if type(theme) is dict and theme.keys() == _ir._THEME_KEYS:
        bg, txt, ltxt, ui_c, lpt, lbold = (
            theme["background"], theme["text"], theme["large_text"],
            theme["ui"], theme["large_pt"], theme["large_bold"],
        )
        if (type(bg) is str and type(txt) is str and type(ltxt) is str and type(ui_c) is str
                and type(lpt) is int and type(lbold) is bool):
            _validate_theme_tuple(bg, txt, ltxt, ui_c, lpt, lbold)
        else:
            _ir._theme(theme, "$.theme")
    else:
        _ir._theme(theme, "$.theme")
    widgets = _ir._items(snapshot["widgets"], "$.widgets", 1, 16)
    actions, controls = [], []
    for i, w in enumerate(widgets):
        path = f"$.widgets[{i}]"
        kind = w.get("type") if type(w) is dict else None
        if type(kind) is not str or kind not in _ir._EXTRA:
            raise _ir.AdmissionError(f"{path}: not one of the five S1 archetypes")
        _ir._fields(w, path, _ir._BASE | _ir._EXTRA[kind])
        _ir._ident(w["id"], path + ".id")
        _guard_text_fast(w["title"], path + ".title", max_len=128, chrome=True)
        _ir._choice(w["live"], path + ".live", _ir._LIVE)
        if kind == "ComparisonTable":
            _table_fast(w, path, actions)
        elif kind == "DataChart":
            _ir._chart(w, path)
        elif kind == "CitationCard":
            _ir._citation(w, path, actions)
        elif kind == "MediaPreviewCard":
            _ir._media(w, path)
        else:
            _ir._form(w, path, actions, controls)
    _ir._unique((w["id"] for w in widgets), "widget id")
    _ir._unique(actions, "action_id")
    _ir._unique((c["id"] for c in controls), "control id")
    return snapshot, hashlib.sha256(raw).hexdigest()


def _cmd_key(cmd: dict) -> tuple:
    """Injective hashable key for a draw command (matches ``_canonical(cmd)`` equality)."""
    kind = cmd["kind"]
    base = (
        kind,
        cmd["layer"],
        cmd["z"],
        cmd["widget"],
        tuple(cmd["rect"]),
        tuple(cmd["scissor"]),
        cmd["color"],
    )
    if kind == "fill_rect":
        return base
    if kind == "stroke_rect":
        return (*base, cmd["line"])
    if kind == "text_run":
        return (*base, cmd["text"], cmd["size"])
    if kind == "bar_series":
        return (*base, tuple(tuple(b) for b in cmd["bars"]), cmd["style"])
    return (*base, cmd["added"], cmd["removed"], cmd["added_w"], cmd["alt_color"])


def render_plain_admitted(doc: dict, leaves=None, *, ascii_only: bool = True) -> str:
    """Terminal projection of a snapshot already returned by ``surface_ir.admit_document``."""
    values = _ir._leaf_values(doc, leaves)
    out: list[str] = []
    for w in doc["widgets"]:
        out.append(f"[{w['type']} {w['id']}] {_fast_escape(w['title'], ascii_only=ascii_only)}")
        kind = w["type"]
        if kind == "ComparisonTable":
            out.append(" | ".join(_fast_escape(c["label"], ascii_only=ascii_only) for c in w["columns"]))
            for r in _ir._ordered_rows(w):
                out.append(" | ".join(_fast_reading(v, ascii_only=ascii_only) for v in r["cells"]))
                shown = shown_address(r["provenance"], schemes=("https",), plain_path=True)
                out.append(f"row {r['id']} provenance: {shown}")
        elif kind == "DataChart":
            if w["axis_break_shown"]:
                out.append("(axis does not start at zero)")
            top = max((abs(p["value"]) for p in w["points"] if p["value"] is not None), default=0)
            unit = _fast_escape(w["unit"], ascii_only=ascii_only)
            for p in w["points"]:
                bar = "#" * _ir._bar(p["value"], top) if w["style"] == "bar" else ""
                out.append(f"{_fast_escape(p['label'], ascii_only=ascii_only)}: "
                           f"{_fast_reading(p['value'])} {unit} {bar}".rstrip())
        elif kind == "CitationCard":
            out.append(f"claim: {_fast_reading(w['claim'], ascii_only=ascii_only)}")
            out.append(f"source status (widget claim): {w['badge']}")
            source = shown_address(w["url"], schemes=("https",), plain_path=True)
            out.append(f"source: {source} published {w['published_at']} retrieved {w['retrieved_at']}")
            out.append(f"quote: {_fast_reading(w['quote'], ascii_only=ascii_only)}")
        elif kind == "MediaPreviewCard":
            out.append(f"{w['media_kind']} {w['artifact_id']} {w['width_px']}x{w['height_px']} "
                       f"sha256={w['sha256']}")
            out.append(f"alt: {_fast_reading(w['alt_text'], ascii_only=ascii_only)}")
            out.append(f"caption: {_fast_reading(w['caption'], ascii_only=ascii_only)}")
        else:
            out.append(f"diff +{w['added_lines']} -{w['removed_lines']} ({w['reversibility']})")
            for c in w["controls"]:
                out.append(f"{_fast_escape(c['label'], ascii_only=ascii_only)} = "
                           f"{_fast_reading(values[c['id']], ascii_only=ascii_only)}")
            for b in w["actions"]:
                out.append(f"[action {b['action_id']}] {_fast_escape(b['label'], ascii_only=ascii_only)}")
    return "\n".join(out) + "\n"


def render_desktop_admitted(doc: dict, leaves=None) -> list:
    """Desktop projection of a snapshot already returned by ``surface_ir.admit_document``."""
    values = _ir._leaf_values(doc, leaves)
    nodes: list[dict] = []
    for w in doc["widgets"]:
        kids = [_ir._node("h2", _fast_escape(w["title"]))]
        kind = w["type"]
        if kind == "ComparisonTable":
            head = [_ir._node("th", _fast_escape(c["label"]), attrs=_ir._bound(c)) for c in w["columns"]]
            rows = [_ir._node("tr", children=[_ir._node("td", _fast_reading(v, ascii_only=False)) for v in r["cells"]],
                              attrs={"data-key": r["id"], "data-provenance": r["provenance"]})
                    for r in _ir._ordered_rows(w)]
            kids.append(_ir._node("table", children=[_ir._node("tr", children=head), *rows]))
        elif kind == "DataChart":
            if w["axis_break_shown"]:
                kids.append(_ir._node("p", "(axis does not start at zero)"))
            top = max((abs(p["value"]) for p in w["points"] if p["value"] is not None), default=0)
            for p in w["points"]:
                attrs = {"data-bar": _ir._bar(p["value"], top)} if w["style"] == "bar" else {}
                kids.append(_ir._node("li", f"{_fast_escape(p['label'])}: {_fast_reading(p['value'])} "
                                            f"{_fast_escape(w['unit'])}", attrs=attrs))
        elif kind == "CitationCard":
            kids.append(_ir._node("p", _fast_reading(w["claim"], ascii_only=False)))
            kids.append(_ir._node("p", f"source status (widget claim): {w['badge']}"))
            kids.append(_ir._node("p", f"published {w['published_at']} retrieved {w['retrieved_at']}"))
            kids.append(_ir._node("blockquote", _fast_reading(w["quote"], ascii_only=False), aria={"label": "quote"}))
            kids.append(_ir._node("button", w["url"], attrs={**_ir._bound(w), "type": "button"},
                                  aria={"label": "open source"}))
        elif kind == "MediaPreviewCard":
            kids.append(_ir._node("figure", attrs={"data-artifact": w["artifact_id"], "data-sha256": w["sha256"]},
                                  aria={"label": _fast_escape(w["alt_text"])},
                                  children=[_ir._node("figcaption", _fast_reading(w["caption"], ascii_only=False))]))
        else:
            kids.append(_ir._node("p", f"diff +{w['added_lines']} -{w['removed_lines']} ({w['reversibility']})"))
            for c in w["controls"]:
                attrs = {**_ir._bound(c), "data-key": c["id"], "data-kind": c["type"]}
                options = []
                if c["type"] == "stepper":
                    attrs.update({"data-min": c["min"], "data-max": c["max"], "data-step": c["step"]})
                elif c["type"] == "select":
                    options = [_ir._node("option", _fast_reading(o, ascii_only=False), attrs={"data-index": j})
                               for j, o in enumerate(c["options"])]
                kids.append(_ir._node("output", _fast_reading(values[c["id"]], ascii_only=False), attrs=attrs,
                                      aria={"label": _fast_escape(c["label"])}, children=options))
            for b in w["actions"]:
                kids.append(_ir._node("button", _fast_escape(b["label"]), attrs={**_ir._bound(b), "type": "button"},
                                      aria={"label": _fast_escape(b["label"])}))
        nodes.append(_ir._node("section", attrs={"data-widget": w["id"], "data-type": w["type"]},
                               aria={"live": w["live"]}, children=kids))
    return nodes


class _FastEmitter:
    """Bit-identical ``surface_render_plan._Emitter`` avoiding per-command ``.lower()`` and helper calls."""

    __slots__ = ("commands", "text_runs", "theme_lower")

    def __init__(self, theme: dict) -> None:
        self.theme_lower = {k: v.lower() for k, v in theme.items() if type(v) is str}
        self.commands: list[dict] = []
        self.text_runs = 0

    def add(self, kind, layer, widget, rect, scissor, color, extra) -> None:
        cmds = self.commands
        if len(cmds) >= _srp.MAX_DRAW_COMMANDS:
            raise _srp.RenderPlanRefused("TOO_MANY_COMMANDS")
        if kind == "text_run":
            if self.text_runs >= _srp.MAX_TEXT_RUNS:
                raise _srp.RenderPlanRefused("TOO_MANY_TEXT_RUNS")
            self.text_runs += 1
        cmd = {
            "kind": kind, "layer": layer, "z": _srp.LAYER_ORDER[layer], "widget": widget,
            "rect": rect, "scissor": scissor, "color": self.theme_lower[color],
        }
        if extra:
            cmd.update(extra)
        cmds.append(cmd)

    def place(self, layer, widget, items, ox: int, oy: int, scissor: list[int]) -> None:
        sx, sy, sw, sh = scissor
        sx2, sy2 = sx + sw, sy + sh
        z = _srp.LAYER_ORDER[layer]
        theme_lower = self.theme_lower
        cmds = self.commands
        max_cmds, max_runs = _srp.MAX_DRAW_COMMANDS, _srp.MAX_TEXT_RUNS
        for kind, rel, color, extra in items:
            rx, ry, rw, rh = rel[0] + ox, rel[1] + oy, rel[2], rel[3]
            if kind == "text_run" or kind == "diff_row":
                if not (rx >= sx and ry >= sy and rx + rw <= sx2 and ry + rh <= sy2) or not rw or not rh:
                    continue
                rect = [rx, ry, rw, rh]
            else:
                x0 = rx if rx > sx else sx
                y0 = ry if ry > sy else sy
                x1 = rx + rw if rx + rw < sx2 else sx2
                y1 = ry + rh if ry + rh < sy2 else sy2
                if x1 <= x0 or y1 <= y0:
                    continue
                rect = [x0, y0, x1 - x0, y1 - y0]
            if kind == "bar_series":
                rx0, ry0, rw0, rh0 = rect
                rx1, ry1 = rx0 + rw0, ry0 + rh0
                bars = []
                for b in extra["bars"]:
                    bx, by = b[0] + ox, b[1] + oy
                    bx0 = bx if bx > rx0 else rx0
                    by0 = by if by > ry0 else ry0
                    bx1 = bx + b[2] if bx + b[2] < rx1 else rx1
                    by1 = by + b[3] if by + b[3] < ry1 else ry1
                    if bx1 > bx0 and by1 > by0:
                        bars.append([bx0, by0, bx1 - bx0, by1 - by0])
                if not bars:
                    continue
                if len(cmds) >= max_cmds:
                    raise _srp.RenderPlanRefused("TOO_MANY_COMMANDS")
                cmds.append({
                    "kind": "bar_series", "layer": layer, "z": z, "widget": widget,
                    "rect": rect, "scissor": [sx, sy, sw, sh], "color": theme_lower[color],
                    "bars": bars, "style": extra["style"],
                })
                continue
            if len(cmds) >= max_cmds:
                raise _srp.RenderPlanRefused("TOO_MANY_COMMANDS")
            if kind == "text_run":
                if self.text_runs >= max_runs:
                    raise _srp.RenderPlanRefused("TOO_MANY_TEXT_RUNS")
                self.text_runs += 1
                cmds.append({
                    "kind": "text_run", "layer": layer, "z": z, "widget": widget,
                    "rect": rect, "scissor": [sx, sy, sw, sh], "color": theme_lower[color],
                    "text": extra["text"], "size": extra["size"],
                })
            elif kind == "diff_row":
                cmds.append({
                    "kind": "diff_row", "layer": layer, "z": z, "widget": widget,
                    "rect": rect, "scissor": [sx, sy, sw, sh], "color": theme_lower[color],
                    "added": extra["added"], "removed": extra["removed"],
                    "added_w": extra["added_w"], "alt_color": theme_lower[extra["alt_color"]],
                })
            else:
                cmd = {
                    "kind": kind, "layer": layer, "z": z, "widget": widget,
                    "rect": rect, "scissor": [sx, sy, sw, sh], "color": theme_lower[color],
                }
                if extra:
                    cmd.update(extra)
                cmds.append(cmd)


def compile_surface_plan_admitted(
    snapshot: dict, viewport: _srp.Viewport, *, target: str = "canvas2d", scroll_y: int = 0,
    doc_digest: str | None = None,
) -> tuple[_srp.RenderPlan, dict, tuple[tuple[tuple, tuple[int, int, int, int]], ...]]:
    """Lower an already-admitted snapshot into ``(RenderPlan, body_dict, keyed_cmds)``."""
    if type(viewport) is not _srp.Viewport:
        raise _srp.RenderPlanRefused("INVALID_VIEWPORT")
    if type(target) is not str or target not in _srp.TARGETS:
        raise _srp.RenderPlanRefused("UNKNOWN_TARGET")
    if not _srp._exact_int(scroll_y, 0, _srp.MAX_SCROLL):
        raise _srp.RenderPlanRefused("INVALID_ARGUMENT")
    if doc_digest is not None and (type(doc_digest) is not str or not _srp._HEX64.fullmatch(doc_digest)):
        raise _srp.RenderPlanRefused("INVALID_ARGUMENT")
    widgets = snapshot["widgets"]
    theme = snapshot["theme"]
    m = _metrics_cached(viewport.dpr_milli)
    vw, vh = viewport.width, viewport.height
    full = [0, 0, vw, vh]
    card_w = max(0, vw - 2 * m.pad)
    laid = [(w, *_layout_fast(w, card_w, m, theme)) for w in widgets]

    flow_region = [0, 0, vw, vh]
    content_h = sum(h + m.gap for _, h, _ in laid) + m.gap
    max_scroll = max(0, content_h - vh)
    scroll = min(scroll_y, max_scroll)

    out = _FastEmitter(theme)
    out.add("fill_rect", "chrome", "", list(full), list(full), "background", {})
    y = m.gap - scroll
    for w, h, items in laid:
        if y < vh and y + h > 0:
            sx = min(max(m.pad, 0), vw)
            sy = min(max(y, 0), vh)
            sx2 = max(min(m.pad + card_w, vw), sx)
            sy2 = max(min(y + h, vh), sy)
            out.place("transcript", w["id"], items, m.pad, y, [sx, sy, sx2 - sx, sy2 - sy])
        y += h + m.gap
    if max_scroll and vh:
        thumb = max(min(m.line, vh), vh * vh // content_h)
        ty = (vh - thumb) * scroll // max_scroll
        rect = _srp._clamp([vw - m.bar, ty, m.bar, thumb], flow_region)
        if rect[2] and rect[3]:
            out.add("fill_rect", "overlays", "", rect, list(flow_region), "ui", {})

    commands = sorted(out.commands, key=_srp._paint_key)
    ops = sum(_srp._op_cost(c) for c in commands)
    resolved_doc_digest = _admitted_doc_digest(snapshot) if doc_digest is None else doc_digest
    counts = {"commands": len(commands), "text_runs": out.text_runs}
    fits = ops <= _srp.OPS_BUDGET_120HZ
    vp_dict = {"width": vw, "height": vh, "dpr_milli": viewport.dpr_milli}
    layers_list = list(_srp.LAYERS)
    # Keys strictly before "plan_digest" vs strictly after "plan_digest" in canonical sorted JSON:
    # avoids serializing commands twice and formats the 5-key scalar tail directly in ASCII.
    prefix_bytes = _ASCII_CANON_ENCODE({
        "commands": commands, "counts": counts, "doc_digest": resolved_doc_digest,
        "estimated_ops": ops, "fits_120hz_budget": fits, "layers": layers_list, "pinned": [],
    }).encode("ascii")[:-1]
    tail_bytes = (
        f'"schema":"{_srp.SCHEMA}","scroll_y":{scroll},"stop_epoch":0,"target":"{target}",'
        f'"viewport":{{"dpr_milli":{viewport.dpr_milli},"height":{vh},"width":{vw}}}}}'
    ).encode("ascii")
    digest = hashlib.sha256(prefix_bytes + b"," + tail_bytes).hexdigest()
    wire = prefix_bytes + b',"plan_digest":"' + digest.encode("ascii") + b'",' + tail_bytes
    if len(wire) > _srp.MAX_PLAN_BYTES:
        raise _srp.RenderPlanRefused("PLAN_TOO_LARGE")
    body = {
        "schema": _srp.SCHEMA, "target": target, "viewport": vp_dict,
        "stop_epoch": 0, "scroll_y": scroll, "doc_digest": resolved_doc_digest,
        "pinned": [], "layers": layers_list, "commands": commands,
        "counts": counts, "estimated_ops": ops, "fits_120hz_budget": fits, "plan_digest": digest,
    }
    plan = _srp.RenderPlan(
        wire, digest, target, viewport, 0, scroll, len(commands), out.text_runs, ops, fits,
    )
    keyed = tuple((_cmd_key(c), tuple(c["rect"])) for c in commands)
    return plan, body, keyed


def _make_patch(full, reason, regions, width, height, prev_digest, curr_digest):
    return _srp.DamagePatch(
        full, reason, tuple(tuple(r) for r in regions), width, height, prev_digest, curr_digest,
    )


def diff_render_plans_fast(
    prev: _srp.RenderPlan | None,
    prev_keyed: tuple[tuple[tuple, tuple[int, int, int, int]], ...] | None,
    curr: _srp.RenderPlan,
    curr_keyed: tuple[tuple[tuple, tuple[int, int, int, int]], ...],
    *,
    max_regions: int = _srp.MAX_SCISSOR_REGIONS,
) -> _srp.DamagePatch:
    """Bit-identical ``diff_render_plans`` using pre-keyed commands (zero JSON re-parsing or closures)."""
    if prev is not None and prev_keyed is None:
        return _srp.diff_render_plans(prev, curr, max_regions=max_regions)
    if type(curr) is not _srp.RenderPlan or (prev is not None and type(prev) is not _srp.RenderPlan):
        raise _srp.RenderPlanRefused("INVALID_PLAN")
    if not _srp._exact_int(max_regions, 1, _srp.MAX_SCISSOR_REGIONS):
        raise _srp.RenderPlanRefused("INVALID_ARGUMENT")
    width, height = curr.viewport.width, curr.viewport.height
    prev_digest = None if prev is None else prev.plan_digest
    curr_digest = curr.plan_digest
    reason = _srp._full_reason(prev, curr)
    if reason is not None:
        return _make_patch(True, reason, [(0, 0, width, height)], width, height, prev_digest, curr_digest)
    assert prev_keyed is not None
    n = len(prev_keyed)
    if n == len(curr_keyed):
        mismatched = [i for i in range(n) if prev_keyed[i][0] != curr_keyed[i][0]]
        if not mismatched:
            return _make_patch(False, "none", [], width, height, prev_digest, curr_digest)
        if len(mismatched) <= 4:
            p_mis = {prev_keyed[i][0] for i in mismatched}
            c_mis = {curr_keyed[i][0] for i in mismatched}
            if p_mis.isdisjoint(c_mis):
                mis_set = set(mismatched)
                overlap = False
                for j in range(n):
                    if j not in mis_set:
                        kj = prev_keyed[j][0]
                        if kj in p_mis or kj in c_mis:
                            overlap = True
                            break
                if not overlap:
                    bounds = [0, 0, width, height]
                    clamped = [_srp._clamp(prev_keyed[i][1], bounds) for i in mismatched]
                    clamped.extend(_srp._clamp(curr_keyed[i][1], bounds) for i in mismatched)
                    return _make_patch(
                        False, "damage", _srp._coalesce(clamped, max_regions, height),
                        width, height, prev_digest, curr_digest,
                    )
    budget: dict[tuple, int] = {}
    for key, _ in curr_keyed:
        budget[key] = budget.get(key, 0) + 1
    common_old: list[tuple] = []
    dirty: list[tuple[int, int, int, int]] = []
    for key, rect in prev_keyed:
        if budget.get(key, 0):
            budget[key] -= 1
            common_old.append(key)
        else:
            dirty.append(rect)
    budget = {}
    for key, _ in prev_keyed:
        budget[key] = budget.get(key, 0) + 1
    common_new: list[tuple] = []
    for key, rect in curr_keyed:
        if budget.get(key, 0):
            budget[key] -= 1
            common_new.append(key)
        else:
            dirty.append(rect)
    if common_old != common_new:
        return _make_patch(True, "order", [(0, 0, width, height)], width, height, prev_digest, curr_digest)
    if not dirty:
        return _make_patch(False, "none", [], width, height, prev_digest, curr_digest)
    bounds = [0, 0, width, height]
    clamped = [_srp._clamp(r, bounds) for r in dirty]
    return _make_patch(
        False, "damage", _srp._coalesce(clamped, max_regions, height),
        width, height, prev_digest, curr_digest,
    )
