"""Desktop render plans for admitted S1 surfaces: a bounded, deterministic draw-command list.

``compile_surface_plan`` admits an S1 widget document through ``surface_ir.admit_document`` and
lowers it into a plain list of typed draw commands (``fill_rect``, ``stroke_rect``, ``text_run``,
``bar_series``, ``diff_row``) that a WebGPU or Canvas2D client paints in list order. Nothing in a
plan is markup, script, a style sheet, a URL the client fetches or an action binding: the plan is
inert geometry, colors from the admitted theme and ASCII text that has passed
``tui.sanitize.sanitize``. S0 host chrome (the approval sheet, Stop, trust badges) is never drawn
from a plan; an ActionButton reads as an inert label and its approval stays with the host.

Geometry is integer only. Layout sizes are CSS pixels scaled by ``dpr_milli`` with floor
division, chart bars are scaled with exact fractions, so a plan is the same bytes on every
platform and runtime. Every rect and scissor lies inside ``[0..width] x [0..height]`` with a
non-negative width and height. Commands are sorted into four painter layers
(``chrome`` < ``transcript`` < ``pins`` < ``overlays``); the ``chrome`` layer is the workspace
backdrop inside ``#workspace``, not S0 chrome.

``diff_render_plans`` returns the damage between two plans as at most ``max_regions`` (8 by
default) non-overlapping scissor rects, or a full repaint when there is no previous plan, or the
viewport, DPR, target or Stop epoch changed. ``rasterize_commands`` and ``apply_damage_patch`` are
the oracle: repainting only the damage over the previous frame gives the same bytes as a full
repaint. A compile against a stopped ``SurfaceAuthority`` refuses with ``STOPPED``; one whose
``stop_epoch`` is not the authority's refuses with ``STALE_EPOCH``.

Standard library only. No threads, sockets, subprocesses or files.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from fractions import Fraction

from ..shown_address import shown_address
from ..tui.sanitize import sanitize
from .surface_ir import AdmissionError, SurfaceAuthority, admit_document, document_digest

__all__ = [
    "SCHEMA", "LAYERS", "LAYER_ORDER", "TARGETS", "MAX_DRAW_COMMANDS", "MAX_TEXT_RUNS",
    "MAX_SCISSOR_REGIONS", "MAX_PLAN_BYTES", "OPS_BUDGET_120HZ", "RenderPlanRefused", "Viewport",
    "RenderPlan", "DamagePatch", "compile_surface_plan", "diff_render_plans", "encode_render_plan",
    "decode_render_plan", "rasterize_commands", "apply_damage_patch", "text_span",
]

SCHEMA = "surface_render_plan.v1"
LAYERS = ("chrome", "transcript", "pins", "overlays")
LAYER_ORDER = {name: index for index, name in enumerate(LAYERS)}
TARGETS = ("webgpu", "canvas2d")
MAX_DRAW_COMMANDS = 2048
MAX_TEXT_RUNS = 1024
MAX_SCISSOR_REGIONS = 8
MAX_PLAN_BYTES = 131072
MAX_VIEWPORT_PX = 16384
MAX_SCROLL = 2**31 - 1
MAX_RUN_CHARS = 256
MAX_WRAP_LINES = 8
# One estimated op per microsecond of an 8.333 ms frame at 120 Hz.
OPS_BUDGET_120HZ = 8333
# Above this many raw dirty rects the damage is folded into horizontal bands, not merged pairwise.
PAIRWISE_MAX = 64

# Layout sizes in CSS pixels; scaled to device pixels by the viewport's dpr_milli.
_PAD = 8
_GAP = 8
_LINE = 18
_TITLE = 22
_CHAR = 8
_BODY_PT = 14
_TITLE_PT = 16
_SCROLLBAR = 6
_PREVIEW = 160
_MARK = 4

_KINDS = {
    "fill_rect": frozenset(),
    "stroke_rect": frozenset({"line"}),
    "text_run": frozenset({"text", "size"}),
    "bar_series": frozenset({"bars", "style"}),
    "diff_row": frozenset({"added", "removed", "added_w", "alt_color"}),
}
_COMMON = frozenset({"kind", "layer", "z", "widget", "rect", "scissor", "color"})
_TOP = frozenset({"schema", "target", "viewport", "stop_epoch", "scroll_y", "doc_digest", "pinned",
                  "layers", "commands", "counts", "estimated_ops", "fits_120hz_budget", "plan_digest"})
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_COLOR = re.compile(r"#[0-9a-f]{6}", re.ASCII)
_WIDGET = re.compile(r"(?:[a-z][a-z0-9_]{0,39})?", re.ASCII)
_PRINTABLE = re.compile(r"[\x20-\x7e]*", re.ASCII)


class RenderPlanRefused(ValueError):
    """A compile, diff or decode refused. ``code`` names the reason; no refused text is echoed."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _exact_int(value, lo, hi) -> bool:
    return type(value) is int and lo <= value <= hi


@dataclass(frozen=True, slots=True)
class Viewport:
    """Device-pixel viewport. ``dpr_milli`` is the device pixel ratio times 1000 (1000 = 1.0x)."""
    width: int
    height: int
    dpr_milli: int = 1000

    def __post_init__(self):
        if not (_exact_int(self.width, 1, MAX_VIEWPORT_PX) and _exact_int(self.height, 1, MAX_VIEWPORT_PX)):
            raise RenderPlanRefused("INVALID_VIEWPORT")
        if not _exact_int(self.dpr_milli, 500, 4000):
            raise RenderPlanRefused("INVALID_VIEWPORT")


# ---------------------------------------------------------------------------------------------
# Canonical bytes and digests.

def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def _digest_of(body: dict) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


def _op_cost(cmd: dict) -> int:
    kind = cmd["kind"]
    if kind == "fill_rect":
        return 1
    if kind == "stroke_rect":
        return 4
    if kind == "text_run":
        return 2 + len(cmd["text"]) // 8
    if kind == "bar_series":
        return 1 + len(cmd["bars"])
    return 2


@dataclass(frozen=True, slots=True)
class RenderPlan:
    """One compiled plan. ``wire`` is its canonical ASCII JSON; every reading decodes a fresh copy.
    ``_seal`` is the very ``wire`` object the compiler made; a plan built any other way has none."""
    wire: bytes
    plan_digest: str
    target: str
    viewport: Viewport
    stop_epoch: int
    scroll_y: int
    command_count: int
    text_run_count: int
    estimated_ops: int
    fits_120hz_budget: bool
    _seal: bytes | None = field(default=None, init=False, repr=False, compare=False)

    def as_dict(self) -> dict:
        return json.loads(self.wire)

    @property
    def commands(self) -> list:
        return self.as_dict()["commands"]


@dataclass(frozen=True, slots=True)
class DamagePatch:
    """The regions to repaint from ``prev_digest`` to ``curr_digest``; ``full`` repaints everything."""
    full: bool
    reason: str
    regions: tuple
    width: int
    height: int
    prev_digest: str | None
    curr_digest: str


# ---------------------------------------------------------------------------------------------
# Text and geometry helpers.

def text_span(value) -> str:
    """Display text for one run: sanitized (escapes become visible markers), then printable ASCII.

    Every character outside U+0020..U+007E, and ``<``, ``>`` and the backslash, becomes a visible
    escape, so no run carries a control, an escape sequence or anything a markup parser would read.
    """
    if type(value) is not str:
        raise RenderPlanRefused("INVALID_TEXT")
    text = sanitize(value)
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch in "<>" or not " " <= ch <= "~":
            out.append(("\\u%04x" if ord(ch) <= 0xFFFF else "\\U%08x") % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def _clamp(rect, bounds) -> list:
    """``rect`` cut to ``bounds``; an empty result keeps a corner inside ``bounds``, width 0."""
    x, y, w, h = rect
    bx, by, bw, bh = bounds
    x0 = min(max(x, bx), bx + bw)
    y0 = min(max(y, by), by + bh)
    x1 = max(min(x + w, bx + bw), x0)
    y1 = max(min(y + h, by + bh), y0)
    return [x0, y0, x1 - x0, y1 - y0]


def _inside(rect, bounds) -> bool:
    x, y, w, h = rect
    bx, by, bw, bh = bounds
    return bx <= x and by <= y and x + w <= bx + bw and y + h <= by + bh


def _overlap(a, b) -> bool:
    return a[0] < b[0] + b[2] and b[0] < a[0] + a[2] and a[1] < b[1] + b[3] and b[1] < a[1] + a[3]


def _bbox(a, b) -> tuple:
    x0, y0 = min(a[0], b[0]), min(a[1], b[1])
    x1, y1 = max(a[0] + a[2], b[0] + b[2]), max(a[1] + a[3], b[1] + b[3])
    return (x0, y0, x1 - x0, y1 - y0)


def _reading(value) -> str:
    if value is None:
        return "Unknown"
    if type(value) is bool:
        return "yes" if value else "no"
    if type(value) is str:
        return value
    return repr(value)


def _ordered_rows(w):
    index = [c["id"] for c in w["columns"]].index(w["sort_key"])
    known = [r for r in w["rows"] if r["cells"][index] is not None]
    unknown = [r for r in w["rows"] if r["cells"][index] is None]
    return sorted(known, key=lambda r: r["cells"][index], reverse=w["direction"] == "desc") + unknown


class _Metrics:
    __slots__ = ("pad", "gap", "line", "title", "char", "body", "head", "stroke", "bar", "mark",
                 "preview", "inset")

    def __init__(self, dpr_milli):
        def px(n):
            return max(1, n * dpr_milli // 1000)
        self.pad, self.gap, self.line, self.title = px(_PAD), px(_GAP), px(_LINE), px(_TITLE)
        self.char, self.body, self.head = px(_CHAR), px(_BODY_PT), px(_TITLE_PT)
        self.stroke, self.bar, self.mark = px(1), px(_SCROLLBAR), px(_MARK)
        self.preview, self.inset = px(_PREVIEW), px(3)


# ---------------------------------------------------------------------------------------------
# Card layout. A card is a list of primitives with rects relative to its top-left corner.

class _Card:
    def __init__(self, w, width, m, theme):
        self.w, self.m, self.theme = w, m, theme
        self.width = width
        self.inner = max(0, width - 2 * m.pad)
        self.y = m.pad
        self.items = []

    def run(self, text, x=None, width=None, color="text", size=None, height=None):
        m = self.m
        x = m.pad if x is None else x
        width = self.inner if width is None else width
        span = text_span(text)
        span = span[:min(MAX_RUN_CHARS, max(0, width // m.char))]
        height = m.line if height is None else height
        if span:
            self.items.append(("text_run", [x, self.y, len(span) * m.char, height], color,
                               {"text": span, "size": m.body if size is None else size}))

    def wrapped(self, text):
        span = text_span(text)
        per = min(MAX_RUN_CHARS, max(1, self.inner // self.m.char))
        lines = [span[i:i + per] for i in range(0, len(span), per)] or [""]
        if len(lines) > MAX_WRAP_LINES:
            lines = lines[:MAX_WRAP_LINES]
            lines[-1] = lines[-1][:max(0, per - 3)] + "..."
        for line in lines:
            self._raw_run(line)
            self.y += self.m.line

    def _raw_run(self, span):
        m = self.m
        span = span[:min(MAX_RUN_CHARS, max(0, self.inner // m.char))]
        if span:
            self.items.append(("text_run", [m.pad, self.y, len(span) * m.char, m.line], "text",
                               {"text": span, "size": m.body}))

    def line(self, text, color="text"):
        self.run(text, color=color)
        self.y += self.m.line


def _layout(w, width, m, theme):
    card = _Card(w, width, m, theme)
    card.run(w["title"], size=m.head, height=m.title)
    card.y += m.title
    kind = w["type"]
    if kind == "ComparisonTable":
        _layout_table(card, w)
    elif kind == "DataChart":
        _layout_chart(card, w)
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
                               {"added": added, "removed": removed, "added_w": added_w,
                                "alt_color": "ui"}))
        card.y += m.line
        card.line(f"diff +{added} -{removed} ({w['reversibility']})")
        for c in w["controls"]:
            card.line(c["label"] + " = " + _reading(c["value"]))
        for b in w["actions"]:
            # An inert label: the approval affordance is the host's S0 chrome, never this plan's.
            card.line("action: " + b["label"])
    height = card.y + m.pad
    return height, [("stroke_rect", [0, 0, width, height], "ui", {"line": m.stroke})] + card.items


def _layout_table(card, w):
    m = card.m
    cols = w["columns"]
    col_w = card.inner // len(cols)
    for j, col in enumerate(cols):
        card.run(col["label"], x=m.pad + j * col_w, width=max(0, col_w - m.inset))
    card.y += m.line
    for row in _ordered_rows(w):
        for j, cell in enumerate(row["cells"]):
            card.run(_reading(cell), x=m.pad + j * col_w, width=max(0, col_w - m.inset))
        card.y += m.line
        shown = shown_address(row["provenance"], schemes=("https",), plain_path=True)
        card.line(f"row {row['id']} provenance: {shown}")


def _layout_chart(card, w):
    m = card.m
    if w["axis_break_shown"]:
        card.line("(axis does not start at zero)")
    label_w = card.inner // 2
    avail = card.inner - label_w
    values = [p["value"] for p in w["points"] if p["value"] is not None]
    top = max((Fraction(v) for v in values), default=Fraction(0))
    lo = min((Fraction(v) for v in values), default=Fraction(0))
    if w["baseline_zero"]:
        top = max(top, Fraction(0))
        lo = min(lo, Fraction(0))
    first = card.y
    bars = []
    for p in w["points"]:
        card.run(f"{p['label']}: {_reading(p['value'])} {w['unit']}", width=label_w)
        v = p["value"]
        if v is not None and avail > 0:
            if w["style"] == "bar":
                length = int(Fraction(v) / top * avail) if top else 0
                bars.append([m.pad + label_w, card.y + m.inset, length, max(1, m.line - 2 * m.inset)])
            else:
                span = max(0, avail - m.mark)
                offset = int((Fraction(v) - lo) / (top - lo) * span) if top != lo else 0
                bars.append([m.pad + label_w + offset, card.y + m.inset, m.mark, m.mark])
        card.y += m.line
    if avail > 0:
        card.items.append(("bar_series", [m.pad + label_w, first, avail, card.y - first], "ui",
                           {"bars": bars, "style": w["style"]}))


# ---------------------------------------------------------------------------------------------
# Emission.

class _Emitter:
    def __init__(self, theme):
        self.theme = theme
        self.commands = []
        self.text_runs = 0

    def add(self, kind, layer, widget, rect, scissor, color, extra):
        if len(self.commands) >= MAX_DRAW_COMMANDS:
            raise RenderPlanRefused("TOO_MANY_COMMANDS")
        if kind == "text_run":
            if self.text_runs >= MAX_TEXT_RUNS:
                raise RenderPlanRefused("TOO_MANY_TEXT_RUNS")
            self.text_runs += 1
        cmd = {"kind": kind, "layer": layer, "z": LAYER_ORDER[layer], "widget": widget,
               "rect": rect, "scissor": scissor, "color": self.theme[color].lower()}
        cmd.update(extra)
        self.commands.append(cmd)

    def place(self, layer, widget, items, ox, oy, scissor):
        for kind, rel, color, extra in items:
            raw = [rel[0] + ox, rel[1] + oy, rel[2], rel[3]]
            if kind in ("text_run", "diff_row"):
                # Line-granular clipping: a run is drawn whole or not at all.
                if not _inside(raw, scissor) or not raw[2] or not raw[3]:
                    continue
                rect = raw
            else:
                rect = _clamp(raw, scissor)
                if not rect[2] or not rect[3]:
                    continue
            extra = dict(extra)
            if kind == "bar_series":
                moved = ([b[0] + ox, b[1] + oy, b[2], b[3]] for b in extra["bars"])
                extra["bars"] = [c for c in (_clamp(b, rect) for b in moved) if c[2] and c[3]]
                if not extra["bars"]:
                    continue
            elif kind == "diff_row":
                extra["alt_color"] = self.theme[extra["alt_color"]].lower()
            self.add(kind, layer, widget, rect, list(scissor), color, extra)


def _card_scissor(rect, region) -> list:
    return _clamp(rect, region)


def _paint_key(cmd):
    return cmd["z"]


def _check_authority(authority, stop_epoch) -> None:
    if authority is None:
        return
    live = authority.stop_epoch
    if live:
        raise RenderPlanRefused("STOPPED")
    if stop_epoch != live:
        raise RenderPlanRefused("STALE_EPOCH")


def compile_surface_plan(doc, viewport, *, target="webgpu", stop_epoch=0, authority=None,
                         pinned_ids=frozenset(), scroll_y=0) -> RenderPlan:
    """Admit ``doc`` and lower it into a bounded render plan for ``viewport``, or refuse."""
    if type(viewport) is not Viewport:
        raise RenderPlanRefused("INVALID_VIEWPORT")
    if type(target) is not str or target not in TARGETS:
        raise RenderPlanRefused("UNKNOWN_TARGET")
    if not _exact_int(stop_epoch, 0, MAX_SCROLL) or not _exact_int(scroll_y, 0, MAX_SCROLL):
        raise RenderPlanRefused("INVALID_ARGUMENT")
    if type(pinned_ids) is not frozenset or any(type(p) is not str for p in pinned_ids):
        raise RenderPlanRefused("INVALID_ARGUMENT")
    if authority is not None and type(authority) is not SurfaceAuthority:
        raise RenderPlanRefused("INVALID_ARGUMENT")
    _check_authority(authority, stop_epoch)
    try:
        snapshot = admit_document(doc)
    except AdmissionError:
        raise RenderPlanRefused("INVALID_DOCUMENT") from None
    widgets = snapshot["widgets"]
    if not pinned_ids <= {w["id"] for w in widgets}:
        raise RenderPlanRefused("INVALID_ARGUMENT")
    theme = snapshot["theme"]
    m = _Metrics(viewport.dpr_milli)
    vw, vh = viewport.width, viewport.height
    full = [0, 0, vw, vh]
    card_w = max(0, vw - 2 * m.pad)
    laid = [(w, *_layout(w, card_w, m, theme)) for w in widgets]

    pinned = [item for item in laid if item[0]["id"] in pinned_ids]
    flowing = [item for item in laid if item[0]["id"] not in pinned_ids]
    pin_total = sum(h + m.gap for _, h, _ in pinned) + (m.gap if pinned else 0)
    pin_h = min(pin_total, vh // 2)
    pin_region = _clamp([0, 0, vw, pin_h], full)
    flow_region = _clamp([0, pin_h, vw, vh - pin_h], full)
    content_h = sum(h + m.gap for _, h, _ in flowing) + m.gap
    max_scroll = max(0, content_h - flow_region[3])
    scroll = min(scroll_y, max_scroll)

    out = _Emitter(theme)
    out.add("fill_rect", "chrome", "", list(full), list(full), "background", {})
    y = m.gap
    for w, h, items in pinned:
        rect = [m.pad, y, card_w, h]
        out.place("pins", w["id"], items, m.pad, y, _card_scissor(rect, pin_region))
        y += h + m.gap
    y = pin_h + m.gap - scroll
    for w, h, items in flowing:
        rect = [m.pad, y, card_w, h]
        if y < vh and y + h > pin_h:
            out.place("transcript", w["id"], items, m.pad, y, _card_scissor(rect, flow_region))
        y += h + m.gap
    if pin_h:
        out.add("fill_rect", "overlays", "", _clamp([0, pin_h - m.stroke, vw, m.stroke], full), list(full),
                "ui", {})
    if max_scroll and flow_region[3]:
        region_h = flow_region[3]
        thumb = max(min(m.line, region_h), region_h * region_h // content_h)
        ty = pin_h + (region_h - thumb) * scroll // max_scroll
        rect = _clamp([vw - m.bar, ty, m.bar, thumb], flow_region)
        if rect[2] and rect[3]:
            out.add("fill_rect", "overlays", "", rect, list(flow_region), "ui", {})

    commands = sorted(out.commands, key=_paint_key)
    ops = sum(_op_cost(c) for c in commands)
    body = {
        "schema": SCHEMA, "target": target,
        "viewport": {"width": vw, "height": vh, "dpr_milli": viewport.dpr_milli},
        "stop_epoch": stop_epoch, "scroll_y": scroll, "doc_digest": document_digest(snapshot),
        "pinned": sorted(pinned_ids), "layers": list(LAYERS), "commands": commands,
        "counts": {"commands": len(commands), "text_runs": out.text_runs},
        "estimated_ops": ops, "fits_120hz_budget": ops <= OPS_BUDGET_120HZ,
    }
    digest = _digest_of(body)
    body["plan_digest"] = digest
    wire = _canonical(body)
    if len(wire) > MAX_PLAN_BYTES:
        raise RenderPlanRefused("PLAN_TOO_LARGE")
    _check_authority(authority, stop_epoch)
    plan = RenderPlan(wire, digest, target, viewport, stop_epoch, scroll, len(commands), out.text_runs,
                      ops, ops <= OPS_BUDGET_120HZ)
    object.__setattr__(plan, "_seal", wire)
    return plan


# ---------------------------------------------------------------------------------------------
# Wire form.

def encode_render_plan(plan) -> bytes:
    """The canonical ASCII JSON bytes of ``plan``."""
    if type(plan) is not RenderPlan:
        raise RenderPlanRefused("INVALID_PLAN")
    return bytes(plan.wire)


def _pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise RenderPlanRefused("DUPLICATE_KEY")
    return out


def _no_constant(token):
    raise RenderPlanRefused("NON_FINITE")


def _no_float(token):
    raise RenderPlanRefused("NON_INTEGER")


def _rect(value, bounds) -> bool:
    return (type(value) is list and len(value) == 4 and all(type(v) is int for v in value)
            and value[2] >= 0 and value[3] >= 0 and _inside(value, bounds))


def _check_command(cmd, bounds) -> None:
    bad = RenderPlanRefused("INVALID_PLAN")
    if type(cmd) is not dict or type(cmd.get("kind")) is not str or cmd["kind"] not in _KINDS:
        raise bad
    kind = cmd["kind"]
    if cmd.keys() != _COMMON | _KINDS[kind]:
        raise bad
    if type(cmd["layer"]) is not str or cmd["layer"] not in LAYER_ORDER:
        raise bad
    if type(cmd["z"]) is not int or cmd["z"] != LAYER_ORDER[cmd["layer"]]:
        raise bad
    if type(cmd["widget"]) is not str or not _WIDGET.fullmatch(cmd["widget"]):
        raise bad
    if not _rect(cmd["scissor"], bounds) or not _rect(cmd["rect"], cmd["scissor"]):
        raise bad
    if type(cmd["color"]) is not str or not _COLOR.fullmatch(cmd["color"]):
        raise bad
    if kind == "stroke_rect" and not _exact_int(cmd["line"], 1, MAX_VIEWPORT_PX):
        raise bad
    if kind == "text_run":
        text = cmd["text"]
        if (type(text) is not str or not 1 <= len(text) <= MAX_RUN_CHARS or not _PRINTABLE.fullmatch(text)
                or "<" in text or ">" in text or not _exact_int(cmd["size"], 1, MAX_VIEWPORT_PX)):
            raise bad
    if kind == "bar_series":
        bars = cmd["bars"]
        if (type(bars) is not list or not 1 <= len(bars) <= 64 or cmd["style"] not in ("bar", "sparkline")
                or not all(_rect(b, cmd["rect"]) for b in bars)):
            raise bad
    if kind == "diff_row":
        if not (_exact_int(cmd["added"], 0, 2**53 - 1) and _exact_int(cmd["removed"], 0, 2**53 - 1)
                and _exact_int(cmd["added_w"], 0, cmd["rect"][2])
                and type(cmd["alt_color"]) is str and _COLOR.fullmatch(cmd["alt_color"])):
            raise bad


def decode_render_plan(raw) -> dict:
    """Parse and validate untrusted plan bytes; return the plan as a dict or refuse."""
    if type(raw) is not bytes:
        raise RenderPlanRefused("INVALID_PLAN")
    if len(raw) > MAX_PLAN_BYTES:
        raise RenderPlanRefused("PLAN_TOO_LARGE")
    try:
        text = raw.decode("ascii")
        plan = json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant,
                          parse_float=_no_float)
    except RenderPlanRefused:
        raise
    except (ValueError, RecursionError):
        raise RenderPlanRefused("INVALID_PLAN") from None
    bad = RenderPlanRefused("INVALID_PLAN")
    if type(plan) is not dict or plan.keys() != _TOP:
        raise bad
    if plan["schema"] != SCHEMA or plan["layers"] != list(LAYERS):
        raise bad
    if type(plan["target"]) is not str or plan["target"] not in TARGETS:
        raise RenderPlanRefused("UNKNOWN_TARGET")
    vp = plan["viewport"]
    if type(vp) is not dict or vp.keys() != {"width", "height", "dpr_milli"}:
        raise bad
    viewport = Viewport(vp["width"], vp["height"], vp["dpr_milli"])
    bounds = [0, 0, viewport.width, viewport.height]
    if not _exact_int(plan["stop_epoch"], 0, MAX_SCROLL) or not _exact_int(plan["scroll_y"], 0, MAX_SCROLL):
        raise bad
    if type(plan["doc_digest"]) is not str or not _HEX64.fullmatch(plan["doc_digest"]):
        raise bad
    pins = plan["pinned"]
    if (type(pins) is not list
            or not all(type(p) is str and p and _WIDGET.fullmatch(p) for p in pins)
            or pins != sorted(set(pins))):
        raise bad
    commands = plan["commands"]
    if type(commands) is not list:
        raise bad
    if len(commands) > MAX_DRAW_COMMANDS:
        raise RenderPlanRefused("TOO_MANY_COMMANDS")
    last = 0
    for cmd in commands:
        _check_command(cmd, bounds)
        if cmd["z"] < last:
            raise bad
        last = cmd["z"]
    runs = sum(1 for c in commands if c["kind"] == "text_run")
    if runs > MAX_TEXT_RUNS:
        raise RenderPlanRefused("TOO_MANY_TEXT_RUNS")
    counts = plan["counts"]
    if (type(counts) is not dict or any(type(v) is not int for v in counts.values())
            or counts != {"commands": len(commands), "text_runs": runs}):
        raise bad
    ops = sum(_op_cost(c) for c in commands)
    if (type(plan["estimated_ops"]) is not int or plan["estimated_ops"] != ops
            or plan["fits_120hz_budget"] is not (ops <= OPS_BUDGET_120HZ)):
        raise bad
    digest = plan["plan_digest"]
    body = {key: value for key, value in plan.items() if key != "plan_digest"}
    if type(digest) is not str or not _HEX64.fullmatch(digest):
        raise bad
    if digest != _digest_of(body):
        raise RenderPlanRefused("DIGEST_MISMATCH")
    return plan


# ---------------------------------------------------------------------------------------------
# Damage.

def _full_reason(prev, curr):
    if prev is None:
        return "initial"
    if (prev.viewport.width, prev.viewport.height) != (curr.viewport.width, curr.viewport.height):
        return "viewport"
    if prev.viewport.dpr_milli != curr.viewport.dpr_milli:
        return "dpr"
    if prev.target != curr.target:
        return "target"
    if prev.stop_epoch != curr.stop_epoch:
        return "stop_epoch"
    return None


def _merge_overlaps(rects) -> list:
    rects = list(rects)
    merged = True
    while merged:
        merged = False
        for i in range(len(rects)):
            for j in range(i + 1, len(rects)):
                if _overlap(rects[i], rects[j]):
                    joined = _bbox(rects[i], rects[j])
                    rects = [r for k, r in enumerate(rects) if k not in (i, j)] + [joined]
                    merged = True
                    break
            if merged:
                break
    return rects


def _bands(rects, max_regions, height) -> list:
    step = -(-height // max_regions)
    out = []
    for top in range(0, height, step):
        band = (0, top, MAX_VIEWPORT_PX, min(step, height - top))
        box = None
        for r in rects:
            if _overlap(r, band):
                cut = tuple(_clamp(r, band))
                box = cut if box is None else _bbox(box, cut)
        if box is not None:
            out.append(box)
    return out


def _coalesce(rects, max_regions, height) -> list:
    rects = [tuple(r) for r in rects if r[2] and r[3]]
    if len(rects) > PAIRWISE_MAX:
        return sorted(_bands(rects, max_regions, height))
    rects = _merge_overlaps(rects)
    while len(rects) > max_regions:
        best = None
        for i in range(len(rects)):
            for j in range(i + 1, len(rects)):
                box = _bbox(rects[i], rects[j])
                cost = box[2] * box[3] - rects[i][2] * rects[i][3] - rects[j][2] * rects[j][3]
                if best is None or cost < best[0]:
                    best = (cost, i, j, box)
        _, i, j, box = best
        rects = _merge_overlaps([r for k, r in enumerate(rects) if k not in (i, j)] + [box])
    return sorted(rects)


def diff_render_plans(prev, curr, *, max_regions=MAX_SCISSOR_REGIONS) -> DamagePatch:
    """Damage from ``prev`` to ``curr``: at most ``max_regions`` disjoint scissor rects, or full."""
    if type(curr) is not RenderPlan or (prev is not None and type(prev) is not RenderPlan):
        raise RenderPlanRefused("INVALID_PLAN")
    if not _exact_int(max_regions, 1, MAX_SCISSOR_REGIONS):
        raise RenderPlanRefused("INVALID_ARGUMENT")
    width, height = curr.viewport.width, curr.viewport.height
    prev_digest = None if prev is None else prev.plan_digest

    def patch(full, reason, regions):
        return DamagePatch(full, reason, tuple(tuple(r) for r in regions), width, height, prev_digest,
                           curr.plan_digest)

    reason = _full_reason(prev, curr)
    if reason is not None:
        return patch(True, reason, [(0, 0, width, height)])
    # Equal bytes prove equal commands only for wires the compiler sealed; any other plan is decoded.
    a, b = prev.wire, curr.wire
    if type(a) is type(b) is bytes and prev._seal is a and curr._seal is b and a == b:
        return patch(False, "none", [])
    old = [(_canonical(c), c) for c in prev.commands]
    new = [(_canonical(c), c) for c in curr.commands]
    budget = {}
    for key, _ in new:
        budget[key] = budget.get(key, 0) + 1
    common_old, common_new, dirty = [], [], []
    for key, cmd in old:
        if budget.get(key, 0):
            budget[key] -= 1
            common_old.append(key)
        else:
            dirty.append(tuple(cmd["rect"]))
    budget = {}
    for key, _ in old:
        budget[key] = budget.get(key, 0) + 1
    for key, cmd in new:
        if budget.get(key, 0):
            budget[key] -= 1
            common_new.append(key)
        else:
            dirty.append(tuple(cmd["rect"]))
    if common_old != common_new:
        # The unchanged commands paint in another order; only a full repaint is exact.
        return patch(True, "order", [(0, 0, width, height)])
    if not dirty:
        return patch(False, "none", [])
    clamped = [_clamp(r, [0, 0, width, height]) for r in dirty]
    return patch(False, "damage", _coalesce(clamped, max_regions, height))


# ---------------------------------------------------------------------------------------------
# The raster oracle: one byte per device pixel, a value derived from each command.

def _shade(cmd, salt=b"") -> int:
    return 1 + hashlib.sha256(_canonical(cmd) + salt).digest()[0] % 255


def _fill(grid, width, rect, value) -> None:
    x, y, w, h = rect
    if w <= 0 or h <= 0:
        return
    row = bytes((value,)) * w
    for yy in range(y, y + h):
        start = yy * width + x
        grid[start:start + w] = row


def _paint(grid, width, cmd, clip) -> None:
    area = _clamp(_clamp(cmd["rect"], cmd["scissor"]), clip)
    kind = cmd["kind"]
    if kind in ("fill_rect", "text_run"):
        _fill(grid, width, area, _shade(cmd))
    elif kind == "stroke_rect":
        x, y, w, h = cmd["rect"]
        line = cmd["line"]
        value = _shade(cmd)
        for edge in ([x, y, w, line], [x, y + h - line, w, line], [x, y, line, h], [x + w - line, y, line, h]):
            _fill(grid, width, _clamp(edge, area), value)
    elif kind == "bar_series":
        value = _shade(cmd)
        for bar in cmd["bars"]:
            _fill(grid, width, _clamp(bar, area), value)
    else:
        x, y, w, h = cmd["rect"]
        added = cmd["added_w"]
        _fill(grid, width, _clamp([x, y, added, h], area), _shade(cmd, b"+"))
        _fill(grid, width, _clamp([x + added, y, w - added, h], area), _shade(cmd, b"-"))


def rasterize_commands(plan) -> bytearray:
    """A full repaint of ``plan`` into a fresh logical frame buffer (one byte per device pixel)."""
    if type(plan) is not RenderPlan:
        raise RenderPlanRefused("INVALID_PLAN")
    width, height = plan.viewport.width, plan.viewport.height
    grid = bytearray(width * height)
    for cmd in plan.commands:
        _paint(grid, width, cmd, [0, 0, width, height])
    return grid


def apply_damage_patch(prev_grid, prev_plan, curr_plan, patch) -> bytearray:
    """Repaint only ``patch``'s regions of ``curr_plan`` over ``prev_grid`` (the frame of ``prev_plan``)."""
    if type(patch) is not DamagePatch or type(curr_plan) is not RenderPlan:
        raise RenderPlanRefused("INVALID_PLAN")
    if patch.curr_digest != curr_plan.plan_digest:
        raise RenderPlanRefused("DIGEST_MISMATCH")
    if patch.full:
        return rasterize_commands(curr_plan)
    if type(prev_plan) is not RenderPlan or patch.prev_digest != prev_plan.plan_digest:
        raise RenderPlanRefused("DIGEST_MISMATCH")
    width, height = curr_plan.viewport.width, curr_plan.viewport.height
    if prev_plan.viewport != curr_plan.viewport or len(prev_grid) != width * height:
        raise RenderPlanRefused("INVALID_PLAN")
    grid = bytearray(prev_grid)
    commands = curr_plan.commands
    for region in patch.regions:
        _fill(grid, width, list(region), 0)
        for cmd in commands:
            _paint(grid, width, cmd, list(region))
    return grid
