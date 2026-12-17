"""S1 widgets in the workspace: agent-emitted documents compiled through the S1 IR and the render planner.

An agent emits an S1 widget document (``surface_ir.DOC_VERSION``) as plain JSON: in its answer
text inside a fenced block whose info string is ``s1`` or ``s1.widgets``, or as a ``surface``
value of its result. ``compile_widgets`` takes one such document through both modules:

1. ``surface_ir.admit_document`` admits it (exact JSON types, the S1 text profile that refuses
   markup, script schemes, controls and S0 chrome words, WCAG contrast and target floors);
2. ``surface_ir.render_desktop`` projects it into inert nodes (tag, textContent, data-* and aria);
3. ``surface_render_plan.compile_surface_plan`` lowers it into a bounded ``canvas2d`` draw plan.

What comes back is JSON-ready data and nothing else: the nodes are re-checked here against a fixed
tag and attribute allowlist (an unknown tag or attribute is dropped, never passed on), text stays
text for the client's ``textContent``, and the plan is inert geometry with ASCII text runs. A
refused document is answered with the module's own path-only reason (``AdmissionError`` names a
path, never the refused text) or the planner's code. Nothing here opens a file or a socket.
"""

from __future__ import annotations

import re

from .surface_ir import (DOC_VERSION, MAX_WIRE_BYTES, AdmissionError, admit_document, document_digest,
                         loads_document, render_desktop, render_plain)
from .surface_render_plan import RenderPlanRefused, Viewport, compile_surface_plan

__all__ = ["MAX_DOCS", "compile_widgets", "extract_documents", "widgets_for"]

MAX_DOCS = 4                     # documents compiled out of one answer
MAX_NODE_DEPTH = 6               # render_desktop nests section > table > tr > td at most
MAX_NODES = 2048
DEFAULT_VIEWPORT = (720, 900, 1000)
_TAGS = frozenset({"section", "h2", "p", "table", "tr", "th", "td", "li", "blockquote", "button",
                   "figure", "figcaption", "output", "option"})
_DATA_ATTR = re.compile(r"data-[a-z][a-z0-9-]{0,31}", re.ASCII)
_ARIA = frozenset({"live", "label"})
_FENCE = re.compile(r"```[ \t]*(s1|s1\.widgets)[ \t]*\n(.*?)\n[ \t]*```", re.DOTALL)
_PATH_REASON = re.compile(r"[$A-Za-z0-9_.\[\]]{1,160}", re.ASCII)


def _clean_node(node, depth, budget) -> dict | None:
    if type(node) is not dict or depth > MAX_NODE_DEPTH or budget[0] <= 0:
        return None
    tag = node.get("tag")
    if type(tag) is not str or tag not in _TAGS:
        return None
    budget[0] -= 1
    text = node.get("textContent")
    attrs = {}
    for key, value in (node.get("attrs") or {}).items():
        if type(key) is not str or type(value) not in (str, int):
            continue
        if _DATA_ATTR.fullmatch(key) or (key == "type" and value == "button"):
            attrs[key] = value
    aria = {k: v for k, v in (node.get("aria") or {}).items() if k in _ARIA and type(v) is str}
    kids = [c for c in (_clean_node(k, depth + 1, budget) for k in node.get("children") or ()) if c is not None]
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


def compile_widgets(doc, viewport=None) -> dict:
    """One S1 document -> ``{"code": "ok", "nodes", "plan", ...}`` or ``{"code": "refused", ...}``."""
    try:
        admitted = loads_document(doc) if type(doc) in (bytes, str) else admit_document(doc)
        nodes = render_desktop(admitted)
        plain = render_plain(admitted)
    except AdmissionError as exc:
        return {"code": "refused", "stage": "admission", "detail": _reason(exc)}
    except (RecursionError, ValueError, TypeError):
        return {"code": "refused", "stage": "admission", "detail": "document refused"}
    try:
        plan = compile_surface_plan(admitted, _viewport(viewport), target="canvas2d")
    except RenderPlanRefused as exc:
        return {"code": "refused", "stage": "plan", "detail": exc.code}
    budget = [MAX_NODES]
    cleaned = [c for c in (_clean_node(n, 0, budget) for n in nodes) if c is not None]
    body = plan.as_dict()
    return {
        "code": "ok", "version": DOC_VERSION, "digest": document_digest(admitted),
        "widgets": [{"id": w["id"], "type": w["type"]} for w in admitted["widgets"]],
        "nodes": cleaned, "plain": plain,
        "plan": {"schema": body["schema"], "target": body["target"], "viewport": body["viewport"],
                 "digest": body["plan_digest"], "commands": body["commands"], "counts": body["counts"],
                 "estimated_ops": body["estimated_ops"], "fits_120hz_budget": body["fits_120hz_budget"]},
    }


def extract_documents(text) -> tuple[str, list]:
    """``text`` with its fenced S1 blocks taken out, and those blocks' raw JSON (at most ``MAX_DOCS``)."""
    if type(text) is not str or "```" not in text:
        return (text if type(text) is str else ""), []
    docs = []

    def take(match):
        if len(docs) < MAX_DOCS and len(match.group(2)) <= MAX_WIRE_BYTES:
            docs.append(match.group(2))
            return ""
        return match.group(0)

    return _FENCE.sub(take, text).strip("\n"), docs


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
