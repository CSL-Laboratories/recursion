"""Card layout for the five admitted S1 widget types."""

from __future__ import annotations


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


def _layout(w, width, m, theme):
    from . import surface_render_plan as plan

    card = plan._Card(w, width, m, theme)
    card.run(w["title"], size=m.head, height=m.title)
    card.y += m.title
    kind = w["type"]
    if kind == "ComparisonTable":
        plan._layout_table(card, w)
    elif kind == "DataChart":
        plan._layout_chart(card, w)
    elif kind == "CitationCard":
        card.wrapped("claim: " + w["claim"])
        card.line("source status (widget claim): " + w["badge"])
        card.wrapped("source: " + plan.shown_address(w["url"], schemes=("https",), plain_path=True))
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
            card.line(c["label"] + " = " + plan._reading(c["value"]))
        for b in w["actions"]:
            # An inert label: the approval affordance is the host's S0 chrome, never this plan's.
            card.line("action: " + b["label"])
    height = card.y + m.pad
    items = [("stroke_rect", [0, 0, width, height], "ui", {"line": m.stroke})] + card.items
    return height, items


def _layout_table(card, w):
    from . import surface_render_plan as plan

    m = card.m
    cols = w["columns"]
    col_w = card.inner // len(cols)
    cell_w = max(0, col_w - m.inset)
    for j, col in enumerate(cols):
        card.run(col["label"], x=m.pad + j * col_w, width=cell_w)
    card.y += m.line
    for row in plan._ordered_rows(w):
        for j, cell in enumerate(row["cells"]):
            card.run(plan._reading(cell), x=m.pad + j * col_w, width=cell_w)
        card.y += m.line
        shown = plan.shown_address(row["provenance"], schemes=("https",), plain_path=True)
        card.line(f"row {row['id']} provenance: {shown}")


def _layout_chart(card, w):
    from . import surface_render_plan as plan

    m = card.m
    if w["axis_break_shown"]:
        card.line("(axis does not start at zero)")
    label_w = card.inner // 2
    avail = card.inner - label_w
    values = [p["value"] for p in w["points"] if p["value"] is not None]
    if w["baseline_zero"]:
        values.append(0)
    top = plan.Fraction(max(values, default=0))
    lo = plan.Fraction(min(values, default=0))
    extent = top - lo
    first = card.y
    bars = []
    for p in w["points"]:
        card.run(f"{p['label']}: {plan._reading(p['value'])} {w['unit']}", width=label_w)
        v = p["value"]
        if v is not None and avail > 0:
            if w["style"] == "bar":
                length = int(plan.Fraction(v) / top * avail) if top else 0
                bars.append([m.pad + label_w, card.y + m.inset, length, max(1, m.line - 2 * m.inset)])
            else:
                span = max(0, avail - m.mark)
                offset = int((plan.Fraction(v) - lo) / extent * span) if extent else 0
                bars.append([m.pad + label_w + offset, card.y + m.inset, m.mark, m.mark])
        card.y += m.line
    if avail > 0:
        card.items.append(("bar_series", [m.pad + label_w, first, avail, card.y - first], "ui",
                           {"bars": bars, "style": w["style"]}))
