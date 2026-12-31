"""Rectangle geometry and ordered damage matching for S1 render plans."""

from __future__ import annotations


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
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    x0 = ax if ax < bx else bx
    y0 = ay if ay < by else by
    right, bottom = ax + aw, ay + ah
    other_right, other_bottom = bx + bw, by + bh
    x1 = right if right > other_right else other_right
    y1 = bottom if bottom > other_bottom else other_bottom
    return (x0, y0, x1 - x0, y1 - y0)


def _best_merge(rects, bbox):
    # Equal costs keep the first pair in paint order.
    best = None
    for i, a in enumerate(rects):
        area = a[2] * a[3]
        for j in range(i + 1, len(rects)):
            b = rects[j]
            box = bbox(a, b)
            cost = box[2] * box[3] - area - b[2] * b[3]
            if best is None or cost < best[0]:
                best = (cost, i, j, box)
    return best[1:]


def _merge_overlaps(rects) -> list:
    from . import surface_render_plan as plan

    rects = list(rects)
    merged = True
    while merged:
        merged = False
        for i in range(len(rects)):
            for j in range(i + 1, len(rects)):
                if plan._overlap(rects[i], rects[j]):
                    joined = plan._bbox(rects[i], rects[j])
                    del rects[j], rects[i]
                    rects.append(joined)
                    merged = True
                    break
            if merged:
                break
    return rects


def _bands(rects, max_regions, height) -> list:
    from . import surface_render_plan as plan

    step = -(-height // max_regions)
    out = []
    for top in range(0, height, step):
        band = (0, top, plan.MAX_VIEWPORT_PX, min(step, height - top))
        box = None
        for r in rects:
            if plan._overlap(r, band):
                cut = tuple(plan._clamp(r, band))
                box = cut if box is None else plan._bbox(box, cut)
        if box is not None:
            out.append(box)
    return out


def _painted(cmd) -> tuple:
    return tuple(cmd["rect"])


def _changed_rects(old, new):
    """Return old then new damage in paint order, or None if common commands moved."""
    from . import surface_render_plan as plan
    from ._surface_project import _cmd_key

    # Match the first occurrence on each side, including repeated identical draws.
    positions = {}
    for i in reversed(range(len(old))):
        positions.setdefault(_cmd_key(old[i]), []).append(i)
    last = -1
    added = []
    for cmd in new:
        indices = positions.get(_cmd_key(cmd))
        if not indices:
            added.append(plan._painted(cmd))
            continue
        index = indices.pop()
        if index < last:
            return None
        last = index
        old[index] = None
    removed = [plan._painted(cmd) for cmd in old if cmd is not None]
    removed.extend(added)
    return removed
