"""The engines' usage reports as route events (CSL-238). See README.md, "Usage".

An adapter turns one report of its engine into ONE route event of kind ``usage`` whose ``data`` holds the
figures KEYED BY SPAN: ``{"spans": {<span>: <payload>}}``, where each payload is exactly event.v1's ``usage``
object (``schemas/control/v1/event.v1.json``) and its own ``span`` equals its key. A report that gives a turn's
figures and a running total of the session gives both, under two keys, in the one event. So no count stands at
the top of ``data``: a ``turn`` figure and a ``session_total`` figure are never under one key, and a count
tells them apart by the key. A ``session_total`` is a running total: it replaces the one
before it of the same session and is never summed (event.v1's own words).

Where an adapter cannot read a report (the engine gave none, or no recorded fixture of ours holds its fields),
it writes the same event with every count ``unknown`` and the reason in ``data["not_read"]``, one of
``NOT_READ``: a figure that is not known is never 0.

The route events of kind ``usage`` that the Codex and Claude Code adapters wrote before this module (a
subscription window's ``usedPercent``, a ``rate_limit_event``'s status) are not token figures: they carry no
``spans`` key and are told apart by it.
"""

from __future__ import annotations

from collections.abc import Mapping

from recursion_core.routes import contract as c

SPANS = ("call", "turn", "session_total")  # event.v1's ``usage.span`` values
COUNTS = ("input_tokens", "output_tokens", "reasoning_tokens", "cache_read_tokens", "cache_write_tokens")
# The largest whole count every JSON reader keeps exact: a property of the wire format, not a setting.
MAX_EXACT = 2 ** 53 - 1
# Why a usage event carries no figure. Fixed codes: no engine text reaches an event.
NOT_READ = frozenset({
    "no_report",            # the engine reported no usage for this span before the run ended
    "no_recorded_fixture",  # the engine's usage fields are in no recorded fixture of ours, so they are not read
})


def unknown() -> dict:
    return {"value": None, "quality": "unknown", "provenance": "unavailable"}


def measure(value: int | float, quality: str, provenance: str) -> dict:
    if quality not in ("known", "lower_bound") or provenance not in ("observed", "modelled", "inferred"):
        raise ValueError((quality, provenance))
    if not c.finite_number(value) or value < 0 or (type(value) is int and value > MAX_EXACT):
        raise ValueError("a measured figure is a finite number from 0 up")
    return {"value": value, "quality": quality, "provenance": provenance}


def whole(value: object) -> int | None:
    """A count as the engine wrote it, when it is a JSON integer from 0 to ``MAX_EXACT`` (a boolean, a
    fraction, a negative or a larger number is not a count that can be kept exact)."""

    return value if type(value) is int and 0 <= value <= MAX_EXACT else None


def _figure(name: str, figure: object) -> dict:
    """A copy of ``figure`` when it is what ``unknown`` or ``measure`` gives (a count is whole), else ValueError."""

    out = dict(figure) if isinstance(figure, Mapping) else {}
    if out != unknown():
        if set(out) != {"value", "quality", "provenance"} or (name in COUNTS and whole(out["value"]) is None):
            raise ValueError(f"{name} is not a measured figure")
        out = measure(**out)
    return out


def payload(connection_id: str, model: str | None, span: str, counts: Mapping[str, dict] | None = None,
            cost_usd: dict | None = None) -> dict:
    """One event.v1 ``usage`` payload; a count or the cost not given is ``unknown``."""

    if span not in SPANS:
        raise ValueError(span)
    counts = dict(counts or {})
    if set(counts) - set(COUNTS):
        raise ValueError(sorted(set(counts) - set(COUNTS)))
    out = {"connection_id": connection_id, "model": model or None, "bucket": None, "span": span}
    for name in COUNTS:
        out[name] = _figure(name, counts[name]) if name in counts else unknown()
    out["cost_usd"] = _figure("cost_usd", cost_usd) if cost_usd is not None else unknown()
    return out


def event(source: str, spans: Mapping[str, dict], *, not_read: str | None = None) -> dict:
    """The one route event of a report: ``spans`` maps each span to its payload, and each payload's own
    span must be its key."""

    if not spans or any(span not in SPANS or not isinstance(p, Mapping) or p.get("span") != span
                        for span, p in spans.items()):
        raise ValueError("each payload sits under its own span")
    # Each figure is copied too: a caller that changes its payload later does not change the event.
    data: dict = {"spans": {span: {name: dict(part) if isinstance(part, Mapping) else part for name, part in p.items()}
                            for span, p in spans.items()}}
    if not_read is not None:
        if not_read not in NOT_READ:
            raise ValueError(not_read)
        data["not_read"] = not_read
    return c.event("usage", source, data)


def unread(source: str, connection_id: str, model: str | None, span: str, why: str) -> dict:
    """The event of a span whose figures are not read: every count and the cost ``unknown``."""

    return event(source, {span: payload(connection_id, model, span)}, not_read=why)
