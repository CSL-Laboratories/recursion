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
_SPANS_SET = frozenset(SPANS)
_COUNTS_SET = frozenset(COUNTS)
_FIGURE_KEYS = frozenset(("value", "quality", "provenance"))
_UNKNOWN_TUPLE = (None, "unknown", "unavailable")
_QUALITIES = ("known", "lower_bound")
_PROVENANCES = ("observed", "modelled", "inferred")
# The largest whole count every JSON reader keeps exact: a property of the wire format, not a setting.
MAX_EXACT = 2 ** 53 - 1
# Why a usage event carries no figure. Fixed codes: no engine text reaches an event.
NOT_READ = frozenset({
    "no_report",            # the engine reported no usage for this span before the run ended
    "no_recorded_fixture",  # the engine's usage fields are in no recorded fixture of ours, so they are not read
})


def unknown() -> dict:
    value, quality, provenance = _UNKNOWN_TUPLE
    return {"value": value, "quality": quality, "provenance": provenance}


def measure(value: int | float, quality: str, provenance: str) -> dict:
    if quality not in _QUALITIES or provenance not in _PROVENANCES:
        raise ValueError((quality, provenance))
    valid = 0 <= value <= MAX_EXACT if type(value) is int else c.finite_number(value) and value >= 0
    if not valid:
        raise ValueError("a measured figure is a finite number from 0 up")
    return {"value": value, "quality": quality, "provenance": provenance}


def whole(value: object) -> int | None:
    """A count as the engine wrote it, when it is a JSON integer from 0 to ``MAX_EXACT`` (a boolean, a
    fraction, a negative or a larger number is not a count that can be kept exact)."""

    return value if type(value) is int and 0 <= value <= MAX_EXACT else None


def _figure(name: str, figure: object) -> dict:
    """A copy of ``figure`` when it is what ``unknown`` or ``measure`` gives (a count is whole), else ValueError."""

    if type(figure) is not dict:
        if not isinstance(figure, Mapping):
            raise ValueError(f"{name} is not a measured figure")
        figure = dict(figure)
    if figure.keys() != _FIGURE_KEYS:
        raise ValueError(f"{name} is not a measured figure")
    value, quality, provenance = figure["value"], figure["quality"], figure["provenance"]
    if value is None and (value, quality, provenance) == _UNKNOWN_TUPLE:
        return figure.copy()
    if name in _COUNTS_SET and whole(value) is None:
        raise ValueError(f"{name} is not a measured figure")
    return measure(value, quality, provenance)


def _valid_span(span: str) -> bool:
    return span in _SPANS_SET if type(span) is str else span in SPANS


def _fleet_figure(value: int | float | None, exact: bool = True, provenance: str = "observed") -> dict:
    if value is None:
        return unknown()
    return {"value": value, "quality": "known" if value and exact else "lower_bound", "provenance": provenance}


def _fleet_event(engine: str, connection_id: str, model: str | None, span: str, inputs: int | None,
                 output: int | None, output_exact: bool, reasoning: int | None, read: int | None, written: int | None,
                 cost: int | float | None) -> dict | None:
    """Only for fleet scalars already checked by whole() or the finite cost check. No figure is caller-owned."""
    if not _valid_span(span):
        raise ValueError(span)
    if inputs is None and output is None and read is None and written is None and cost is None:
        return None
    report = {
        "connection_id": connection_id, "model": model or None, "bucket": None, "span": span,
        "input_tokens": _fleet_figure(inputs), "output_tokens": _fleet_figure(output, output_exact),
        "reasoning_tokens": _fleet_figure(reasoning), "cache_read_tokens": _fleet_figure(read),
        "cache_write_tokens": _fleet_figure(written), "cost_usd": _fleet_figure(cost, provenance="modelled"),
    }
    source = f"{engine}.usage"
    if type(connection_id) is not str or (model is not None and type(model) is not str) or type(span) is not str:
        return event(source, {span: report})
    return {"kind": "usage", "source": source, "data": {"spans": {span: report}}}


def payload(connection_id: str, model: str | None, span: str, counts: Mapping[str, dict] | None = None,
            cost_usd: dict | None = None) -> dict:
    """One event.v1 ``usage`` payload; a count or the cost not given is ``unknown``."""

    if not _valid_span(span):
        raise ValueError(span)
    if type(counts) is not dict:
        counts = dict(counts) if counts else {}
    if counts and not counts.keys() <= _COUNTS_SET:
        raise ValueError(sorted(key for key in counts if key not in _COUNTS_SET))
    out = {"connection_id": connection_id, "model": model or None, "bucket": None, "span": span}
    for name in COUNTS:
        out[name] = _figure(name, counts[name]) if name in counts else unknown()
    out["cost_usd"] = _figure("cost_usd", cost_usd) if cost_usd is not None else unknown()
    return out


def event(source: str, spans: Mapping[str, dict], *, not_read: str | None = None) -> dict:
    """The one route event of a report: ``spans`` maps each span to its payload, and each payload's own
    span must be its key."""

    if not spans:
        raise ValueError("each payload sits under its own span")
    for span, p in spans.items():
        if not _valid_span(span) or (type(p) is not dict and not isinstance(p, Mapping)) or p.get("span") != span:
            raise ValueError("each payload sits under its own span")
    # Each figure is copied too: a caller that changes its payload later does not change the event.
    copied = {}
    for span, p in spans.items():
        parts = {}
        for name, part in p.items():
            if type(part) is dict:
                part = part.copy()
            elif part is not None and type(part) is not str and isinstance(part, Mapping):
                part = dict(part)
            parts[name] = part
        copied[span] = parts
    data: dict = {"spans": copied}
    if not_read is not None:
        if not_read not in NOT_READ:
            raise ValueError(not_read)
        data["not_read"] = not_read
    return c.event("usage", source, data)


def unread(source: str, connection_id: str, model: str | None, span: str, why: str) -> dict:
    """The event of a span whose figures are not read: every count and the cost ``unknown``."""

    return event(source, {span: payload(connection_id, model, span)}, not_read=why)
