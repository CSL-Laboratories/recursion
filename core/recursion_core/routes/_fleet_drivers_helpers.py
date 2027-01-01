"""Read fields shared by the fleet drivers' streamed and final message envelopes."""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping


def _mapping(value: object) -> bool:
    return type(value) is dict or (value is not None and isinstance(value, Mapping))


def _is_assistant(message: object) -> bool:
    return _mapping(message) and message.get("role") == "assistant"


def _message_id(message: Mapping) -> str:
    return message["id"] if isinstance(message.get("id"), str) else ""


def _error_fields(msg: Mapping) -> tuple[str | None, object, str | None, Mapping]:
    """The nested error supplies the tag and status first. Only a flat error can use result as its text."""
    err = msg.get("error")
    if _mapping(err):
        tag = err.get("type")
        if not isinstance(tag, str):
            tag = err.get("code")
            if not isinstance(tag, str):
                tag = msg.get("code")
        status = err.get("status")
        if status is None:
            status = msg.get("status")
        text = err.get("message")
        src = err
    else:
        tag = err if isinstance(err, str) else msg.get("code")
        status = msg.get("status")
        text = msg.get("message")
        if not isinstance(text, str):
            text = msg.get("result")
        src = msg
    return tag if isinstance(tag, str) else None, status, text if isinstance(text, str) else None, src


def _limit_bucket(src: Mapping, msg: Mapping) -> tuple[str | None, bool]:
    """The bucket, and whether it was stated. A model scope with no model id names no bucket."""
    scope = src.get("scope")
    if scope is None:
        scope = msg.get("scope")
    model = src.get("model")
    if model is None:
        model = msg.get("model")
    if scope == "model" and isinstance(model, str) and model:
        return model, True
    return None, scope is not None and scope != "model"


def _join_errors(copies, fields, buckets, holders, holder_key) -> list[tuple[Mapping, dict, dict]]:
    """Fill missing fields from the innermost copies first, sharing hints only within a bucket."""
    stated = []
    indices = range(len(copies) - 1, -1, -1)
    for i, copy in enumerate(copies):
        tag, status, text, _ = fields[i]
        if tag is None and status is None and text is None and (stated or i != len(copies) - 1):
            continue  # keep the innermost untyped failure only if no copy says more
        order = [i] + [j for j in indices if j != i]
        bucket = buckets[i]
        for j in order:
            if not bucket[1] and buckets[j][1]:
                bucket = buckets[j]
            if text is None:
                text = fields[j][2]
        model, known = bucket
        held = tuple(one for j in order if not buckets[j][1] or buckets[j] == bucket for one in holders[j])
        if not known and any(one.get("scope") == "model" for one in held):
            model = next((one["model"] for one in held if isinstance(one.get("model"), str) and one["model"]), None)
        alone = {"code": tag, "status": status, "model": model, "message": text,
                 "scope": "model" if model is not None else "connection" if known else None, holder_key: holders[i]}
        joined = alone.copy()
        joined[holder_key] = held
        stated.append((copy, alone, joined))
    return stated


def _merge_buckets(new: dict, old: dict, maximum: int) -> dict:
    """Keep the latest reset per bucket in recency order. A connection limit always leads."""
    buckets = {}
    for signal in (*old.get("other_limits", ()), old, *new.get("other_limits", ()), new):
        model, reset = signal["model"], signal["reset_at"]
        known = buckets.pop(model, None)
        if known is not None and known["reset_at"] is not None and (reset is None or reset < known["reset_at"]):
            signal = known
        buckets[model] = signal
    lead = buckets.pop(None) if None in buckets else buckets.popitem()[1]
    # Copy only the surviving signals. The breaker's other_limits list must stay flat and caller-owned.
    result = lead.copy() if type(lead) is dict else dict(lead)
    result.pop("other_limits", None)
    if buckets:
        others = buckets.values() if len(buckets) < maximum else list(buckets.values())[-(maximum - 1):]
        result["other_limits"] = [one.copy() if type(one) is dict else dict(one) for one in others]
        for one in result["other_limits"]:
            one.pop("other_limits", None)
    return result


def _limit_hints(holders: tuple, latest: float, finite: Callable[[object], bool]) -> tuple:
    """Deduplicate typed hints in wire order, retaining waits until one cannot round away near the deadline."""
    epochs, waits = {}, {}
    for holder in holders:
        for name in ("resets_at", "resetsAt"):
            if (one := holder.get(name)) is not None and finite(one):
                epochs[type(one), one] = None
    for holder in holders:
        if (one := holder.get("retry_after_s")) is not None and finite(one) and one > 0:
            waits[type(one), one] = None
            if one >= 1024 * math.ulp(latest):
                return True, tuple(waits), tuple(epochs)
    return False, tuple(waits), tuple(epochs)
