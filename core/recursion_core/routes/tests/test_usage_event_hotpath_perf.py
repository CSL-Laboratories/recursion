"""Fleet ingestion compared with constructing the same event through the public usage API."""

from __future__ import annotations

import json
import math
import random
import time
import unittest
from collections import UserDict
from collections.abc import Mapping
from statistics import median
from types import MappingProxyType

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import usage as u

CONN = "subscription:A"
ALIASES = {
    "input_tokens": ("input",),
    "output_tokens": ("output",),
    "reasoning_tokens": ("thoughts", "reasoning"),
    "cache_read_tokens": ("cacheRead", "cached"),
    "cache_write_tokens": ("cacheWrite",),
}


def reference(engine, raw, connection_id, model, *, span="turn"):
    if not isinstance(raw, Mapping):
        return None
    values = {}
    for name, aliases in ALIASES.items():
        for key in (name, *aliases):
            value = raw.get(key)
            if value is not None:
                if type(value) is int and 0 <= value < 2 ** 53:
                    values[name] = value
                break
    counts = {name: u.measure(value, "known" if value else "lower_bound", "observed")
              for name, value in values.items()}
    given = [values[name] for name in ("output_tokens", "reasoning_tokens") if name in values]
    if len(given) == 2 and 0 < sum(given) < 2 ** 53:
        counts["output_tokens"] = u.measure(sum(given), "known", "observed")
    elif given:
        counts["output_tokens"] = u.measure(max(given), "lower_bound", "observed")

    cost = raw.get("cost_usd")
    if cost is None:
        cost = raw.get("cost")
        if isinstance(cost, Mapping):
            cost = cost.get("total")
    dollars = None
    if ((type(cost) is int and 0 <= cost < 2 ** 53)
            or (type(cost) is float and math.isfinite(cost) and cost >= 0)):
        dollars = u.measure(cost, "known" if cost else "lower_bound", "modelled")
    report = u.payload(connection_id, model, span, counts, dollars)
    if counts or dollars:
        return u.event(f"{engine}.usage", {span: report})
    return None


class FleetUsageTests(unittest.TestCase):
    def test_random_reports_match_public_api_and_own_every_figure(self):
        rng = random.Random(238)
        values = (0, 1, 9, u.MAX_EXACT, u.MAX_EXACT + 1, 10 ** 400, True, False, None, -1,
                  0.125, -0.0, float("nan"), math.inf, -math.inf, [], {}, "3")
        keys = [key for name, aliases in ALIASES.items() for key in (name, *aliases)]
        emitted = 0
        for index in range(3000):
            raw = {key: rng.choice(values) for key in keys if rng.random() < 0.45}
            if index % 2:
                raw["cost"] = {"total": rng.choice(values)} if index % 3 else rng.choice(values)
            if index % 4:
                raw["cost_usd"] = rng.choice(values)
            if index % 5 == 0:
                raw = UserDict(raw)
            span = rng.choice(u.SPANS)
            args = ("pi", raw, CONN, rng.choice(("m", "", None)))
            expected = reference(*args, span=span)
            actual = fd.usage_event_from_dict(*args, span=span)
            # Serialized equality distinguishes 0, 0.0, -0.0 and false, and checks field order.
            self.assertEqual(json.dumps(actual), json.dumps(expected), raw)
            if actual is None:
                continue
            emitted += 1
            other = fd.usage_event_from_dict(*args, span=span)
            report = actual["data"]["spans"][span]
            for key in (*u.COUNTS, "cost_usd"):
                self.assertEqual(report[key], expected["data"]["spans"][span][key])
                report[key].clear()
            report.clear()
            actual["data"]["spans"].clear()
            actual["data"].clear()
            actual.clear()
            self.assertEqual(other, expected)
            self.assertEqual(fd.usage_event_from_dict(*args, span=span), expected)
        self.assertGreater(emitted, 1000)
        self.assertLess(emitted, 3000)

    def test_output_boundaries_and_alias_precedence(self):
        for raw, value, quality in (
            ({"thoughts": 2}, 2, "lower_bound"),
            ({"output": 4, "thoughts": None, "reasoning": 0}, 4, "known"),
            ({"output_tokens": False, "output": 8, "reasoning": 2}, 2, "lower_bound"),
            ({"output": 0, "reasoning": 0}, 0, "lower_bound"),
            ({"output": u.MAX_EXACT - 1, "reasoning": 1}, u.MAX_EXACT, "known"),
            ({"output": 2, "reasoning": u.MAX_EXACT}, u.MAX_EXACT, "lower_bound"),
        ):
            result = fd.usage_event_from_dict("pi", raw, CONN, "m")
            self.assertEqual(result["data"]["spans"]["turn"]["output_tokens"], u.measure(value, quality, "observed"))

    def test_invalid_span_even_when_no_numbers_survive(self):
        for span in ("", "total", None, [], {}):
            for raw in ({}, {"input": 0}, {"cost": -1}):
                with self.assertRaises(ValueError) as error:
                    fd.usage_event_from_dict("pi", raw, CONN, "m", span=span)
                self.assertEqual(error.exception.args, (span,))
            self.assertIsNone(fd.usage_event_from_dict("pi", [], CONN, "m", span=span))

    def test_public_payload_and_event_snapshot_mappings(self):
        figure = u.measure(3, "known", "inferred")
        counts = UserDict({name: MappingProxyType(figure) for name in u.COUNTS})
        report = u.payload(CONN, "", "turn", counts, figure)
        original = figure.copy()
        figure.clear()
        counts.clear()
        self.assertIsNone(report["model"])
        report["extra"] = UserDict(original)
        result = u.event("s", {"turn": MappingProxyType(report)})
        for key in (*u.COUNTS, "cost_usd", "extra"):
            self.assertEqual(report[key], original)
            report[key].clear()
        report.clear()
        copied = result["data"]["spans"]["turn"]
        for key in (*u.COUNTS, "cost_usd", "extra"):
            self.assertEqual(copied[key], original)
            copied[key].clear()

    def test_unread_does_not_share_unknowns(self):
        for why in u.NOT_READ:
            args = ("s", CONN, "m", "call", why)
            event = u.unread(*args)
            self.assertEqual(event["data"]["not_read"], why)
            before = json.dumps(event)
            for key in (*u.COUNTS, "cost_usd"):
                part = event["data"]["spans"]["call"][key]
                self.assertEqual(part, {"value": None, "quality": "unknown", "provenance": "unavailable"})
                part.clear()
            self.assertEqual(json.dumps(u.unread(*args)), before)

    def test_validation_errors_keep_their_arguments(self):
        def rejected(reason, fn, *args, **kwargs):
            with self.assertRaises(ValueError) as error:
                fn(*args, **kwargs)
            self.assertEqual(error.exception.args, (reason,))

        args = (CONN, "m", "turn")
        rejected(["a", "z"], u.payload, *args, {"z": None, "a": None})
        good = u.measure(1, "known", "observed")
        for bad in (None, 1, {}, {**good, "raw": 1}, {**good, "value": 0.5}, {**good, "value": True},
                    {**good, "value": None}, {**good, "value": u.MAX_EXACT + 1}):
            rejected("input_tokens is not a measured figure", u.payload, *args, {"input_tokens": bad})
        for quality, provenance in (([], "observed"), ("known", {}), ("unknown", "unavailable")):
            bad = {**good, "quality": quality, "provenance": provenance}
            rejected((quality, provenance), u.payload, *args, {"input_tokens": bad})
        for bad in (math.inf, -math.inf, math.nan, -1, True, 10 ** 400, "0"):
            rejected("a measured figure is a finite number from 0 up", u.payload, *args, cost_usd={**good, "value": bad})
        for spans in ({}, {"turn": "turn"}, {"bad": {"span": "bad"}}, {"turn": {"span": "call"}}):
            rejected("each payload sits under its own span", u.event, "s", spans)
        rejected("bad", u.event, "s", {"turn": {"span": "turn"}}, not_read="bad")

    def test_sparse_ingestion_faster_than_public_construction(self):
        reports = [{"input": 30} for _ in range(4000)]
        samples = {reference: [], fd.usage_event_from_dict: []}
        for trial in range(7):
            for convert in (samples if trial % 2 else reversed(samples)):
                start = time.perf_counter()
                for raw in reports:
                    convert("pi", raw, CONN, "m")
                samples[convert].append(time.perf_counter() - start)
        self.assertLess(median(samples[fd.usage_event_from_dict]), median(samples[reference]))


if __name__ == "__main__":
    unittest.main()
