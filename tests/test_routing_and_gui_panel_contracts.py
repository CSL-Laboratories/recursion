"""Offline properties of routing decisions and the venue data a panel displays."""

import html
import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from itertools import permutations, product
from pathlib import Path, PurePosixPath, PureWindowsPath
from threading import Barrier
from types import MappingProxyType


_CORE = str(Path(__file__).resolve().parents[1] / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from recursion_core.gui import panels
from recursion_core.gui.surface import Application
from recursion_core.routing import config, router


# API key metadata lets the logins exist even when the routes table is empty.
VENDORS = {"pi": "xai", "opencode": "anthropic", "hermes": "google"}
ENGINES = tuple(VENDORS)
RULES = (
    {"id": "z-kind", "when": {"task_kind": ["review", "edit"]},
     "route": {"engine": "pi", "model": "override"}},
    {"id": "a-specific", "when": {"task_kind": ["review"], "tags_all": ["fast", "\u96ea"]},
     "route": {"engine": "opencode"}},
)
MATCH = {"task_kind": "review", "tags": ["fast", "\u96ea"]}
READY = {"engines": {engine: {"routable": True} for engine in ENGINES}}


def routing_config(*, rules=RULES, policy="skip", order=ENGINES, installed=ENGINES, binary=None):
    logins = [{"id": "login-" + e, "vendor": VENDORS[e], "kind": "api_key",
               "connection_id": "key-" + e, "engines": [e]} for e in order]
    raw = {"version": 1, "logins": logins, "default": {"engine": "hermes"},
           "rules": list(rules), "undetected_rule": policy}
    routes = {
        e: {"route": {"engine": e, "model": e + "-base",
                      "connection": {"kind": "api_key", "id": "key-" + e}},
            "binary": binary, "deadline_s": 60}
        for e in order if e in installed
    }
    keys = {"key-" + e: {"provider": VENDORS[e]} for e in order}
    return config.load_config(raw, routes, keys)


def candidate(source, engine, model, skipped=None):
    return {"source": source, "engine": engine, "model": model, "skipped": skipped}


class RoutingContracts(unittest.TestCase):
    def test_rule_order_beats_specificity_and_lexical_order(self):
        for first, second in permutations(RULES):
            cfg = routing_config(rules=(first, second))
            engine = first["route"]["engine"]
            model = "override" if engine == "pi" else "opencode-base"
            for tags in permutations(["\u96ea", "extra", "fast"]):
                with self.subTest(first=first["id"], tags=tags):
                    task = {"task_kind": "review", "tags": [*tags, "fast"]}
                    decision = router.decide(cfg, READY, task)
                    self.assertEqual(decision, {
                        "ok": True, "reason": "config", "rule": first["id"],
                        "engine": engine, "model": model, "login": "login-" + engine,
                        "vendor": VENDORS[engine], "connection": {"kind": "api_key", "id": "key-" + engine},
                        "candidates": [candidate("rule:" + first["id"], engine, model)], "hand_pick": None,
                    })

    def test_rule_predicates_are_conjunctive_and_exact(self):
        cfg = routing_config(rules=RULES[::-1])
        for kind, tags, winner in (
            ("review", ["fast", "fast"], "pi"), ("review", ["\u96ea"], "pi"),
            ("review", ["FAST", "\u96ea"], "pi"), ("edit", MATCH["tags"], "pi"),
            ("Review", MATCH["tags"], "hermes"), (None, MATCH["tags"], "hermes"),
            ("review", [], "pi"), (None, None, "hermes"),
        ):
            with self.subTest(kind=kind, tags=tags):
                d = router.decide(cfg, READY, {"task_kind": kind, "tags": tags})
                self.assertTrue(d["ok"])
                self.assertEqual(d["engine"], winner)
                self.assertEqual(len(d["candidates"]), 1)
        d = router.decide(routing_config(rules=()), READY, MATCH)
        self.assertEqual((d["reason"], d["rule"], d["candidates"]),
                         ("default", None, [candidate("default", "hermes", "hermes-base")]))

    def test_tag_only_rule_and_same_engine_tie(self):
        tagged = {"id": "tag", "when": {"tags_all": ["fast"]}, "route": {"engine": "pi"}}
        cfg = routing_config(rules=(tagged, RULES[0]))
        for task in (MATCH, {"tags": ["fast"]}):
            d = router.decide(cfg, READY, task)
            self.assertEqual((d["rule"], d["model"]), ("tag", "pi-base"))
        busy = {"engines": dict(READY["engines"], pi={"routable": False, "reason": "busy"})}
        d = router.decide(cfg, busy, MATCH)
        self.assertEqual(d["candidates"], [
            candidate("rule:tag", "pi", "pi-base", "busy"),
            candidate("rule:z-kind", "pi", "override", "busy"),
            candidate("default", "hermes", "hermes-base"),
        ])

    def test_hand_pick_replaces_the_entire_chain_or_refuses_alone(self):
        cfg = routing_config()
        for pick in ({"engine": "pi"}, {"engine": "pi", "model": None},
                     {"engine": "hermes", "model": "manual"}):
            d = router.decide(cfg, READY, dict(MATCH, hand_pick=pick))
            engine = pick["engine"]
            model = pick.get("model") or "pi-base"
            self.assertEqual((d["reason"], d["rule"], d["engine"], d["model"]),
                             ("hand_pick", None, engine, model))
            self.assertEqual(d["hand_pick"], {"engine": engine, "model": pick.get("model")})
            self.assertEqual(d["candidates"], [candidate("hand_pick", engine, model)])
        remaining = {"engines": {e: {"routable": True} for e in ("opencode", "hermes")}}
        for engine, snapshot, reason, code in (
            ("pi", remaining, "not_detected", "hand_pick_engine_unavailable"),
            ("codex", READY, "no_login", "hand_pick_engine_without_login"),
            ("opencode", None, "detection_unavailable", "hand_pick_engine_unavailable"),
        ):
            pick = {"engine": engine, "model": "manual"}
            d = router.decide(cfg, snapshot, dict(MATCH, hand_pick=pick))
            self.assertEqual(d, {"ok": False, "code": code, "reason": reason, "rule": None,
                                 "engine": engine, "hand_pick": pick,
                                 "candidates": [candidate("hand_pick", engine, "manual", reason)]})
            self.assertIsNone(router.route_decision(d))

    def test_every_availability_chain_under_both_policies(self):
        states = (None, "offline", "not_detected", "route_not_configured")
        for policy, reasons in product(("skip", "refuse"), product(states, repeat=3)):
            with self.subTest(policy=policy, reasons=reasons):
                unavailable = dict(zip(ENGINES, reasons))
                installed = [e for e in ENGINES if unavailable[e] != "route_not_configured"]
                cfg = routing_config(policy=policy, installed=installed)
                detection = {"engines": {
                    e: ({"routable": False, "reason": "offline"} if reason == "offline" else {"routable": True})
                    for e, reason in unavailable.items() if reason != "not_detected"
                }}
                d = router.decide(cfg, detection, MATCH)
                # Refuse considers only the first match. Skip stops at the first
                # success or at the default, including when all three fail.
                end = 0 if policy == "refuse" else (reasons[:2] + (None,)).index(None)
                trace = [
                    candidate("rule:z-kind", "pi", "override", reasons[0]),
                    candidate("rule:a-specific", "opencode", "opencode-base" if "opencode" in installed else None,
                              reasons[1]),
                    candidate("default", "hermes", "hermes-base" if "hermes" in installed else None, reasons[2]),
                ]
                self.assertEqual(d["candidates"], trace[:end + 1])
                self.assertEqual(d["engine"], ENGINES[end])
                self.assertEqual(d["rule"], ("z-kind", "a-specific", None)[end])
                self.assertIs(d["ok"], reasons[end] is None)
                if d["ok"]:
                    self.assertEqual(d["reason"], "default" if end == 2 else "config")
                    self.assertEqual(d["model"], trace[end]["model"])
                    self.assertEqual(d["connection"], {"kind": "api_key", "id": "key-" + ENGINES[end]})
                else:
                    code = "default_engine_unavailable" if end == 2 else "rule_engine_unavailable"
                    self.assertEqual((d["code"], d["reason"]), (code, reasons[end]))
                    self.assertIsNone(router.route_decision(d))

    def test_missing_routes_and_empty_or_invalid_snapshots(self):
        with self.assertRaises(config.ConfigError) as caught:
            config.load_config({}, None, {})
        self.assertEqual(caught.exception.code, "no_routes")
        cfg = routing_config()
        for detection, reason in (
            (None, "detection_unavailable"), ({}, "detection_unavailable"),
            ({"engines": {}}, "not_detected"), ({"engines": None}, "detection_malformed"),
            ({"engines": {"unknown": {"routable": True}}}, "detection_malformed"),
        ):
            d = router.decide(cfg, detection, MATCH)
            self.assertFalse(d["ok"])
            self.assertEqual([c["skipped"] for c in d["candidates"]], [reason] * 3)
        for bad in ({"routable": 1}, {"routable": True, "reason": "busy"},
                    {"routable": False}, {"routable": False, "reason": "bad code"}):
            for order in permutations([("pi", {"routable": True}), ("codex", bad)]):
                snapshot = {"engines": dict(order)}
                self.assertEqual(router.snapshot(snapshot), (None, "detection_malformed"))
                d = router.decide(cfg, snapshot, MATCH)
                self.assertEqual(d["reason"], "detection_malformed")

    def test_snapshot_owns_its_entries_and_enforces_the_reason_code_boundary(self):
        entry = {"routable": False, "reason": "a" + "0" * 63, "extra": 12}
        snapshot = {"engines": {"pi": entry, "hermes": {"routable": True}}, "extra": True}
        expected = {"pi": {"routable": False, "reason": entry["reason"]},
                    "hermes": {"routable": True, "reason": None}}
        parsed, error = router.snapshot(snapshot)
        self.assertIsNone(error)
        self.assertEqual(parsed, expected)
        entry["reason"] += "x"
        self.assertEqual(parsed, expected)
        self.assertEqual(router.snapshot(snapshot), (None, "detection_malformed"))

    def test_empty_routes_never_substitute_another_engine(self):
        cfg = routing_config(installed=())
        for task, code in (({}, "default_engine_unavailable"),
                           (dict(MATCH, hand_pick={"engine": "pi"}), "hand_pick_engine_unavailable")):
            d = router.decide(cfg, READY, task)
            self.assertEqual((d["code"], d["reason"]), (code, "route_not_configured"))
            self.assertEqual(len(d["candidates"]), 1)
            self.assertIsNone(d["candidates"][0]["model"])
        cfg = routing_config(installed=("pi", "opencode"))
        d = router.decide(cfg, READY, {})
        self.assertEqual(d["candidates"], [candidate("default", "hermes", None, "route_not_configured")])
        self.assertFalse(d["ok"])

    def test_invalid_task_never_enters_the_chain(self):
        for task, code in (
            (None, "bad_task"), ({"tags": ["fast", ""]}, "bad_task"), ({"task_kind": 3}, "bad_task"),
            (dict(MATCH, hand_pick={"engine": "unknown"}), "bad_hand_pick"),
            (dict(MATCH, hand_pick={"engine": "pi", "model": "\u96ea"}), "bad_hand_pick"),
        ):
            d = router.decide(routing_config(), READY, task)
            self.assertEqual((d["ok"], d["code"], d["candidates"]), (False, code, []))

    def test_mapping_orders_preserve_serialized_decisions_and_records(self):
        rows = dict(READY["engines"], pi={"routable": False, "reason": "busy"})
        baseline = None
        for order, detected, fields in product(permutations(ENGINES), permutations(ENGINES),
                                               permutations(MATCH.items())):
            cfg = routing_config(order=order)
            detection = {"engines": {e: rows[e] for e in detected}}
            d = router.decide(cfg, detection, dict(fields))
            record = router.route_decision(d)
            self.assertEqual(record, {
                "reason": "config", "hand_pick": None,
                "chosen": {"engine": "opencode", "model": "opencode-base",
                           "connection": {"kind": "api_key", "id": "key-opencode"}},
                "candidates": [{"engine": "pi", "model": "override", "skipped": "busy"},
                               {"engine": "opencode", "model": "opencode-base", "skipped": None}],
            })
            wire = json.dumps([d, record])
            if baseline is None:
                baseline = wire
            self.assertEqual(wire, baseline)

    def test_run_record_does_not_share_mutable_fields_with_decision_or_task(self):
        cfg = routing_config()
        task = dict(MATCH, hand_pick={"engine": "opencode"})
        before = deepcopy(task)
        d = router.decide(cfg, READY, task)
        original = deepcopy(d)
        record = router.route_decision(d)
        self.assertEqual(record["hand_pick"], {"engine": "opencode", "model": None})
        record["hand_pick"].clear()
        record["chosen"]["connection"].clear()
        record["candidates"][0].clear()
        self.assertEqual(d, original)
        d["hand_pick"].clear()
        d["connection"].clear()
        d["candidates"].clear()
        self.assertEqual(task, before)
        self.assertEqual(router.decide(cfg, READY, task), original)


class VenueContracts(unittest.TestCase):
    def test_row_sequences_preserve_order_duplicates_and_exact_drops(self):
        labels = ("paper", "stock", "live", "Live", None)
        rows = [{"venue": label, "id": i} for i, label in enumerate(labels)]
        rows.extend([{"unknown": 0}, {}])
        for venue, owned in (("paper", (0, 1)), ("stock", (0, 1)), ("live", (2,))):
            for indices in product(range(len(rows)), repeat=3):
                with self.subTest(venue=venue, indices=indices):
                    value = {"rows": tuple(rows[i] for i in indices)}
                    kept = [rows[i] for i in indices if i in owned]
                    # Unlabelled scalars count individually. Empty containers
                    # disappear silently. A foreign row counts as one whole drop.
                    drops = [rows[i] if i < len(labels) else 0 for i in indices
                             if i not in owned and rows[i]]
                    expected = {"rows": kept} if kept else {}
                    withheld = []
                    out = panels._venue_only(value, venue, False, withheld)
                    if kept:
                        self.assertEqual(out, expected)
                    else:
                        self.assertIs(out, panels._DROP)
                    self.assertEqual(withheld, drops)
                    shown, flag = panels.filter_venue_rows(value, venue)
                    self.assertEqual(shown, expected)
                    self.assertIs(flag, bool(drops))
                    self.assertEqual(panels.filter_venue_rows(shown, venue), (expected, False))

    def test_empty_and_unlabelled_values_depend_on_scope(self):
        for value in (None, 0, "live", [], (), [{"venue": "live"}]):
            self.assertEqual(panels.filter_venue_rows(value, "live"), ({}, True))
        for value in ({}, {"a": []}, {"b": ({}, [], ())}):
            self.assertEqual(panels.filter_venue_rows(value, "live"), ({}, False))
        scalars = [False, 0, 1.5, None, "", "\u96ea"]
        dropped = []
        self.assertIs(panels._venue_only(scalars, "live", False, dropped), panels._DROP)
        self.assertEqual(dropped, scalars)
        row = {"venue": "live", "a": [], "b": {}, "data": scalars}
        self.assertEqual(panels.filter_venue_rows(row, "live"), (row, False))
        for invalid in (None, 0, []):
            self.assertEqual(panels.filter_venue_rows(row, invalid), ({}, True))

    def test_scoped_descendants_are_detached_and_foreign_subtrees_stay_out(self):
        inner = {"venue": "live", "id": 1}
        foreign = {"venue": "other", "nested": [inner]}
        row = {"venue": "live", "data": ({"a": [1]}, foreign), "bad": {3}, 9: "nonstring"}
        original = deepcopy(row)
        value = MappingProxyType({"items": (MappingProxyType(row),), "total": 42})
        dropped = []
        expected = {"items": [{"venue": "live", "data": [{"a": [1]}]}]}
        self.assertEqual(panels._venue_only(value, "live", False, dropped), expected)
        self.assertEqual(dropped, [foreign, {3}, "nonstring", 42])
        shown, flag = panels.filter_venue_rows(value, "live")
        self.assertIs(flag, True)
        self.assertEqual(shown, expected)
        shown["items"][0]["data"][0]["a"].append(2)
        self.assertEqual(row, original)
        self.assertEqual(panels.filter_venue_rows(value, "live"), (expected, True))

    def test_paper_prefixes_scope_only_the_shared_book(self):
        book = {"paper_total": 3, "stock_rows": [{"qty": 2}], "stock_empty": []}
        value = dict(book, paper=1, Stock_total=2, paperless_total=3,
                     paper_other={"venue": "live", "qty": 8})
        for venue in ("paper", "stock"):
            self.assertEqual(panels.filter_venue_rows(book, venue), (book, False))
            self.assertEqual(panels.filter_venue_rows(value, venue), (book, True))
        self.assertEqual(panels.filter_venue_rows(book, "live"), ({}, True))

    def test_metadata_exception_is_only_at_an_unlabelled_root(self):
        own = {"venue": "live", "id": 7}
        foreign = {"venue": "other", "id": 8}
        for key in ("errors", "provenance"):
            meta = {"messages": ["info", own, foreign], "empty": []}
            expected = {key: {"messages": ["info", own], "empty": []}}
            self.assertEqual(panels.filter_venue_rows({key: meta}, "live"), (expected, True))
            self.assertEqual(panels.filter_venue_rows(expected, "live"), (expected, False))
            nested = {"result": {key: meta}}
            self.assertEqual(panels.filter_venue_rows(nested, "live"),
                             ({"result": {key: {"messages": [own]}}}, True))
            self.assertEqual(panels.filter_venue_rows(dict(foreign, **{key: meta}), "live"), ({}, True))

    def test_metadata_still_rejects_non_json_values_and_invalid_keys(self):
        for key in ("errors", "provenance"):
            value = {key: MappingProxyType({"ok": (None, False, 0), "bad": {1}, 1: "invalid"})}
            self.assertEqual(panels.filter_venue_rows(value, "live"), ({key: {"ok": [None, False, 0]}}, True))
            self.assertEqual(panels.filter_venue_rows({key: [{"venue": None}]}, "live"), ({key: []}, True))

    def test_depth_bound_includes_level_64_and_withholds_the_next_container(self):
        for key in ("rows", "errors", "provenance"):
            value = {"venue": "live", "id": 1, "too_deep": [2]}
            expected = {"venue": "live", "id": 1}
            for _ in range(63):
                value, expected = [value], [expected]
            self.assertEqual(panels.filter_venue_rows({key: expected}, "live"), ({key: expected}, False))
            self.assertEqual(panels.filter_venue_rows({key: value}, "live"), ({key: expected}, True))


class PanelPageContracts(unittest.TestCase):
    def render(self, title, response, venue="live"):
        reads = []

        class LocalClient:
            def operator(self, command):
                reads.append(command)
                return response

        command = "operator.positions.inspect"
        panel = {"id": "book", "reads": [command, command], "title": title,
                 "venue": venue, "withhold_venue_data": False}
        app = Application(LocalClient(), lambda env: True, {"test"}, set(), panels=[panel])
        env = {"REQUEST_METHOD": "GET", "HTTP_HOST": "test", "PATH_INFO": "/panel",
               "QUERY_STRING": "id=book"}
        replies = []
        raw = b"".join(app(env, lambda status, headers: replies.append((status, dict(headers)))))
        self.assertEqual(len(replies), 1)
        status, headers = replies[0]
        self.assertEqual(status, "200 OK")
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(int(headers["Content-Length"]), len(raw))
        self.assertEqual(reads, [command])
        return raw.decode("utf-8")

    def test_escape_once_at_the_html_boundary_and_never_show_dropped_text(self):
        title = "Caf\u00e9 \U0001f680 <book> & \"quotes\" 'single' &lt;"
        payload = "</pre><em>\"'&\u96ea</em>"
        row = {"venue": "live", "<key>": payload}
        shown = {"rows": [row], "errors": [payload]}
        response = {"rows": [row, {"venue": "other", "text": "foreign-marker"}],
                    "errors": [payload], "status_code": "<unlabelled-marker>"}
        self.assertEqual(panels.filter_venue_rows(response, "live"), (shown, True))
        page = self.render(title, response)
        self.assertIn("<title>" + html.escape(title) + " - Recursion operator</title>", page)
        self.assertIn("<h2>" + html.escape(title) + "</h2>", page)
        self.assertNotIn(title, page)
        self.assertNotIn("<em>", page)
        self.assertNotIn("foreign-marker", page)
        self.assertNotIn("unlabelled-marker", page)
        self.assertEqual(page.count("Withheld:"), 1)
        pre = page.split("<pre>")[1].split("</pre>")[0]
        self.assertEqual(pre, html.escape(json.dumps(shown, indent=2, sort_keys=True)))
        self.assertEqual(json.loads(html.unescape(pre)), shown)

    def test_withheld_notice_tracks_drops_even_if_no_rows_remain(self):
        for venue in ("live", "paper", "stock"):
            for rows, notices in (([], 0), ([{}, []], 0), ([{"venue": venue}], 0),
                                  ([{"venue": "other"}], 1), ([0, None, {"venue": "other"}], 1)):
                with self.subTest(venue=venue, rows=rows):
                    page = self.render("Data", {"rows": rows}, venue)
                    self.assertEqual(page.count("Withheld:"), notices)
                    if notices:
                        self.assertIn("<pre>{}</pre>", page)

    def test_both_path_dialects_are_opaque_and_unicode_survives_rendering(self):
        baseline = router.decide(routing_config(), READY, MATCH)
        for path in (PureWindowsPath("D:/", "work", "\u96ea & data", "agent.exe"),
                     PurePosixPath("/", "work", "\u96ea & data", "agent")):
            with self.subTest(path=ascii(str(path))):
                text = str(path)
                task = dict(MATCH, cwd=text, tags=[*MATCH["tags"], text])
                self.assertEqual(router.decide(routing_config(binary=text), READY, task), baseline)
                own = {"venue": "live", "path": text}
                data = {"rows": [own, {"venue": "other", "path": text + ".hidden"}]}
                self.assertEqual(panels.filter_venue_rows(data, "live"), ({"rows": [own]}, True))
                page = self.render(text, data)
                self.assertIn("<h2>" + html.escape(text) + "</h2>", page)
                self.assertNotIn(".hidden", page)
                pre = page.split("<pre>")[1].split("</pre>")[0]
                self.assertEqual(json.loads(html.unescape(pre)), {"rows": [own]})


class ConcurrentContracts(unittest.TestCase):
    def test_shared_inputs_match_serial_calls_and_results_are_independent(self):
        cfg = routing_config()
        detection = {"engines": dict(READY["engines"], pi={"routable": False, "reason": "busy"})}
        tasks = [MATCH, {}, dict(MATCH, hand_pick={"engine": "pi"}), {"hand_pick": {"engine": "hermes"}}]
        venues = ("live", "paper", "stock", "other")
        data = {"rows": [{"venue": v, "values": [i]} for i, v in enumerate(venues)]}
        before = deepcopy((detection, tasks, data))

        def evaluate(index):
            d = router.decide(cfg, detection, tasks[index])
            shown, flag = panels.filter_venue_rows(data, venues[index])
            return d, router.route_decision(d), shown, flag

        expected = [evaluate(i) for i in range(4)]
        start = Barrier(4, timeout=5)

        def worker(offset):
            start.wait()
            return [evaluate((offset + i) % 4) for i in range(32)]

        with ThreadPoolExecutor(max_workers=4) as pool:
            batches = list(pool.map(worker, range(4)))
        for offset, batch in enumerate(batches):
            for i, result in enumerate(batch):
                self.assertEqual(result, expected[(offset + i) % 4])
                result[0]["candidates"].clear()
                result[2]["rows"][0]["values"].clear()
        self.assertEqual((detection, tasks, data), before)
        self.assertEqual([evaluate(i) for i in range(4)], expected)


if __name__ == "__main__":
    unittest.main()
