"""In-memory contracts for plugin composition, supervisory rungs and S1 projection."""

import hashlib
import json
import re
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from io import BytesIO
from itertools import combinations, permutations, product
from pathlib import PurePosixPath, PureWindowsPath
from threading import Barrier

from recursion_core.gui import Application, compose
from recursion_core.gui import supervisory_rungs as rungs
from recursion_core.gui import surface_ir as ir
from recursion_core.gui import surface_render_plan as plans
from recursion_core.gui import workspace_widgets as widgets
from recursion_core.gui.supervisory_rungs import SupervisoryRungController, SupervisoryRungError

RUNGS = ("R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board")
HEALTH = "operator.health.inspect"
BUDGETS = "operator.budgets.inspect"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class Client:
    def __init__(self):
        self.reads = []

    def routes(self):
        return [{"id": "local", "class": "engine", "engine": "present"}]

    def operator(self, command):
        self.reads.append(command)
        return {"status_code": "ok", "result": {"read": command}}


def application(plugins=(), client=None):
    return compose(client or Client(), lambda env: True, {"ui.test"}, {"https://ui.test"}, plugins=plugins)


def request(app, path="/", query="", payload=None):
    env = dict(REQUEST_METHOD="GET", PATH_INFO=path, QUERY_STRING=query, HTTP_HOST="ui.test")
    if payload is not None:
        raw = canonical(payload)
        env.update(REQUEST_METHOD="POST", HTTP_ORIGIN="https://ui.test",
                   CONTENT_TYPE="application/json", CONTENT_LENGTH=str(len(raw)))
        env["wsgi.input"] = BytesIO(raw)
    responses = []
    body = b"".join(app(env, lambda status, headers: responses.append((status, dict(headers)))))
    (status, headers), = responses
    return status, headers, body


class CompositionTests(unittest.TestCase):
    def test_empty_registries_keep_one_of_each_section_in_order(self):
        app = application()
        self.assertIsInstance(app, Application)
        status, headers, raw = request(app)
        self.assertEqual(status, "200 OK")
        self.assertEqual(headers["Content-Length"], str(len(raw)))
        self.assertEqual(request(application([{}, {"panels": [], "required": {}}])), (status, headers, raw))
        html = raw.decode("utf-8")
        sections = ["panels-h", "routes-h", "reads-h", "actions-h", "stop-h"]
        self.assertEqual(re.findall(r'<section aria-labelledby="([^"]+)">', html), sections)
        self.assertEqual(re.findall(r'<h2 id="([^"]+)">', html), sections)
        self.assertIn("Plugin panels</h2><ul></ul>", html)
        self.assertIn("gap:surface:desktop", html)
        self.assertEqual(request(app, "/panel", "id=missing")[0], "400 Bad Request")

    def test_plugin_permutations_preserve_panel_and_first_missing_subject_order(self):
        for order in permutations(("z", "a", "m")):
            with self.subTest(order=order):
                plugins = [{"required": {"engine": [key, "shared", "present"]},
                            "panels": [{"id": key, "title": key, "reads": [HEALTH]}]} for key in order]
                before = deepcopy(plugins)
                app = application(iter(plugins))
                self.assertEqual(plugins, before)
                plugins[0]["required"]["engine"].clear()
                plugins[1]["panels"][0]["title"] = "changed"
                plugins[2]["panels"].clear()
                result = request(app)
                self.assertEqual(result, request(application(before)))
                html = result[2].decode("utf-8")
                self.assertEqual(re.findall(r'/panel\?id=(\w+)">(\w+)</a>', html), [(k, k) for k in order])
                gaps = re.findall(r"gap:engine:(z|a|m|shared|present)</th>", html)
                self.assertEqual(gaps, [order[0], "shared", *order[1:]])

    def test_panel_read_order_and_escaped_title_survive_source_mutation(self):
        panel = {"id": "p" * 96, "title": "<Caf\u00e9 & Co>", "reads": [HEALTH, BUDGETS, HEALTH]}
        client = Client()
        app = application([{"panels": [panel]}], client)
        panel["reads"].clear()
        self.assertEqual(client.reads, [])
        status, headers, raw = request(app, "/panel", "id=" + panel["id"])
        self.assertEqual(status, "200 OK")
        self.assertEqual(headers["Content-Length"], str(len(raw)))
        self.assertIn(b"<h2>&lt;Caf\xc3\xa9 &amp; Co&gt;</h2>", raw)
        self.assertEqual(re.findall(b"<h3>(.*?)</h3>", raw), [b"Health", b"Budgets"])
        self.assertEqual(client.reads, [HEALTH, BUDGETS])

    def test_invalid_or_colliding_panel_refuses_whole_composition(self):
        panel = {"id": "first", "title": "First", "reads": [HEALTH]}
        for bad in ({}, panel, dict(panel, id="x" * 97), dict(panel, id="other", reads=[]),
                    dict(panel, id="other", reads=["operator.interventions.request_stop"])):
            with self.subTest(panel=bad), self.assertRaises(ValueError):
                application([{"panels": [panel]}, {"panels": [bad]}])

    def test_workspace_pin_is_local_to_composition_and_serializes_canonically(self):
        def dispatch(app, op, **params):
            payload = {"op": "supervisory." + op, "params": params}
            status, headers, raw = request(app, "/api/workspace/dispatch", payload=payload)
            self.assertEqual(status, "200 OK")
            self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
            self.assertEqual(raw, canonical(json.loads(raw)))
            return json.loads(raw)

        one, two = application(), application()
        initial = dispatch(one, "snapshot")
        self.assertEqual(initial["rung"], SupervisoryRungController().snapshot())
        pinned = dispatch(one, "pin", rung=RUNGS[3])
        expected = dict(initial["rung"], rung=RUNGS[3], pinned=True)
        self.assertEqual(pinned["rung"], expected)
        self.assertIs(pinned["exception_header_visible"], True)
        self.assertEqual(dispatch(one, "snapshot"), dict(initial, rung=expected))
        self.assertEqual(dispatch(two, "snapshot"), initial)
        self.assertEqual(dispatch(one, "pin", rung=None)["rung"], initial["rung"])


class RungTests(unittest.TestCase):
    def test_state_schema_allows_transient_load_but_rejects_missing_or_invalid_fields(self):
        state = dict(rung=RUNGS[0], n_agents=50, visible_nodes=15, alarm_rate_per_hr=6, pinned=False)
        checked = rungs.validate_rung_state(state)
        self.assertEqual(checked, state)
        self.assertIsNot(checked, state)
        for key in state:
            incomplete = state.copy()
            del incomplete[key]
            with self.subTest(missing=key), self.assertRaisesRegex(SupervisoryRungError, "E_UX_NODE_CAP"):
                rungs.validate_rung_state(incomplete)
        for fields in ({"pinned": 1}, {"rung": "R5"}, {"visible_nodes": 16}, {"visible_nodes": 1.0},
                       {"n_agents": True}, {"n_agents": 51}, {"extra": None}):
            with self.subTest(fields=fields), self.assertRaisesRegex(SupervisoryRungError, "E_UX_NODE_CAP"):
                rungs.validate_rung_state(dict(state, **fields))
        for fields in ({"alarm_rate_per_hr": 6.01}, {"escalations_per_agent_hr": 0.121}):
            with self.subTest(fields=fields), self.assertRaisesRegex(SupervisoryRungError, "E_UX_ALARM_BUDGET"):
                rungs.validate_rung_state(dict(state, **fields))

    def test_every_load_converges_monotonically_from_every_rung(self):
        self.assertEqual(rungs.RUNG_ORDER, RUNGS)
        self.assertEqual(rungs.RUNG_MAX_N, dict(zip(RUNGS, (1, 5, 20, 50))))
        for start, count in product(range(4), range(51)):
            with self.subTest(start=start, count=count):
                goal = sum(count > limit for limit in (1, 5, 20))
                step, hold = (1, 120) if goal > start else (-1, 600)
                ctrl = SupervisoryRungController(initial_rung=RUNGS[start])
                self.assertEqual(ctrl.observe(count, 0)["rung"], RUNGS[start])
                now = 0
                for index in range(start, goal, step):
                    now += hold
                    self.assertEqual(ctrl.observe(count, now - 0.5)["rung"], RUNGS[index])
                    state = ctrl.observe(count, now)
                    self.assertEqual((state["rung"], state["n_agents"]), (RUNGS[index + step], count))
                self.assertEqual(ctrl.observe(count, now + 10000)["rung"], RUNGS[goal])
                self.assertEqual(ctrl.plane_b_events, [])

    def test_cancelled_holds_restart_and_pins_do_not_freeze_telemetry(self):
        ctrl = SupervisoryRungController(initial_rung=RUNGS[1])
        ctrl.pin(RUNGS[0])
        for now, count, index in ((0, 6, 1), (119, 5, 1), (120, 6, 1), (239, 6, 1), (240, 6, 2),
                                  (241, 1, 2), (840, 21, 2), (841, 1, 2), (1440, 1, 2), (1441, 1, 1)):
            with self.subTest(now=now):
                state = ctrl.observe(count, now)
                self.assertIs(state["pinned"], True)
                self.assertEqual(state["rung"], RUNGS[0])
                self.assertEqual(ctrl.telemetry_rung, RUNGS[index])
        self.assertEqual(ctrl.unpin(), dict(state, rung=RUNGS[1], pinned=False))

    def test_lease_window_and_expiry_inclusive_and_unique_across_aliases(self):
        ctrl = SupervisoryRungController()
        leases = [{"agent_id": "a", "last_seen_ms": 40000}, {"agent": "a", "ts_s": 100},
                  {"author": "agent:b", "expires_at_ms": 100000}, {"author": "human:c", "ts_s": 100},
                  {"agent": "d", "ts_ms": 39999}, {"agent": "e", "ts_ms": 100001},
                  {"agent": "f", "ts_s": 100, "expires_at_ms": 99999},
                  {"agent": "g", "ts_s": 100, "revoked": True}]
        for item, expected in zip(leases, [1, 1, 1, 0, 0, 0, 0, 0], strict=True):
            self.assertEqual(ctrl.count_live_leases([item], 100), expected)
        self.assertEqual(ctrl.count_live_leases(lambda: reversed(leases), 100), 2)
        self.assertEqual(ctrl.count_live_leases([], 100), 0)
        many = [{"agent": str(i), "ts_s": 100} for i in range(51)]
        self.assertEqual(ctrl.count_live_leases(many[:-1], 100), 50)
        with self.assertRaisesRegex(SupervisoryRungError, "E_UX_NODE_CAP"):
            ctrl.count_live_leases(many, 100)

    def test_refused_samples_are_atomic_and_do_not_advance_the_clock(self):
        ctrl = SupervisoryRungController(clock=lambda: 500)
        before = ctrl.observe(5, 10)
        for count, now, fields, code in (
            (True, 250, {}, "E_UX_NODE_CAP"), (-1, 250, {}, "E_UX_NODE_CAP"),
            (51, 250, {}, "E_UX_NODE_CAP"), (2, 9, {}, "E_UX_NODE_CAP"),
            (2, 501, {}, "E_UX_NODE_CAP"), (2, float("nan"), {}, "E_UX_NODE_CAP"),
            (2, 250, {"alarm_rate_per_hr": float("inf")}, "E_UX_ALARM_BUDGET"),
            (2, 250, {"escalations_per_agent_hr": -1}, "E_UX_ALARM_BUDGET"),
            (2, 250, {"ut_ratio": False}, "E_JHM3_UT_CEILING"),
        ):
            with self.subTest(count=count, now=now, fields=fields):
                with self.assertRaises(SupervisoryRungError) as caught:
                    ctrl.observe(count, now, **fields)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(ctrl.plane_b_events[-1]["code"], code)
                self.assertEqual(ctrl.snapshot(), before)
        self.assertEqual(ctrl.observe(5, 130)["rung"], RUNGS[1])

    def test_budget_clamping_and_sustained_utilization_during_pin(self):
        events = []
        ctrl = SupervisoryRungController(initial_rung=RUNGS[3], on_plane_b=events.append)
        ctrl.pin(RUNGS[0])
        at_limit = ctrl.observe(50, 0, alarm_rate_per_hr=6, escalations_per_agent_hr=0.12, ut_ratio=0.7)
        self.assertEqual(events, [])
        over = ctrl.observe(50, 1, alarm_rate_per_hr=7, escalations_per_agent_hr=0.13, ut_ratio=0.71)
        self.assertEqual(over, dict(at_limit, alarm_budget_exceeded=True))
        self.assertEqual(ctrl.snapshot(), at_limit)
        self.assertEqual(events, [dict(code="E_UX_ALARM_BUDGET", over_budget=True,
                                       alarm_rate_per_hr=7, escalations_per_agent_hr=0.13)])
        for now, ratio, cue in ((900, 0.9, False), (901, 0.9, True), (1801, 0.9, True), (1802, 0.7, False)):
            ctrl.observe(50, now, ut_ratio=ratio)
            self.assertIs(ctrl.shed_load_cue, cue)
            self.assertIs(ctrl.auto_paused, False)
        self.assertEqual([e["code"] for e in events], ["E_UX_ALARM_BUDGET", "E_JHM3_UT_CEILING"])

    def test_clusters_reconstruct_original_priority_at_every_cut(self):
        for size, (target, cap) in product(range(52), ((1, 15), (12, 15), (13, 5), (30, 30))):
            with self.subTest(size=size, target=target, cap=cap):
                nodes = [{"id": i} for i in range(size)]
                before = deepcopy(nodes)
                shown = rungs.cluster_nodes(nodes, target=target, hard_cap=cap)
                self.assertEqual(nodes, before)
                limit = min(target, cap, 15)
                self.assertEqual(len(shown), min(size, limit))
                if size <= limit:
                    self.assertEqual(shown, before)
                else:
                    tail = shown[-1]
                    self.assertEqual((tail["kind"], tail["count"]), ("cluster", size - limit + 1))
                    self.assertEqual(shown[:-1] + tail["members"], before)

    def test_zoom_tiers_keep_last_view_on_refusal_and_withhold_sensitive_clusters(self):
        ctrl = SupervisoryRungController(initial_rung=RUNGS[2])
        nodes = [{"id": i} for i in range(15)]
        for tier, size in product(("fleet", "project", "diff"), (0, 1, 12, 15)):
            result = ctrl.render_semantic_zoom(nodes[:size], tier=tier)
            self.assertEqual(result, dict(nodes=nodes[:size], visible_nodes=size, tier=tier, clustered=False))
            self.assertEqual(ctrl.snapshot()["visible_nodes"], size)
        before = ctrl.snapshot()
        for bad, tier in (([], "other"), ([None], "fleet"), (nodes + [{}], "diff"),
                          (nodes + [{"meta": [{"mood": "private"}]}], "project")):
            with self.assertRaisesRegex(SupervisoryRungError, "E_UX_NODE_CAP"):
                ctrl.render_semantic_zoom(bad, tier=tier)
            self.assertEqual(ctrl.snapshot(), before)
        safe, withheld = ctrl.plane_b_events[-2:]
        self.assertEqual(safe["clustered"], rungs.cluster_nodes(nodes + [{}]))
        self.assertIs(withheld["clustered_withheld"], True)
        self.assertNotIn("clustered", withheld)
        self.assertNotIn(b"private", canonical(withheld))

    def test_card_assumptions_are_bounded_detached_and_screened_recursively(self):
        check = rungs.check_card_payload_affordances
        self.assertEqual(check({}), [])
        items = [{"values": (i, None)} for i in range(32)]
        accepted = check({"plan_assumptions": items})
        items[0]["values"] = ()
        self.assertEqual(accepted, [{"values": [i, None]} for i in range(32)])
        for invalid in (None, [None], items + [{}], [{"nested": ({"HeatMap": 1},)}],
                        [{"nested": ["show LogProbs"]}], [{"x": float("nan")}]):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(SupervisoryRungError, "E_CARD_BANNED"):
                check({"plan_assumptions": invalid})


def chart(key="data", values=(None, 0, 2, 4), **changes):
    return {"id": key, "type": "DataChart", "title": "Series " + key, "live": "off",
            "style": "bar", "unit": "items", "baseline_zero": True, "axis_break_shown": False,
            "points": [{"label": f"p{i}", "value": v} for i, v in enumerate(values)], **changes}


def document(*cards):
    return {"version": "s1.widgets/1", "scope": "#workspace",
            "theme": {"background": "#ffffff", "text": "#111111", "large_text": "#222222",
                      "ui": "#333333", "large_pt": 18, "large_bold": False},
            "widgets": list(cards)}


def project(doc, **options):
    return widgets.WorkspaceWidgets(clock=lambda: 0).compile(doc, **options)


class WidgetTests(unittest.TestCase):
    def test_missing_results_and_fences_with_mixed_sources(self):
        for result in (None, [], {}, {"text": 0}, {"surface": []}, {"surface": [None, 1]}):
            self.assertEqual(widgets.widgets_for(result), ("", []))
        docs = [document(chart(key)) for key in "abcdef"]
        for newline in ("\n", "\r\n"):
            lines = ["Intro"]
            for doc in docs[2:]:
                lines.extend(["```s1.widgets", json.dumps(doc), "```"])
            result = {"surface": [docs[0], None, docs[1]], "text": newline.join(lines)}
            text, answers = widgets.WorkspaceWidgets(clock=lambda: 0).widgets_for(result)
            self.assertEqual(text, "Intro")
            self.assertEqual([a["widgets"][0]["id"] for a in answers], list("abcd"))
        text, answers = widgets.widgets_for({"text": "Intro\n```s1\n{\n```"})
        self.assertEqual((text, answers[0]["stage"]), ("Intro", "admission"))

    def test_admission_boundaries_match_for_structured_and_wire_inputs(self):
        valid = [document(chart(values=[None])), document(chart(values=range(64), title="x" * 128)),
                 document(*(chart(f"c{i}") for i in range(16)))]
        for doc in valid:
            with self.subTest(size=len(doc["widgets"])):
                expected = project(doc)
                self.assertEqual(expected["code"], "ok")
                self.assertEqual(expected["plain"], ir.render_plain(doc))
                self.assertEqual(len(expected["nodes"]), len(doc["widgets"]))
                self.assertEqual(project(canonical(doc)), expected)
        missing = document(chart())
        del missing["widgets"][0]["points"][0]["value"]
        invalid = [None, {}, document(), document({}), missing, document(chart(), chart()),
                   document(*(chart(f"c{i}") for i in range(17))),
                   *(document(chart(values=v)) for v in ([], range(65), [True], [-1], [2**53])),
                   *(document(chart(title=t)) for t in ("", " ", "x" * 129, "<private>", "\ud800"))]
        for index, doc in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(ir.AdmissionError):
                    ir.admit_document(doc)
                for source in (doc, canonical(doc)):
                    answer = widgets.compile_widgets(source)
                    self.assertEqual((answer["code"], answer["stage"]), ("refused", "admission"))
                    self.assertEqual(set(answer), {"code", "stage", "detail"})
                    self.assertNotIn(b"private", canonical(answer))

    def test_paths_are_inert_text_with_reversible_escaping_in_each_projection(self):
        for path, escaped in ((PureWindowsPath("logs", "caf\u00e9.txt"), r"logs\\caf\u00e9.txt"),
                              (PurePosixPath("logs", "caf\u00e9.txt"), r"logs/caf\u00e9.txt")):
            with self.subTest(path=ascii(str(path))):
                doc = document(chart(title=str(path)))
                raw = ir.canonical_bytes(doc)
                self.assertIn(b"caf\xc3\xa9", raw)
                answer = project(raw)
                self.assertEqual(answer, project(doc))
                self.assertEqual(answer["digest"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(answer["plain"], f"[DataChart data] {escaped}\np0: Unknown items\n"
                                 "p1: 0 items\np2: 2 items ##########\np3: 4 items ####################\n")
                children = answer["nodes"][0]["children"]
                self.assertEqual(children[0]["text"], str(path).replace("\\", "\\\\"))
                self.assertEqual([c["attrs"]["data-bar"] for c in children[1:]], [0, 0, 10, 20])
                commands = answer["plan"]["commands"]
                self.assertEqual(next(c["text"] for c in commands if c["kind"] == "text_run"), escaped)
                bars, = [c["bars"] for c in commands if c["kind"] == "bar_series"]
                self.assertEqual([b[2] for b in bars], [172, 344])

    def test_workspace_clamps_viewport_and_matches_reference_plan(self):
        doc = document(chart("first"), chart("next"), chart("last"))
        before = deepcopy(doc)
        sizes = [((0, -1, 499), (320, 240, 1000)), ((True, None, 1.5), (720, 900, 1000)),
                 ((5000, 5000, 4000), (1600, 4096, 3000)), ((501, 321, 1250), (501, 321, 1250))]
        for (requested, expected), target, scroll in product(sizes, ("canvas2d", "webgpu"), (0, 71, 2**31 - 1)):
            with self.subTest(size=requested, target=target, scroll=scroll):
                viewport = dict(zip(("width", "height", "dpr_milli"), requested))
                answer = project(doc, viewport=viewport, target=target, scroll_y=scroll)
                plan = plans.compile_surface_plan(doc, plans.Viewport(*expected), target=target, scroll_y=scroll)
                self.assertEqual(answer["plan"]["digest"], plan.plan_digest)
                self.assertEqual(answer["plan"]["commands"], plan.commands)
                self.assertEqual(answer["render_patch"]["regions"], [[0, 0, *expected[:2]]])
                self.assertEqual([n["attrs"]["data-widget"] for n in answer["nodes"]], ["first", "next", "last"])
        self.assertEqual(doc, before)

    def assert_inside(self, rect, bounds):
        x, y, w, h = rect
        left, top, width, height = bounds
        self.assertTrue(all(type(n) is int for n in rect))
        self.assertTrue(left <= x < x + w <= left + width, (rect, bounds))
        self.assertTrue(top <= y < y + h <= top + height, (rect, bounds))

    def test_pins_preserve_source_order_and_separate_flow_across_scroll_and_scale(self):
        doc = document(*(chart(key) for key in "zbaycx"))
        pins = frozenset({"z", "a"})
        # Device pixels at the pin divider, maximum scroll and visible cards at each offset.
        cases = [
            (plans.Viewport(1, 1, 500), 0, 239, "", ("", "", "")),
            (plans.Viewport(321, 241), 120, 359, "z", ("b", "by", "x")),
            (plans.Viewport(640, 520, 1250), 260, 330, "za", ("by", "byc", "cx")),
            (plans.Viewport(1600, 2400, 4000), 976, 496, "za", ("byc", "bycx", "ycx")),
        ]
        for vp, divider, maximum, pinned_ids, flow_ids in cases:
            width, height, dpr = vp.width, vp.height, vp.dpr_milli
            with self.subTest(size=(width, height, dpr)):
                fixed = []
                for scroll, flowing in zip((0, 97, 2**31 - 1), flow_ids, strict=True):
                    plan = plans.compile_surface_plan(doc, vp, pinned_ids=pins, scroll_y=scroll)
                    self.assertEqual(plan.scroll_y, min(scroll, maximum))
                    commands = plan.commands
                    bounds = [0, 0, width, height]
                    self.assertEqual(commands[0]["rect"], bounds)
                    self.assertEqual(commands[0]["layer"], "chrome")
                    layers = ["chrome", "transcript", "pins", "overlays"]
                    self.assertEqual([c["z"] for c in commands], sorted(layers.index(c["layer"]) for c in commands))
                    fixed.append([c for c in commands if c["layer"] == "pins"])
                    for cmd in commands:
                        self.assert_inside(cmd["scissor"], bounds)
                        self.assert_inside(cmd["rect"], cmd["scissor"])
                        for bar in cmd.get("bars", []):
                            self.assert_inside(bar, cmd["rect"])
                        if cmd["widget"]:
                            pinned = cmd["widget"] in pins
                            self.assertEqual(cmd["layer"], "pins" if pinned else "transcript")
                            _, y, _, h = cmd["scissor"]
                            self.assertTrue(y + h <= divider if pinned else y >= divider)
                    cards = [c for c in commands if c["kind"] == "stroke_rect"]
                    for layer, order in (("pins", pinned_ids), ("transcript", flowing)):
                        visible = [c for c in cards if c["layer"] == layer]
                        self.assertEqual([c["widget"] for c in visible], list(order))
                        for a, b in zip(visible, visible[1:]):
                            self.assertLess(a["rect"][1] + a["rect"][3], b["rect"][1])
                self.assertEqual(fixed, [fixed[0]] * 3)

    def test_wire_canonicalization_digest_and_incremental_repaint(self):
        doc = document(chart("a"), chart("b", title="Caf\u00e9"))
        vp = plans.Viewport(360, 300)
        first = plans.compile_surface_plan(doc, vp)
        self.assertEqual(first.plan_digest, "5170e4968ac6823ca78f3a248ef6265d4757f17d5c3530186774d74314392f7e")
        wire = plans.encode_render_plan(first)
        body = plans.decode_render_plan(wire)
        self.assertEqual(wire, canonical(body))
        self.assertEqual(body.pop("plan_digest"), hashlib.sha256(canonical(body)).hexdigest())
        reordered = json.loads(json.dumps(doc), object_pairs_hook=lambda pairs: dict(reversed(pairs)))
        self.assertEqual(plans.compile_surface_plan(reordered, vp).wire, wire)
        body["commands"].clear()
        self.assertTrue(first.commands)
        doc["widgets"][1]["points"][2]["value"] = 3
        second = plans.compile_surface_plan(doc, vp)
        self.assertNotEqual(second.plan_digest, first.plan_digest)
        self.assertEqual(plans.diff_render_plans(first, first).regions, ())
        patch = plans.diff_render_plans(first, second)
        self.assertFalse(patch.full)
        self.assertTrue(patch.regions)
        updated = plans.apply_damage_patch(plans.rasterize_commands(first), first, second, patch)
        self.assertEqual(updated, plans.rasterize_commands(second))

    def test_capabilities_are_monotone_in_both_host_policy_and_run_grant(self):
        button = dict(type="ActionButton", label="Save", action_id="save", target=dict(width=44, height=44))
        doc = document(dict(id="edit", type="DiffAndFormCard", title="Edits", live="off",
                            added_lines=1, removed_lines=0, reversibility="reversible", controls=[], actions=[button]))
        caps = ("file.write", "file.read", "other")
        binding = ir.ActionBinding("save", "draft", caps[:2])
        subsets = [set(group) for n in range(4) for group in combinations(caps, n)]
        for policy, grant in product(subsets, repeat=2):
            with self.subTest(policy=sorted(policy), grant=sorted(grant)):
                auth = ir.SurfaceAuthority(allowed_capabilities=policy, clock=lambda: 0)
                surface = auth.emit(doc, 2, run_id="run", human="user", run_grant=grant, bindings=[binding])
                self.assertEqual(surface["status"], "OK")
                reply = auth.operate(surface["surface_id"], surface["state_rev"], "save")
                if {"file.read", "file.write"} <= policy & grant:
                    self.assertEqual(reply["status"], "APPROVAL_REQUIRED")
                    self.assertIn("effective=file.read,file.write", reply["lines"])
                else:
                    self.assertEqual(reply["status"], "CAPABILITY_DENIED")
                    self.assertIsNone(reply["ticket"])
                    self.assertIsNone(reply["lines"])
                self.assertEqual(auth.effects(), [])


class ConcurrentTests(unittest.TestCase):
    def test_parallel_composition_projection_and_shared_observations_match_serial(self):
        plugins = [{"panels": [dict(id="status", title="Status", reads=[HEALTH])]}]
        docs = [document(chart(f"series{i}", values=range(i + 1))) for i in range(4)]
        before = deepcopy((plugins, docs))

        def render(index, ctrl):
            state = ctrl.observe(50, 120)
            app = application(plugins)
            status, headers, html = request(app)
            answer = project(docs[index])
            return status, headers, html, canonical(state), canonical(answer)

        serial = SupervisoryRungController()
        serial.observe(50, 0)
        expected = [render(i, serial) for i in range(4)]
        self.assertEqual(serial.telemetry_rung, RUNGS[1])
        for status, _, _, _, answer in expected:
            self.assertEqual(status, "200 OK")
            self.assertEqual(json.loads(answer)["code"], "ok")

        shared = SupervisoryRungController()
        shared.observe(50, 0)
        ready = Barrier(4, timeout=5)

        def worker(index):
            ready.wait()
            return [render((index + i) % 4, shared) for i in range(8)]

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(worker, range(4)))
        for index, outputs in enumerate(results):
            self.assertEqual(outputs, (expected * 3)[index:index + 8])
        self.assertEqual(shared.snapshot(), serial.snapshot())
        self.assertEqual((plugins, docs), before)


if __name__ == "__main__":
    unittest.main()
