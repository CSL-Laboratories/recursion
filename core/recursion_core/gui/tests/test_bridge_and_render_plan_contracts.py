"""Headless contracts for S1 paint, supervisory state and JHM3 measurements."""

import hashlib
import json
import sys
import sysconfig
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from unittest.mock import patch

from recursion_core.events.plane_a_telemetry import NullTelemetry
from recursion_core.gui import surface_render_plan as paint
from recursion_core.gui.jhm3_monitor import Jhm3Monitor, Jhm3MonitorError, build_plane_b_envelope
from recursion_core.gui.supervisory_rungs import SupervisoryRungController, SupervisoryRungError
from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge


RUNGS = ("R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board")
VIEW = paint.Viewport(321, 351)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def reverse_keys(value):
    return json.loads(canonical(value), object_pairs_hook=lambda items: dict(reversed(items)))


def document(title="Delta"):
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#FFFFFF", "text": "#1a1a1a", "large_text": "#595959",
                  "ui": "#676767", "large_pt": 18, "large_bold": False},
        "widgets": [
            {"type": "DataChart", "id": "time", "title": "Caf\u00e9", "live": "off",
             "style": "bar", "unit": "ms", "baseline_zero": True, "axis_break_shown": False,
             "points": [{"label": str(i), "value": v} for i, v in enumerate((1, None, 0, 3, 7))]},
            {"type": "DiffAndFormCard", "id": "change", "title": title, "live": "polite",
             "added_lines": 3, "removed_lines": 4, "reversibility": "reversible",
             "actions": [], "controls": []},
        ],
    }


def command(body, kind):
    return next(c for c in body["commands"] if c["kind"] == kind)


class RenderContracts(unittest.TestCase):
    def test_canonical_wire_independent_of_key_order_and_reader_edits(self):
        doc = document()
        original = canonical(doc)
        utf8 = json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        for target, dpr in product(("canvas2d", "webgpu"), (500, 1333, 4000)):
            with self.subTest(target=target, dpr=dpr):
                view = paint.Viewport(1003, 1500, dpr)
                options = dict(target=target, pinned_ids=frozenset({"time", "change"}), stop_epoch=7)
                plan = paint.compile_surface_plan(doc, view, **options)
                raw = paint.encode_render_plan(plan)
                body = paint.decode_render_plan(raw)
                self.assertEqual(raw, canonical(body))
                self.assertEqual(body["doc_digest"], hashlib.sha256(utf8).hexdigest())
                self.assertEqual(body["pinned"], ["change", "time"])
                self.assertEqual(command(body, "text_run")["text"], r"Caf\u00e9")
                series = command(body, "bar_series")
                width = series["rect"][2]
                self.assertEqual([b[2] for b in series["bars"]], [width // 7, width * 3 // 7, width])
                digest = body.pop("plan_digest")
                self.assertEqual(digest, hashlib.sha256(canonical(body)).hexdigest())
                self.assertEqual(digest, plan.plan_digest)
                body["commands"].clear()
                plan.commands[0]["rect"].clear()
                self.assertEqual(canonical(plan.as_dict()), raw)
                self.assertEqual(paint.compile_surface_plan(reverse_keys(doc), view, **options), plan)
        self.assertEqual(canonical(doc), original)

    def test_damage_distinguishes_identity_metadata_and_one_visible_edit(self):
        old = paint.compile_surface_plan(document(), VIEW)
        grid = paint.rasterize_commands(old)
        for live in ("polite", "off"):
            doc = document()
            doc["widgets"][1]["live"] = live
            new = paint.compile_surface_plan(doc, VIEW)
            self.assertEqual(new.wire == old.wire, live == "polite")
            self.assertEqual(new.commands, old.commands)
            for limit in range(1, 9):
                diff = paint.diff_render_plans(old, new, max_regions=limit)
                self.assertEqual((diff.full, diff.reason, diff.regions), (False, "none", ()))
                self.assertEqual((diff.prev_digest, diff.curr_digest), (old.plan_digest, new.plan_digest))
                self.assertEqual(paint.apply_damage_patch(grid, old, new, diff), grid)

        edited = paint.compile_surface_plan(document("Gamma"), VIEW)
        rect, = [tuple(c["rect"]) for c in old.commands if c.get("text") == "Delta"]
        for before, after in ((old, edited), (edited, old)):
            diff = paint.diff_render_plans(before, after)
            self.assertEqual((diff.full, diff.reason, diff.regions), (False, "damage", (rect,)))
            pixels = paint.rasterize_commands(before)
            expected = paint.rasterize_commands(after)
            self.assertNotEqual(pixels, expected)
            self.assertEqual(paint.apply_damage_patch(pixels, before, after, diff), expected)
            with self.assertRaises(paint.RenderPlanRefused) as caught:
                paint.apply_damage_patch(expected, after, after, diff)
            self.assertEqual(caught.exception.code, "DIGEST_MISMATCH")

    def test_dense_text_damage_covers_all_edits_without_repainting_chart_bars(self):
        # Forty changed labels contribute eighty raw rectangles, above the pairwise limit.
        view = paint.Viewport(301, 800)
        plans = []
        for letter in ("A", "B"):
            doc = document()
            chart = doc["widgets"][0]
            doc["widgets"] = [chart]
            chart["points"] = [dict(label=f"{letter}{i:02}", value=1) for i in range(40)]
            plans.append(paint.compile_surface_plan(doc, view))
        old, new = plans
        series = command(old.as_dict(), "bar_series")
        self.assertEqual(len(series["bars"]), 40)
        self.assertEqual(command(new.as_dict(), "bar_series"), series)
        labels = [c["rect"] for c in old.commands if c.get("text", "").startswith("A")]
        self.assertEqual(len(labels), 40)
        pixels = paint.rasterize_commands(old)
        expected = paint.rasterize_commands(new)
        self.assertNotEqual(pixels, expected)
        for limit in (1, 3, 8):
            with self.subTest(limit=limit):
                diff = paint.diff_render_plans(old, new, max_regions=limit)
                self.assertEqual((diff.full, diff.reason), (False, "damage"))
                self.assertEqual(len(diff.regions), limit)
                covered_rows = set()
                for x, y, w, h in diff.regions:
                    self.assertEqual((x, w), (labels[0][0], labels[0][2]))
                    self.assertLessEqual(x + w, series["rect"][0])
                    self.assertTrue(covered_rows.isdisjoint(range(y, y + h)))
                    covered_rows.update(range(y, y + h))
                for _, y, _, h in labels:
                    self.assertTrue(covered_rows.issuperset(range(y, y + h)))
                self.assertEqual(paint.apply_damage_patch(pixels, old, new, diff), expected)

    def test_full_redraw_precedence_in_both_directions(self):
        doc = document()
        old = paint.compile_surface_plan(doc, VIEW)
        for changes in product((0, 1), repeat=5):
            if not any(changes):
                continue
            w, h, scale, backend, epoch = changes
            view = paint.Viewport(VIEW.width + w, VIEW.height + h, 1000 + scale)
            new = paint.compile_surface_plan(doc, view, target="canvas2d" if backend else "webgpu",
                                             stop_epoch=epoch)
            reason = ("viewport", "viewport", "dpr", "target", "stop_epoch")[changes.index(1)]
            if not (w or h):
                self.assertEqual(old.commands, new.commands)
            for before, after in ((old, new), (new, old)):
                with self.subTest(changes=changes, view=after.viewport):
                    diff = paint.diff_render_plans(before, after, max_regions=1)
                    width, height = after.viewport.width, after.viewport.height
                    self.assertNotEqual(before.plan_digest, after.plan_digest)
                    self.assertIs(diff.full, True)
                    self.assertEqual((diff.reason, diff.width, diff.height), (reason, width, height))
                    self.assertEqual(diff.regions, ((0, 0, width, height),))
                    self.assertEqual((diff.prev_digest, diff.curr_digest), (before.plan_digest, after.plan_digest))
                    blank = bytearray(before.viewport.width * before.viewport.height)
                    self.assertEqual(paint.apply_damage_patch(blank, before, after, diff),
                                     paint.rasterize_commands(after))

    def test_duplicate_command_field_refused_even_when_both_values_agree(self):
        raw = paint.compile_surface_plan(document(), VIEW).wire
        field = b'"added":3'
        self.assertEqual(raw.count(field), 1)
        duplicate = raw.replace(field, field + b"," + field)
        self.assertEqual(json.loads(duplicate), paint.decode_render_plan(raw))
        with self.assertRaises(paint.RenderPlanRefused) as caught:
            paint.decode_render_plan(duplicate)
        self.assertEqual(caught.exception.code, "DUPLICATE_KEY")

    def test_command_validation_survives_recomputed_digest_and_cost(self):
        plan = paint.compile_surface_plan(document(), VIEW)
        series = command(plan.as_dict(), "bar_series")
        bars = series["bars"]
        outside = [series["rect"][0] - 1, bars[0][1], 1, 1]
        cases = (
            ("fill_rect", "rect", [False, 0, 321, 351]),
            ("fill_rect", "color", "#FFFFFF"),
            ("fill_rect", "action_id", "run"),
            ("fill_rect", "kind", ["fill_rect"]),
            ("stroke_rect", "line", True),
            ("stroke_rect", "line", 0),
            ("stroke_rect", "scissor", [0, 0, 321, 1]),
            ("text_run", "size", False),
            ("text_run", "text", "A\x00"),
            ("text_run", "text", "\u00e9"),
            ("text_run", "text", "x" * 257),
            ("bar_series", "style", "pie"),
            ("bar_series", "bars", []),
            ("bar_series", "bars", [outside]),
            ("bar_series", "bars", [bars[0]] * 65),
            ("diff_row", "added", True),
            ("diff_row", "removed", 2**53),
            ("diff_row", "added_w", command(plan.as_dict(), "diff_row")["rect"][2] + 1),
            ("diff_row", "alt_color", "#123"),
        )
        for kind, field, value in cases:
            with self.subTest(kind=kind, field=field, value=value):
                body = plan.as_dict()
                cmd = command(body, kind)
                if field == "bars":
                    body["estimated_ops"] += len(value) - len(cmd[field])
                if field == "text":
                    body["estimated_ops"] += len(value) // 8 - len(cmd[field]) // 8
                cmd[field] = value
                del body["plan_digest"]
                body["plan_digest"] = hashlib.sha256(canonical(body)).hexdigest()
                with self.assertRaises(paint.RenderPlanRefused) as caught:
                    paint.decode_render_plan(canonical(body))
                self.assertEqual(caught.exception.code, "INVALID_PLAN")


class RungContracts(unittest.TestCase):
    def test_all_stable_populations_converge_one_rung_per_hold(self):
        for start, count in product(range(4), range(51)):
            with self.subTest(start=start, count=count):
                goal = sum(count > cap for cap in (1, 5, 20))
                step = (goal > start) - (goal < start)
                hold = 120 if step > 0 else 600
                controller = SupervisoryRungController(initial_rung=RUNGS[start])
                now = 0
                self.assertEqual(controller.observe(count, now)["rung"], RUNGS[start])
                index = start
                for leap in (3, 1, 1, 2):
                    self.assertEqual(controller.observe(count, now + hold - 0.5)["rung"], RUNGS[index])
                    # Even after missing samples, one reading can cross only one boundary.
                    now += leap * hold
                    if index != goal:
                        index += step
                    state = controller.observe(count, now)
                    self.assertEqual((state["rung"], state["n_agents"]), (RUNGS[index], count))
                    self.assertEqual(controller.observe(count, now), state)
                self.assertEqual(controller.telemetry_rung, RUNGS[goal])
                self.assertEqual(controller.plane_b_events, [])

    def test_rejected_samples_cannot_move_clock_or_interrupt_pending_hold(self):
        for start, neutral, count, hold, end in ((1, 5, 6, 120, 2), (2, 6, 5, 600, 1)):
            calls = []
            controller = SupervisoryRungController(initial_rung=RUNGS[start], on_plane_b=calls.append)
            controller.pin(RUNGS[0])
            before = controller.observe(count, 10)
            controller.observe(count, 11)
            for changes, code, detail in (
                (dict(now_s=10), "E_UX_NODE_CAP", "invalid observation time"),
                (dict(n_agents=False), "E_UX_NODE_CAP", "invalid agent count"),
                (dict(alarm_rate_per_hr=float("nan")), "E_UX_ALARM_BUDGET", "invalid alarm sample"),
                (dict(escalations_per_agent_hr=-1), "E_UX_ALARM_BUDGET", "invalid alarm sample"),
                (dict(ut_ratio=float("inf")), "E_JHM3_UT_CEILING", "invalid utilization"),
            ):
                with self.subTest(start=start, changes=changes):
                    sample = dict({"now_s": 1000, "n_agents": neutral}, **changes)
                    size = len(calls)
                    with self.assertRaises(SupervisoryRungError) as caught:
                        controller.observe(**sample)
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(calls[size:], [{"code": code, "detail": detail}])
                    self.assertEqual(controller.snapshot(), before)
                    self.assertEqual(controller.telemetry_rung, RUNGS[start])
            self.assertEqual(controller.observe(count, 10 + hold), before)
            self.assertEqual(controller.telemetry_rung, RUNGS[end])
            self.assertEqual(controller.unpin()["rung"], RUNGS[end])
            self.assertEqual(calls, controller.plane_b_events)

    def test_r4_utilization_timer_rearms_only_after_recovery(self):
        controller = SupervisoryRungController(initial_rung=RUNGS[2])
        controller.pin(RUNGS[0])
        cue = {"code": "E_JHM3_UT_CEILING", "shed_load_cue": True, "auto_paused": False}
        for now, ratio, active, emitted in (
            (0, .71, False, 0), (120, .71, False, 0), (1019, .71, False, 0),
            (1020, .71, True, 1), (2020, .99, True, 1), (2021, .70, False, 1),
            (2022, .71, False, 1), (2921, .71, False, 1), (2922, .71, True, 2),
        ):
            state = controller.observe(21, now, ut_ratio=ratio)
            self.assertEqual(state["rung"], RUNGS[0])
            self.assertEqual(controller.telemetry_rung, RUNGS[3 if now else 2])
            self.assertIs(controller.shed_load_cue, active)
            self.assertIs(controller.auto_paused, False)
            self.assertEqual(controller.plane_b_events, [cue] * emitted)

    def test_event_window_preserves_exact_order_despite_listener_edits(self):
        received = []

        def listener(event):
            received.append(event.copy())
            event.clear()

        controller = SupervisoryRungController(on_plane_b=listener)
        for i in range(1031):
            state = controller.observe(1, i, alarm_rate_per_hr=i + 7)
            self.assertEqual(state["alarm_rate_per_hr"], 6)
            self.assertIs(state["alarm_budget_exceeded"], True)
            if i in (510, 511, 512, 1030):
                self.assertEqual(controller.plane_b_events, received[-512:])
        self.assertEqual([e["alarm_rate_per_hr"] for e in received], list(range(7, 1038)))
        self.assertEqual(len(controller.plane_b_events), 512)


class MeasurementContracts(unittest.TestCase):
    def test_alarm_window_expires_ties_and_rejects_stale_samples_atomically(self):
        events = []
        monitor = Jhm3Monitor(on_plane_b=events.append)
        accepted = []
        shelved = []
        for hour in range(5):
            for offset in (0, 0, 5, 20, 20, 20, 30, 3599.5):
                stamp = 3600 * hour + offset
                window = [t for t in accepted if stamp - t < 3600]
                if len(window) == 6:
                    with self.assertRaises(Jhm3MonitorError) as caught:
                        monitor.record_alarm(stamp, "p", str(stamp))
                    self.assertEqual(caught.exception.code, "E_UX_ALARM_BUDGET")
                    self.assertEqual(events[-1], dict(code="E_UX_ALARM_BUDGET", detail="alarm shelved",
                                                      active_count=6))
                    shelved.append(str(stamp))
                else:
                    row = monitor.record_alarm(stamp, "p", str(stamp))
                    accepted.append(stamp)
                    window.append(stamp)
                    self.assertEqual(row["active_count"], len(window))
                self.assertEqual(monitor._alarm_times, window)
            digest, = monitor.shelved_digests
            self.assertEqual((digest["count"], digest["summaries"]), (len(shelved), shelved[-7:]))
            digest["summaries"].clear()
            before = canonical(monitor.shelved_digests)
            for bad in (accepted[-1] - .5, True, float("nan"), float("inf")):
                with self.assertRaises(Jhm3MonitorError) as caught:
                    monitor.record_alarm(bad, "p", "bad")
                self.assertEqual(caught.exception.code, "E_UX_ALARM_BUDGET")
                self.assertEqual(events[-1], dict(code="E_UX_ALARM_BUDGET", detail="invalid alarm sample"))
                self.assertEqual(canonical(monitor.shelved_digests), before)
                self.assertEqual(monitor._alarm_times, window)
        self.assertEqual((len(accepted), len(shelved), len(events)), (30, 10, 30))
        self.assertEqual(monitor.record_alarm(30000, "p", "after idle")["active_count"], 1)
        self.assertEqual(monitor._alarm_times, [30000])

    def test_telemetry_ring_retains_numeric_projection_across_wraps_and_refusals(self):
        kinds = (("rung_change", 5), ("card_dwell", 3), ("unlisted", 1), (64, 64))
        for capacity in (1, 7, 32):
            telemetry = NullTelemetry(max_ring=capacity, clock=lambda: 0)
            monitor = Jhm3Monitor(telemetry)
            history = []
            for i in range(3 * capacity + 2):
                kind, number = kinds[i % len(kinds)]
                payload = dict(event_kind=kind, ts_ms=i, dwell_ms=2 * i, decision="local", rung=RUNGS[1])
                row = monitor.record_telemetry_event(payload)
                fields = dict(ts_ms=i, kind=number, dwell_ms=2 * i)
                self.assertEqual(row, dict(table="pa_event", recorded=True, **fields))
                history.append(("pa_event", fields))
                self.assertEqual(len(telemetry._ring), min(capacity, i + 1))
                self.assertEqual(sorted(telemetry._ring, key=lambda pair: pair[1]["ts_ms"]), history[-capacity:])
            before = canonical(telemetry._ring)
            for bad, code in (
                (dict(ts_ms=True), "E_PERF_EFFECT_CARD"),
                (dict(ts_ms=2**53), "E_PERF_EFFECT_CARD"),
                (dict(dwell_ms=2**63), "E_PERF_EFFECT_CARD"),
                (dict(event_kind=65), "E_PERF_EFFECT_CARD"),
                (dict(decision=[{"mood": "ok"}]), "E_JHM3_AFFECT_LABEL_REFUSED"),
            ):
                with self.assertRaises(Jhm3MonitorError) as caught:
                    monitor.record_telemetry_event(dict(payload, **bad))
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(monitor.plane_b_events[-1]["code"], code)
                self.assertEqual(canonical(telemetry._ring), before)
            self.assertEqual(len(monitor.plane_b_events), 5)

    def test_stale_alarm_cannot_consume_a_free_slot(self):
        monitor = Jhm3Monitor()
        monitor.record_alarm(50, "alpha", "first")
        with self.assertRaises(Jhm3MonitorError) as caught:
            monitor.record_alarm(49, "beta", "late")
        self.assertEqual(caught.exception.code, "E_UX_ALARM_BUDGET")
        self.assertEqual(monitor.plane_b_events, [{"code": "E_UX_ALARM_BUDGET", "detail": "invalid alarm sample"}])
        self.assertEqual(monitor.record_alarm(50, "beta", "tie")["active_count"], 2)
        self.assertEqual(monitor.shelved_digests, [])


def metrics(mask=0):
    """Each bit moves just one factor past its inclusive boundary."""
    return dict(merged_changes=10, surviving_changes=8 if mask & 1 else 9, changed_lines=20,
                rework_lines=3, reviewed=999 if mask & 2 else 1000, injected=40, detected=40,
                operator_alarms_per_hr=6, agents_active=50,
                agent_escalations_per_hr=[.121 if mask & 4 else .12] + [.12] * 48 + [0])


class BridgeContracts(unittest.TestCase):
    def test_verdict_factor_combinations_and_reason_order(self):
        bridge = WorkspaceBridge(None, clock=lambda: 0)
        for mask in range(8):
            with self.subTest(mask=mask):
                sample = metrics(mask)
                result = bridge.dispatch("supervisory.jhm3.verdict", sample)
                self.assertEqual(result["code"], "ok")
                self.assertIs(result["passed"], mask == 0)
                reasons = []
                for i, name in enumerate(("f1", "f2", "f3")):
                    failed = bool(mask & (1 << i))
                    self.assertIs(result[name], not failed)
                    if failed:
                        reasons.append(name.upper())
                self.assertEqual(result["reasons"], reasons)
                self.assertGreater(result["aor_lcb"], .70)
                again = bridge.dispatch("supervisory.jhm3.verdict", reverse_keys(sample))
                self.assertEqual(canonical(result), canonical(again))

    def test_bridge_translates_refusals_without_publishing_partial_state(self):
        events = []
        bridge = WorkspaceBridge(None, clock=lambda: 150, on_plane_b=events.append)
        bridge.dispatch("supervisory.observe", {"n_agents": 50, "now_s": 30})
        before = canonical(bridge.dispatch("supervisory.snapshot", {}))
        samples = (
            ("observe", dict(n_agents=1, now_s=29), "E_UX_NODE_CAP"),
            ("observe", dict(n_agents=1, now_s=150, escalations_per_agent_hr=True), "E_UX_ALARM_BUDGET"),
            ("jhm3.verdict", dict(metrics(), detected=41), "E_PERF_EFFECT_CARD"),
            ("jhm3.verdict", dict(metrics(), canary_outcomes=[1] * 39 + [0]), "E_PERF_EFFECT_CARD"),
            ("jhm3.verdict", dict(metrics(), agent_escalations_per_hr="0"), "E_PERF_EFFECT_CARD"),
        )
        for name, params, code in samples:
            with self.subTest(name=name, code=code):
                with self.assertRaises(BadInput) as caught:
                    bridge.dispatch("supervisory." + name, params)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(canonical(bridge.dispatch("supervisory.snapshot", {})), before)
        self.assertEqual([event["code"] for event in events], [code for _, _, code in samples])
        state = bridge.dispatch("supervisory.observe", {"n_agents": 50})
        self.assertEqual(state["rung"], RUNGS[1])
        self.assertIs(bridge.dispatch("supervisory.jhm3.verdict", metrics())["passed"], True)

    def test_plane_b_statement_bytes_bind_nested_state_in_any_key_order(self):
        controller = SupervisoryRungController()
        controller.observe(8, 0)
        controller.observe(8, 120, alarm_rate_per_hr=7)
        monitor = Jhm3Monitor()
        event = dict(state=controller.snapshot(), signals=controller.plane_b_events,
                     verdict=monitor.evaluate_verdict(**metrics(5)), label="Caf\u00e9")
        self.assertEqual(event["state"]["rung"], RUNGS[1])
        self.assertEqual(event["signals"][0]["code"], "E_UX_ALARM_BUDGET")
        self.assertEqual(event["verdict"]["reasons"], ["F1", "F3"])
        expected = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://csl.dev/attestations/supervisory-plane-b/v1",
            "predicate": event,
            "subject": [{"name": "supervisory-event.json",
                         "digest": {"sha256": hashlib.sha256(canonical(event)).hexdigest()}}],
        }
        wire = canonical(expected)
        # Capture the production JSON at the signing boundary without keys or a ledger.
        with patch("recursion_core.events.plane_b_ledger.sign_dsse_envelope", return_value={}) as sign:
            for sample in (event, reverse_keys(event)):
                build_plane_b_envelope(sample, [])
            self.assertEqual([call.args[1] for call in sign.call_args_list], [wire, wire])

    def test_concurrent_render_and_verdict_match_serial_results_during_transitions(self):
        workers = 8
        barrier = threading.Barrier(workers, timeout=5)
        monitor = Jhm3Monitor()
        controller = SupervisoryRungController()
        base = paint.compile_surface_plan(document(), VIEW)
        docs = [document(f"Edit{i}") for i in range(workers)]
        samples = [metrics(i) for i in range(workers)]
        threaded = sysconfig.get_config_var("Py_GIL_DISABLED")

        def evaluate(i):
            plan = paint.compile_surface_plan(docs[i], VIEW)
            diff = paint.diff_render_plans(base, plan)
            verdict = monitor.evaluate_verdict(**samples[i])
            return plan.wire, diff, canonical(verdict)

        serial = [evaluate(i) for i in range(workers)]
        self.assertEqual(len({wire for wire, _, _ in serial}), workers)
        self.assertEqual(len({result for _, _, result in serial}), workers)
        self.assertEqual({diff.reason for _, diff, _ in serial}, {"damage"})

        def worker(slot):
            rows = []
            for phase in range(4):
                barrier.wait()
                state = controller.observe(50, phase * 120)
                i = (slot + phase) % workers
                rows.append((state["rung"], evaluate(i)))
            if threaded:
                self.assertIs(sys._is_gil_enabled(), False)
            return rows

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(worker, range(workers)))
        for slot, rows in enumerate(results):
            self.assertEqual(rows, [(rung, serial[(slot + i) % workers]) for i, rung in enumerate(RUNGS)])
        self.assertEqual(controller.telemetry_rung, RUNGS[-1])
        self.assertEqual(controller.plane_b_events, [])
        self.assertEqual(monitor.plane_b_events, [])


if __name__ == "__main__":
    unittest.main()
