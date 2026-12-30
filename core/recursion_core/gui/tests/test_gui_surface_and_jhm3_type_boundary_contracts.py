"""Type and numeric boundary contracts for six gui modules.

``type(x) in (int, float)`` compares classes with ``==``, so a metaclass can answer for its class.
Each boundary here must compare by identity. Every spoof below is first shown to defeat the old
membership test, so a boundary that goes back to it fails here.

Numbers: NaN, the infinities, bool and an int past the float range are refused with the module's own
error. ``10**400 < math.inf`` is simply True in Python; what raises OverflowError is later float
arithmetic on a huge int that a guard let through, so these tests drive those sinks as well.
"""

from __future__ import annotations

import ast
import json
import math
from pathlib import Path
import sys
import unittest
from unittest import mock

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.gui import (
    _surface_project, jhm3_monitor, mobile_bridge, panels, supervisory_rungs, surface_ir,
)
from recursion_core.gui import surface_render_plan as srp
from recursion_core.gui.client import READS
from recursion_core.gui.tests.test_surface_ir import BOOK, HUMAN, authority, emitted, sample

HUGE = 10**400
NAN, INF = float("nan"), float("inf")
MAX_FLOAT = sys.float_info.max
NON_FINITE = (HUGE, -HUGE, NAN, INF, -INF)
NOT_NUMBERS = (*NON_FINITE, True, False, "1", None)
HARDENED = (_surface_project, jhm3_monitor, mobile_bridge, panels, supervisory_rungs, surface_ir)
METRICS = dict(merged_changes=100, surviving_changes=98, changed_lines=1000, rework_lines=20, reviewed=1000,
               injected=30, detected=30, operator_alarms_per_hr=6.0, agent_escalations_per_hr=(0.1, 0.1),
               agents_active=2)


def disguise(target, base, namespace):
    """A subclass of ``base`` whose metaclass says the class equals and hashes as ``target``."""
    class Meta(type):
        def __eq__(cls, other):
            return other is target or cls is other

        def __ne__(cls, other):
            return not cls == other

        def __hash__(cls):
            return hash(target)

    kind = Meta("Spoof", (base,), namespace)
    # It defeats membership and a dict lookup, the two forms of the check being kept out.
    assert kind in (target, None) and {target: True}.get(kind) and kind is not target
    return kind


def spoof(target, *args):
    """A disguised value with the real contents, which the old check took for a plain ``target``."""
    return disguise(target, target, {})(*args)


def claims(target, used):
    """Not a sequence at all: says it is a ``target`` and records any use of its contents."""
    def touched(_self):
        used.append(target)
        return iter(())

    return disguise(target, object, {"__iter__": touched})()


def name(value):
    return f"{type(value).__name__}:{ascii(value)[:24]}"


class BoundaryCase(unittest.TestCase):
    def refused(self, kind, code, call, *args, **kwargs):
        """The call raises exactly the module's own error, never a raw OverflowError or TypeError."""
        with self.assertRaises(kind) as caught:
            call(*args, **kwargs)
        if code is not None:
            self.assertEqual(caught.exception.code, code)
        return caught.exception

    def sweep(self, values, check):
        for value in values:
            with self.subTest(value=name(value)):
                check(value)


def equality_checks(tree):
    """Lines that compare a ``type(...)`` result by equality: in, not in, ==, != or a table lookup."""
    def is_type_call(node):
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "type"
                and len(node.args) == 1)

    def scan(scope, held):
        def is_kind(node):
            return is_type_call(node) or isinstance(node, ast.Name) and node.id in held

        for node in ast.walk(scope):
            if isinstance(node, ast.Compare):
                sides = [node.left, *node.comparators]
                if any(isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) and (is_kind(a) or is_kind(b))
                       for op, a, b in zip(node.ops, sides, sides[1:])):
                    yield node.lineno
            elif isinstance(node, ast.Subscript) and is_kind(node.slice):
                yield node.lineno
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr == "get" and node.args and is_kind(node.args[0])):
                yield node.lineno

    lines = set(scan(tree, set()))
    for function in ast.walk(tree):
        if isinstance(function, ast.FunctionDef):
            assigned = {}  # names that hold nothing but a type(...) result in this function
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            assigned.setdefault(target.id, []).append(is_type_call(node.value))
            lines.update(scan(function, {key for key, kinds in assigned.items() if all(kinds)}))
    return sorted(lines)


class SourceContractTests(unittest.TestCase):
    def test_the_scan_finds_each_equality_form(self):
        for source in ("type(x) in (int, float)", "type(x) not in (int,)", "type(x) == int", "T.get(type(x))",
                       "T[type(x)]", "def f(x):\n    t = type(x)\n    return t in (int, float)"):
            with self.subTest(source=source):
                self.assertTrue(equality_checks(ast.parse(source)))
        self.assertEqual(equality_checks(ast.parse("type(x) is int or type(x) is float")), [])

    def test_no_hardened_module_compares_a_type_by_equality(self):
        for module in HARDENED:
            with self.subTest(module=module.__name__):
                tree = ast.parse(Path(module.__file__).read_text(encoding="ascii"))
                self.assertEqual(equality_checks(tree), [])


class SupervisoryRungTests(BoundaryCase):
    error = supervisory_rungs.SupervisoryRungError

    def test_number_accepts_every_finite_value_and_nothing_else(self):
        def accepted(value):
            self.assertIs(supervisory_rungs._number(value), True)
            self.assertTrue(math.isfinite(float(value)))

        self.sweep((0, -1, 7, 2**63, 0.0, -0.0, 0.5, 5e-324, MAX_FLOAT, -MAX_FLOAT, int(MAX_FLOAT)), accepted)
        self.sweep((*NOT_NUMBERS, int(MAX_FLOAT) * 2, spoof(int, 1), spoof(float, 0.5)),
                   lambda value: self.assertIs(supervisory_rungs._number(value), False))

    def test_a_huge_lease_window_never_reaches_float_arithmetic(self):
        make = supervisory_rungs.SupervisoryRungController
        lease = {"agent_id": "agent:a", "last_seen_s": 100.0}
        self.sweep((*NOT_NUMBERS, 0, -1.0, spoof(int, 60), spoof(float, 60.0)),
                   lambda value: self.refused(self.error, "E_UX_NODE_CAP", make, lease_window_s=value))
        self.sweep((60, 60.0, MAX_FLOAT, int(MAX_FLOAT)), lambda value: self.assertEqual(
            make(lease_window_s=value).count_live_leases([lease], 100.5), 1))

    def test_lease_clock_and_stamps(self):
        count = supervisory_rungs.SupervisoryRungController().count_live_leases

        def check(value):
            self.refused(self.error, "E_UX_NODE_CAP", count, [], value)
            for key in ("last_seen_s", "last_seen_ms", "expires_at_ms"):
                self.refused(self.error, "E_UX_NODE_CAP", count, [{"agent_id": "agent:a", key: value}], 5.0)

        self.sweep((*NOT_NUMBERS, spoof(int, 5), spoof(float, 5.0)), check)

    def test_observation_samples(self):
        def check(value):
            controller = supervisory_rungs.SupervisoryRungController()
            self.refused(self.error, "E_UX_NODE_CAP", controller.observe, 1, value)
            self.refused(self.error, "E_UX_ALARM_BUDGET", controller.observe, 1, 1.0, alarm_rate_per_hr=value)
            self.refused(self.error, "E_UX_ALARM_BUDGET", controller.observe, 1, 1.0,
                         escalations_per_agent_hr=value)
            self.refused(self.error, "E_JHM3_UT_CEILING", controller.observe, 1, 1.0, ut_ratio=value)
            clocked = supervisory_rungs.SupervisoryRungController(clock=lambda: value)
            self.refused(self.error, "E_UX_NODE_CAP", clocked.observe, 1)
            self.assertEqual(controller.observe(1, 1.0)["n_agents"], 1)

        self.sweep((*NOT_NUMBERS, spoof(int, 1), spoof(float, 0.5)), check)
        observe = supervisory_rungs.SupervisoryRungController().observe
        self.sweep((*NOT_NUMBERS, 1.0, spoof(int, 1)),
                   lambda value: self.refused(self.error, "E_UX_NODE_CAP", observe, value, 2.0))

    def test_rung_state_rates(self):
        state = dict(rung="R1_chat", n_agents=1, visible_nodes=0, alarm_rate_per_hr=6, pinned=False)
        validate = supervisory_rungs.validate_rung_state
        self.assertEqual(validate(state), state)

        def check(value):
            for key in ("alarm_rate_per_hr", "escalations_per_agent_hr"):
                self.refused(self.error, "E_UX_ALARM_BUDGET", validate, {**state, key: value})

        self.sweep((*NOT_NUMBERS, spoof(int, 0), spoof(float, 0.0)), check)

    def test_checked_snapshot_refuses_a_disguised_container_or_number(self):
        snapshot, banned = supervisory_rungs.checked_snapshot, supervisory_rungs._BANNED
        self.assertEqual(snapshot({"a": [1, (2.5, True, None)]}, banned), {"a": [1, [2.5, True, None]]})

        def check(value):
            for payload in ({"note": value}, {"note": [value]}):
                self.assertEqual(str(self.refused(ValueError, None, snapshot, payload, banned)), "invalid value")
                self.refused(self.error, "E_CARD_BANNED_AFFORDANCE",
                             supervisory_rungs.check_card_payload_affordances, payload)

        self.sweep((*NON_FINITE, spoof(list, [1]), spoof(tuple, (1,)), spoof(int, 1), spoof(float, 1.0)), check)

    def test_affect_scans_never_run_a_disguised_containers_code(self):
        for scan in (supervisory_rungs._has_affect_payload, jhm3_monitor.has_affect_label):
            for target in (list, tuple):
                with self.subTest(scan=scan.__name__, target=target.__name__):
                    used = []
                    self.assertIs(scan({"note": claims(target, used)}), False)
                    self.assertEqual(used, [])
                    self.assertIs(scan({"note": target([{"mood": 1}])}), True)

    def test_a_disguised_affect_container_never_enters_a_cluster_event(self):
        safe = supervisory_rungs._cluster_safe_for_plane_b
        self.assertIs(safe({"nodes": [1]}), True)
        self.sweep((spoof(list, [{"mood": 1}]), spoof(tuple, ({"mood": 1},)), NAN, INF),
                   lambda value: self.assertIs(safe({"nodes": value}), False))


class Jhm3MonitorTests(BoundaryCase):
    def setUp(self):
        self.monitor = jhm3_monitor.Jhm3Monitor()

    def bad(self, code, call, *args, **kwargs):
        return self.refused(jhm3_monitor.Jhm3MonitorError, code, call, *args, **kwargs)

    def test_nonnegative(self):
        self.sweep((0, 1, 0.0, -0.0, 0.5, MAX_FLOAT, int(MAX_FLOAT)),
                   lambda value: self.assertIs(jhm3_monitor._nonnegative(value), True))
        self.sweep((*NOT_NUMBERS, -1, -0.5, spoof(int, 1), spoof(float, 0.5)),
                   lambda value: self.assertIs(jhm3_monitor._nonnegative(value), False))

    def test_ceilings_and_samples(self):
        def check(value):
            self.bad("E_JHM3_UT_CEILING", jhm3_monitor.Jhm3Monitor, ut_ceiling=value)
            self.bad("E_PLANE_A_DWPD", jhm3_monitor.Jhm3Monitor, dwpd_hard_cap=value)
            self.bad("E_PLANE_A_DWPD", self.monitor.check_dwpd, value)
            self.bad("E_UX_ALARM_BUDGET", self.monitor.record_alarm, value, "p", "s")
            error = self.bad("E_JHM3_UT_CEILING", self.monitor.check_utilization, value)
            self.assertEqual(error.detail, "invalid utilization sample")

        self.sweep((*NOT_NUMBERS, spoof(int, 0), spoof(float, 0.001)), check)
        self.assertEqual(self.monitor.record_alarm(1, "p", "s")["active_count"], 1)
        self.assertIs(self.monitor.check_dwpd(0.001)["within_target"], True)

    def test_utilization_stories(self):
        utilization = self.monitor.check_utilization
        for kind in (list, tuple):
            with self.subTest(kind=kind.__name__):
                self.assertEqual(utilization(0.1, kind([{"id": "a"}]))["active_stories"], [{"id": "a"}])
                error = self.bad("E_JHM3_UT_CEILING", utilization, 0.1, spoof(kind, [{"id": "a"}]))
                self.assertEqual(error.detail, "invalid utilization sample")
        self.sweep(("a", 1, HUGE, None), lambda value: self.assertEqual(
            utilization(0.1, [{"id": value}])["active_stories"], [{"id": value}]))
        self.sweep((spoof(str, "a"), spoof(int, 1), True, NAN, INF, 1.0), lambda value: self.assertEqual(
            self.bad("E_JHM3_UT_CEILING", utilization, 0.1, [{"id": value}]).detail, "invalid story id"))

    def test_telemetry_fields(self):
        record, event = self.monitor.record_telemetry_event, {"event_kind": "decision", "ts_ms": 1, "dwell_ms": 2}

        def label_accepted(value):
            for key in ("rung", "gate_class", "decision"):
                self.assertIs(record({**event, key: value})["recorded"], True)

        def label_refused(value):
            for key in ("rung", "gate_class", "decision"):
                self.bad("E_PERF_EFFECT_CARD", record, {**event, key: value})

        def number_refused(value):
            for key in ("event_kind", "ts_ms", "dwell_ms"):
                self.bad("E_PERF_EFFECT_CARD", record, {**event, key: value})

        self.sweep(("R1", 1, True, None), label_accepted)
        self.sweep((spoof(str, "R1"), spoof(int, 1), claims(type(None), []), 1.0, NAN, INF), label_refused)
        self.sweep((*NON_FINITE, True, spoof(int, 1)), number_refused)

    def test_canary_counts(self):
        seed = self.monitor.seed_canary

        def check(value):
            for key in ("reviewed_count", "injected_count"):
                self.bad("E_PERF_EFFECT_CARD", seed, "c", **{"reviewed_count": 25, "injected_count": 0, key: value})

        self.sweep((-HUGE, NAN, INF, True, 1.0, spoof(int, 1)), check)
        # int / int is exact for a ratio in 0..1, so a huge count gives a rate, not an OverflowError.
        self.assertIsNotNone(seed("c", reviewed_count=HUGE, injected_count=0))
        self.assertIsNone(seed("c", reviewed_count=HUGE, injected_count=HUGE))

    def test_verdict_sequences(self):
        verdict = self.monitor.evaluate_verdict
        for kind in (list, tuple):
            with self.subTest(kind=kind.__name__):
                rates, outcomes = kind([0.1, 0.1]), kind([1] * 30)
                self.assertIs(verdict(**{**METRICS, "agent_escalations_per_hr": rates})["passed"], True)
                self.assertIs(verdict(**METRICS, canary_outcomes=outcomes)["f1"], True)
                self.bad("E_PERF_EFFECT_CARD", verdict,
                         **{**METRICS, "agent_escalations_per_hr": spoof(kind, rates)})
                self.bad("E_PERF_EFFECT_CARD", verdict, **METRICS, canary_outcomes=spoof(kind, outcomes))

    def test_verdict_numbers_never_raise_a_raw_error(self):
        def check(value):
            for key in ("reviewed", "injected", "detected"):
                self.bad("E_PERF_EFFECT_CARD", self.monitor.evaluate_verdict, **{**METRICS, key: value})
            for key in ("merged_changes", "changed_lines", "operator_alarms_per_hr", "agents_active", "s_min",
                        "r_max", "aor_min", "survival_horizon_s", "alpha_aor"):
                try:
                    result = self.monitor.evaluate_verdict(**{**METRICS, key: value})
                except jhm3_monitor.Jhm3MonitorError as exc:
                    self.assertEqual(exc.code, "E_PERF_EFFECT_CARD")
                else:
                    self.assertIs(type(result["passed"]), bool)

        self.sweep((*NON_FINITE, True), check)

    def test_a_disguised_affect_container_is_never_signed(self):
        from recursion_core.events import plane_b_ledger
        with mock.patch.object(plane_b_ledger, "sign_dsse_envelope") as sign:
            self.sweep((spoof(list, [{"mood": 1}]), spoof(tuple, ({"mood": 1},))), lambda value: self.bad(
                "E_JHM3_AFFECT_LABEL_REFUSED", jhm3_monitor.build_plane_b_envelope, {"note": value}, []))
            sign.assert_not_called()


class Book:
    """The least a device book needs; counts admissions, so a refusal is shown to renew nothing."""

    def __init__(self):
        self.admitted = 0

    def admit(self, _device, _scope):
        self.admitted += 1
        return True


class MobileBridgeTests(BoundaryCase):
    def project(self, stories, cards=()):
        self.book = Book()
        return mobile_bridge.MobileBridge(self.book).project_for_phone("phone", stories, cards=cards)

    def unprojected(self, detail, *args):
        error = self.refused(mobile_bridge.MobileBridgeError, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE",
                             self.project, *args)
        self.assertEqual((error.detail, self.book.admitted), (detail, 0))

    def test_projection_containers(self):
        for kind in (list, tuple):
            with self.subTest(kind=kind.__name__):
                shown = self.project(kind([{"id": "s"}]), kind([{"id": "c"}]))
                self.assertEqual((shown["stories"], shown["cards"]), ([{"id": "s"}], [{"id": "c"}]))
                self.unprojected("invalid projection", spoof(kind, [{"id": "s"}]), [])
                self.unprojected("invalid projection", [], spoof(kind, [{"id": "c"}]))

    def test_projection_numbers(self):
        def check(value):
            self.unprojected("invalid or external asset", [{"n": value}], [])
            self.unprojected("invalid or external asset", [], [{"n": value}])

        self.sweep((0, 1.5, True, 2**53),
                   lambda value: self.assertEqual(self.project([{"n": value}])["stories"], [{"n": value}]))
        self.sweep((*NON_FINITE, spoof(int, 1), spoof(float, 1.0)), check)


class PanelTests(BoundaryCase):
    PANEL = {"id": "p", "title": "P", "reads": [sorted(READS)[0]]}

    def undeclared(self, text, **changes):
        error = self.refused(ValueError, None, panels.panel_registry, [{**self.PANEL, **changes}])
        self.assertEqual(str(error), text)

    def test_reads_are_an_exact_list_or_tuple(self):
        reads = self.PANEL["reads"]
        for kind in (list, tuple):
            with self.subTest(kind=kind.__name__):
                shown = panels.panel_registry([{**self.PANEL, "reads": kind(reads)}])
                self.assertEqual(shown["p"]["reads"], tuple(reads))
                self.undeclared("panel reads must be O7 reads", reads=spoof(kind, reads))

    def test_numbers_are_no_reads_and_no_flag(self):
        def check(value):
            self.undeclared("panel reads must be O7 reads", reads=value)
            self.undeclared("panel reads must be O7 reads", reads=[value])
            self.undeclared("withhold_venue_data must be a boolean", withhold_venue_data=value)

        self.sweep((*NON_FINITE, 0, 1), check)

    def test_the_venue_filter_carries_any_json_number(self):
        def check(value):
            answer = {"rows": [{"venue": "kalshi", "n": value}]}
            self.assertEqual(panels.filter_venue_rows(answer, "kalshi"), (answer, False))

        self.sweep((HUGE, -HUGE, NAN, INF, -INF, True, 1.5), check)


class SurfaceIrTests(BoundaryCase):
    def test_wire_documents_are_exact_bytes_or_text(self):
        text = json.dumps(sample())
        for wire in (text, text.encode("ascii")):
            with self.subTest(kind=type(wire).__name__):
                self.assertEqual(surface_ir.loads_document(wire), sample())
                error = self.refused(surface_ir.AdmissionError, None, surface_ir.loads_document,
                                     spoof(type(wire), wire))
                self.assertEqual(str(error), "wire: expected bytes or text")

    def test_host_identifier_collections(self):
        for kind in (list, tuple, set, frozenset):
            with self.subTest(kind=kind.__name__):
                self.assertEqual(surface_ir._host_ids(kind(["net.send"])), frozenset({"net.send"}))
                fake = spoof(kind, ["net.send"])
                self.refused(ValueError, None, surface_ir.ActionBinding, "book", "booking.create", fake)
                self.refused(ValueError, None, surface_ir.SurfaceAuthority, allowed_capabilities=fake)
                self.refused(ValueError, None, surface_ir.SurfaceAuthority, sources=fake)
                self.refused(ValueError, None, authority().emit, sample(), 3, run_id="run-1", human=HUMAN,
                             run_grant=fake, bindings=(BOOK,))

    def test_tool_argument_kinds_are_exact(self):
        check = surface_ir.check_tool_args
        operate = {"surface_id": "s1", "expected_rev": 1, "action_id": "book", "value": True}
        check("surface.operate", operate)
        for key, value in (("surface_id", spoof(str, "s1")), ("action_id", spoof(str, "book")),
                           ("expected_rev", spoof(int, 1)), ("expected_rev", True), ("expected_rev", NAN),
                           ("expected_rev", -HUGE), ("value", spoof(int, 1)), ("value", INF)):
            with self.subTest(key=key, value=name(value)):
                self.refused(surface_ir.AdmissionError, None, check, "surface.operate", {**operate, key: value})
        # A huge int is in shape here; emit() itself then answers INVALID, by an exact comparison.
        check("surface.emit", {"document": {}, "expected_reuse": HUGE})
        self.sweep((NAN, INF, -INF, True, spoof(int, 3), spoof(float, 3.0)), lambda value: self.refused(
            surface_ir.AdmissionError, None, check, "surface.emit", {"document": {}, "expected_reuse": value}))
        self.refused(surface_ir.AdmissionError, None, check, "surface.emit",
                     {"document": spoof(dict), "expected_reuse": 3})

    def test_reuse_threshold(self):
        self.sweep((0, 2, 0.0, 2.5, surface_ir.MAX_INT), lambda value: self.assertEqual(
            authority(reuse_threshold=value).inspect()["config"]["reuse_threshold"], value))
        self.sweep((*NOT_NUMBERS, -1, -0.5, surface_ir.MAX_INT + 1, spoof(int, 2), spoof(float, 2.0)),
                   lambda value: self.refused(ValueError, None, authority, reuse_threshold=value))

    def test_a_hold_ttl_can_always_be_added_to_a_float_clock(self):
        def approved(value):
            auth = authority(hold_ttl_s=value, clock=lambda: 100.5)
            ticket = auth.operate(emitted(auth), 1, "book")["ticket"]
            self.assertEqual(auth.approve(ticket, human=HUMAN), {"status": "READY"})

        self.sweep((1, 300, surface_ir.MAX_INT), approved)
        self.sweep((*NOT_NUMBERS, 0, -1, 1.0, surface_ir.MAX_INT + 1, spoof(int, 5)),
                   lambda value: self.refused(ValueError, None, authority, hold_ttl_s=value))

    def test_document_numbers(self):
        def check(value):
            doc = sample()
            doc["widgets"][1]["points"][0]["value"] = value
            self.refused(surface_ir.AdmissionError, None, surface_ir.admit_document, doc)
            self.refused(surface_ir.AdmissionError, None, _surface_project.admit_document_with_digest, doc)

        self.sweep((*NON_FINITE, True, spoof(int, 1), spoof(float, 1.0)), check)


class SurfaceProjectTests(BoundaryCase):
    def test_wire_documents_are_exact_bytes_or_text(self):
        admit, text = _surface_project.admit_document_with_digest, json.dumps(sample())
        for wire in (text, text.encode("ascii")):
            with self.subTest(kind=type(wire).__name__):
                self.assertEqual(admit(wire), (sample(), surface_ir.document_digest(sample())))
                # Refused by the value walk: the wire parser was never handed the disguised value.
                error = self.refused(surface_ir.AdmissionError, None, admit, spoof(type(wire), wire))
                self.assertEqual(str(error), "document: a value that is not an exact JSON type")

    def test_damage_region_and_scroll_bounds(self):
        snapshot, digest = _surface_project.admit_document_with_digest(sample())
        viewport, compiled = srp.Viewport(800, 600, 1000), _surface_project.compile_surface_plan_admitted
        plan, _, keyed = compiled(snapshot, viewport, doc_digest=digest)
        diff = _surface_project.diff_render_plans_fast

        def regions_refused(value):
            for previous in ((plan, keyed), (plan, None), (None, None)):
                self.refused(srp.RenderPlanRefused, "INVALID_ARGUMENT", diff, *previous, plan, keyed,
                             max_regions=value)

        self.sweep((1, srp.MAX_SCISSOR_REGIONS), lambda value: self.assertEqual(
            diff(plan, keyed, plan, keyed, max_regions=value),
            srp.diff_render_plans(plan, plan, max_regions=value)))
        self.sweep((*NOT_NUMBERS, 0, -1, 1.0, srp.MAX_SCISSOR_REGIONS + 1, spoof(int, 1)), regions_refused)
        self.sweep((*NOT_NUMBERS, -1, 1.0, spoof(int, 1)), lambda value: self.refused(
            srp.RenderPlanRefused, "INVALID_ARGUMENT", compiled, snapshot, viewport, scroll_y=value))


if __name__ == "__main__":
    unittest.main()
