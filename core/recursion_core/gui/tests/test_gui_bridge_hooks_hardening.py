"""Page transport, widget admission, damage and plugin boundary checks."""

import json
import sys
import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core.gui import _surface_project, composition, hooks, surface_render_plan as srp
from recursion_core.gui.codemode_bridge import WidgetBridge
from recursion_core.gui.surface_ir import SurfaceAuthority


class PageTest(unittest.TestCase):
    def setUp(self):
        self.access = mock.Mock()
        self.access.page_methods.return_value = {"run.list"}
        self.access.authorize.return_value = None
        self.call = mock.Mock(return_value={"code": "ok"})
        self.send = hooks.page_transport(mock.Mock(), self.call, self.access)

    def post(self, body):
        status, raw = self.send("POST", hooks.PAGE_CONTROL, body)
        return status, json.loads(raw)

    def test_invalid_input_never_reaches_authorization(self):
        for body in (None, 4, [], {}, object(), b"\xff", "\ud800",
                     '{"method":"x","method":"run.list"}',
                     '{"method":"run.list","params":{"v":{"a":0,"a":1}}}',
                     "[" * 5000 + "]" * 5000,
                     *('{"method":"run.list","params":{"v":' + v + '}}'
                       for v in ("NaN", "Infinity", "-Infinity", "1e999", "-1e400"))):
            self.assertEqual(self.post(body), (400, {"error": "request_invalid"}))
        self.access.authorize.assert_not_called()
        self.call.assert_not_called()

    def test_size_limit_is_in_bytes(self):
        text = '{"method":"run.list","params":{"v":"\xe9"}}'
        data = text.encode("utf-8")
        with mock.patch.object(hooks, "_MAX_PAGE_BODY", len(data)):
            for body in (text, data, bytearray(data), memoryview(data)):
                self.assertEqual(self.post(body), (200, {"code": "ok"}))
            for body in (text + " ", memoryview(data + b" ").cast("H")):
                self.assertEqual(self.post(body), (400, {"error": "request_invalid"}))

    def test_non_finite_answer(self):
        self.call.return_value = {"v": float("nan")}
        self.assertEqual(self.post('{"method":"run.list"}'), (502, {"error": "answer_not_json"}))

    def test_deeply_nested_answer(self):
        answer = None
        for _ in range(sys.getrecursionlimit() + 200):
            answer = [answer]
        self.call.return_value = answer
        self.assertEqual(self.post('{"method":"run.list"}'), (502, {"error": "answer_not_json"}))


class WidgetTest(unittest.TestCase):
    def setUp(self):
        self.bridge = WidgetBridge(SurfaceAuthority(allowed_capabilities=(), max_surfaces=8))

    def publish(self, kit, run_id="r", human="h"):
        return self.bridge.publish(kit, run_id=run_id, human=human, expected_reuse=3)

    def invalid(self, kit, **kwargs):
        reply = self.publish(kit, **kwargs)
        self.assertEqual((reply["status"], reply["reason"]), ("INVALID", "WIDGET_SHAPE"))

    def test_only_lists_are_admitted(self):
        class OtherList(list):
            pass

        base = {"id": "cities", "title": "Cities"}
        row = {"id": "one", "cells": ["N", "Y"], "provenance": "https://example.org/city"}
        table = dict(base, kind="table", rows=[row], columns=[
            {"id": name, "label": name, "kind": "text"} for name in ("first", "last")])
        metric = dict(base, kind="metric", unit="cities", points=[{"label": "East", "value": 2}])
        form = dict(base, kind="diff", added_lines=1, removed_lines=0, controls=[], actions=[])
        for kit, field in ((table, "columns"), (table, "rows"), (metric, "points"),
                           (form, "controls"), (form, "actions")):
            for cast in (tuple, OtherList):
                self.invalid({**kit, field: cast(kit[field])})
        self.invalid(dict(table, rows=[dict(row, cells="NY")]))
        self.assertEqual(self.publish(table)["status"], "OK")

    def test_progress_bounds(self):
        for done, total in ((0, 10**18 + 1), (10**5000, 10**5000)):
            self.invalid({"kind": "progress", "done": done, "total": total})
        reply = self.publish({"kind": "progress", "done": 10**18, "total": 10**18})
        self.assertEqual(reply["status"], "DEGRADED_TO_PROSE")

    def test_progress_title_and_unit_require_plain_strings(self):
        class OtherText(str):
            pass

        for field in ("title", "unit"):
            for value in (10**5000, None, 123, OtherText("files")):
                with self.subTest(field=field, value_type=type(value).__name__):
                    self.invalid({"kind": "progress", "done": 1, "total": 2, field: value})

    def test_approval_identity(self):
        for field in ("human", "run_id"):
            for value in (None, 3, "", " \t"):
                self.invalid({"kind": "approval"}, **{field: value})


class RenderTest(unittest.TestCase):
    def test_fast_damage_validates_before_plan_access(self):
        for limit in (True, 0, 1.0, srp.MAX_SCISSOR_REGIONS + 1):
            with self.assertRaisesRegex(srp.RenderPlanRefused, "INVALID_ARGUMENT"):
                _surface_project.diff_render_plans_fast(None, None, None, (), max_regions=limit)

    def test_invalid_plugins_and_panels(self):
        with mock.patch.object(composition, "Application") as app:
            for plugin in (None, [], "bad", 1):
                with self.subTest(plugin=plugin), self.assertRaisesRegex(ValueError, "^plugin must be a mapping$"):
                    composition.compose(None, None, (), (), plugins=[plugin])
            for panels in ("panel", b"panel", None, 1):
                with self.subTest(panels=panels), self.assertRaises(ValueError):
                    composition.compose(None, None, (), (), plugins=[{"panels": panels}])
            app.assert_not_called()

    def test_invalid_plugin_routes(self):
        class OtherText(str):
            pass

        with mock.patch.object(composition, "Application") as app:
            for required in (None, [], "bad", {1: []}, {"": []}, {OtherText("a"): []},
                             {"a": "x"}, {"a": b"x"}, {"a": None}, {"a": 1},
                             {"a": [""]}, {"a": [None]}, {"a": [OtherText("x")]}):
                with self.assertRaises(ValueError):
                    composition.compose(None, None, (), (), plugins=[{"required": required}])
            app.assert_not_called()

    def test_subject_iterators_are_consumed_once(self):
        routes = MappingProxyType({"chat": iter(["a", "b"])})
        with mock.patch.object(composition, "Application") as app:
            composition.compose(None, None, (), (), plugins=[
                {}, {"required": routes}, {"required": {"chat": ("c",)}}])
            self.assertEqual(app.call_args.kwargs["required"], {"chat": ["a", "b", "c"]})


if __name__ == "__main__":
    unittest.main()
