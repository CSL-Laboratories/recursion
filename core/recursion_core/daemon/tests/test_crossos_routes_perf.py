"""Route assembly, admission order, and isolation of per-run data."""

import os
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_routes as routes, _mcp_endpoint


class RouteAssemblyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.started = []
        self.control = SimpleNamespace(add_run_observer=lambda observer: None)

    def factory(self, launcher, clock, credentials, env, **options):
        self.started.append((launcher.engine, options))
        return object()

    def build(self, entries, engines=None):
        if engines is None:
            engines = dict.fromkeys(("cursor", "antigravity", "codex", "recursion_loop"), self.factory)
        starter, server = routes.build_crossos_route_starter(
            state_dir=self.root, runtime_dir=self.root, routes=entries, routes_config=None,
            environ={"RECURSION_LOOP_MODEL": "from-env", "RECURSION_LOOP_LOCAL_ENGINE": "vllm"},
            hooks=SimpleNamespace(engines=engines), credentials=None, daemon=SimpleNamespace(manager=None),
            kill_tree=None, reconciler=None, starter=SimpleNamespace(record_result_and_notify=lambda *args: None),
            control=self.control, clock=lambda: 0, control_socket=None,
        )
        self.addCleanup(server.close)
        return starter

    def test_overlay_order_options_and_lazy_fallback(self):
        loop = {"deadline_s": 8, "route": {"model": "configured", "max_turns": 3}}
        entries = {
            "antigravity": {"route": {"antigravity_pin": "nested"}, "pin": "top", "deadline_s": 5},
            "custom": {"starter": self.factory},
            "cursor": {"route": {"limits": {"fallback": [{"engine": "codex"}]}, "wrapper": "wrap",
                                 "pin": "unused"}, "deadline_s": 4},
            "recursion_loop": loop,
        }
        starter = self.build(entries)
        self.assertEqual(list(self.control._routes), ["antigravity", "custom", "cursor", "recursion_loop"])
        self.assertEqual(list(starter._routes), ["antigravity", "cursor", "recursion_loop"])
        self.assertIs(entries["recursion_loop"], loop)
        self.assertEqual(loop["route"], {"model": "configured", "max_turns": 3})
        self.assertEqual(starter._routes["recursion_loop"]["route"]["model"], "configured")
        self.assertEqual(self.started[:2], [("cursor", {"pin": "wrap"}), ("antigravity", {"pin": "top"})])
        self.assertEqual([name for name, _ in self.started], ["cursor", "antigravity", "recursion_loop"])
        self.assertEqual(self.started[2][1]["local_engine"], "vllm")
        self.assertEqual(self.started[2][1]["max_turns"], 3)
        starter._service._adapters["codex"]._ensure()
        self.assertEqual(self.started[3:], [("codex", {})])

    def test_custom_loop_is_left_alone(self):
        entry = {"starter": self.factory}
        starter = self.build({"recursion_loop": entry})
        self.assertIs(self.control._routes["recursion_loop"], entry)
        self.assertEqual(starter._routes, {})
        self.assertEqual(self.started, [])

    def test_raw_inventory_keeps_seed_factories_lazy(self):
        raw = {"codex": None, "recursion_loop": self.factory}
        resolve = mock.Mock(return_value=self.factory)
        engines = SimpleNamespace(items=self.fail, iter_raw_items=raw.items, factory_for=resolve)
        starter = self.build({"codex": {"route": {}, "deadline_s": 5}}, engines)
        resolve.assert_not_called()
        adapters = starter._service._adapters
        self.assertEqual(list(adapters), ["codex", "recursion_loop", "grok_build"])
        self.assertIs(adapters["codex"]._ensure(), adapters["codex"]._ensure())
        resolve.assert_called_once_with("codex")
        self.assertEqual(raw, {"codex": None, "recursion_loop": self.factory})

    def test_read_each_loop_option_once(self):
        from recursion_core.daemon import _fleet_compose

        with mock.patch.object(_fleet_compose, "_entry_option", wraps=_fleet_compose._entry_option) as lookup:
            self.build({"recursion_loop": {"route": {"endpoint": "local", "max_turns": 7}}})
        self.assertEqual([call.args[1] for call in lookup.call_args_list],
                         ["endpoint", "local_engine", "serving_profile", "max_turns"])

    def test_validate_entire_fallback_before_checking_wiring(self):
        for engine, last, error in (
            ("unknown", "  ", "invalid_fallback"),
            ("unknown", "second", "engine_not_wired:unknown"),
            ("cursor", "second", "engine_not_wired:first"),
        ):
            items = [{"engine": "first"}, {"engine": last}]
            with self.subTest(engine=engine, last=last), self.assertRaises(routes.RoutesUnreadable) as caught:
                self.build({engine: {"route": {"limits": {"fallback": items}}, "deadline_s": 5}})
            self.assertEqual(str(caught.exception), error)
        self.assertEqual(self.started, [])

    def test_fallback_order_and_original_spelling(self):
        class CountedList(list):
            scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

        items = CountedList(MappingProxyType({"engine": name}) for name in ("codex", " pi ", "codex"))
        limits = MappingProxyType({"fallback": items})
        self.assertEqual(routes._fallback_engines({"limits": limits}), ["codex", " pi ", "codex"])
        self.assertEqual(items.scans, 1)
        self.assertEqual(routes._fallback_engines({"limits": None}), [])

    def test_win32_reader_seam_and_duplicate_keys(self):
        raw = b'{"routes":{"codex":{"deadline_s":5,"model":"a","model":"b"}}}'
        cfg = self.root / "routes.json"
        with (mock.patch.object(routes, "is_native_win32", return_value=True),
              mock.patch.object(routes, "_read_win32_verified_routes_bytes", return_value=raw) as read,
              self.assertRaises(routes.RoutesUnreadable) as caught):
            routes.load_crossos_routes(cfg)
        read.assert_called_once_with(cfg)
        self.assertEqual(str(caught.exception), "routes_unreadable:ValueError")

    @unittest.skipUnless(hasattr(os, "geteuid"), "requires POSIX file ownership")
    def test_file_growing_after_lstat_is_read_to_the_limit(self):
        cfg = self.root / "routes.json"
        raw = b'{"routes":{"codex":{"deadline_s":5}}}'
        lstat = Path.lstat

        def grow(path):
            info = lstat(path)
            path.write_bytes(raw)
            return info

        for extra in (0, 1):
            cfg.write_bytes(b"{")
            cfg.chmod(0o600)
            with (self.subTest(extra=extra), mock.patch.object(Path, "lstat", grow),
                  mock.patch.object(routes, "_MAX_ROUTES_BYTES", len(raw) - extra)):
                if extra:
                    with self.assertRaisesRegex(routes.RoutesUnreadable, "^routes_too_large$"):
                        routes.load_crossos_routes(cfg)
                else:
                    self.assertEqual(routes.load_crossos_routes(cfg)["codex"]["deadline_s"], 5.0)


class RoutePayloadTests(unittest.TestCase):
    def test_clone_separates_aliases_and_keeps_json_conversion(self):
        child = {"model": "alpha", "tags": ["a", "b"], "limits": (1, True, None)}
        result = routes._clone_json_value({"primary": child, "fallback": [child]})
        result["primary"]["tags"].append("c")
        self.assertEqual(child["tags"], ["a", "b"])
        self.assertEqual(result["fallback"], [{"model": "alpha", "tags": ["a", "b"], "limits": [1, True, None]}])
        with self.assertRaises(TypeError):
            routes._clone_json_value({"model": object()})

    def test_warm_handler_checks_live_admission_and_snapshots_params(self):
        def answer(method, params, reserved, owner):
            return {"limit": params.pop("limit")}

        api = routes._ScopedMcpAPI(SimpleNamespace(_answer=answer))
        params = {"limit": 5}
        self.assertEqual(api.call_as("parent", "route.list", params), {"limit": 5})
        with mock.patch.object(_mcp_endpoint, "ENGINE_MCP_ALLOWED_METHODS", frozenset()):
            self.assertEqual(api.call_as("parent", "route.list", params),
                             {"code": "scope_refused", "detail": "method_not_admitted_on_engine_mcp_socket"})
        message = MappingProxyType({"op": "control", "method": "route.list", "params": params})
        self.assertEqual(api.handle(message, None), {"ok": True, "result": {"limit": 5}})
        self.assertEqual(params, {"limit": 5})

    def test_failure_status_omits_payload_without_mutating_registry(self):
        observed = {"detail": "running", "pid": 42}
        row = {"engine": "codex", "observed": observed, "result": "private", "output": "private"}
        events = []

        def observer(name):
            return SimpleNamespace(notify=lambda method, params, answer: events.append((name, method, params, answer)))

        control = SimpleNamespace(registry=SimpleNamespace(get=lambda rid: row),
                                  _run_observers=observer("run"), _flight_observers=observer("flight"))
        starter = routes._CrossOSRouteStarter(None, {}, None, Path.cwd(), control=control)
        self.addCleanup(starter.close)
        starter._on_result_publish_failed("r1")
        expected = {"run_id": "r1", "engine": "codex", "state": "ended",
                    "observed": {"detail": "result_publish_failed", "pid": 42, "state": "terminated"}}
        self.assertEqual(events, [(name, "run.status", {"run_id": "r1"}, {"code": "ok", "run": expected})
                                  for name in ("run", "flight")])
        self.assertEqual(list(events[0][3]["run"]), ["run_id", "engine", "observed", "state"])
        self.assertEqual(observed, {"detail": "running", "pid": 42})
        self.assertEqual(list(row), ["engine", "observed", "result", "output"])
