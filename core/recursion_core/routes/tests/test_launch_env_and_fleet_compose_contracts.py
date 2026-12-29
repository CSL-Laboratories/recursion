"""Offline contracts at the route launch, fleet composition and MCP logging boundaries.

Routes select an environment and call a launcher. The daemon validates argv.
Fleet composition builds registered adapters and a bus with a provenance DAG.
There is no service graph or port allocator. MCP producers select safe fields
before the diagnostic queue snapshots an event. The queue does no redaction.
"""

from __future__ import annotations

import io
import json
import ntpath
import os
import posixpath
import sqlite3
import sys
import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import diagnostics, framing, server
from recursion_core.daemon import _crossos_launcher as native
from recursion_core.daemon import _fleet_compose as fleet
from recursion_core.daemon._run_context import RunContext, bound_run
from recursion_core.daemon.control_adapter import RoutesUnreadable
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.fleet import blackboard, quota_broker
from recursion_core.routes import CodexAdapter, contract, driver_hooks, engines, launch
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, codex_script, request


def parse(data, wired=None):
    return fleet.parse_routes_data(data, wired_engines=wired, default_wired=engines.SEEDED, error_cls=RoutesUnreadable)


class LaunchContracts(unittest.TestCase):
    def setUp(self):
        before = dict(os.environ)
        self.addCleanup(lambda: self.assertTrue(dict(os.environ) == before, "process environment changed"))

    def test_exact_platform_allowlists_and_no_ambient_defaults(self):
        common = "PATH HOME LANG LC_ALL LC_CTYPE TERM TZ TMPDIR".split()
        windows = "SystemRoot windir PATHEXT ComSpec TEMP TMP NUMBER_OF_PROCESSORS PROCESSOR_ARCHITECTURE".split()
        forbidden = "LD_PRELOAD DYLD_INSERT_LIBRARIES PYTHONPATH SSH_AUTH_SOCK HTTPS_PROXY AWS_SECRET_ACCESS_KEY"
        parent = {name: name + "-value" for name in common + windows + forbidden.split()}
        for platform, names in (("linux", common), ("win32", common + windows)):
            with self.subTest(platform=platform), mock.patch.object(launch, "sys", SimpleNamespace(platform=platform)):
                self.assertEqual(launch.child_env({}), {})
                self.assertEqual(launch.child_env(parent), {name: parent[name] for name in names})

    def test_blocked_and_replaced_values_are_never_read(self):
        class Parent(dict):
            def __getitem__(self, name):
                if name != "LANG":
                    raise AssertionError(f"read forbidden value for {name}")
                return super().__getitem__(name)

        for platform, token in (("linux", "TOKEN"), ("win32", "Token")):
            with self.subTest(platform=platform), mock.patch.object(launch, "sys", SimpleNamespace(platform=platform)):
                parent = Parent({"LANG": "C", "HOME": "private", token: "stale", "OTHER_KEY": "other"})
                env = launch.child_env(parent, extra_names=("TOKEN", "LANG", "HOME"),
                                       never=("TOKEN", "HOME"), credential=("TOKEN", "selected"))
                self.assertEqual(list(env.items()), [("LANG", "C"), ("TOKEN", "selected")])

    def test_bad_credential_never_reaches_launcher_or_result(self):
        clock, fake = FakeClock(), FakeLauncher()
        req = request(engine="codex", kind="api_key", credential_env="OPENAI_API_KEY")
        for value in ("canary\u2029tail", "canary\udfff", "canary\x7f"):
            with self.subTest(value=ascii(value)):
                adapter = CodexAdapter(fake, clock, lambda *_: value, {"OPENAI_API_KEY": "stale"})
                result = adapter.run(req, clock() + 1)
                self.assertEqual((result["code"], result["detail"]),
                                 (contract.LAUNCH_REFUSED, "invalid env value for OPENAI_API_KEY"))
                self.assertNotIn("canary", json.dumps(result))
        self.assertEqual(fake.calls, [])

    def test_route_to_launcher_preserves_single_binary_and_scrubs_between_turns(self):
        cases = (
            ("linux", posixpath, "/opt/Engine Tools/codex", {"PATH": "/bin:/opt/bin", "CODEX_HOME": "/state"}),
            ("win32", ntpath, r"C:\Engine Tools\codex.exe",
             {"Path": r"C:\bin;D:\tools", "CodeX_Home": r"D:\state", "SystemRoot": r"C:\Windows"}),
        )
        for platform, paths, binary, safe in cases:
            with self.subTest(platform=platform), mock.patch.object(fleet, "os", SimpleNamespace(path=paths)), \
                    mock.patch.object(launch, "sys", SimpleNamespace(platform=platform)):
                routes = parse({"routes": {"codex": {"binary": binary, "deadline_s": 3}}})
                parent = dict(safe, CODEX_ACCESS_TOKEN="ambient", OPENAI_API_KEY="old", CODEX_API_KEY="other")
                clock = FakeClock()
                fake = FakeLauncher(lambda *_: codex_script(), clock)
                custody = mock.Mock(return_value="selected-value")
                for items in (parent.items(), reversed(parent.items())):
                    source = dict(items)
                    hooks = SimpleNamespace(engines=engines.EngineTable())
                    adapters = fleet.build_engine_adapters(hooks, routes, lambda _: fake, clock, custody, source)
                    for kind in ("api_key", "subscription"):
                        req = request(engine="codex", kind=kind, conn_id="slot", prompt="prompt-only",
                                      credential_env="OPENAI_API_KEY" if kind == "api_key" else None)
                        result = adapters["codex"].run(req, clock() + 3)
                        self.assertEqual(result["status"], "ok")
                        call = fake.calls[-1]
                        self.assertEqual(call["argv"], [binary, "-c", "check_for_update_on_startup=false", "app-server"])
                        expected = dict(safe, OPENAI_API_KEY="selected-value") if kind == "api_key" else safe
                        self.assertEqual(call["kwargs"], {"shell": False, "env": expected})
                        self.assertNotIn("selected-value", json.dumps([result, fake.processes[-1].sent]))
                    self.assertEqual(source, parent)
                self.assertEqual(len(fake.calls), 4)
                self.assertEqual(fake.calls[:2], fake.calls[2:])
                self.assertEqual(list(fake.calls[0]["env"].items()), list(fake.calls[2]["env"].items()))
                self.assertEqual(custody.call_args_list, [mock.call("slot", "OPENAI_API_KEY")] * 2)

    def test_bad_argv_is_refused_before_environment_or_spawn(self):
        launcher = native.CrossOSProcessLauncher("codex", None, ".", kill_tree=None, reconciler=None, starter=None)
        with mock.patch.object(launcher, "_environment") as environment, \
                mock.patch.object(native, "spawn_isolated_process") as spawn:
            for argv in ([], (), "codex", [None], ["bad\0exe"], ["codex", "--model", "bad\0arg"], ["codex", 0]):
                with self.subTest(argv=argv):
                    with self.assertRaises(contract.RouteError) as caught:
                        launcher(argv, env={})
                    self.assertEqual((caught.exception.code, caught.exception.detail),
                                     (contract.LAUNCH_REFUSED, "argv_malformed"))
            environment.assert_not_called()
            spawn.assert_not_called()

    def test_relative_and_missing_executables_refused_before_output_directory(self):
        launcher = native.CrossOSProcessLauncher("codex", None, ".", kill_tree=None, reconciler=None, starter=None)
        env = launch.child_env({"PATH": "bin", "SECRET": "private"})
        with bound_run(RunContext("run")) as ctx, mock.patch.object(launcher, "_environment", return_value=env), \
                mock.patch.object(native.shutil, "which", return_value=None) as search, \
                mock.patch.object(native, "private_directory") as mkdir, \
                mock.patch.object(native, "spawn_isolated_process") as spawn:
            for name, reason in (("relative/codex", "argv0_relative"), ("codex", "argv0_not_found")):
                with self.subTest(name=name):
                    with self.assertRaises(contract.RouteError) as caught:
                        launcher([name], env=env)
                    self.assertEqual(caught.exception.code, contract.LAUNCH_REFUSED)
                    self.assertIn(reason, caught.exception.detail)
            search.assert_called_once_with("codex", path="bin")
            self.assertEqual(ctx.launches, 0)
            mkdir.assert_not_called()
            spawn.assert_not_called()


class RouteCompositionContracts(unittest.TestCase):
    def test_invalid_envelope_entry_and_unwired_engine(self):
        for data in (None, [], {}, {"routes": []}, {"routes": None}):
            with self.subTest(data=data), self.assertRaisesRegex(RoutesUnreadable, 'no "routes" object'):
                parse(data)
        for name, entry in (("codex", []), ("unknown", {"deadline_s": 1})):
            with self.subTest(name=name), self.assertRaisesRegex(RoutesUnreadable, f"route '{name}': engine is not wired"):
                parse({"routes": {name: entry}}, (*engines.SEEDED, "pi"))

    def test_deadline_conversion_boundaries_and_route_identity(self):
        for bad in (None, True, False, "1", 0, -0.0, -1, float("nan"), float("inf"), float("-inf"), 10**400):
            with self.subTest(deadline=bad), self.assertRaisesRegex(RoutesUnreadable, "^route codex: deadline_s$"):
                parse({"routes": {"codex": {"deadline_s": bad}}})
        for deadline in (5, sys.float_info.max, float.fromhex("0x1p-1074")):
            entry = {"engine": "pi", "model": "custom", "deadline_s": deadline}
            result = parse({"routes": {"codex": entry}})["codex"]
            self.assertIs(type(result["deadline_s"]), float)
            self.assertEqual(result, {"deadline_s": deadline, "binary": None,
                                      "route": {"engine": "codex", "model": "custom"}})
            self.assertEqual(entry, {"engine": "pi", "model": "custom", "deadline_s": deadline})

    def test_invalid_binary_for_each_path_dialect(self):
        for paths, relative in ((ntpath, r"C:bin\engine.exe"), (posixpath, "tools/engine")):
            with mock.patch.object(fleet, "os", SimpleNamespace(path=paths)):
                for binary in (False, 1, [], "", "codex", relative):
                    with self.subTest(binary=binary, dialect=paths.__name__):
                        with self.assertRaisesRegex(RoutesUnreadable, "binary must be an absolute path"):
                            parse({"routes": {"codex": {"deadline_s": 1, "binary": binary}}})

    def test_launcher_factory_routes_by_profile_and_keeps_loop_in_process(self):
        production, guarded = mock.Mock(), mock.Mock()
        manager = object()
        factory = fleet.make_fleet_launcher(None, manager, None, production, guarded)
        with closing(factory("recursion_loop")) as loop:
            self.assertTrue(loop.is_in_process)
        self.assertIs(factory("codex"), production.return_value)
        self.assertIs(factory("pi"), guarded.return_value)
        production.assert_called_once_with("codex", None, manager, None)
        guarded.assert_called_once_with("pi", None, manager, None)

    def test_duplicate_registration_keeps_original_factory_and_order(self):
        table = engines.EngineTable()
        original = mock.Mock(return_value="original")
        table.register("pi", original)
        with self.assertRaisesRegex(engines.EngineTableError, "already has a factory"):
            table.register("pi", mock.Mock())
        calls = []
        adapters = fleet.build_engine_adapters(SimpleNamespace(engines=table), {}, calls.append, FakeClock(), None, {})
        self.assertEqual(calls, ["claude_code", "codex", "pi"])
        self.assertEqual(adapters["pi"], "original")
        original.assert_called_once()

    def test_factory_order_and_options_are_independent_of_route_order(self):
        table = engines.EngineTable()
        for name in ("cursor", "hermes", "antigravity"):
            table.register(name, lambda launcher, *args, **options: options)
        entries = {
            "recursion_loop": {"route": {"endpoint": "local", "max_turns": 7}, "max_turns": 0},
            "antigravity": {"antigravity_pin": None, "route": {"pin": "fallback"}},
            "hermes": {"route": {"wrapper": "nested"}},
            "cursor": {"route": {"wrapper": "shadowed"}, "pin": "direct"},
        }
        expected = ("claude_code", "codex", "cursor", "hermes", "antigravity", "recursion_loop")
        for items in (entries.items(), reversed(entries.items())):
            routes = dict(items)
            calls = []
            loop = mock.Mock(return_value="loop-adapter")
            with mock.patch.dict(driver_hooks.DIRECT_LOOP_FACTORIES, recursion_loop=loop):
                adapters = fleet.build_engine_adapters(SimpleNamespace(engines=table), routes, calls.append,
                                                       FakeClock(), None, {})
            self.assertEqual(tuple(calls), expected)
            self.assertEqual(tuple(adapters), expected)
            self.assertEqual(fleet.wired_engines_for(table.names(), routes, default_wired=engines.SEEDED), expected)
            self.assertEqual(adapters["cursor"], {"pin": "direct"})
            self.assertEqual(adapters["hermes"], {"wrapper": "nested"})
            self.assertEqual(adapters["antigravity"], {"pin": "fallback"})
            self.assertEqual(adapters["recursion_loop"], "loop-adapter")
            loop.assert_called_once()
            self.assertEqual(loop.call_args.kwargs, {"endpoint": "local", "max_turns": 0})


class FleetBusContracts(unittest.TestCase):
    def setUp(self):
        # Match the daemon composition tests. Every database here is in memory.
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", REPAIRED))

    def refused(self, cfg, code):
        with mock.patch.object(blackboard, "Blackboard") as board:
            with self.assertRaises(fleet.FleetComposeError) as caught:
                fleet.compose_fleet(cfg)
            board.assert_not_called()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_personal_limit_is_exactly_integer_one_for_both_spellings(self):
        for field in ("k_max", "K_max"):
            for bad in (True, 1.0, "1", 0, -1, 2, None):
                with self.subTest(field=field, value=bad):
                    exc = self.refused({field: bad}, "E_FLEET_QUOTA_LOCK")
                    self.assertEqual(exc.detail, "personal K_max must be one")
            with closing(fleet.compose_fleet({field: 1, "credentials": {"a": "consumer_cli"}})) as bus:
                broker = bus.quota_broker
                self.assertEqual(broker.acquire_slot("a").inflight, 1)
                self.assertFalse(broker.can_admit("a"))
                with self.assertRaises(quota_broker.QuotaBrokerError) as caught:
                    broker.acquire_slot("a")
                self.assertEqual(caught.exception.code, "E_QUOTA_BACKPRESSURE")
                broker.release_slot("a")
                self.assertTrue(broker.can_admit("a"))

    def test_bad_credential_config_fails_before_storage_without_echoing_input(self):
        for cfg, code in (
            ({"credentials": [("id", "consumer_cli"), ("incomplete",)]}, "E_FLEET_QUOTA_LOCK"),
            ({"credentials": {"": "consumer_cli"}}, "E_QUOTA_NO_CREDENTIAL"),
            ({"credentials": {"slot": "private-canary"}}, "E_FLEET_QUOTA_LOCK"),
            ({"quota_policy": "private-canary"}, "E_FLEET_QUOTA_LOCK"),
            ({"rotate_account": True}, "E_QUOTA_ROTATION"),
            ({"extract_oauth": True}, "E_QUOTA_OAUTH_EXTRACTION"),
        ):
            with self.subTest(cfg=cfg):
                self.assertNotIn("private-canary", str(self.refused(cfg, code)))

    def test_repeated_credential_is_idempotent_but_changing_kind_is_rotation(self):
        pair = ("slot", "commercial_api")
        cfg = {"quota_policy": "ENTERPRISE_COMMERCIAL", "credentials": [pair, pair]}
        with closing(fleet.compose_fleet(cfg)) as bus:
            broker = bus.quota_broker
            self.assertEqual(broker.cwnd_sum(), 1)
            broker.register_credential("next", "vertex_zdr")
            with self.assertRaises(fleet.FleetComposeError) as caught:
                broker.failover_credential("slot", "next")
            self.assertEqual(caught.exception.code, "E_QUOTA_ROTATION")
            with self.assertRaises(fleet.FleetComposeError) as caught:
                broker.register_credential("consumer", "consumer_cli")
            self.assertEqual(caught.exception.code, "E_FLEET_QUOTA_LOCK")
            self.assertEqual(broker.cwnd_sum(), 2)
        self.refused(dict(cfg, credentials=[pair, ("slot", "vertex_zdr")]), "E_QUOTA_ROTATION")

    def test_zdr_checks_both_levels_before_serving_and_quota(self):
        dedicated = {"zdr_required": True, "lora_slot": "dedicated"}
        for bad in ({"zdr_tenant": True, "dedicated_lora_slot": 1},
                    dict(dedicated, shared_lora_slot=True), dict(dedicated, lora_slot_shared=True),
                    {"regulated_zdr": True, "dedicated_lora_slot": True, "lora_slot": "colocated"}):
            for outer, inner in ((bad, dedicated), (dedicated, bad)):
                with self.subTest(outer=outer, inner=inner):
                    cfg = SimpleNamespace(**outer, serving_cfg=dict(inner, runtime="invalid"), rotation=True)
                    self.refused(cfg, "E_ZDR_LORA_COLOCATION")
        cfg = SimpleNamespace(**dedicated, serving_cfg=dict(dedicated, runtime="vllm"))
        with closing(fleet.compose_fleet(cfg)) as bus:
            self.assertTrue(bus.guard.ok)

    def test_loopback_host_port_boundaries_and_bind_field(self):
        for host in ("127.0.0.1", "[::1]"):
            for port in ("0", "-1", "65536", "000001", "1.0", ""):
                with self.subTest(host=host, port=port):
                    cfg = {"runtime": "vllm", "host_header": f"{host}:{port}"}
                    self.refused({"serving_cfg": cfg}, "E_LOCAL_HOST_REBIND")
            for port in (1, 65535):
                cfg = {"runtime": "vllm", "host_header": f"{host}:{port}"}
                with closing(fleet.compose_fleet({"serving_cfg": cfg})) as bus:
                    self.assertTrue(bus.guard.ok)
                self.refused({"serving_cfg": dict(cfg, bind_host=cfg["host_header"])}, "E_LOCAL_BIND_PUBLIC")

    def test_schema_rewrite_and_strict_refusal_preserve_tool_separation(self):
        schema = {"type": "json_schema", "name": "answer"}
        cfg = {"serving_cfg": {"runtime": "vllm", "response_format": schema, "tools": ["lookup"]}}
        with closing(fleet.compose_fleet(cfg)) as bus:
            plan = bus.guard.rewrite_plan
            self.assertEqual(plan.strategy, "two_pass")
            self.assertEqual(plan.pass1, {"tools": ["lookup"], "response_format": None})
            self.assertEqual(plan.pass2, {"tools": [], "tool_choice": "none", "response_format": schema})
        error = self.refused(dict(cfg, strict_route=True), "E_ROUTE_DUAL_CONSTRAINT")
        self.assertEqual(error.__cause__.code, error.code)

    def test_provenance_cycle_duplicate_and_missing_parent_roll_back_atomically(self):
        with closing(fleet.compose_fleet()) as bus:
            board = bus.blackboard
            lease = board.issue_lease("agent:writer")

            def append(*parents):
                return board.append("fact", lease.author, {"ok": True}, lease=lease, parent_ids=parents)

            root = append()
            baseline = board.read_since()
            for label, parent in (("self", root + 1), ("duplicate", root), ("missing", 0)):
                with self.subTest(edge=label):
                    with self.assertRaises(blackboard.BlackboardError) as caught:
                        append(root, parent)
                    self.assertEqual(caught.exception.code, "E_BB_SCHEMA")
                    self.assertEqual(board.read_since(), baseline)
            child = append(root)
            self.assertEqual([row["entry_id"] for row in board.read_since()], [root, child])
            self.assertEqual(child, root + 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            board.conn.execute("SELECT 1")


class DiagnosticContracts(unittest.TestCase):
    def test_unavailable_data_has_a_serializable_fallback(self):
        event = {"state": None, "details": [b"offline", {"attempts": ()}]}
        snapshot, size = diagnostics._snapshot(event)
        expected = b'{"details":["b\'offline\'",{"attempts":[]}],"state":null}'
        self.assertEqual(json.dumps(snapshot, allow_nan=False, separators=(",", ":")).encode("ascii"), expected)
        self.assertEqual(size, len(expected))

    def test_snapshot_canonical_ascii_size_and_nested_detachment(self):
        original = {"z": [{"b": "\U0001f680", "a": (None, False)}], "a": "line\n\u00e9"}
        wire = r'{"a":"line\n\u00e9","z":[{"a":[null,false],"b":"\ud83d\ude80"}]}'
        for event in (original, dict(reversed(original.items()))):
            snapshot, size = diagnostics._snapshot(event)
            self.assertEqual(json.dumps(snapshot, separators=(",", ":"), allow_nan=False), wire)
            self.assertEqual(size, len(wire.encode("ascii")))
            snapshot["z"][0]["b"] = "changed"
            self.assertEqual(original["z"][0]["b"], "\U0001f680")

    def test_queue_freezes_each_revision_before_delivery(self):
        events = []
        queue = diagnostics.DiagnosticQueue(events.append)
        event = {"items": [{"state": "pending"}]}
        self.assertTrue(queue.offer(event))
        event["items"][0]["state"] = "done"
        self.assertTrue(queue.offer(event))
        event["items"].clear()
        self.assertTrue(queue.close(last=event, timeout=2))
        event["items"].append("late")
        self.assertEqual(events, [{"items": [{"state": "pending"}]}, {"items": [{"state": "done"}]}, {"items": []}])

    def test_drop_notice_and_next_event_must_fit_together_to_the_byte(self):
        first, next_event = {}, {"n": 2}
        one_drop = {"event": "diagnostics_dropped", "dropped": 1}
        exact = len(b'{}{"dropped":1,"event":"diagnostics_dropped"}{"n":2}')
        for limit in (exact, exact - 1):
            with self.subTest(limit=limit):
                events = []
                queue = diagnostics.DiagnosticQueue(events.append, max_bytes=limit)
                self.assertTrue(queue.offer(first))
                self.assertFalse(queue.offer({"padding": "x" * exact}))
                self.assertIs(queue.offer(next_event), limit == exact)
                self.assertTrue(queue.close(last={"end": True}, timeout=2))
                middle = [one_drop, next_event] if limit == exact else [dict(one_drop, dropped=2)]
                self.assertEqual(events, [first, *middle, {"end": True}])

    def test_empty_close_and_log_failure_during_drop_notice(self):
        events = []
        empty = diagnostics.DiagnosticQueue(events.append)
        self.assertTrue(empty.close(timeout=2))
        self.assertTrue(empty.close(last={"late": True}, timeout=2))
        self.assertEqual(events, [])

        def degraded(event):
            events.append(event)
            if event.get("event") == "diagnostics_dropped":
                raise BrokenPipeError("stderr closed")

        queue = diagnostics.DiagnosticQueue(degraded, max_bytes=2)
        self.assertTrue(queue.offer({}))
        self.assertFalse(queue.offer({"extra": 1}))
        self.assertTrue(queue.close(last={"end": True}, timeout=2))
        self.assertFalse(queue.offer({}))
        self.assertEqual(events, [{}, {"event": "diagnostics_dropped", "dropped": 1}])

    def test_mcp_output_error_reports_class_without_message_or_request_data(self):
        reports = []
        queue = diagnostics.DiagnosticQueue(reports.append)
        write = mock.Mock(side_effect=OSError("Bearer canary-token"))
        with closing(server.LegacySession(None, write, tools=(), log=queue.offer)) as session:
            session.receive(framing.Frame({"jsonrpc": "2.0", "method": "ping", "id": "canary-id"}))
        self.assertTrue(queue.close(timeout=2))
        write.assert_called_once()
        self.assertEqual(reports, [{"event": "write_failed", "detail": "OSError"},
                                   {"event": "output_lost", "dropped_unsent": 0}])

    def test_mcp_reports_only_selected_fields_from_secret_bearing_messages(self):
        nested = {"auth": [{"token": "canary-token"}, ["Bearer canary-value", {"secret": "canary-key"}]]}
        params = {"clientInfo": {"name": "fixture", "version": "canary-version", **nested},
                  "protocolVersion": "2025-06-18", "capabilities": nested}
        messages = [
            {"id": 1, "method": "initialize", "params": params},
            {"id": 2, "result": nested},
            {"method": "notifications/cancelled", "params": {"requestId": "canary-id", "reason": "canary-reason"}},
        ]
        data = "".join(json.dumps(dict(msg, jsonrpc="2.0")) + "\n" for msg in messages)
        reports, output = [], io.BytesIO()
        status = server.serve(None, io.BytesIO(data.encode("ascii")), output, tools=(), log=reports.append)
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(reports, [
            {"event": "initialize", "requested": "2025-06-18", "answered": "2025-06-18", "client": "fixture"},
            {"event": "ignored_response"},
            {"event": "cancelled", "outcome": "not_in_flight"},
            {"event": "end_of_input", "stdout_broken": False},
        ])
        self.assertNotIn("canary", json.dumps(reports, allow_nan=False))


if __name__ == "__main__":
    unittest.main()
