"""Fleet composition accepts serving options or reports a typed refusal."""

from __future__ import annotations

import json
import ntpath
import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _fleet_compose as fleet
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.routes import local_serving_guard as guard


class FleetValidationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", REPAIRED))

    def refused(self, code, **options):
        with self.assertRaises(fleet.FleetComposeError) as caught:
            fleet.compose_fleet(options)
        self.assertEqual(caught.exception.code, code)
        return caught.exception.detail

    def test_null_vllm_engine(self):
        with self.assertRaises(fleet.FleetComposeError) as caught:
            fleet.compose_fleet({"serving_cfg": {"runtime": "vllm", "vllm_engine": None}})
        self.assertEqual(caught.exception.code, guard.E_LSG_RUNTIME)
        self.assertIn("vllm_engine", caught.exception.detail)

    def test_explicit_invalid_configuration_never_uses_omitted_default(self):
        for raw in (None, False, 1, 1.5, [], (), "vllm", b"vllm", {}, {"model": "v1"},
                    SimpleNamespace(get=None), SimpleNamespace(get=lambda: None), dict, object()):
            with self.subTest(raw=raw):
                self.refused(guard.E_LSG_RUNTIME, serving_cfg=raw)

    def test_invalid_fields_in_mappings_and_dataclasses(self):
        base = guard.ServingConfig("vllm", gpu_model="RTX 5090", speculative_vram_drafter=True)
        cases = (
            (("runtime", "vllm_engine", "gpu_model", "layer0_kv_dtype", "speculative_drafter"),
             (None, False, 1, b"v1", [], {})),
            (("gpu_count", "tensor_parallel_size", "weight_bits", "act_bits", "kv_bits"),
             (None, True, False, 1.5, "4", [], {})),
            (("kv_eviction_permanent", "kv_offload_enabled", "speculative_vram_drafter",
              "supports_xgrammar2_tagdispatch", "allow_two_pass_rewrite"),
             (None, 0, 1, "false", [], {})),
            (("tools",), (None, 1, True, "tool", {})),
            (("response_format",), (False, 1, "json_schema", [])),
        )
        for names, bad_values in cases:
            for name in names:
                for value in bad_values:
                    config = replace(base, **{name: value})
                    for raw in (config, asdict(config)):
                        with self.subTest(name=name, value=value, shape=type(raw)):
                            self.refused(guard.E_LSG_RUNTIME, serving_cfg=raw)

    def test_metal_version_and_dual_constraint_input_types(self):
        for value in (None, True, 28, {}, [], b"0.28"):
            with self.subTest(value=value):
                self.refused(guard.E_LSG_RUNTIME, serving_cfg=dict(runtime="vllm-metal", runtime_version=value))
        for tools in (None, True, 28, {}, b"read"):
            with self.subTest(tools=tools):
                self.refused(guard.E_LSG_RUNTIME, serving_cfg=dict(
                    runtime="vllm", response_format={"type": "json_schema"}, tools=tools
                ))

    def test_authority_refusals_keep_guard_code_and_detail(self):
        for name, values in (
            ("host_header", (None, False, 8080, [], {}, "localhost:0", "[::1]:65536", "localhost:\uff18")),
            ("bind_host", (None, True, {}, [], 127, "localhost:80", "0.0.0.0")),
        ):
            for value in values:
                with self.subTest(name=name, value=value):
                    config = guard.ServingConfig("vllm", **{name: value})
                    expected = guard.check(config)
                    self.assertFalse(expected.ok)
                    self.assertEqual(self.refused(expected.code, serving_cfg=asdict(config)), expected.detail)

    def test_unrelated_keys_are_ignored(self):
        for value in (None, False, 1, 0.25, {}, [], "\u2603"):
            raw = dict(runtime="vllm", port=value, url=value, model=value, env=value)
            with self.subTest(value=value), fleet.compose_fleet({"serving_cfg": raw}) as bus:
                self.assertEqual(bus.guard, guard.GuardDecision(True))

    def test_attribute_record_uses_the_same_validation(self):
        record = SimpleNamespace(**asdict(guard.ServingConfig("vllm")))
        with fleet.compose_fleet(SimpleNamespace(serving_cfg=record)) as bus:
            self.assertEqual(bus.guard, guard.check(record))
        record.vllm_engine = None
        self.refused(guard.E_LSG_RUNTIME, serving_cfg=record)

    def test_omission_and_resource_lifetime(self):
        for cfg in (None, {}, SimpleNamespace()):
            with self.subTest(cfg=cfg):
                with fleet.compose_fleet(cfg) as bus:
                    self.assertEqual(bus.guard, guard.check(guard.ServingConfig("vllm")))
                    conn = bus.blackboard.conn
                    self.assertEqual(conn.execute("SELECT 1").fetchone(), (1,))
                with self.assertRaises(sqlite3.ProgrammingError):
                    conn.execute("SELECT 1")

    def test_round_trip_preserves_warnings_rewrite_and_caller_data(self):
        for config in (
            guard.ServingConfig("vllm", vllm_engine="V1", layer0_kv_dtype="BF16", host_header="[::1]:65535"),
            guard.ServingConfig("vllm-metal", runtime_version="v0.28.0", bind_host="::1"),
            guard.ServingConfig("sglang", speculative_vram_drafter=True, speculative_drafter="model",
                                response_format={"type": "json_schema"}, tools=({"name": "read"},)),
            guard.ServingConfig("sglang", supports_xgrammar2_tagdispatch=True,
                                response_format={"type": "json_schema"}, tools=["read"]),
        ):
            for raw in (config, json.loads(json.dumps(asdict(config)))):
                original = deepcopy(raw)
                with self.subTest(raw=raw), fleet.compose_fleet(SimpleNamespace(serving_cfg=raw)) as bus:
                    self.assertEqual(bus.guard, guard.check(config))
                    plan = bus.guard.rewrite_plan
                    if plan:
                        plan.pass1["tools"].clear()
                        plan.pass2["response_format"].clear()
                    self.assertEqual(raw, original)

    def test_zdr_checked_before_filtering_or_serving_validation(self):
        raw = dict(runtime="vllm", vllm_engine=None)
        self.refused(fleet.E_ZDR_LORA_COLOCATION, serving_cfg=raw, zdr_required=True)
        self.refused(fleet.E_ZDR_LORA_COLOCATION, serving_cfg=dict(raw, zdr_tenant=True, lora_slot="shared"))
        raw.update(zdr=True, dedicated_lora_slot=True)
        self.refused(guard.E_LSG_RUNTIME, serving_cfg=raw)

    def test_existing_semantic_refusals(self):
        dual = dict(runtime="sglang", response_format={"type": "json_schema"}, tools=["read"])
        self.refused(guard.E_ROUTE_DUAL_CONSTRAINT, serving_cfg=dual, strict_route=True)
        self.refused(guard.E_LSG_SCHEMA_PLUS_TOOLS, serving_cfg=dict(dual, allow_two_pass_rewrite=False))
        self.refused(guard.E_LSG_MLX_SERVER, serving_cfg={"runtime": "mlx_lm.server"})
        self.refused(guard.E_LSG_L0_KV_DTYPE, serving_cfg=dict(runtime="vllm", layer0_kv_dtype="fp16"))

    def test_invalid_quota_containers_and_storage(self):
        for cfg in (dict(credentials=None), dict(credentials=1), dict(credentials=[None]),
                    dict(credentials=[(["unhashable"], "consumer_cli")]), dict(license_classes=False),
                    dict(license_classes=None), dict(quota_state_path=[])):
            with self.subTest(cfg=cfg):
                self.refused(fleet.E_FLEET_QUOTA_LOCK, **cfg)
        for value in (None, True, 1, [], {}):
            with self.subTest(path=value):
                self.refused("E_BB_SCHEMA", blackboard_path=value)

    def test_daemon_reports_serving_code_without_initializing_broker(self):
        from recursion_core.daemon import _runtime_wave3b as wave
        from recursion_core.fleet import quota_broker

        cfg = {"fleet": {"serving_cfg": {"runtime": "vllm", "vllm_engine": None}}}
        events = []
        with mock.patch.dict(os.environ, RECURSION_NATIVE="0"), \
                mock.patch.object(quota_broker.QuotaBroker, "__init__", side_effect=AssertionError):
            with self.assertRaises(wave.Wave3BRuntimeError) as caught:
                wave.compose(cfg, db_handle=events.append)
        self.assertEqual(caught.exception.code, guard.E_LSG_RUNTIME)
        self.assertEqual(events[-1], wave.StageResult("S7_fleet", "failed", guard.E_LSG_RUNTIME))

    def test_concurrent_valid_and_invalid_requests_are_independent(self):
        shared = dict(runtime="vllm", response_format={"type": "json_schema"}, tools=["read"])
        bad = dict(shared, vllm_engine=None)
        barrier = threading.Barrier(6)

        def compose(index):
            barrier.wait(timeout=15)
            if index % 2:
                self.refused(guard.E_LSG_RUNTIME, serving_cfg=bad)
                return None
            with fleet.compose_fleet({"serving_cfg": shared}) as bus:
                return bus.guard.rewrite_plan.pass1["tools"]

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(compose, range(24)))
        self.assertEqual(results, [["read"], None] * 12)
        self.assertEqual(len({id(row) for row in results if row is not None}), 12)
        self.assertEqual(shared["tools"], ["read"])
        self.assertIsNone(bad["vllm_engine"])

    def test_simulated_windows_paths_and_loopback(self):
        win = SimpleNamespace(name="nt", path=ntpath, fspath=os.fspath)
        with mock.patch.object(fleet, "os", win), mock.patch.object(sys, "platform", "win32"):
            binary = r"C:\Program Files\cli.exe"
            routes = fleet.parse_routes_data(
                {"routes": {"codex": {"deadline_s": 2, "binary": binary}}},
                wired_engines=None, default_wired=("codex",), error_cls=ValueError,
            )
            self.assertEqual(routes["codex"]["binary"], binary)
            raw = dict(runtime="vllm", host_header="[::1]:8000", model=binary)
            with fleet.compose_fleet({"serving_cfg": raw}) as bus:
                self.assertTrue(bus.guard.ok)
            self.refused(guard.E_LSG_RUNTIME, serving_cfg=dict(raw, vllm_engine=None))

    def test_narrow_locale_subprocess(self):
        script = r"""
import sys
from recursion_core.daemon._fleet_compose import FleetComposeError, compose_fleet
assert sys.flags.utf8_mode == 0
for raw, code in [
    (dict(runtime="vllm", vllm_engine=None), "E_LSG_RUNTIME"),
    (dict(runtime="vllm", vllm_engine="\u2603"), "E_LSG_RUNTIME"),
    (dict(runtime="vllm", host_header="localhost:\uff18"), "E_LOCAL_HOST_REBIND"),
]:
    try:
        compose_fleet({"serving_cfg": raw})
    except FleetComposeError as error:
        assert error.code == code
        str(error).encode("ascii")
    else:
        raise AssertionError("unexpected acceptance")
"""
        env = dict(os.environ, LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0")
        result = subprocess.run(
            [sys.executable, "-X", "utf8=0", "-B", "-c", script],
            cwd=Path(__file__).absolute().parents[3], env=env, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
