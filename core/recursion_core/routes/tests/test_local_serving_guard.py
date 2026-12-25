"""Offline contract for loopback authority and the nine local serving rules."""

import copy
import unittest
from dataclasses import replace
from itertools import product
from unittest import mock

from recursion_core.fleet import wire_admission as wire
from recursion_core.routes import local_serving_guard as guard
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter


BASE = guard.ServingConfig(runtime="sglang")
SCHEMA = {
    "type": "json_schema",
    "json_schema": {"name": "reply", "schema": {"type": "object", "properties": {"n": {"type": "integer"}}}},
}
TOOLS = ({"name": "read", "input_schema": {"type": "object"}}, {"name": "list"})
DUAL = replace(BASE, response_format=SCHEMA, tools=TOOLS)


class AuthorityTests(unittest.TestCase):
    def check_authority(self, bind_host, host_header, code=None):
        with self.subTest(bind_host=bind_host, host_header=host_header):
            result = guard.validate_bind_and_host(bind_host, host_header)
            self.assertEqual(result.ok, code is None)
            self.assertEqual(result.code, code)
            config = replace(BASE, bind_host=bind_host, host_header=host_header)
            self.assertEqual(guard.check(config), result)

    def test_public_bind_and_rebind_refused(self):
        for bind in ("0.0.0.0", "::", "*", "", "192.168.1.10", "example.com"):
            self.check_authority(bind, "localhost:8000", guard.E_LOCAL_BIND_PUBLIC)
        for host in ("evil.example", "127.0.0.1.evil.test", "0.0.0.0:8000", "localhost@evil",
                     "evil:8000", "[::1%25eth0]:8000", ""):
            self.check_authority("127.0.0.1", host, guard.E_LOCAL_HOST_REBIND)
        binds = ("127.0.0.1", "::1", "[::1]", "localhost", "127.0.0.2")
        hosts = ("127.0.0.1:8080", "[::1]:8080", "localhost:8000", "::1")
        for bind, host in product(binds, hosts):
            self.check_authority(bind, host)

    def test_bind_is_a_host_without_a_port(self):
        for value in ("localhost:1", "127.0.0.1:80", "[::1]:65535"):
            self.check_authority(value, "localhost", guard.E_LOCAL_BIND_PUBLIC)
            self.check_authority("localhost", value)

    def test_host_port_boundaries(self):
        for literal in ("localhost", "127.255.255.255", "[0:0:0:0:0:0:0:1]"):
            for port in ("1", "65535", "0080"):
                self.check_authority("::1", f"{literal}:{port}")
            for port in ("", "0", "-1", "+80", "65536", "000001", "8.0", "http", "80 "):
                self.check_authority("::1", f"{literal}:{port}", guard.E_LOCAL_HOST_REBIND)

    def test_malformed_or_ambiguous_authority_never_reaches_runtime(self):
        for value in (
            None, 127, b"localhost", " localhost", "localhost.", "localhost/ok", "localhost:80#x",
            "127.0.0.1,evil", "[127.0.0.1]", "[::1", "::1]", "[::1]evil", "::1%lo",
            "127.0.0.1\r\nHost: evil", "localhost\x00", "127.1", "0177.0.0.1", "2130706433",
            "localh\u043est", "localhost:\uff18\uff10", "127.0.0.1%00",
        ):
            self.check_authority(value, "localhost", guard.E_LOCAL_BIND_PUBLIC)
            self.check_authority("localhost", value, guard.E_LOCAL_HOST_REBIND)

    def test_loopback_detection_requires_no_dns(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup")) as lookup:
            self.check_authority("LOCALHOST", "LocalHost:8080")
            self.check_authority("127.0.0.0", "127.255.255.255")
            self.check_authority("126.255.255.255", "localhost", guard.E_LOCAL_BIND_PUBLIC)
            self.check_authority("localhost", "128.0.0.0", guard.E_LOCAL_HOST_REBIND)
            self.check_authority("::1", "name.example", guard.E_LOCAL_HOST_REBIND)
            lookup.assert_not_called()

    def test_binding_checks_precede_runtime_and_rewrite(self):
        config = replace(DUAL, runtime="unknown", bind_host="*", host_header="foreign")
        self.assertEqual(guard.check(config).code, guard.E_LOCAL_BIND_PUBLIC)
        config = replace(config, bind_host="localhost")
        result = guard.check(config)
        self.assertEqual(result.code, guard.E_LOCAL_HOST_REBIND)
        self.assertIsNone(result.rewrite_plan)


class ConstraintTests(unittest.TestCase):
    def test_lsg01_two_pass_rewrite_separates_tool_and_schema(self):
        original = copy.deepcopy(DUAL)
        result = guard.check(DUAL)
        self.assertTrue(result.ok)
        self.assertIsNone(result.code)
        plan = result.rewrite_plan
        self.assertEqual(plan.strategy, "two_pass")
        self.assertEqual(plan.pass1, {"tools": list(TOOLS), "response_format": None})
        self.assertEqual(plan.pass2, {"tools": [], "response_format": SCHEMA, "tool_choice": "none"})
        for step in (plan.pass1, plan.pass2):
            guard.check_dual_constraint(step["response_format"], step["tools"])
            config = replace(BASE, tools=step["tools"], response_format=step["response_format"])
            self.assertEqual(guard.check(config), guard.GuardDecision(True))
        self.assertEqual(DUAL, original)

    def test_rewritten_containers_do_not_mutate_caller_inputs(self):
        config = replace(DUAL, tools=list(TOOLS), response_format=SCHEMA.copy())
        plan = guard.check(config).rewrite_plan
        plan.pass1["tools"].pop()
        plan.pass2["response_format"]["type"] = "text"
        self.assertEqual(config.tools, list(TOOLS))
        self.assertEqual(config.response_format, SCHEMA)
        self.assertEqual(guard.check(config).rewrite_plan.pass2["response_format"], SCHEMA)

    def test_advertised_tag_dispatch_has_priority(self):
        for fallback in (True, False):
            config = replace(DUAL, supports_xgrammar2_tagdispatch=True, allow_two_pass_rewrite=fallback)
            decision = guard.check(config)
            self.assertTrue(decision.ok)
            self.assertEqual(decision.rewrite_plan.strategy, "xgrammar2_tagdispatch")

    def test_tag_dispatch_capability_is_request_local(self):
        advertised = replace(DUAL, supports_xgrammar2_tagdispatch=True)
        plain = replace(DUAL, allow_two_pass_rewrite=False)
        self.assertEqual(guard.check(advertised).rewrite_plan.strategy, "xgrammar2_tagdispatch")
        self.assertEqual(guard.check(plain).code, guard.E_LSG_SCHEMA_PLUS_TOOLS)
        self.assertEqual(guard.check(DUAL).rewrite_plan.strategy, "two_pass")
        self.assertIsNone(guard.check(replace(advertised, tools=[])).rewrite_plan)

    def test_rewrite_disabled_and_direct_constraint_refusals(self):
        decision = guard.check(replace(DUAL, allow_two_pass_rewrite=False))
        self.assertFalse(decision.ok)
        self.assertEqual(decision.code, guard.E_LSG_SCHEMA_PLUS_TOOLS)
        self.assertIsNone(decision.rewrite_plan)
        with self.assertRaises(guard.LocalServingGuardError) as caught:
            guard.check_dual_constraint(SCHEMA, TOOLS)
        self.assertEqual(caught.exception.code, guard.E_ROUTE_DUAL_CONSTRAINT)

    def test_single_constraint_and_non_schema_format_need_no_rewrite(self):
        for schema, tools in ((None, TOOLS), (SCHEMA, ()), (SCHEMA, []),
                              ({"type": "json_object"}, TOOLS), ({}, TOOLS)):
            with self.subTest(schema=schema, tools=tools):
                guard.check_dual_constraint(schema, tools)
                config = replace(BASE, response_format=schema, tools=tools, allow_two_pass_rewrite=False)
                self.assertEqual(guard.check(config), guard.GuardDecision(True))


class RuntimeTests(unittest.TestCase):
    def accepted(self, **changes):
        self.assertEqual(guard.check(replace(BASE, **changes)), guard.GuardDecision(True))

    def refused(self, code, **changes):
        result = guard.check(replace(BASE, **changes))
        self.assertFalse(result.ok)
        self.assertEqual(result.code, code)
        self.assertIsNone(result.rewrite_plan)

    def test_lsg02_supported_runtime_and_engine(self):
        self.accepted(runtime="sglang")
        self.accepted(runtime="vllm", vllm_engine="V1")
        self.accepted(runtime="vllm", vllm_engine="v1")
        for engine in ("V0", "v2", "", "v1 "):
            self.refused(guard.E_LSG_RUNTIME, runtime="vllm", vllm_engine=engine)
        for runtime in ("", "unknown", "sglang-extra", "vllm.server"):
            self.refused(guard.E_LSG_RUNTIME, runtime=runtime)

    def test_metal_version_floor_is_numeric(self):
        for version in ("0.28.0", "0.28.1", "0.100.0", "1.0.0", "v0.28.0", "0.28"):
            with self.subTest(version=version):
                self.accepted(runtime="vllm-metal", runtime_version=version)
        for version in ("0.27.9", "0.9.100", "0.27.9999", "", "0.28.0rc1", "0.28.0.1", "latest"):
            with self.subTest(version=version):
                self.refused(guard.E_LSG_RUNTIME, runtime="vllm-metal", runtime_version=version)

    def test_lsg03_mlx_server_has_distinct_refusal(self):
        self.refused(guard.E_LSG_MLX_SERVER, runtime="mlx_lm.server", runtime_version="1.0.0")

    def test_lsg04_dual_5090_tensor_parallelism(self):
        pair = dict(gpu_model="NVIDIA GeForce RTX 5090", gpu_count=2)
        self.refused(guard.E_LSG_TP2_5090, **pair, tensor_parallel_size=2)
        self.accepted(**pair, tensor_parallel_size=1)
        self.accepted(gpu_model="RTX 4090", gpu_count=2, tensor_parallel_size=2)
        self.accepted(gpu_model="RTX 5090", gpu_count=1, tensor_parallel_size=1)

    def test_lsg05_low_bit_weights_only_block_tools(self):
        for bits in (2, 3):
            self.refused(guard.E_LSG_SUB4BIT_TOOLS, tools=TOOLS, weight_bits=bits)
            self.accepted(tools=(), weight_bits=bits)
        self.accepted(tools=TOOLS, weight_bits=4, act_bits=16)

    def test_lsg06_offload_cannot_hide_permanent_eviction(self):
        for offload in (True, False):
            self.refused(guard.E_LSG_KV_EVICT, kv_eviction_permanent=True, kv_offload_enabled=offload)
            self.accepted(kv_eviction_permanent=False, kv_offload_enabled=offload)

    def test_lsg07_combined_precision_floor(self):
        self.refused(guard.E_LSG_W4A4KV4, weight_bits=4, act_bits=4, kv_bits=4)
        self.refused(guard.E_LSG_W4A4KV4, weight_bits=3, act_bits=4, kv_bits=4)
        for weight, act, kv in ((8, 4, 4), (4, 8, 4), (4, 4, 8)):
            self.accepted(weight_bits=weight, act_bits=act, kv_bits=kv)

    def test_lsg08_layer_zero_requires_bf16(self):
        for dtype in ("fp8", "fp16", "int8", "auto", ""):
            self.refused(guard.E_LSG_L0_KV_DTYPE, layer0_kv_dtype=dtype)
        for dtype in ("bf16", "BF16"):
            self.accepted(layer0_kv_dtype=dtype)

    def test_lsg09_vram_warning_and_zero_vram_exceptions(self):
        for drafter in ("", "model"):
            config = replace(BASE, speculative_vram_drafter=True, speculative_drafter=drafter)
            decision = guard.check(config)
            self.assertTrue(decision.ok)
            self.assertIsNone(decision.code)
            warning, = decision.warnings
            self.assertIn("VRAM", warning)
        for drafter in ("SuffixDecoding", "GaaD", "suffixdecoding", "gaad"):
            self.accepted(speculative_vram_drafter=True, speculative_drafter=drafter)
        self.accepted(speculative_vram_drafter=False, speculative_drafter="model")

    def test_rewrite_does_not_erase_warnings_or_override_refusals(self):
        warned = guard.check(replace(DUAL, speculative_vram_drafter=True))
        self.assertTrue(warned.ok)
        self.assertEqual(len(warned.warnings), 1)
        self.assertEqual(warned.rewrite_plan.strategy, "two_pass")
        for changes, code in (
            (dict(weight_bits=3), guard.E_LSG_SUB4BIT_TOOLS),
            (dict(kv_eviction_permanent=True), guard.E_LSG_KV_EVICT),
            (dict(layer0_kv_dtype="fp8"), guard.E_LSG_L0_KV_DTYPE),
        ):
            for dispatch in (True, False):
                config = replace(DUAL, supports_xgrammar2_tagdispatch=dispatch, **changes)
                decision = guard.check(config)
                self.assertFalse(decision.ok)
                self.assertEqual(decision.code, code)
                self.assertIsNone(decision.rewrite_plan)


class RouteGuardTests(unittest.TestCase):
    def test_both_adapters_return_the_full_guard_decision(self):
        cases = (
            BASE,
            DUAL,
            replace(BASE, host_header="evil.example"),
            replace(BASE, bind_host="0.0.0.0"),
            replace(DUAL, allow_two_pass_rewrite=False),
            replace(DUAL, speculative_vram_drafter=True),
            replace(BASE, runtime="vllm-metal", runtime_version="0.27.9"),
        )
        for adapter_type in (ClaudeCodeAdapter, CodexAdapter):
            adapter = adapter_type(None, lambda: 0, None, {})
            for config in cases:
                with self.subTest(adapter=adapter.engine, config=config):
                    self.assertEqual(adapter.check_serving_config(config), guard.check(config))

    def test_codex_local_install_paths_are_distinct_from_removed_mode(self):
        args = (None, lambda: 0, None, {})
        for binary in ("/opt/mcp-server-suite/bin/codex", r"C:\tools\mcp-server\codex.exe"):
            adapter = CodexAdapter(*args, binary=binary)
            self.assertEqual(adapter.argv({})[0], binary)
            self.assertEqual(adapter.check_serving_config(BASE), guard.GuardDecision(True))
        for binary in ("codex-mcp-server", "/opt/bin/codex-mcp-server", "codex\tmcp-server --port 1",
                       r"C:\tools\codex-mcp-server.exe"):
            with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_REMOVED_SURFACE):
                CodexAdapter(*args, binary=binary)

    def test_injected_guard_is_called_once_without_launching(self):
        for adapter_type in (ClaudeCodeAdapter, CodexAdapter):
            launcher = mock.Mock()
            policy = mock.Mock(spec=["check"])
            policy.check.return_value = guard.GuardDecision(False, guard.E_LSG_RUNTIME)
            adapter = adapter_type(launcher, lambda: 0, None, {}, serving_guard=policy)
            self.assertIs(adapter.check_serving_config(BASE), policy.check.return_value)
            policy.check.assert_called_once_with(BASE)
            self.assertEqual(launcher.mock_calls, [])


if __name__ == "__main__":
    unittest.main()
