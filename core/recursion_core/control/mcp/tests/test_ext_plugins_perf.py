"""Contracts for batched MCP plugin discovery, capability checks and live routing."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control.mcp import _ext_plugins as plugins
from recursion_core.plugin_host import polyglot_abi as abi


def tool(name, *needs, **fields):
    return dict(name=name, needs=needs, handler=lambda args: [name, args], **fields)


def plugin(pid, *specs):
    return SimpleNamespace(plugin_id=pid, module=SimpleNamespace(mcp_tools=lambda: specs))


class Capabilities(unittest.TestCase):
    def test_trim_filter_and_reject_mixed_values(self):
        class NotPlain(str):
            def strip(self):
                raise AssertionError("subclass method called before type check")

        for raw in (" a , , b, a ", ' [" a ", "", "b", "a"] ', [" a ", " ", "b", "a"], ("a", " b ")):
            with self.subTest(raw=raw):
                self.assertEqual(plugins.parse_capabilities(raw), (frozenset({"a", "b"}), None))
        for raw, problem in (
            (["ok", NotPlain("bad")], "capabilities sequence must hold strings"),
            (("ok", None), "capabilities sequence must hold strings"),
            ('["ok", 3]', "capabilities JSON array must hold strings"),
            ("[broken", "capabilities JSON array is invalid"),
            ({"a"}, "capabilities must be a string or list of capability names"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(plugins.parse_capabilities(raw), (None, problem))

    def test_json_decoder_is_consulted_even_for_a_repeated_request(self):
        self.assertEqual(plugins.parse_capabilities('["a"]'), (frozenset({"a"}), None))
        with patch.object(plugins, "json", SimpleNamespace(loads=lambda text: ("a",))):
            self.assertEqual(plugins.parse_capabilities('["a"]'), (None, "capabilities JSON array must hold strings"))


class Registry(unittest.TestCase):
    def setUp(self):
        self.active = []
        self.grants = {}
        self.loader = SimpleNamespace(active_plugins=lambda: tuple(self.active), permissions=self.grants.get)
        self.host = SimpleNamespace(loader=self.loader)
        self.registry = plugins.PluginToolRegistry()

    def test_admission_reused_only_for_same_grant_and_needs(self):
        read = tool("read", "plugin.read")
        edit = tool("edit", "plugin.write", "plugin.read")
        self.active.extend([plugin("a", read, edit), plugin("b", read, edit), plugin("c", edit)])
        self.grants.update(a=("read", "write"), b=("read",), c=("write", "read"))
        self.assertEqual(self.registry.bind_plugin_host(self.host), 4)
        with patch.object(abi, "admit", wraps=abi.admit) as admit:
            self.assertEqual(self.registry.bind_plugin_host(self.host), 4)
            self.assertEqual(admit.call_count, 4)
        self.assertEqual([t.name for t in self.registry.tool_descriptors()],
                         ["plugin_a_edit", "plugin_a_read", "plugin_b_read", "plugin_c_edit"])
        entry = self.registry.lookup_by_mcp_name("plugin_a_edit")
        self.assertEqual(entry.required_host_permissions, ("read", "write"))
        self.assertIsNone(self.registry.lookup_by_mcp_name("plugin_b_edit"))

    def test_schema_reuse_preserves_validation_and_copy_boundaries(self):
        schema = {"type": "object", "properties": {"n": {"type": "integer", "minimum": 1}}}
        self.active.append(plugin("p", *(tool(name, "plugin.read", inputSchema=schema) for name in ("x", "y"))))
        self.grants["p"] = ("read",)
        with patch.object(plugins, "_resolve_validated_schema", wraps=plugins._resolve_validated_schema) as resolve:
            self.assertEqual(self.registry.bind_plugin_host(self.host), 2)
            self.assertEqual(resolve.call_count, 1)
        schema["properties"].clear()
        self.registry.lookup_by_mcp_name("plugin_p_x").input_schema["properties"].clear()
        self.registry.export_descriptor_dicts()[1]["descriptor"]["inputSchema"]["properties"].clear()
        self.assertEqual(self.registry.tool_descriptors()[1].input_schema["properties"]["n"]["minimum"], 1)
        response = self.registry.call({"mcp_name": "plugin_p_y", "arguments": {"n": 0}})
        self.assertEqual(response, {"code": "request_invalid", "detail": "arguments.n must be at least 1"})
        schema["properties"]["n"] = {"type": "integer", "minimum": 1}
        with patch.object(plugins.mcp_table, "_require_supported", side_effect=ValueError("refuse")):
            self.assertEqual(self.registry.bind_plugin_host(self.host), 0)

    def test_live_snapshot_takes_precedence_over_maps_and_permission_changes(self):
        item = plugin("p", tool("echo", "plugin.read"))
        self.active.append(item)
        self.loader._active = {"p": item}
        self.grants["p"] = ("", None, "read", "read", "write")
        self.assertEqual(self.registry.bind_plugin_host(self.host), 1)
        call = {"mcp_name": "plugin_p_echo"}
        self.grants["p"] = ("read",)
        self.assertEqual(self.registry.call(call)["result"], ["echo", {}])
        self.grants["p"] = ("write",)
        self.assertEqual(self.registry.call(dict(call, arguments=1))["detail"], "plugin p lacks live grant")
        self.grants["p"] = ("read",)
        with patch.object(plugins, "_active_modules_from_host", return_value=[]):
            self.assertEqual(self.registry.call(call)["detail"], "plugin p is not active")
        self.active.clear()
        self.assertEqual(self.registry.call(call)["reason"], "plugin_permission_revoked")
        del self.loader.active_plugins
        self.assertEqual(self.registry.call(call)["code"], "ok")
        self.loader._active.clear()
        self.assertEqual(self.registry.call(call)["detail"], "plugin p is not active")

    def test_dispatch_checks_required_then_sorted_requests_before_breaker(self):
        self.active.append(plugin("p", tool("echo", "plugin.write", "plugin.read")))
        self.grants["p"] = ("write", "read")
        self.assertEqual(self.registry.bind_plugin_host(self.host), 1)
        seen = []
        check = abi.Admission.check_use

        def observe(admission, cap):
            seen.append(cap)
            return check(admission, cap)

        with patch.object(abi.Admission, "check_use", observe):
            result = self.registry.call({"plugin_id": "p", "tool_name": "echo", "run_id": "",
                                         "requested_capabilities": "zzz,plugin.read,plugin.read,plugin.x"})
        self.assertEqual(seen, ["plugin.read", "plugin.write", "plugin.read", "plugin.x"])
        self.assertEqual(result["reason"], "undeclared_capability")

    def test_map_order_collisions_and_removal_from_both_routes(self):
        del self.loader.active_plugins
        self.host._modules = {pid: plugin(pid, tool("echo", "plugin.read")).module for pid in ("a.b", "a-b")}
        self.grants.update({pid: ("read",) for pid in self.host._modules})
        self.assertEqual(self.registry.bind_plugin_host(self.host), 1)
        pair = {"plugin_id": "a-b", "tool_name": "echo"}
        name = {"mcp_name": "plugin_a_b_echo"}
        self.assertEqual(self.registry.call(name)["plugin_id"], "a-b")
        self.assertEqual(self.registry.call(dict(pair, mcp_name="absent"))["reason"], "tool_not_granted")
        self.assertEqual(self.registry.unregister_plugin("a-b"), 1)
        for route in (name, pair):
            self.assertEqual(self.registry.call(route)["reason"], "tool_not_granted")


if __name__ == "__main__":
    unittest.main()
