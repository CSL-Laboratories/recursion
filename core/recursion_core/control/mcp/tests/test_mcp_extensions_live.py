"""Live tests for Control MCP Code-Mode and plugin security extensions.

Exercises real end-to-end execution across:
* ``recursion_codemode_run_cell`` (in-process ``gui.codemode``, isolated ``gui.codemode_worker``,
  and ``gui.codemode_bridge.WidgetBridge`` onto ``gui.surface_ir.SurfaceAuthority``)
* ``recursion_plugin_tool_call`` + dynamic granted-plugin MCP tool descriptors + ``plugin.call``
  on ``hooks.methods`` (enforcing ``polyglot_abi``, ``CoreHealth``, ``ConnectionBreaker``, and
  ``ApprovalGate``)
* ``PluginToolRegistry.bind_plugin_host`` auto-discovery of granted plugin tool exports.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import types
import unittest
from pathlib import Path

from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp import extension_tools, hooks as mcp_hooks
from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime, PluginToolRegistry
from recursion_core.control.mcp._ext_plugins import build_plugin_effect
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import (
    EFFECT_SCHEMA,
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)


def _sample_effect(
    *,
    plugin_id: str = "demo",
    tool_name: str = "submit_order",
    run_id: str = "run-1",
    connection: str = "conn-1",
    kind: str = "order.submit",
    amount_minor: int = 100,
    arguments: dict | None = None,
    note: str = "unit",
) -> dict:
    return build_plugin_effect(
        plugin_id=plugin_id,
        tool_name=tool_name,
        kind=kind,
        run_id=run_id,
        connection=connection,
        scope={
            "account": "acct-1",
            "venue": "sim",
            "contract_family": "spot",
            "adapter": "paper",
            "environment": "paper",
        },
        currency="USD",
        amount_minor=amount_minor,
        arguments={"qty": 2} if arguments is None else arguments,
        extra_payload={"note": note},
    )


class CodeModeExtensionLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = ExtensionRuntime()
        self.addCleanup(self.runtime.close)
        self.dispatcher = extension_tools.make_dispatcher(runtime=self.runtime)

    def test_inprocess_cell_reduction_host_tool_and_elision_span(self) -> None:
        self.runtime.codemode.register_host_tool(
            "price_lookup",
            lambda args: {"symbol": args["symbol"], "price": 42},
        )
        source = (
            "rows = filter_substr(inputs['rows'], 'name', 'alpha')\n"
            "quote = call('price_lookup', {'symbol': 'ALP'})\n"
            "result = {'count': len(rows), 'quote': quote, 'secret_visible': 'secret' in inputs}\n"
        )
        reply = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": source,
                "inputs": {
                    "rows": [{"name": "alpha-1"}, {"name": "beta-2"}, {"name": "alpha-3"}],
                    "secret": "hidden-without-kv-grant",
                },
                "grants": "kv.rows, tool.price_lookup",
                "mode": "inprocess",
            },
        )
        self.assertFalse(reply["isError"])
        body = reply["structuredContent"]
        self.assertEqual("ok", body["code"])
        self.assertEqual("inprocess", body["mode"])
        self.assertEqual(
            {"count": 2, "quote": {"price": 42, "symbol": "ALP"}, "secret_visible": False},
            body["result"],
        )
        self.assertEqual(1, len(body["receipt"]["calls"]))

        big_reply = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {"source": "result = {'items': list(range(200))}", "max_payload_bytes": 256},
        )
        self.assertFalse(big_reply["isError"])
        big_body = big_reply["structuredContent"]
        self.assertEqual(1, len(big_body["receipt"]["elision_spans"]))
        raw_bytes = self.runtime.codemode.read_span(big_body["receipt"], 0)
        self.assertIn(b"199", raw_bytes)

    def test_widget_bridge_publishes_table_degrades_progress_and_keeps_approval_s0(self) -> None:
        table_src = (
            "emit_widget({'kind': 'table', 'id': 'cmp', 'title': 'Model comparison', "
            "'columns': [{'id': 'name', 'label': 'Name', 'kind': 'text'}], "
            "'rows': [{'id': 'r1', 'cells': ['alpha'], 'provenance': 'https://example.org/a'}], "
            "'sort_key': 'name'})\n"
            "result = 'emitted'"
        )
        reply = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": table_src,
                "grants": "widget.comparisontable",
                "publish_widget": "yes",
                "run_id": "run-widget-1",
                "human": "op-1",
            },
        )
        self.assertFalse(reply["isError"])
        body = reply["structuredContent"]
        self.assertEqual("OK", body["widget_bridge"]["status"])
        self.assertEqual("ComparisonTable", body["widget_bridge"]["archetype"])
        self.assertTrue(body["widget_bridge"]["surface_id"])

        progress_reply = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": (
                    "emit_widget({'kind': 'progress', 'title': 'Sync', 'done': 4, 'total': 5})\n"
                    "result = 'ok'"
                ),
                "publish_widget": "yes",
            },
        )
        self.assertEqual("DEGRADED_TO_PROSE", progress_reply["structuredContent"]["widget_bridge"]["status"])

        approval_reply = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": (
                    "emit_widget({'kind': 'approval', 'title': 'Deploy', 'summary': 'Ship release', "
                    "'actions': [{'action_id': 'go', 'label': 'Go'}]})\n"
                    "result = 'asked'"
                ),
                "publish_widget": "yes",
            },
        )
        self.assertEqual(
            "S0_APPROVAL_REQUESTED",
            approval_reply["structuredContent"]["widget_bridge"]["status"],
        )
        self.assertEqual("host", approval_reply["structuredContent"]["widget_bridge"]["owner"])

    def test_worker_mode_runs_isolated_cell_and_enforces_deadline(self) -> None:
        ok = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": "result = {'sum': sum(inputs['nums'])}",
                "inputs": {"nums": [10, 20, 12]},
                "grants": "kv.nums",
                "mode": "worker",
                "deadline_ms": 5000,
            },
        )
        self.assertFalse(ok["isError"])
        self.assertEqual("worker", ok["structuredContent"]["mode"])
        self.assertEqual({"sum": 42}, ok["structuredContent"]["result"])

        timeout = self.dispatcher(
            None,
            "recursion_codemode_run_cell",
            {
                "source": "x = 0\nwhile True:\n    x += 1\nresult = x",
                "mode": "worker",
                "max_steps": 1_000_000,
                "deadline_ms": 150,
            },
        )
        self.assertTrue(timeout["isError"])
        self.assertEqual("scope_refused", timeout["structuredContent"]["code"])
        self.assertEqual("codemode_refused", timeout["structuredContent"]["reason"])
        self.assertTrue(timeout["structuredContent"]["errors"][0]["recovery"])
        self.assertIn(timeout["structuredContent"]["refused"], ("DEADLINE_EXCEEDED", "STEP_LIMIT"))

    def test_refuses_reserved_tier_s0_grants_and_disallowed_operations(self) -> None:
        for bad_grant in ("host.exec", "approved", "kv.a,host"):
            refused = self.dispatcher(
                None,
                "recursion_codemode_run_cell",
                {"source": "result = 1", "grants": bad_grant},
            )
            self.assertTrue(refused["isError"], bad_grant)
            self.assertEqual("scope_refused", refused["structuredContent"]["code"])
            self.assertEqual("codemode_refused", refused["structuredContent"]["reason"])
            self.assertEqual("reserved_in_grant", refused["structuredContent"]["refused"])
            self.assertTrue(refused["structuredContent"]["errors"][0]["recovery"])

        for bad_source in ("import os\nresult = 1", "result = open('/etc/passwd')", "result = eval('1+1')"):
            refused = self.dispatcher(
                None,
                "recursion_codemode_run_cell",
                {"source": bad_source},
            )
            self.assertTrue(refused["isError"], bad_source)
            self.assertEqual("scope_refused", refused["structuredContent"]["code"])
            self.assertEqual("codemode_refused", refused["structuredContent"]["reason"])
            self.assertTrue(refused["structuredContent"]["refused"].startswith("LINT_"))
            self.assertTrue(refused["structuredContent"]["errors"][0]["recovery"])


class PluginToolSecurityLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="mcp-ext-plugin-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        self.now = [1000]
        self.drawn: list[tuple[str, str, bytes]] = []
        self.health = CoreHealth()
        self.gate = ApprovalGate(
            draw=lambda aid, digest, raw: self.drawn.append((aid, digest, raw)),
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: self.now[0],
        )
        breaker_path = os.path.join(self.tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        self.breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(self.breaker.close)

        self.registry = PluginToolRegistry(health=self.health, gate=self.gate, breaker=self.breaker)
        self.runtime = ExtensionRuntime(plugin_registry=self.registry)
        self.addCleanup(self.runtime.close)

    def test_polyglot_abi_admission_refuses_ungranted_and_reserved_capabilities(self) -> None:
        with self.assertRaises(polyglot_abi.Refused) as ungranted:
            self.registry.register_tool(
                plugin_id="demo",
                tool_name="fetch",
                handler=lambda args: args,
                declaration=polyglot_abi.Declaration(needs=("net.fetch",)),
                grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            )
        self.assertEqual("not_granted", ungranted.exception.code)

        with self.assertRaises(polyglot_abi.Refused) as reserved:
            polyglot_abi.Declaration(needs=("host.secret",))
        self.assertEqual("reserved_capability", reserved.exception.code)

        with self.assertRaises(polyglot_abi.Refused) as reserved_grant:
            polyglot_abi.HostGrant(capabilities=("approved",))
        self.assertEqual("reserved_in_grant", reserved_grant.exception.code)

    def test_granted_plugin_tool_exports_dynamically_and_default_denies_ungranted(self) -> None:
        self.registry.register_tool(
            plugin_id="demo",
            tool_name="wordcount",
            handler=lambda args: {"words": len(args["text"].split())},
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            title="Count words",
            description="Counts whitespace-delimited words.",
            input_schema={
                "type": "object",
                "properties": {"text": {"type": "string", "minLength": 1}},
                "required": ["text"],
                "additionalProperties": False,
            },
        )
        table = extension_tools.composed_extension_tool_table(runtime=self.runtime)
        self.assertIn("plugin_demo_wordcount", [t.name for t in table])
        dispatcher = extension_tools.make_dispatcher(runtime=self.runtime, tools=table)

        direct = dispatcher(None, "plugin_demo_wordcount", {"text": "one two three"})
        self.assertFalse(direct["isError"])
        self.assertEqual({"words": 3}, direct["structuredContent"]["result"])

        generic = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {"plugin_id": "demo", "tool_name": "wordcount", "arguments": {"text": "a b"}},
        )
        self.assertFalse(generic["isError"])
        self.assertEqual({"words": 2}, generic["structuredContent"]["result"])

        missing = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {"plugin_id": "demo", "tool_name": "secret_op", "arguments": {}},
        )
        self.assertTrue(missing["isError"])
        self.assertEqual("tool_not_granted", missing["structuredContent"]["reason"])

        undeclared = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "demo",
                "tool_name": "wordcount",
                "arguments": {"text": "hi"},
                "requested_capabilities": "net.egress",
            },
        )
        self.assertTrue(undeclared["isError"])
        self.assertEqual("undeclared_capability", undeclared["structuredContent"]["reason"])

    def test_approval_gate_breaker_and_core_health_enforced_live(self) -> None:
        self.breaker.bind_run("run-1", "conn-1", "trade", "sim", "sim-1")
        self.registry.register_tool(
            plugin_id="trade",
            tool_name="submit_order",
            handler=lambda args: {"accepted": True, "qty": args["qty"]},
            declaration=polyglot_abi.Declaration(needs=("order.submit",)),
            grant=polyglot_abi.HostGrant(capabilities=("order.submit",)),
            input_schema={
                "type": "object",
                "properties": {"qty": {"type": "integer", "minimum": 1}},
                "required": ["qty"],
                "additionalProperties": False,
            },
            requires_approval=True,
            effect_kind="order.submit",
            read_only=False,
            destructive=True,
        )
        table = extension_tools.composed_extension_tool_table(runtime=self.runtime)
        dispatcher = extension_tools.make_dispatcher(runtime=self.runtime, tools=table)

        bypass = dispatcher(None, "plugin_trade_submit_order", {"qty": 2})
        self.assertTrue(bypass["isError"])
        self.assertEqual("approval_required", bypass["structuredContent"]["reason"])

        effect = _sample_effect(plugin_id="trade", run_id="run-1", connection="conn-1", amount_minor=500)
        unapproved = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {"plugin_id": "trade", "tool_name": "submit_order", "arguments": {"qty": 2}, "effect": effect},
        )
        self.assertTrue(unapproved["isError"])
        self.assertEqual("approval_required", unapproved["structuredContent"]["reason"])

        approval_id, digest = self.gate.request(effect)
        pending = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "trade",
                "tool_name": "submit_order",
                "arguments": {"qty": 2},
                "approval_id": approval_id,
                "effect": effect,
            },
        )
        self.assertTrue(pending["isError"])
        self.assertEqual("approval_not_granted", pending["structuredContent"]["reason"])

        self.gate.decide(approval_id, digest, "op-secret", True)
        ok = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "trade",
                "tool_name": "submit_order",
                "arguments": {"qty": 2},
                "approval_id": approval_id,
                "effect": effect,
            },
        )
        self.assertFalse(ok["isError"])
        self.assertEqual({"accepted": True, "qty": 2}, ok["structuredContent"]["result"])
        self.assertEqual(digest, ok["structuredContent"]["approval_digest"])

        replay = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "trade",
                "tool_name": "submit_order",
                "arguments": {"qty": 2},
                "approval_id": approval_id,
                "effect": effect,
            },
        )
        self.assertTrue(replay["isError"])
        self.assertEqual("approval_replayed", replay["structuredContent"]["reason"])

        veto_effect = _sample_effect(
            plugin_id="trade",
            run_id="run-1",
            connection="conn-1",
            arguments={"qty": 1},
            note="veto",
        )
        veto_id, veto_digest = self.gate.request(veto_effect)
        self.gate.decide(veto_id, veto_digest, "op-secret", False)
        vetoed = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "trade",
                "tool_name": "submit_order",
                "arguments": {"qty": 1},
                "approval_id": veto_id,
                "effect": veto_effect,
            },
        )
        self.assertTrue(vetoed["isError"])
        self.assertEqual("approval_not_granted", vetoed["structuredContent"]["reason"])

        self.breaker.report("conn-1", "rate_limit")
        tripped = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {
                "plugin_id": "trade",
                "tool_name": "submit_order",
                "arguments": {"qty": 1},
                "run_id": "run-1",
                "connection": "conn-1",
            },
        )
        self.assertTrue(tripped["isError"])
        self.assertEqual("connection_tripped", tripped["structuredContent"]["reason"])

        self.health.poison("gil_enabled_after_load")
        poisoned = dispatcher(
            None,
            "recursion_plugin_tool_call",
            {"plugin_id": "trade", "tool_name": "submit_order", "arguments": {"qty": 1}},
        )
        self.assertTrue(poisoned["isError"])
        self.assertEqual("core_poisoned_restart_required", poisoned["structuredContent"]["reason"])

    def test_bind_plugin_host_and_hooks_methods_plugin_call_receipts(self) -> None:
        composed = control_hooks.compose()
        self.assertIn("plugin.call", composed.methods.registered())

        hooks = control_hooks.Hooks()
        store = FakeStore()
        hooks.set("event_store", lambda _state_dir: store)
        provider = mcp_hooks.install(hooks)
        hooks.freeze()
        hooks.open_store(Path(self.tmp_dir))
        self.addCleanup(hooks.finish_close, None)

        calls: list[dict] = []

        class _Loader:
            def permissions(self, pid: str):
                return ("read",) if pid == "host_mod" else ()

            def active_plugins(self):
                return (types.SimpleNamespace(plugin_id="host_mod", module=mod),)

        mod = types.SimpleNamespace(
            mcp_tools=lambda: [
                {
                    "name": "ping",
                    "needs": ("plugin.read",),
                    "handler": lambda args: (calls.append(args) or {"pong": args.get("v", "ok")}),
                },
                {
                    "name": "blocked_ungranted",
                    "needs": ("plugin.order",),
                    "handler": lambda args: args,
                },
            ]
        )
        fake_host = types.SimpleNamespace(
            health=CoreHealth(), gate=self.gate, loader=_Loader(), _modules={"host_mod": mod}
        )
        self.assertEqual(1, provider.runtime.plugins.bind_plugin_host(fake_host))

        first = hooks.methods.dispatch(
            "plugin.call",
            {
                "command_id": "cmd-plugin-1",
                "plugin_id": "host_mod",
                "tool_name": "ping",
                "arguments": {"v": "hello"},
            },
            control_hooks.OWNER,
            lambda m, p=None: {"code": "ok"},
        )
        self.assertEqual("ok", first["code"])
        self.assertEqual({"pong": "hello"}, first["result"])
        dup = hooks.methods.dispatch(
            "plugin.call",
            {
                "command_id": "cmd-plugin-1",
                "plugin_id": "host_mod",
                "tool_name": "ping",
                "arguments": {"v": "hello"},
            },
            control_hooks.OWNER,
            lambda m, p=None: {"code": "ok"},
        )
        self.assertEqual(first, dup)
        self.assertEqual(1, len(calls))

        denied = hooks.methods.dispatch(
            "plugin.call",
            {"command_id": "cmd-plugin-2", "plugin_id": "host_mod", "tool_name": "blocked_ungranted"},
            control_hooks.OWNER,
            lambda m, p=None: {"code": "ok"},
        )
        self.assertEqual("scope_refused", denied["code"])
        self.assertEqual("tool_not_granted", denied["reason"])
        self.assertTrue(denied["errors"][0]["recovery"])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
