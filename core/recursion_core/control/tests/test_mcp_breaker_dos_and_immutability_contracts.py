"""Control MCP contracts: run ownership, capability nesting, bundle isolation and schema refusals.

1. ``_ext_computer_use``: the breaker is asked about the run a call names AND the run its effect names. An
   effect that names no run cannot hide the call's, and a name that is not an exact non-empty str is refused.
2. ``_ext_dispatch`` and ``hooks``: a capability list nested past what the JSON reader takes is a typed refusal
   on every entry point of the daemon, not a ``RecursionError``.
3. ``extension_tools``: a caller that changes its tool bundle changes nobody else's.
4. ``tools``: a schema whose ``type`` is unhashable is ``SchemaUnsupported``, not a ``TypeError``.

An unexpected exception is turned into an assertion failure, so a lost guard reads as the contract it broke.
Nothing is skipped: every case runs in-process on every platform.
"""

from __future__ import annotations

import copy
import os
import shutil
import tempfile
import unittest
from unittest import mock

from recursion_core.control.mcp import extension_tools, hooks
from recursion_core.control.mcp import tools as mcp_table
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, ComputerUseBridge, build_computer_use_effect,
)
from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime
from recursion_core.hostos.computer_use import HeadlessDesktopBackend
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, create_breaker_store

OWN, FOREIGN, FAULTED, ELSEWHERE = "run-own", "run-foreign", "run-faulted", "run-elsewhere"
OTHER_CONNECTION = "host:other"
OBSERVE = "accessibility_tree"


class _Str(str):
    """Not an exact str: its equality and hash could be anything."""


# Present, but not an exact non-empty str.
BAD_RUN_IDS = (7, 0, True, False, None, 1.5, b"run-foreign", [FOREIGN], {"id": FOREIGN}, _Str(FOREIGN), "")


def _call(case, fn, *args, **kwargs):
    """The answer of ``fn``, or a test failure when it raises instead of answering."""

    try:
        return fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - any raise breaks the contract
        raised = type(exc).__name__
    return case.fail(f"{raised} was raised instead of a typed answer")


class ComputerUseRunOwnershipTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.mkdtemp(prefix="mcp-breaker-")
        self.addCleanup(shutil.rmtree, root, True)
        store = os.path.join(root, "breaker.sqlite3")
        create_breaker_store(store)
        self.breaker = ConnectionBreaker(store)
        self.addCleanup(self.breaker.close)
        for run_id, connection, plugin in (
            (OWN, COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID),
            (FAULTED, COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID),
            (ELSEWHERE, OTHER_CONNECTION, COMPUTER_USE_PLUGIN_ID),
            (FOREIGN, COMPUTER_USE_CONNECTION, "other.plugin"),
        ):
            self.breaker.bind_run(run_id, connection, plugin, "host", "desktop-1")
        self.breaker.fault_run(FAULTED)
        self.gate = ApprovalGate(
            draw=lambda _aid, _digest, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op" else None,
            clock=lambda: 1000, ttl_seconds=60,
        )
        self.desktop = HeadlessDesktopBackend(width=640, height=480)
        self.bridge = ComputerUseBridge(
            backend=self.desktop, allow_observe=True, gate=self.gate, breaker=self.breaker,
            max_steps=1000, max_actions_per_minute=1000,
        )

    def observe(self, effect=None, **outer):
        params = {"action": OBSERVE, **outer}
        if effect is not None:
            params["effect"] = {"plugin_id": COMPUTER_USE_PLUGIN_ID, **effect}
        return self.bridge.call(params)

    def assert_refused(self, reason, answer, code="scope_refused"):
        self.assertEqual((code, reason), (answer["code"], answer.get("reason")), answer)
        self.assertTrue(answer["errors"][0]["recovery"])

    def test_an_effect_without_a_run_does_not_hide_the_run_the_call_names(self):
        for run_id, reason in ((FOREIGN, "run_not_owned"), ("run-nobody", "run_unknown"),
                               (FAULTED, "run_faulted"), (ELSEWHERE, "run_connection_mismatch")):
            with self.subTest(run_id=run_id):
                self.assert_refused(reason, self.observe(run_id=run_id))
                self.assert_refused(reason, self.observe({}, run_id=run_id))
                self.assert_refused(reason, self.observe({"connection": COMPUTER_USE_CONNECTION}, run_id=run_id))

    def test_both_named_runs_are_checked(self):
        for run_id, reason in ((FOREIGN, "run_not_owned"), ("run-nobody", "run_unknown"), (FAULTED, "run_faulted")):
            with self.subTest(run_id=run_id):
                self.assert_refused(reason, self.observe({"run_id": OWN}, run_id=run_id))
                self.assert_refused(reason, self.observe({"run_id": run_id}, run_id=OWN))
                self.assert_refused(reason, self.observe({"run_id": run_id}))

    def test_a_run_that_is_not_an_exact_str_is_refused(self):
        for bad in BAD_RUN_IDS:
            with self.subTest(kind=type(bad).__name__, bad=repr(bad)):
                for answer in (self.observe(run_id=bad), self.observe({}, run_id=bad),
                               self.observe({"run_id": OWN}, run_id=bad), self.observe({"run_id": bad}),
                               self.observe({"run_id": bad}, run_id=OWN)):
                    self.assert_refused("run_id_invalid", answer, code="request_invalid")

    def test_an_effect_does_not_hide_a_tripped_connection_the_call_names(self):
        self.breaker.report(OTHER_CONNECTION, "rate_limit")
        self.assert_refused("connection_tripped", self.observe(connection=OTHER_CONNECTION))
        self.assert_refused("connection_tripped", self.observe(
            {"connection": COMPUTER_USE_CONNECTION}, connection=OTHER_CONNECTION))
        self.assert_refused("connection_tripped", self.observe({"connection": OTHER_CONNECTION}))

    def test_the_calls_that_were_right_still_run(self):
        for effect, outer in (
            (None, {}), ({}, {}), (None, {"run_id": OWN}), ({}, {"run_id": OWN}), ({"run_id": OWN}, {}),
            ({"run_id": OWN}, {"run_id": OWN}),
            ({"run_id": OWN, "connection": COMPUTER_USE_CONNECTION}, {"run_id": OWN}),
            (None, {"run_id": ELSEWHERE, "connection": OTHER_CONNECTION}),
            ({}, {"run_id": ELSEWHERE, "connection": OTHER_CONNECTION}),
            # The call leaves the connection to its effect.
            ({"run_id": ELSEWHERE, "connection": OTHER_CONNECTION}, {"run_id": ELSEWHERE}),
        ):
            with self.subTest(effect=effect, outer=outer):
                answer = self.observe(effect, **outer)
                self.assertEqual("ok", answer["code"], answer)

    def test_a_run_the_effect_names_is_held_to_the_effects_own_connection(self):
        # An effect that names a run and no connection means the bridge's own; the call's does not stand in for it.
        self.assert_refused("run_connection_mismatch", self.observe(
            {"run_id": ELSEWHERE}, run_id=ELSEWHERE, connection=OTHER_CONNECTION))

    def test_a_foreign_run_cannot_spend_an_approval_or_move_the_desktop(self):
        arguments = self.bridge._driver.normalize("click", {"x": 10, "y": 20})
        effect = build_computer_use_effect(action="click", arguments=arguments, run_id=OWN)
        approval_id, digest = self.gate.request(effect)
        self.gate.decide(approval_id, digest, "op", True)
        call = {"action": "click", "arguments": {"x": 10, "y": 20}, "approval_id": approval_id, "effect": effect}

        self.assert_refused("run_not_owned", self.bridge.call({**call, "run_id": FOREIGN}))
        self.assert_refused("run_id_invalid", self.bridge.call({**call, "run_id": [FOREIGN]}), code="request_invalid")
        self.assertEqual((), self.desktop.audit_log())

        done = self.bridge.call({**call, "run_id": OWN})
        self.assertEqual(("ok", digest), (done["code"], done.get("approval_digest")), done)


class CapabilityNestingTests(unittest.TestCase):
    # Every one fits the advertised maxLength of 4096.
    DEEP = {
        "open": "[" * 4096,
        "closed": "[" * 2048 + "]" * 2048,
        "objects": "[" + '{"a":' * 680 + "1" + "}" * 680 + "]",
        "padded": " \n" + "[" * 4000,
    }
    REFUSAL = {"code": "request_invalid", "detail": "capabilities JSON array is nested too deeply"}

    def setUp(self):
        self.runtime = ExtensionRuntime()
        self.addCleanup(self.runtime.close)
        self.ran = []
        self.runtime.plugins.register_tool(
            plugin_id="demo", tool_name="echo", handler=lambda args: self.ran.append(args) or {"ok": True},
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
        )
        self.provider = hooks.MCPOrchestrationService(runtime=self.runtime)

    def plugin_params(self, caps):
        return {"plugin_id": "demo", "tool_name": "echo", "arguments": {}, "requested_capabilities": caps}

    def handled(self, caps):
        """``plugin.call`` as the method table runs it: a transient refusal is raised as ``NotAccepted``."""

        try:
            return self.provider.handle_plugin_call(None, self.plugin_params(caps))
        except hooks.NotAccepted as exc:
            return exc.answer

    def test_the_payloads_pass_the_advertised_schema(self):
        schemas = {tool.method: tool.input_schema for tool in extension_tools.extension_tool_table()}
        for name, caps in self.DEEP.items():
            with self.subTest(name=name):
                self.assertIsNone(mcp_table.check_arguments(schemas["ext.plugin.call"], self.plugin_params(caps)))
                self.assertIsNone(mcp_table.check_arguments(
                    schemas["ext.codemode.run"], {"source": "result = 1", "grants": caps}))

    def test_a_deep_list_is_a_typed_refusal_on_every_entry_point(self):
        for name, caps in self.DEEP.items():
            params = self.plugin_params(caps)
            with self.subTest(entry="ext.plugin.call", name=name):
                self.assertEqual(self.REFUSAL, _call(self, self.runtime.dispatch, "ext.plugin.call", params))
            with self.subTest(entry="socket", name=name):
                self.assertEqual(self.REFUSAL, _call(
                    self, self.provider.dispatch_socket_method, "ext.plugin.call", params))
            with self.subTest(entry="ext.codemode.run", name=name):
                self.assertEqual(self.REFUSAL, _call(
                    self, self.runtime.dispatch, "ext.codemode.run", {"source": "result = 1", "grants": caps}))
        self.assertEqual([], self.ran)

    def test_the_receipted_plugin_call_refuses_a_deep_list_too(self):
        for name, caps in self.DEEP.items():
            with self.subTest(name=name):
                self.assertEqual(self.REFUSAL, _call(self, self.handled, caps))
        self.assertEqual([], self.ran)

    def test_ordinary_lists_answer_as_before(self):
        for caps in (None, "", "text.read", "[]", '["text.read"]', ' ["text.read"] ', ["text.read"]):
            with self.subTest(caps=caps):
                self.assertEqual("ok", self.runtime.dispatch("ext.plugin.call", self.plugin_params(caps))["code"])
        for caps, detail in (('[["text.read"]]', "capabilities JSON array must hold strings"),
                             ("[", "capabilities JSON array is invalid")):
            with self.subTest(caps=caps):
                self.assertEqual({"code": "request_invalid", "detail": detail},
                                 self.runtime.dispatch("ext.plugin.call", self.plugin_params(caps)))
        denied = self.runtime.dispatch("ext.plugin.call", self.plugin_params('["net.egress"]'))
        self.assertEqual(("scope_refused", "undeclared_capability"), (denied["code"], denied["reason"]))


def _mutables(value, found=None):
    """Every dict and list reachable from ``value``, by id."""

    found = {} if found is None else found
    if isinstance(value, mcp_table.Tool):
        _mutables(value.descriptor, found)
    elif isinstance(value, dict):
        found[id(value)] = value
        for item in value.values():
            _mutables(item, found)
    elif isinstance(value, (list, tuple)):
        if isinstance(value, list):
            found[id(value)] = value
        for item in value:
            _mutables(item, found)
    return found


class DirectLoopBundleIsolationTests(unittest.TestCase):
    VARIANTS = (
        {"extensions_enabled": False, "environ": {}},
        {"extensions_enabled": True, "environ": {}},
        {"extensions_enabled": True, "environ": {extension_tools.HOST_TOOLS_ENV: "1"}},
    )

    def setUp(self):
        patched = mock.patch.dict(extension_tools._DIRECT_BRIDGE_CACHE, clear=True)
        patched.start()
        self.addCleanup(patched.stop)

    @staticmethod
    def bundle(variant, *, is_socket=False):
        return extension_tools.cached_direct_loop_tool_bundle(None, is_socket=is_socket, **variant)

    def test_a_changed_bundle_changes_no_other_caller(self):
        for variant in self.VARIANTS:
            with self.subTest(variant=variant):
                first = self.bundle(variant)  # the caller that fills the cache
                pristine = copy.deepcopy(first)
                for turn in ("filled", "cached"):
                    victim = first if turn == "filled" else self.bundle(variant)
                    for item in list(_mutables(victim).values()):
                        item.clear()
                    self.assertEqual(pristine, self.bundle(variant), turn)

    def test_no_two_callers_share_a_mutable_object(self):
        for variant in self.VARIANTS:
            with self.subTest(variant=variant):
                callers = [_mutables(self.bundle(variant)) for _ in range(3)]
                cached = _mutables(list(extension_tools._DIRECT_BRIDGE_CACHE.values()))
                self.assertTrue(cached)
                for index, seen in enumerate(callers):
                    self.assertTrue(seen)
                    self.assertTrue(seen.keys().isdisjoint(cached), index)
                    for other in callers[index + 1:]:
                        self.assertTrue(seen.keys().isdisjoint(other), index)

    def test_the_definitions_given_to_the_engine_do_not_reach_the_dispatcher_schemas(self):
        for is_socket in (False, True):  # the cached and the uncached path
            with self.subTest(is_socket=is_socket):
                raw_tools, definitions, _ = self.bundle(self.VARIANTS[0], is_socket=is_socket)
                self.assertTrue(_mutables(raw_tools).keys().isdisjoint(_mutables(definitions)))

    def test_the_bundle_still_holds_the_served_tools(self):
        for _ in range(2):
            raw_tools, definitions, names = self.bundle(self.VARIANTS[0])
            self.assertEqual(mcp_table.tool_table(), raw_tools)
            self.assertEqual([tool.input_schema for tool in raw_tools], [item["parameters"] for item in definitions])
            self.assertEqual({tool.name for tool in raw_tools}, names)


class SchemaTypeRefusalTests(unittest.TestCase):
    BAD_TYPES = (["string"], ["object", "null"], [], {"a": 1}, {"string"}, None, 5, "array", "")

    def raised_by(self, fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - the type is what is asserted
            return type(exc)
        return None

    def test_a_type_that_is_not_a_known_name_is_schema_unsupported(self):
        for bad in self.BAD_TYPES:
            for where, schema in (("root", {"type": bad}),
                                  ("property", {"type": "object", "properties": {"x": {"type": bad}}})):
                with self.subTest(where=where, bad=repr(bad)):
                    self.assertIs(mcp_table.SchemaUnsupported,
                                  self.raised_by(mcp_table._require_supported, schema, "demo"))

    def test_a_plugin_tool_with_a_list_type_is_schema_unsupported(self):
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        self.assertIs(mcp_table.SchemaUnsupported, self.raised_by(
            runtime.plugins.register_tool, plugin_id="demo", tool_name="bad", handler=dict,
            declaration=polyglot_abi.Declaration(needs=("text.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            input_schema={"type": "object", "properties": {"x": {"type": ["string", "integer"]}}},
        ))
        self.assertEqual((), runtime.plugins.tool_descriptors())

    def test_the_known_types_are_still_taken(self):
        for kind in ("object", "string", "integer"):
            with self.subTest(kind=kind):
                self.assertIsNone(self.raised_by(mcp_table._require_supported, {"type": kind}, "demo"))


if __name__ == "__main__":
    unittest.main()
