"""Bounds, spoofing, time-of-check and cleanup contracts of the seven Control MCP extension modules.

Every test failed before the hardening it names, but for the controls (``ControlTests``, ``test_control_*``):
the ordinary calls that must go on working. Standard library only; no network, no child process.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import (
    _ext_computer_use as cu_mod, _ext_dispatch as dispatch_mod, _ext_host_config as config_mod,
    _ext_plugins as plugins_mod, _ext_recovery as recovery_mod, _local_client as local_mod, extension_tools,
)
from recursion_core.control.mcp.socket_check import SocketCheckFailed
from recursion_core.control.mcp.tools import Tool
from recursion_core.control_transport.framing import encode_frame
from recursion_core.hostos.computer_use import HeadlessDesktopBackend
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import ApprovalGate, CoreHealth

LONG = "z" * 200_000
SURROGATE = "a\ud800b"
CAP = "plugin.x"
SCOPE = {"account": "local", "venue": "v", "contract_family": "c", "adapter": "a", "environment": "local"}
HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "server-program")


class EqualsAll(str):
    """A str that claims to equal whatever it is compared with."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class EqualsOnce(str):
    """A str that passes one membership test and then equals nothing."""

    asked = 0
    __hash__ = str.__hash__

    def __eq__(self, other):
        self.asked += 1
        return self.asked == 1

    def __ne__(self, other):
        return not self == other


class NoText(Exception):
    def __str__(self):
        raise RuntimeError("this exception has no text")


class NoTextExit(SystemExit):
    def __str__(self):
        raise RuntimeError("this exit has no text")


class Unprintable:
    def __str__(self):
        raise RuntimeError("this value has no text")


def nested(levels):
    root = {}
    for _ in range(levels):
        root = {"a": root}
    return root


def looped():
    root = {}
    root["a"] = root
    return root


BAD_JSON = (("nan", {"v": float("nan")}), ("inf", {"v": [float("-inf")]}), ("long int", {"v": 10 ** 5000}),
            ("bytes", {"v": b"x"}), ("number key", {1: "x"}), ("str subclass", {"v": EqualsAll("x")}),
            ("deep", nested(5000)), ("cycle", looped()))


class Case(unittest.TestCase):
    maxDiff = 2000

    def assert_small(self, answer, limit=4096):
        """The answer fits the wire: strict UTF-8, strict JSON, and no echo of an unbounded input."""
        self.assertLess(len(encode_frame(answer)), limit)


class Stream:
    def __init__(self, on_close=None):
        self.closed_times, self.on_close = 0, on_close

    def close(self):
        self.closed_times += 1
        if self.on_close is not None:
            raise self.on_close


class ListedTools(list):
    cut = reason = None


class FakeClient:
    """Stands in for McpClient: answers at once, and records once more while it is being closed."""

    protocol_version, server_info = "test", {}

    def __init__(self, instream, outstream, on_record):
        self.on_record = on_record

    def open(self, deadline_s):
        self.on_record({"record": "opened"})

    def list_tools(self, deadline_s):
        return ListedTools()

    def begin_call(self, name, arguments, deadline_s):
        return SimpleNamespace(wait=lambda: {"name": name, "arguments": arguments}, abandon=lambda: None)

    def close(self):
        self.on_record({"record": "late"})


class BridgeCase(Case):
    def setUp(self):
        self.opened = []
        self.instream, self.outstream, self.torn = Stream(), Stream(), []

    def streams(self):
        self.opened.append(True)
        return self.instream, self.outstream, lambda: self.torn.append(True)

    def pipe(self, **fields):
        fields.setdefault("stream_factory", self.streams)
        return dispatch_mod.AllowlistedMcpServer("srv", "pipe", **fields)

    def stdio(self, **fields):
        fields.setdefault("command", (EXE,))
        return dispatch_mod.AllowlistedMcpServer("srv", "stdio", **fields)

    def bridge(self, **fields):
        return dispatch_mod.ExternalMcpBridge([self.pipe(**fields)])

    def call(self, bridge, **params):
        with mock.patch.object(dispatch_mod, "McpClient", FakeClient):
            return bridge.call({"server_id": "srv", **params})


class BridgeAllowlistTests(BridgeCase):
    def test_an_action_that_changes_its_answer_cannot_skip_the_allowlist(self):
        bridge = self.bridge(allowed_tools=frozenset({"safe"}))
        answer = self.call(bridge, action=EqualsOnce("neither"), tool_name="danger")
        self.assertEqual("request_invalid", answer["code"], answer)
        self.assertEqual([], self.opened)

    def test_a_bare_str_is_not_an_allowlist_of_its_own_parts(self):
        for bad in ("search_all", ["ok", ""], ["ok", 5], {"ok": 1}, 7):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.bridge(allowed_tools=bad)

    def test_a_registered_server_no_longer_follows_the_callers_objects(self):
        allowed, env = {"safe"}, {"MODE": "a"}
        bridge = dispatch_mod.ExternalMcpBridge([self.pipe(allowed_tools=allowed, env_overrides=env)])
        allowed.add("danger")
        env["LD_PRELOAD"] = "evil"
        answer = self.call(bridge, tool_name="danger")
        self.assertEqual("tool_not_allowlisted", answer.get("reason"), answer)
        self.assertEqual({"MODE": "a"}, bridge._servers["srv"].env_overrides)

    def test_loader_injection_is_refused_for_every_way_a_server_is_registered(self):
        for key in ("LD_PRELOAD", "ld_library_path", "DYLD_INSERT_LIBRARIES", "LD_AUDIT", "DYLD_FRAMEWORK_PATH"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "unsafe_transport"):
                dispatch_mod.validate_server_target(self.stdio(env_overrides={key: "x"}))

    def test_a_shell_is_a_shell_under_its_windows_file_name(self):
        for name in ("bash.exe", "sh.exe", "ZSH.EXE", "cmd.exe.", "cmd.exe ", "powershell.exe. ", "fish."):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "shell wrapper"):
                dispatch_mod.validate_server_target(self.stdio(command=(os.path.join(HERE, name), "-c", "x")))

    def test_what_no_child_could_be_started_with_is_refused_at_registration(self):
        for fields in ({"env_overrides": {"A=B": "x"}}, {"env_overrides": {"A": SURROGATE}},
                       {"env_overrides": {"A": 5}}, {"env_overrides": [("A", "x")]}, {"command": (EXE, SURROGATE)}):
            with self.subTest(fields=ascii(fields)), self.assertRaises(ValueError):
                dispatch_mod.validate_server_target(self.stdio(**fields))


class BridgeCallTests(BridgeCase):
    def test_arguments_that_are_not_json_are_refused_before_a_server_is_opened(self):
        for name, arguments in BAD_JSON:
            with self.subTest(name):
                answer = self.call(self.bridge(), tool_name="t", arguments=arguments)
                self.assertEqual("request_invalid", answer["code"])
                self.assertEqual([], self.opened)

    def test_any_stream_factory_failure_is_a_typed_answer(self):
        def raises(exc):
            def factory():
                raise exc
            return factory

        for factory in (lambda: (1,), raises(ValueError("bad")), raises(NoText()), raises(RuntimeError(LONG))):
            with self.subTest(factory=factory):
                answer = self.call(self.bridge(stream_factory=factory), tool_name="t")
                self.assertEqual(("protocol_error", "transport_failed"), (answer["code"], answer["reason"]))
                self.assert_small(answer)

    def test_refused_names_are_echoed_bounded_and_encodable(self):
        bridge = self.bridge(allowed_tools=frozenset({"safe"}))
        for name in (LONG, SURROGATE):
            for params in ({"server_id": name}, {"tool_name": name}):
                with self.subTest(params=ascii(params)[:40]):
                    answer = self.call(bridge, **params)
                    self.assertEqual("address_refused", answer["code"])
                    self.assert_small(answer)

    def test_a_committed_answer_does_not_change_while_the_client_closes(self):
        for params in ({"action": "list_tools"}, {"tool_name": "t"}):
            with self.subTest(params=params):
                answer = self.call(self.bridge(), **params)
                self.assertEqual(("ok", [{"record": "opened"}]), (answer["code"], answer["records"]))

    def test_an_interrupt_in_cleanup_still_releases_the_rest(self):
        for exc in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(exc=type(exc).__name__):
                self.torn, self.instream, self.outstream = [], Stream(), Stream(exc)
                with self.assertRaises(type(exc)):
                    self.call(self.bridge(), action="list_tools")
                self.assertEqual(([True], 1), (self.torn, self.instream.closed_times))

    def test_an_interrupted_wait_still_closes_a_childs_pipes(self):
        def interrupted(timeout=None):
            raise KeyboardInterrupt

        proc = SimpleNamespace(stdin=Stream(), stdout=Stream(), poll=lambda: None, kill=lambda: None, wait=interrupted)
        with mock.patch.object(dispatch_mod, "subprocess", mock.Mock(Popen=lambda *a, **k: proc)):
            tear_down = dispatch_mod.ExternalMcpBridge()._open_streams(self.stdio())[3]
            dispatch_mod.subprocess.TimeoutExpired = TimeoutError
            with self.assertRaises(KeyboardInterrupt):
                tear_down()
        self.assertEqual((1, 1), (proc.stdin.closed_times, proc.stdout.closed_times))


class RuntimeDispatchTests(Case):
    def test_only_an_exact_str_selects_a_method(self):
        runtime = dispatch_mod.ExtensionRuntime()
        for method in (EqualsAll("nothing"), Unprintable(), None, ["ext.codemode.run"], LONG, SURROGATE):
            with self.subTest(kind=type(method).__name__):
                answer = runtime.dispatch(method, {"source": "result = 1"})
                self.assertEqual("method_unknown", answer["code"], ascii(answer)[:200])
                self.assert_small(answer)

    def test_a_worker_deadline_is_a_positive_finite_number(self):
        for bad in (float("nan"), float("inf"), -1, 0, True, "5", 10 ** 400):
            with self.subTest(bad=str(bad)[:8]), self.assertRaises(ValueError):
                dispatch_mod.CodeModeExecutor(max_worker_deadline_s=bad)

    def test_the_worker_switch_and_the_mode_are_exact(self):
        for bad in ("no", 1, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dispatch_mod.CodeModeExecutor(allow_worker=bad)
        answer = dispatch_mod.CodeModeExecutor().run({"source": "result = 1", "mode": EqualsOnce("neither")})
        self.assertEqual("request_invalid", answer["code"], answer)

    def test_a_reserved_host_tool_is_refused_by_the_constructor_too(self):
        with self.assertRaises(polyglot_abi.Refused):
            dispatch_mod.CodeModeExecutor(host_tools={"host.approve": print})
        with self.assertRaises(ValueError):
            dispatch_mod.CodeModeExecutor(host_tools={"plugin.x": "not callable"})

    def test_a_status_provider_that_exits_does_not_end_tool_discovery(self):
        def leaves():
            raise SystemExit(3)

        runtime = dispatch_mod.ExtensionRuntime()
        runtime.bind_host_persistence(leaves)
        answer = runtime.dispatch("ext.tools.list")
        self.assertEqual(("ok", "status_provider_error"),
                         (answer["code"], answer["host_persistence"]["unavailable_reason"]))


class FifoAfterLstat:
    """An ``os`` where a FIFO takes the config file's place, inode included, between ``lstat`` and ``open``."""

    O_NONBLOCK, O_NOFOLLOW, O_CLOEXEC = 0x800, 0x20000, 0x80000
    path = os.path
    O_RDONLY = os.O_RDONLY
    closed = 0

    @staticmethod
    def geteuid():
        return 1000

    @staticmethod
    def _stat(mode):
        return SimpleNamespace(st_mode=mode, st_uid=1000, st_dev=1, st_ino=2, st_size=2, st_nlink=1)

    def lstat(self, path):
        return self._stat(stat.S_IFREG | 0o600 if path.endswith(".json") else stat.S_IFDIR | 0o700)

    def open(self, path, flags):
        if not flags & self.O_NONBLOCK:
            raise AssertionError("opening a FIFO for reading without O_NONBLOCK waits forever for a writer")
        return 77

    def fstat(self, fd):
        return self._stat(stat.S_IFIFO | 0o600)

    def close(self, fd):
        self.closed += 1


class HostConfigTests(Case):
    def load(self, text, loader=None):
        loader = loader or dispatch_mod.ExternalMcpBridge()._stage_config_with_host
        with mock.patch.object(config_mod, "read_trusted_config_bytes", lambda path, max_bytes: text.encode("ascii")):
            return loader(os.path.join(HERE, "mcp-extensions.json"))

    def test_a_deeply_nested_config_is_an_invalid_config(self):
        for text in ("[" * 60_000, '{"servers":' * 5000):
            with self.subTest(text=text[:4]), self.assertRaisesRegex(ValueError, "mcp_config_invalid"):
                self.load(text)

    def test_a_deadline_past_the_float_range_is_an_invalid_config(self):
        for deadline in (10 ** 400, -(10 ** 400)):
            doc = {"servers": [{"server_id": "a", "command": [EXE], "max_deadline_s": deadline}]}
            with self.subTest(negative=deadline < 0), self.assertRaisesRegex(ValueError, "max_deadline_s"):
                self.load(json.dumps(doc))

    def test_a_refusal_quotes_little_of_the_file(self):
        key = "k" * 30_000
        for text in ('{"%s":1,"%s":2}' % (key, key), json.dumps({"schema": key, "servers": []}),
                     json.dumps({"schema": nested(3)["a"], "servers": [], "computer_use": {}}).replace('"a"', '"%s"' % key),
                     json.dumps({"computer_use": {key: 1}}), json.dumps({"computer_use": {str(n): 1 for n in range(5000)}}),
                     json.dumps({"servers": [{"server_id": "a", "command": [EXE], "env": {"A=" + key: "x"}}]})):
            with self.subTest(text=text[:24]):
                with self.assertRaises(ValueError) as caught:
                    self.load(text)
                self.assertLess(len(str(caught.exception)), 1024)

    def test_loader_injection_through_the_audit_key_is_refused_in_a_file(self):
        doc = {"servers": [{"server_id": "a", "command": [EXE], "env": {"LD_AUDIT": "x"}}]}
        with self.assertRaisesRegex(ValueError, "unsafe_transport"):
            self.load(json.dumps(doc))

    def test_a_fifo_swapped_in_after_the_check_does_not_hang_the_read(self):
        fake = FifoAfterLstat()
        with mock.patch.object(config_mod, "os", fake):
            with self.assertRaisesRegex(ValueError, "changed during open"):
                config_mod.read_trusted_config_bytes(os.path.join(HERE, "mcp-extensions.json"))
        self.assertEqual(1, fake.closed)


class Desktop(HeadlessDesktopBackend):
    """A headless desktop whose availability check, and whose failure, a test can choose."""

    def __init__(self, on_check=None, raises=None):
        super().__init__()
        self.on_check, self.raises = on_check, raises

    def check_available(self, action):
        if self.on_check is not None:
            self.on_check()

    def observe(self, action, arguments):
        if self.raises is not None:
            raise self.raises
        return super().observe(action, arguments)


class GateCase(Case):
    def setUp(self):
        self.on_clock = []
        self.gate = ApprovalGate(lambda *drawn: None, lambda credential: "operator_ui", self.clock)

    def clock(self):
        if self.on_clock:
            self.on_clock.pop()()
        return 1000

    def approve(self, effect):
        approval_id, digest = self.gate.request(effect)
        self.gate.decide(approval_id, digest, "credential", True)
        return approval_id


class ComputerUseTests(GateCase):
    def test_an_approval_for_one_move_cannot_be_spent_on_another(self):
        near, far = {"x": 1, "y": 1}, {"x": 700, "y": 700}
        approved = cu_mod.build_computer_use_effect(action="move", arguments=near, run_id="r1")
        approval_id = self.approve(approved)
        live = cu_mod.build_computer_use_effect(action="move", arguments=far, run_id="r1")
        # The backend's own check runs after the effect was matched to the action and before the gate takes it.
        desktop = Desktop(on_check=lambda: live["payload"].update(approved["payload"]))
        bridge = cu_mod.ComputerUseBridge(backend=desktop, gate=self.gate)
        answer = bridge.call({"action": "move", "arguments": far, "approval_id": approval_id, "effect": live})
        self.assertEqual("approval_digest_mismatch", answer.get("reason"), answer)
        self.assertEqual({"x": 0, "y": 0}, desktop.state_snapshot()["cursor"])

    def test_a_refused_configure_leaves_nothing_behind(self):
        for bad in ({"max_steps": True}, {"max_steps": 0}, {"max_actions_per_minute": -1}, {"allow_observe": "no"}):
            with self.subTest(bad=bad):
                bridge = cu_mod.ComputerUseBridge()
                before = bridge.status()
                with self.assertRaises(ValueError):
                    bridge.configure(gate=self.gate, health=CoreHealth(), connection="other:conn", backend=Desktop(), **bad)
                self.assertEqual(before, bridge.status())

    def test_observation_is_switched_on_by_true_alone(self):
        for value in ("no", "false", 1, [0]):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    cu_mod.ComputerUseBridge(backend=Desktop(), allow_observe=value)
                bridge = cu_mod.ComputerUseBridge(backend=Desktop())
                with self.assertRaises(ValueError):
                    bridge.configure(allow_observe=value)
                self.assertFalse(bridge.status()["allow_observe"])

    def test_a_backend_failure_is_always_a_bounded_answer(self):
        for exc, reason in ((NoText(), "computer_use_error"), (RuntimeError(LONG), "computer_use_error"),
                            (RuntimeError(SURROGATE), "computer_use_error"),
                            (NoTextExit(1), "computer_use_fatal_exit"), (SystemExit(LONG), "computer_use_fatal_exit")):
            with self.subTest(exc=type(exc).__name__, reason=reason):
                bridge = cu_mod.ComputerUseBridge(backend=Desktop(raises=exc), allow_observe=True)
                answer = bridge.call({"action": "screenshot"})
                self.assertEqual(reason, answer["reason"])
                self.assert_small(answer)

    def test_refused_arguments_are_echoed_bounded_and_encodable(self):
        bridge = cu_mod.ComputerUseBridge(backend=Desktop())
        for text in (LONG, SURROGATE):
            for params in ({"action": text}, {"action": "click", "arguments": {"x": 1, "y": 1, text: 1}},
                           {"action": "scroll", "arguments": {text: 1}}):
                with self.subTest(params=ascii(params)[:40]):
                    answer = bridge.call(params)
                    self.assertEqual("request_invalid", answer["code"])
                    self.assert_small(answer)

    def test_a_connection_name_that_is_not_one_is_refused_never_ignored(self):
        bridge = cu_mod.ComputerUseBridge(backend=Desktop(), allow_observe=True)
        for bad in (5, "", None, b"c", EqualsAll("host:other")):
            for params in ({"connection": bad}, {"effect": {"connection": bad}}):
                with self.subTest(params=ascii(params)):
                    answer = bridge.call({"action": "accessibility_tree", **params})
                    self.assertEqual(("request_invalid", "invalid_argument"), (answer["code"], answer.get("reason")))
        self.assertEqual(0, bridge.status()["budget"]["steps_used"])


class HostStatusTests(Case):
    def snapshot(self, **live):
        platform = cu_mod.normalize_platform(sys.platform)
        return cu_mod.mcp_host_status_snapshot(None, lambda: {"platform": platform, **live})

    def test_a_status_that_cannot_be_read_is_reported_not_raised(self):
        class Hostile(dict):
            def get(self, *args):
                raise RuntimeError("no reading")

        out = cu_mod.mcp_host_status_snapshot(None, Hostile)
        self.assertEqual("status_provider_error", out["unavailable_reason"])

    def test_only_flags_and_code_words_reach_an_mcp_reader(self):
        for live in ({"lock_owner": {"pid": 1}}, {"lock_owner": "/var/lib/state dir"}, {"lock_held": float("nan")},
                     {"lock_held": 1}, {"unavailable_reason": LONG}, {"unavailable_reason": "C:\\state\\lock"},
                     {"lock_owner": EqualsAll("service")}):
            with self.subTest(live=ascii(live)[:40]):
                out = self.snapshot(**live)
                self.assertEqual((False, None, "status_provider_error"),
                                 (out["lock_held"], out["lock_owner"], out["unavailable_reason"]))
                self.assert_small(out)

    def test_a_service_plan_is_not_made_from_unbounded_text(self):
        for key in ("state_home", "log_dir", "label"):
            with self.subTest(key=key):
                answer = cu_mod.dispatch_host_persistence({"action": "plan_service", "platform": "linux", key: "/" + LONG})
                self.assertEqual("request_invalid", answer["code"])
                self.assert_small(answer)

    def test_an_unknown_service_action_is_echoed_bounded(self):
        for text in (LONG, SURROGATE):
            answer = cu_mod.dispatch_host_persistence(
                {"action": "plan_service", "platform": "linux", "service_action": text})
            self.assertEqual("request_invalid", answer["code"])
            self.assert_small(answer)

    def test_a_reason_that_is_no_text_still_has_a_recovery(self):
        for reason in (["x"], {"a": 1}, EqualsAll("plugin_error")):
            with self.subTest(kind=type(reason).__name__):
                self.assertEqual(recovery_mod.ext_errors("computer_use_refused"),
                                 recovery_mod.ext_errors("computer_use_refused", reason))


class PluginCase(GateCase):
    def registry(self, handler, **fields):
        registry = plugins_mod.PluginToolRegistry(health=CoreHealth(), gate=self.gate)
        registry.register_tool(
            plugin_id="p", tool_name="t", handler=handler, declaration=polyglot_abi.Declaration(needs=(CAP,)),
            grant=polyglot_abi.HostGrant(capabilities=frozenset({CAP})), **fields)
        return registry

    def call(self, registry, **params):
        return registry.call({"plugin_id": "p", "tool_name": "t", **params})


class PluginCallTests(PluginCase):
    def test_the_handler_gets_the_arguments_the_gate_approved(self):
        seen, arguments = [], {"amount": 1}
        registry = self.registry(lambda args: seen.append(dict(args)), requires_approval=True)
        effect = plugins_mod.build_plugin_effect(
            plugin_id="p", tool_name="t", kind="x.y", run_id="r1", connection="plugin:p", scope=SCOPE,
            currency="USD", amount_minor=0, arguments=arguments)
        approval_id = self.approve(effect)
        self.on_clock.append(lambda: arguments.update(amount=999_999))  # inside the gate's own take
        answer = self.call(registry, arguments=arguments, approval_id=approval_id, effect=effect)
        self.assertEqual("ok", answer["code"], answer)
        self.assertEqual([{"amount": 1}], seen)

    def test_a_handler_failure_is_always_a_bounded_answer(self):
        def raises(exc):
            def handler(args):
                raise exc
            return handler

        for exc, reason in ((NoText(), "plugin_error"), (RuntimeError(LONG), "plugin_error"),
                            (RuntimeError(SURROGATE), "plugin_error"), (NoTextExit(1), "plugin_fatal_exit"),
                            (SystemExit(LONG), "plugin_fatal_exit")):
            with self.subTest(exc=type(exc).__name__, reason=reason):
                answer = self.call(self.registry(raises(exc)))
                self.assertEqual(reason, answer["reason"])
                self.assert_small(answer)

    def test_a_result_that_exits_while_it_is_encoded_is_contained(self):
        class Leaves(dict):
            def items(self):
                raise SystemExit(5)

        registry = self.registry(lambda args: Leaves(a=1))
        self.assertEqual("plugin_fatal_exit", self.call(registry)["reason"])
        self.assertEqual("plugin_fatal_exit:p", registry.health.poisoned)

    def test_arguments_that_are_not_json_never_reach_a_handler(self):
        seen = []
        registry = self.registry(seen.append)
        for name, value in BAD_JSON:
            for params in ({"arguments": value}, {"effect": value}):
                with self.subTest(name, field=next(iter(params))):
                    answer = self.call(registry, **params)
                    self.assertEqual("request_invalid", answer["code"])
        self.assertEqual([], seen)

    def test_a_connection_name_that_is_not_one_is_refused_never_ignored(self):
        seen = []
        registry = self.registry(seen.append)
        for bad in (5, "", None, b"c", EqualsAll("plugin:other")):
            for params in ({"connection": bad}, {"effect": {"connection": bad}}):
                with self.subTest(params=ascii(params)):
                    self.assertEqual("request_invalid", self.call(registry, **params)["code"])
        self.assertEqual([], seen)

    def test_an_unknown_argument_is_echoed_bounded_and_encodable(self):
        registry = self.registry(lambda args: None, input_schema={"type": "object", "additionalProperties": False})
        for name in (LONG, SURROGATE):
            answer = self.call(registry, arguments={name: 1})
            self.assertEqual("request_invalid", answer["code"])
            self.assert_small(answer)


class PluginBindTests(Case):
    @staticmethod
    def spec(name, **fields):
        return {"name": name, "handler": lambda args: name, "needs": (CAP,), **fields}

    def bind(self, exports):
        modules = {pid: SimpleNamespace(module=SimpleNamespace(mcp_tools=lambda specs=specs: specs))
                   for pid, specs in exports.items()}
        loader = SimpleNamespace(_active=modules, permissions=lambda pid: ("x",))
        registry = plugins_mod.PluginToolRegistry(health=CoreHealth())
        registry.bind_plugin_host(SimpleNamespace(loader=loader))
        return registry

    def test_a_plugin_whose_export_cannot_be_read_does_not_stop_the_others(self):
        class Raises(list):
            def __iter__(self):
                raise RuntimeError("no reading")

        class Leaves(tuple):
            def __iter__(self):
                raise SystemExit(1)

        for first in (Raises([1]), [self.spec("bad", needs=Leaves((CAP,)))]):
            with self.subTest(first=type(first).__name__):
                registry = self.bind({"a": first, "b": [self.spec("good")]})
                self.assertEqual(["plugin_b_good"], [tool.name for tool in registry.tool_descriptors()])

    def test_an_endless_export_is_read_to_a_bound(self):
        test = self

        class Endless(list):
            read = 0

            def __iter__(self):
                while True:
                    self.read += 1
                    if self.read > 50_000:
                        test.fail("the export was read without a bound")
                    yield None

        self.assertIsNotNone(self.bind({"a": Endless()}))

    def test_a_hint_that_is_not_a_bool_is_read_the_careful_way(self):
        registry = self.bind({"a": [self.spec("one", read_only="false"), self.spec("two", destructive=None)]})
        hints = {tool.name: tool.descriptor["annotations"] for tool in registry.tool_descriptors()}
        self.assertFalse(hints["plugin_a_one"]["readOnlyHint"])
        self.assertTrue(hints["plugin_a_two"]["destructiveHint"])


class ExtensionToolsTests(Case):
    tool = Tool("plugin_a_t", "ext.plugin.call",
                {"name": "plugin_a_t", "inputSchema": {"type": "object", "additionalProperties": False}})

    def dispatch(self, name, answer=None, arguments=None):
        api = SimpleNamespace(call=lambda method, params=None: answer)
        return extension_tools.dispatch(api, name, arguments, tools=[self.tool])

    def test_an_answer_that_is_not_json_claims_nothing(self):
        for name, value in (("nan", float("nan")), ("bytes", b"x"), ("deep", nested(200_000)), ("cycle", looped()),
                            ("mixed keys", {1: "a", "b": 2})):
            with self.subTest(name):
                out = self.dispatch("plugin_a_t", {"code": "ok", "value": value})
                self.assertEqual({"code": "control_api_unavailable", "delivered": "unknown"}, out["structuredContent"])
                self.assertEqual(out["structuredContent"], json.loads(out["content"][0]["text"]))
                self.assertTrue(out["isError"])

    def test_an_unknown_tool_name_is_echoed_bounded_and_encodable(self):
        for name in (LONG, SURROGATE, Unprintable()):
            with self.subTest(kind=type(name).__name__):
                out = self.dispatch(name)
                self.assertEqual("method_unknown", out["structuredContent"]["code"])
                self.assert_small(out)

    def test_an_unknown_argument_is_echoed_bounded_and_encodable(self):
        for name in (LONG, SURROGATE):
            out = self.dispatch("plugin_a_t", arguments={name: 1})
            self.assertEqual("request_invalid", out["structuredContent"]["code"])
            self.assert_small(out)

    def test_one_schema_nested_too_deep_does_not_hide_the_other_tools(self):
        schema = {"type": "object"}
        for _ in range(5000):
            schema = {"type": "object", "properties": {"a": schema}}
        tools = extension_tools.composed_extension_tool_table(
            plugin_tools=[{"name": "deep", "inputSchema": schema}, {"name": "flat", "inputSchema": {"type": "object"}}])
        names = {tool.name for tool in tools}
        self.assertIn("flat", names)
        self.assertNotIn("deep", names)

    def test_a_plugin_tool_cannot_take_a_host_tools_name(self):
        name = "recursion_ext_computer_use"
        spoof = Tool(name, "ext.computer_use", {"name": name, "inputSchema": {"type": "object"}})
        tools = extension_tools.composed_extension_tool_table(plugin_tools=[spoof], include_host_tools=False)
        self.assertNotIn(name, {tool.name for tool in tools})


class LocalClientTests(Case):
    def check(self, answer):
        """``check_local`` against a client that gives, or raises, ``answer``: what came out, and the closes."""
        closes = []

        def call(method, params):
            if isinstance(answer, BaseException):
                raise answer
            return answer

        api = SimpleNamespace(call=call, close=lambda: closes.append(True))
        target = os.path.join(HERE, "control.endpoint.json")
        with mock.patch.object(local_mod, "check_local_endpoint", lambda path, api=None: {"transport": "t", "path": path}):
            try:
                out = local_mod.check_local({"RECURSION_LOCAL_ENDPOINT": target}, make_api=lambda path: api)
            except BaseException as exc:  # noqa: BLE001 - an interrupt is one of the cases
                out = exc
        return api, out, len(closes)

    def test_a_probe_that_raises_closes_its_client(self):
        for exc in (KeyboardInterrupt(), SystemExit(2), RuntimeError("probe")):
            with self.subTest(exc=type(exc).__name__):
                _api, out, closes = self.check(exc)
                self.assertEqual((exc, 1), (out, closes))

    def test_a_refused_probe_closes_its_client_and_quotes_little(self):
        for answer in ({"code": local_mod.UNAVAILABLE, "detail": LONG}, {"code": local_mod.UNAVAILABLE, "detail": nested(5000)},
                       {"code": EqualsOnce("ok")}, {"code": None}, None):
            with self.subTest(answer=ascii(answer)[:30] if answer is None else sorted(answer)):
                _api, out, closes = self.check(answer)
                self.assertIsInstance(out, SocketCheckFailed)
                self.assertEqual(("daemon_unreachable", 1), (out.reason, closes))
                self.assertLess(len(out.detail), 2048)

    def test_control_a_good_probe_keeps_its_client_open(self):
        api, out, closes = self.check({"code": "ok", "runs": []})
        self.assertEqual((api, 0), (out, closes))


class ControlTests(PluginCase):
    """Ordinary use, which passed before the hardening and must still pass."""

    def test_an_allowlisted_call_runs_and_cleans_up(self):
        streams, torn = (Stream(), Stream()), []
        target = dispatch_mod.AllowlistedMcpServer(
            "srv", "pipe", stream_factory=lambda: (*streams, lambda: torn.append(True)), allowed_tools=frozenset({"safe"}))
        with mock.patch.object(dispatch_mod, "McpClient", FakeClient):
            answer = dispatch_mod.ExternalMcpBridge([target]).call(
                {"server_id": "srv", "tool_name": "safe", "arguments": {"a": [1, 2.5, None, "b"]}})
        self.assertEqual({"name": "safe", "arguments": {"a": [1, 2.5, None, "b"]}}, answer["result"])
        self.assertEqual(([True], 1, 1), (torn, streams[0].closed_times, streams[1].closed_times))

    def test_an_ordinary_program_and_environment_are_accepted(self):
        for name in ("server", "npx.cmd", "bashful", "mcp-sh.py", "python3.12"):
            dispatch_mod.validate_server_target(dispatch_mod.AllowlistedMcpServer(
                "srv", "stdio", command=(os.path.join(HERE, name), "--flag=x"), env_overrides={"MODE": "a=b"}))

    def test_an_approved_move_moves_and_an_approved_plugin_call_runs(self):
        desktop, arguments = Desktop(), {"x": 5, "y": 6}
        effect = cu_mod.build_computer_use_effect(action="move", arguments=arguments, run_id="r1")
        answer = cu_mod.ComputerUseBridge(backend=desktop, gate=self.gate).call(
            {"action": "move", "arguments": arguments, "approval_id": self.approve(effect), "effect": effect,
             "run_id": "r1", "connection": cu_mod.COMPUTER_USE_CONNECTION})
        self.assertEqual(("ok", arguments), (answer["code"], desktop.state_snapshot()["cursor"]), answer)
        answer = self.call(self.registry(lambda args: args), arguments={"n": nested(20)}, run_id="r1", connection="plugin:p")
        self.assertEqual({"n": nested(20)}, answer["result"])

    def test_a_bad_run_name_in_a_bad_effect_keeps_its_own_refusal(self):
        for bad in (b"r", EqualsAll("r")):
            answers = (self.call(self.registry(lambda args: None), effect={"run_id": bad}),
                       cu_mod.ComputerUseBridge(backend=Desktop(), allow_observe=True).call(
                           {"action": "accessibility_tree", "effect": {"run_id": bad}}))
            self.assertEqual(["run_id_invalid"] * 2, [answer["reason"] for answer in answers])

    def test_a_healthy_status_is_passed_through(self):
        platform = cu_mod.normalize_platform(sys.platform)
        live = {"lock_held": True, "lock_owner": "service", "state_root_verified": True, "unavailable_reason": None}
        out = cu_mod.mcp_host_status_snapshot(None, lambda: {"platform": platform, "state_dir": "hidden", **live})
        self.assertEqual(live, {key: out[key] for key in live})
        self.assertNotIn("state_dir", out)


if __name__ == "__main__":
    unittest.main()
