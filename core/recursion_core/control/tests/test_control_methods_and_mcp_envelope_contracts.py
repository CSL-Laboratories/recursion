"""Envelope contracts of ``control.methods`` (the method table) and ``control.mcp`` (schemas, dispatch, plugin tools).

Nothing is skipped on any host and nothing leaves the process: no socket, child process or file, and every thread is
joined. Expected values are literals, and an unexpected exception is compared as a value, so a wrong answer is always
an ``AssertionError``. A race is made certain by its barrier or its slot count: no outcome depends on timing.
"""

from __future__ import annotations

import contextlib, hashlib, io, json, threading, unittest  # noqa: E401
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control import methods
from recursion_core.control.mcp import _ext_plugins as plugins
from recursion_core.control.mcp import extension_tools as ext
from recursion_core.control.mcp import framing, server, tools
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import ComputerUseBridge, build_computer_use_effect
from recursion_core.control.methods import INSTALL_TENANT, METHODS, MethodTable, NotAccepted
from recursion_core.hostos.computer_use import HeadlessDesktopBackend
from recursion_core.plugin_host.polyglot_abi import Declaration, HostGrant
from recursion_core.plugin_security import ApprovalGate, CoreHealth
from recursion_core.plugin_security import Refused as SecurityRefused

HANG, CANARY, ID, TURN, WIDE = 30, "fake-canary-42", "cmd-00001", "session.turn", "x" * 128
COMMANDS = ("session.start session.turn session.steer session.queue session.interrupt session.resume session.fork session.stop "
            "queue.update queue.cancel approval.open approval.answer workspace.checkpoint workspace.restore workspace.publish "
            "plugin.call surface.prefs.set").split()
SCOPE = {"account": "a", "venue": "v", "contract_family": "f", "adapter": "x", "environment": "sim"}
SPAWN = dict(parent_run_id=WIDE, thread_id="t", target_engine="e", role="r", prompt="p")
SAY, PLUGIN, PLAIN = dict(thread_id="t", from_agent_id="a", to_agent_id="b"), {"plugin_id": "p", "tool_name": "t"}, {"type": "object"}
CELL, OPERATOR = {"source": "x", "max_payload_bytes": 511}, (lambda *_: None, lambda credential: "operator_ui", lambda: 1000)
# name: (method, marks: read only, destructive, idempotent, open world; accepted arguments; refused arguments; the refusal)
ADVERTISED = {
    "recursion_run_list": ("run.list", "R-I-", {"limit": 1000}, {"limit": 1001}, "limit"),
    "recursion_run_status": ("run.status", "R-I-", {"run_id": "r"}, {}, "run_id"),
    "recursion_run_start": ("run.start", "---O", dict(tenant="t", engine="e", prompt="p"), dict(tenant="t", engine="e"), "prompt"),
    "recursion_run_stop": ("run.stop", "-DI-", {"run_id": "r"}, {"run_id": "r", "force": True}, "arguments_invalid"),
    "spawn_subagent": ("subagent.spawn", "---O", {**SPAWN, "depth": 32}, {**SPAWN, "depth": 33}, ".depth must be at most 32"),
    "await_subagent": ("subagent.await", "R-I-", {"subagent_id": WIDE}, {"subagent_id": "s", "timeout_ms": -1}, ".timeout_ms must be at least 0"),
    "list_thread_agents": ("thread.agents.list", "R-I-", {"thread_id": "t"}, {"thread_id": 7}, ".thread_id must be a string"),
    "send_thread_message": ("thread.message.send", "----", {**SAY, "body": "x" * 65536}, SAY, ".body is required"),
    "recursion_codemode_run_cell": ("ext.codemode.run", "----", CELL, {**CELL, "max_payload_bytes": 512}, ".max_payload_bytes must be at most 511"),
    "recursion_plugin_tool_call": ("ext.plugin.call", "----", {**PLUGIN, "effect": {}}, {**PLUGIN, "effect": []}, ".effect must be an object"),
    "recursion_mcp_client_call": ("ext.mcp.call", "---O", {"server_id": "s"}, dict(server_id="s", command="sh"), ".command is not a known argument"),
    "recursion_ext_computer_use": ("ext.computer_use", "-D--", {"action": "x" * 32}, {}, ".action is required"),
    "recursion_ext_host_persistence": ("ext.host.persistence", "R-I-", {"uid": 2 ** 32 - 1}, {"uid": True}, ".uid must be an integer")}


def got(call, *args, **kwargs):
    """The result, or what was raised, as one comparable value (an unexpected type is a wrong value, not an error)."""
    try:
        return call(*args, **kwargs)
    except AssertionError:
        raise
    except BaseException as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def race(*calls):
    """Every call released at one moment on a thread of its own; the results in order, every thread joined."""
    start = threading.Barrier(len(calls), timeout=HANG)
    with ThreadPoolExecutor(len(calls)) as pool:
        return [f.result() for f in [pool.submit(lambda call=call: (start.wait(), got(call))[1]) for call in calls]]


def raises(exc):
    def call(*_args, **_kwargs):
        raise exc
    return call


def deep(levels):
    return json.loads("[" * levels + "]" * levels)


def scribble(node):
    """Destroy every container reachable from ``node`` in place."""
    if isinstance(node, (dict, list)):
        for child in list(node.values()) if isinstance(node, dict) else node:
            scribble(child)
        node.clear()


class Store:
    """The event store's two receipt operations: a transaction writes to itself, and only a clean exit commits."""
    def __init__(self, fault=None):
        self.receipts, self.opened, self.fault = {}, 0, fault
    @contextlib.contextmanager
    def transaction(self):
        self.opened, own = self.opened + 1, {}
        yield SimpleNamespace(receipt_get=lambda *key: self.receipts.get(key), receipt_put=lambda *row: own.update({row[:3]: row[3:]}))
        if self.fault is not None:
            raise self.fault
        self.receipts.update(own)


def method_table(handlers, tenant=INSTALL_TENANT, fault=None):
    table = MethodTable()
    table.store = Store(fault)
    for name, handler in handlers.items():
        table.register(name, handler, service=METHODS[name].service, tenant=tenant if name in COMMANDS else None)
    table.freeze()
    return table


def send(table, method, params, principal="who"):
    """One client call; a nested call the table does not answer is echoed as the daemon would have received it."""
    def nested(name, given):
        known = name in table.registered()
        return table.dispatch(name, given, principal, nested) if known else {"code": "reached", "name": name, "params": given}
    return got(table.dispatch, method, params, principal, nested)


class Api:
    def __init__(self, answer=lambda method, params: {"code": "ok"}):
        self.calls, self.answer = [], answer
    def call(self, method, params=None):
        self.calls.append((method, params))
        return self.answer(method, params)


class Breaker:
    """The connection breaker's run table in memory, refusing with the codes of the real one."""
    def __init__(self):
        self.runs, self.hot = {}, {"hot"}
    def tripped(self, connection):
        return connection in self.hot
    def check(self, run_id, connection, plugin_id):
        bound = self.runs.get(run_id, (None, None))
        for refused, code in ((run_id not in self.runs, "run_unknown"), (bound[1] != plugin_id, "run_not_owned"),
                              (bound[0] != connection, "run_connection_mismatch"), (run_id == "bad", "run_faulted")):
            if refused:
                raise SecurityRefused(code)


def add(registry, handler=lambda args: {"ran": args}, *, grant=("order.submit",), **changes):
    row = dict(plugin_id="acme", tool_name="buy", declaration=Declaration(needs=("order.submit",)), grant=HostGrant(capabilities=grant))
    return registry.register_tool(**{**row, "handler": handler, **changes})


def buy(registry, **params):
    """One plugin call, as ``ok`` or the refusal's reason (its detail when the envelope itself is refused)."""
    answer = got(registry.call, {"plugin_id": "acme", "tool_name": "buy", **params})
    return answer if type(answer) is str else "ok" if answer["code"] == "ok" else answer.get("reason") or answer["detail"]


def surfaces(**security):
    """The plugin registry and the computer-use bridge in one shape: owner, own connection, call, its effect, runs so far."""
    registry, ran, desktop, gated = plugins.PluginToolRegistry(**security), [], HeadlessDesktopBackend(), "gate" in security
    add(registry, lambda args: ran.append(args), requires_approval=gated, effect_kind="order.submit")
    bridge = ComputerUseBridge(backend=desktop, allow_observe=True, clock=lambda: 0.0, **security)
    move = {"action": "move", "arguments": {"x": 1, "y": 2}} if gated else {"action": "accessibility_tree"}
    def effect(run_id="mine", connection="plugin:acme", arguments=None, **changes):
        return {**plugins.build_plugin_effect(plugin_id="acme", tool_name="buy", kind="order.submit", run_id=run_id, scope=SCOPE, currency="USD",
                                              amount_minor=5, connection=connection, arguments=arguments or {}), **changes}
    def pointer(run_id="mine", connection="host:computer_use", arguments=None, **changes):
        arguments = arguments or move.get("arguments", {})
        return {**build_computer_use_effect(action="move", arguments=arguments, run_id=run_id, connection=connection), **changes}
    def drive(**params):
        answer = bridge.call({**move, **params})
        return answer.get("reason", answer["code"])
    return (("acme", "plugin:acme", lambda **params: buy(registry, **params), effect, lambda: len(ran)),
            ("recursion.computer_use", "host:computer_use", drive, pointer, lambda: len(desktop.audit_log())))


class Contract(unittest.TestCase):
    maxDiff = None
    def rows(self, rows, call):
        """Each ``(want, *args)``: every wrong row is shown at once, and an empty table is a failure."""
        self.assertNotEqual([], rows)
        self.assertEqual([(i, row[0]) for i, row in enumerate(rows)], [(i, got(call, *row[1:])) for i, row in enumerate(rows)])


class MethodEnvelopeTests(Contract):
    def test_every_command_refuses_a_bad_envelope_before_the_tenant_the_store_and_the_handler(self):
        seen = []
        table = method_table({name: lambda ctx, params: seen.append("handler") or {"code": "ok"} for name in COMMANDS},
                             tenant=lambda who, params: seen.append("tenant") or "t")
        ids = (None, "", "cmd-001", "c" * 129, "cmd 00001", "cmd-00001\n", "cmd-0000\u0661", 12345678, b"cmd-00001", [ID])
        bodies = (float("nan"), float("-inf"), 2 ** 53, -2.0 ** 53, "\ud800", {1: 2}, {"s"}, object(), deep(65))
        bad = [("command_id", {"command_id": value}) for value in ids] + [("command_id", {}), ("params", None), ("params", ID)]
        bad += [("params", [("command_id", ID)])] + [("params", {"command_id": ID, "x": value}) for value in bodies]
        self.rows([({"code": "request_invalid", "detail": why}, table, name, params) for name in COMMANDS for why, params in bad], send)
        self.assertEqual(([], 0, COMMANDS), (seen, table.store.opened, [n for n, row in METHODS.items() if row.idempotency == "command_id"]))
        good = [{"command_id": "A.b_c:9-"}, {"command_id": "z" * 128, "x": [2 ** 53 - 1, deep(63)]}]
        self.rows([({"code": "ok"}, table, name, params) for name in COMMANDS for params in good], send)
        self.assertEqual({"tenant": 34, "handler": 34}, Counter(seen))
        table.store = None
        self.rows([({"code": "unsupported", "detail": "store_absent"}, table, TURN, p) for p in (None, {}, good[0])], send)

    def test_a_receipt_binds_the_canonical_payload_and_owns_every_copy(self):
        kept, inner = [], {"b": None}
        def handler(ctx, params):
            params["a"][1]["b"] = params["new"] = CANARY  # the handler's params are its own
            kept.append({"code": "ok", "n": len(kept)})
            ctx.after_commit(lambda: kept[-1].update(code=CANARY))
            return kept[-1]
        table, sent = method_table({TURN: handler}), {"command_id": ID, "t": (3,), "a": [1, MappingProxyType(inner)]}
        first, same, reused = send(table, TURN, sent), {"code": "ok", "n": 0}, {"code": "conflict", "detail": "command_id_reused"}
        self.assertEqual((same, {"b": None}, ["command_id", "t", "a"]), (first, inner, list(sent)))
        self.assertEqual({(INSTALL_TENANT, TURN, ID): (hashlib.sha256(b'{"a":[1,{"b":null}],"t":[3]}').hexdigest(), same)}, table.store.receipts)
        self.rows([(want, table, TURN, {"command_id": ID, "t": [3], **body}) for want, body in (
            (same, {"a": [1.0, {"b": None}]}), (reused, {"a": [True, {"b": None}]}), (reused, {"a": ["1", {"b": None}]}),
            (reused, {"a": [1, {}]}), (reused, {}), (same, {"a": (1, {"b": None})}))], send)
        send(table, TURN, sent)["code"] = CANARY  # a replay is the caller's own copy too
        self.assertEqual((same, 1), (send(table, TURN, sent), len(kept)))

    def test_a_failure_names_its_site_and_type_and_never_its_text(self):
        def fail(method, handler, tenant=INSTALL_TENANT, fault=None):
            table, lines = method_table({method: handler}, tenant, fault), []
            with mock.patch.object(methods, "log", SimpleNamespace(error=lambda text, *args: lines.append(text % args))):
                answer = send(table, method, {"command_id": ID})
            return answer.get("detail", answer["code"]), *lines, len(table.store.receipts)
        done, boom, rolled = [], raises(LookupError(CANARY)), "command session.turn was rolled back (%s, %s)"
        lock, fine, read = {"code": "busy", "x": threading.Lock()}, lambda *_: {"code": "ok"}, "handler of doctor failed (%s)"
        later = lambda ctx, params: [ctx.after_commit(fn) for fn in (boom, lambda: done.append(1))] and {"code": "ok"}
        untyped, odd = " refused without a typed answer", [lambda *_, a=a: a for a in (None, {}, {"code": 7})]
        self.rows([
            (("handler:LookupError", read % "LookupError", 0), "doctor", boom),
            (("handler:NotAccepted", "handler of doctor" + untyped, 0), "doctor", raises(NotAccepted(lock))),
            (("handler:LookupError", rolled % ("handler", "LookupError"), 0), TURN, boom),
            (("store:LookupError", rolled % ("store", "LookupError"), 0), TURN, fine, INSTALL_TENANT, LookupError(CANARY)),
            (("tenant:LookupError", "the tenant of session.turn could not be derived (LookupError)", 0), TURN, fine, boom),
            (("ok", "an after-commit callback of session.turn failed (LookupError)", 1), TURN, later),
            (("busy", 0), TURN, raises(NotAccepted([("code", "busy")]))),
            *[(("handler:NotAccepted", "command session.turn" + untyped, 0), TURN, raises(NotAccepted(a))) for a in (lock, {"code": ""})],
            *[(("handler:TypeError", rolled % ("handler", "TypeError"), 0), TURN, handler) for handler in odd],
            *[(("handler:TypeError", read % "TypeError", 0), "doctor", handler) for handler in odd]], fail)
        self.assertEqual([1], done)

    def test_every_name_has_one_answer_and_only_its_exact_spelling_reaches_a_handler(self):
        built, ran = "run.start run.status run.list run.stop route.list plugin.list".split(), []
        lanes = [name for name in METHODS if name not in (*built, "methods.list")]
        empty, full = method_table({}), method_table(dict.fromkeys(lanes, lambda ctx, params: ran.append(params) or {"code": "ok"}))
        unknown = lambda name: {"code": "method_unknown", "detail": str(name)}
        odd = ["SESSION.TURN", "session.turn ", "session.turn\0", "session.turn\n", "s\u0435ssion.turn", "session", "", None, True, float("nan"),
               float("inf"), -2 ** 70, [TURN], {TURN: 1}, (TURN,), {TURN}, b"session.turn", object()]
        self.rows([(unknown(name), table, name, {"command_id": ID}) for table in (empty, full) for name in (*built, *odd)], send)
        self.rows([({"code": "unsupported", "detail": "not_implemented"}, empty, name, None) for name in lanes], send)
        self.assertEqual([], ran)
        self.rows([({"code": "ok"}, full, name, {"command_id": ID}) for name in lanes], send)
        self.assertEqual((31, 38), (len(ran), len(METHODS)))
        for table, answered in ((empty, {*built, "methods.list"}), (full, set(METHODS))):
            listing = send(table, "methods.list", "ignored")["methods"]
            self.assertEqual([(name, name in answered) for name in METHODS], [(row["name"], row["implemented"]) for row in listing])
        closed = "MethodTableError: method {!r}: the table is closed; register at composition"
        self.rows([(closed.format(name), name, id) for name in lanes], empty.register)


class McpEnvelopeTests(Contract):
    def test_every_advertised_tool_forwards_whole_arguments_and_refuses_the_first_broken_one_unsent(self):
        table, api = ext.composed_extension_tool_table(include_host_tools=True, environ={}), Api()
        marks = [("R", "readOnlyHint"), ("D", "destructiveHint"), ("I", "idempotentHint"), ("O", "openWorldHint")]
        shown = [(t.name, t.method, "".join(m if t.descriptor["annotations"][key] else "-" for m, key in marks)) for t in table]
        self.assertEqual([(name, *row[:2]) for name, row in ADVERTISED.items()], shown)
        call = ext.make_dispatcher(api, tools=table)
        body = lambda name, given: call(None, name, given)["structuredContent"]
        self.rows([({"code": "request_invalid", "detail": f"{'arguments' * (row[4][0] == '.')}{row[4]}"}, name, row[3])
                   for name, row in ADVERTISED.items()], body)
        self.assertEqual([], api.calls)
        self.rows([({"code": "ok"}, name, row[2]) for name, row in ADVERTISED.items()], body)
        self.assertEqual([(row[0], row[2]) for row in ADVERTISED.values()], api.calls)

    def test_a_hostile_line_is_answered_with_its_code_and_a_usable_id_and_never_reaches_the_daemon(self):
        api, out = Api(), []
        session = server.LegacySession(api, out.append, tools=ext.composed_extension_tool_table(include_host_tools=True, environ={}))
        session.initialized = True
        def wire(line):
            out.clear()
            for frame in framing.read_frames(io.BytesIO(line if type(line) is bytes else line.encode()), max_bytes=400):
                session.receive(frame)
            session.close()
            return [(answer["error"]["code"], answer["id"]) if "error" in answer else answer["id"] for answer in out]
        head, tail = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":', "}\n"
        call = lambda name, arguments: f'{head}{{"name":"{name}","arguments":{arguments}}}{tail}'
        tool = lambda more: call("recursion_plugin_tool_call", '{"plugin_id":"p","tool_name":"t",%s}' % more)
        self.rows([
            ([(-32600, None)], line) for line in ("[]", "7", "null", '{"jsonrpc":"2.0","method":7}', f"[{head}{{}}}}]", "x" * 401)] + [
            ([(-32600, None)], head.replace("7", bad) + "{}" + tail) for bad in ("null", "true", "7.0", "[]", "{}", "1e999")] + [
            ([(-32700, None)], line) for line in ("{", b"\xff", head + "NaN" + tail, head + "-Infinity" + tail, "x" * 400, "\0")] + [
            ([(-32602, 7)], head + params + tail) for params in ("null", "[]", '"x"', "{}", '{"name":["ping"]}', '{"name":"run.stop"}')] + [
            ([(-32602, 7)], call(name, bad)) for name in ("recursion_run_list", "recursion_run_stop") for bad in ("null", "[]", "false", '""', "0")] + [
            ([(-32602, 7)], call("recursion_run_list", '{"limit":%s}' % bad)) for bad in ("true", "0", "-1", "1e999", "1.0", '"1"', "9" * 40, "null")] + [
            ([(-32602, 7)], call("recursion_run_stop", bad)) for bad in ('{"run_id":""}', '{"run_id":7}', '{"run_id":"r","tenant":"t"}')] + [
            ([(-32602, 7)], tool(bad)) for bad in ('"effect":[]', '"effect":null', '"run_id":7', '"run_id":""', '"run_id":"%0129d"' % 0, '"who":"owner"')], wire)
        self.assertEqual([], api.calls)
        self.assertEqual([(-32700, None), 7], wire("{\n" + call("recursion_run_stop", '{"run_id":"r"}')))
        self.assertEqual([("run.stop", {"run_id": "r"})], api.calls)

    def test_no_reader_of_a_descriptor_can_change_what_the_next_one_sees(self):
        registry, schema = plugins.PluginToolRegistry(), {**PLAIN, "properties": {"n": {"type": "integer"}}, "required": ["n"]}
        add(registry, input_schema=schema)
        far = ext.composed_extension_tool_table(plugin_tools=[{"name": "far", "inputSchema": schema}], environ={})[-1].input_schema
        for build in (tools.tool_table, mcp_hooks.cross_family_tool_table, ext.extension_tool_table, ext.host_extension_tool_table,
                      ext.extension_descriptors, ext.host_extension_descriptors, registry.tool_descriptors, registry.export_descriptor_dicts):
            read = lambda: [getattr(item, "descriptor", item) for item in build()]
            before = json.dumps(read())
            scribble(read())
            self.assertEqual((before, True), (json.dumps(got(read)), "inputSchema" in before))
        scribble(schema)
        self.assertEqual(("arguments.n is required", "ok", ["n"]), (buy(registry), buy(registry, arguments={"n": 1}), far.get("required")))

    def test_a_failed_call_is_answered_with_delivery_unknown_and_only_the_type_of_its_error(self):
        answers = {"stop": lambda: {"code": "pending"}, "nan": lambda: {"code": float("nan")}, "boom": raises(LookupError(CANARY)),
                   "exit": raises(SystemExit(CANARY))}
        out, table = [], [*tools.tool_table(), tools.Tool("odd", "run.stop", {"inputSchema": {}})]
        session = server.LegacySession(Api(lambda method, params: answers[params["run_id"]]()),
                                       lambda message: out.append(json.loads(framing.encode(message))), tools=table)
        def call(name, run_id, **more):
            out.clear()
            session.receive(framing.Frame(message={"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
                "name": name, "arguments": {"run_id": run_id, **more}}}))
            session.close()
            (reply,), done = out, out[0].get("result")
            return [json.loads(done["content"][0]["text"]), done["structuredContent"], done["isError"]] if done else reply["error"]["message"]
        self.assertEqual("Invalid Request: not initialized; send initialize first", call("recursion_run_stop", "stop"))
        session.initialized, pending = True, {"code": "pending"}
        lost = lambda kind: [{"code": "control_api_unavailable", "delivered": "unknown", "detail": "mcp:" + kind}] * 2 + [True]
        self.rows([([pending, pending, False], "recursion_run_stop", "stop"), ([pending, pending, True], "recursion_run_status", "stop"),
                   (lost("LookupError"), "recursion_run_stop", "boom"), (lost("SystemExit"), "recursion_run_status", "exit"),
                   ("Internal error: the answer is not JSON", "recursion_run_status", "nan"), ("Unknown tool: nope", "nope", "stop"),
                   ("Internal error: the tool's input schema could not be applied", "odd", "stop")], call)


class PluginIsolationTests(Contract):
    def test_a_plugin_tools_control_fields_travel_beside_its_arguments_and_the_caller_keeps_its_own(self):
        registry, api, name = plugins.PluginToolRegistry(), Api(), "plugin_acme_buy"
        add(registry, input_schema={**PLAIN, "properties": {"qty": {"type": "integer", "minimum": 1}}, "additionalProperties": False})
        runtime = SimpleNamespace(dispatch=lambda method, params: ["not an object"], plugins=registry, host_tools_enabled=False)
        table = ext.composed_extension_tool_table(runtime=runtime, environ={})
        control = {"run_id": "r", "connection": "c", "approval_id": "a", "effect": {"k": 1}}
        call, given, schema = ext.make_dispatcher(api, tools=table), {"qty": 1, **control}, table[-1].input_schema
        said = lambda how, *args: (lambda out: (out["structuredContent"], out["isError"]))(how(None, *args))
        self.assertEqual((name, ({"code": "ok"}, False), {"qty": 1, **control}), (table[-1].name, said(call, name, given), given))
        self.assertEqual([("ext.plugin.call", {"mcp_name": name, "arguments": {"qty": 1}, **control})], api.calls)
        invalid = lambda line: ({"code": "request_invalid", "detail": "arguments" + line}, True)
        few, checked = invalid(".qty must be at least 1"), call._call_prevalidated
        self.rows([(few, call, name, {"qty": 0}), (few, checked, name, {"qty": 0}, json.loads(json.dumps(schema))),
                   (({"code": "ok"}, False), checked, name, {"qty": 0}, schema), (invalid(" must be an object"), checked, name, [], schema),
                   (invalid(".run_id must be at least 1 character(s) long"), call, name, {"run_id": ""}),
                   *[(({"code": "method_unknown", "detail": str(odd)}, True), call, odd, {}) for odd in ("nope", 7)],
                   (({"code": "control_api_unavailable", "delivered": "unknown"}, True), ext.make_dispatcher(None, runtime=runtime), name, {})], said)
        self.assertEqual(2, len(api.calls))

    def test_an_exported_tool_never_shadows_a_core_tool_or_brings_an_unchecked_schema(self):
        good, core, host = {"name": "far_tool", "inputSchema": PLAIN}, list(ADVERTISED)[:11], list(ADVERTISED)[11:]
        hostile = [{"name": name, "inputSchema": PLAIN} for name in ADVERTISED] + [
            7, "x", {"inputSchema": PLAIN}, {"name": "", "inputSchema": PLAIN}, {"name": "a"}, {"name": "b", "inputSchema": {"type": "string"}},
            {"name": "c", "inputSchema": {**PLAIN, "$ref": "#"}}, {"descriptor": {"name": core[3], "inputSchema": PLAIN}}]
        def served(answer, include=None, env=""):
            return [tool.name for tool in ext.composed_extension_tool_table(
                Api(answer), query_api=True, include_host_tools=include, environ={"RECURSION_MCP_HOST_TOOLS": env})]
        ok = {"code": "ok", "plugin_tools": [*hostile, MappingProxyType(good), {"descriptor": good}], "host_tools": [host[1], 7, core[3]]}
        self.rows([([*core, *more], *args) for more, *args in (
            ([host[1], "far_tool"], lambda *_: ok), ([*host, "far_tool"], lambda *_: ok, True), (["far_tool"], lambda *_: ok, False),
            ([*host, "far_tool"], lambda *_: ok, None, " ON "), (["far_tool"], lambda *_: ok, None, "0"), ([], raises(LookupError(CANARY))),
            ([], lambda *_: {**ok, "code": "unavailable"}), ([], lambda *_: {"code": "ok", "plugin_tools": "far", "host_tools": host[0]}))], served)

    def test_a_registration_outside_the_grant_the_grammar_or_the_envelope_is_refused_whole(self):
        registry = plugins.PluginToolRegistry()
        ids, names = ("", "a" * 65, "-a", "a\n", "a b", "\u00e9", 7), ("Up", "x", "a" * 65, "a-b", "a\n", "recursion_x", "spawn_subagent")
        fields = [{**PLAIN, "properties": {key: {"type": "string"}}} for key in ("run_id", "connection", "approval_id", "effect")]
        self.rows([(True, why, {field: value}) for why, field, values in (
            ("plugin_id must be a safe", "plugin_id", ids), ("tool_name must be a safe", "tool_name", ids), ("mcp_name", "mcp_name", names),
            ("connection must be a valid", "connection", ("", "a b", "c" * 129, 7)), ("may not declare reserved", "input_schema", fields),
            ("inputSchema must be an object", "input_schema", [{"type": "string"}]), ("must be callable", "handler", [None]),
            ("must be bool", "requires_approval", [1]), ("not_granted", "grant", [()]), ("reserved_in_grant", "grant", [("host.exec",)]),
            ("undeclared_capability", "required_capabilities", [("a.b",)])) for value in values],
            lambda why, changes: why in str(got(add, registry, **changes)))
        self.assertEqual(((), "tool_not_granted"), (registry.tool_descriptors(), buy(registry)))
        self.assertEqual("plugin_acme_tools_do_it", add(registry, plugin_id="Acme.Tools", tool_name="Do-It").mcp_name)
        self.assertEqual("shared", add(registry, mcp_name="shared").mcp_name)
        self.assertEqual("ValueError: mcp_name 'shared' is already registered", got(add, registry, plugin_id="rival", mcp_name="shared"))
        self.assertEqual(("renamed", None), (add(registry, mcp_name="renamed").mcp_name, registry.lookup_by_mcp_name("shared")))
        self.assertEqual((1, "tool_not_granted", None), (registry.unregister_plugin("acme"), buy(registry), registry.lookup_by_mcp_name("renamed")))

    def test_a_plugin_call_is_refused_before_its_handler_and_its_outcome_stays_typed_and_owned(self):
        registry, seen, limit, plan, given = plugins.PluginToolRegistry(), [], 256 * 1024, [None], {"l": [0]}
        def handler(args):
            seen.append(json.dumps(args))
            args["l"].append(CANARY)
            return plan[0]() if callable(plan[0]) else plan[0]
        add(registry, handler, input_schema={**PLAIN, "required": ["l"]})
        self.rows([(why, {"arguments": given, **more}) for why, more in (
            ("tool_not_granted", {"tool_name": "sell"}), ("tool_not_granted", {"mcp_name": "nope"}), ("effect must be an object", {"effect": []}),
            ("arguments.l is required", {"arguments": None}), ("arguments must be an object", {"arguments": []}),
            ("capabilities must be a string or list of capability names", {"requested_capabilities": 7}),
            ("capabilities JSON array must hold strings", {"requested_capabilities": '["order.submit",1]'}),
            ("undeclared_capability", {"requested_capabilities": "order.submit, order.cancel"}),
            ("reserved_capability", {"requested_capabilities": ["host.exec"]}))], lambda params: buy(registry, **params))
        self.assertEqual([], seen)
        for want, plan[0] in (("ok", "x" * (limit - 2)), ("result_too_large", "x" * (limit - 1)), ("plugin_error", float("nan")), ("ok", None),
                              ("plugin_error", raises(LookupError())), ("plugin_fatal_exit", raises(KeyboardInterrupt()))):
            self.assertEqual(want, buy(registry, arguments=given, requested_capabilities=" order.submit,,"))
        self.assertEqual(({"l": [0]}, {'{"l": [0]}'}, None), (given, set(seen), registry.health.poisoned))
        plan[0] = mine = {"deep": [1]}
        answer = registry.call({"mcp_name": "plugin_acme_buy", "arguments": given})
        mine["deep"].append(2)
        self.assertEqual({"code": "ok", "plugin_id": "acme", "tool_name": "buy", "mcp_name": "plugin_acme_buy", "result": {"deep": [1]}}, answer)
        plan[0], count = raises(SystemExit(3)), len(seen) + 1
        self.assertEqual(["plugin_fatal_exit", "core_poisoned_restart_required"], [buy(registry, arguments=given) for _ in range(2)])
        self.assertEqual((count, "plugin_fatal_exit:acme"), (len(seen), registry.health.poisoned))

    def test_a_run_named_beside_or_inside_an_effect_must_belong_to_the_tool_and_its_connection(self):
        breaker = Breaker()
        for me, own, ask, effect, ran in surfaces(breaker=breaker):
            breaker.runs = {"mine": (own, me), "bad": (own, me), "theirs": (own, "rival")}
            nested = lambda **changes: {"run_id": "mine", "effect": effect(**changes)}
            self.rows([("ok", {}), ("ok", {"run_id": "mine"}), ("ok", {"connection": "cold"}), ("connection_tripped", {"connection": "hot"}),
                       ("run_connection_mismatch", {"run_id": "mine", "connection": "other"}), ("run_not_owned", {"run_id": "theirs"}),
                       ("run_unknown", {"run_id": "gone"}), ("run_faulted", {"run_id": "bad"}), ("run_not_owned", nested(run_id="theirs")),
                       ("run_faulted", nested(run_id="bad")), ("run_connection_mismatch", nested(connection="other")), ("ok", nested()),
                       ("effect_plugin_mismatch", nested(plugin_id="rival"))], lambda params: ask(**params))
            breaker.hot.add(own)
            self.assertEqual("connection_tripped", ask(connection="cold"))

    def test_an_approval_covers_one_use_of_one_effect_bound_to_the_tool_and_its_arguments(self):
        for index, gate in enumerate([ApprovalGate(*OPERATOR), ApprovalGate(*OPERATOR)]):
            _, _, ask, effect, ran = surfaces(gate=gate)[index]
            whole = effect()
            (approval, digest), bound = gate.request(whole), whole["payload"]
            allowed = lambda **changes: {"approval_id": approval, "effect": {**whole, **changes}}
            loose = [allowed(payload=payload) for payload in (
                None, {**bound, "arguments_sha256": None}, {**bound, "arguments_sha256": "0" * 64}, {**bound, "tool_name": 0, "action": 0},
                effect(arguments={"x": 9, "y": 9})["payload"])]
            self.rows([("approval_required", {}), ("approval_required", {"approval_id": approval}), ("approval_not_granted", allowed()),
                       ("approval_required", {"approval_id": 7, "effect": whole}), ("effect_plugin_mismatch", allowed(plugin_id="rival")),
                       ("effect_kind_mismatch", allowed(kind="order.cancel")), *[("effect_arguments_mismatch", params) for params in loose]],
                      lambda params: ask(**params))
            gate.decide(approval, digest, "op", True)
            other = [allowed(amount_minor=6), allowed(run_id="other")]
            self.assertEqual(["approval_digest_mismatch"] * 2 + ["ok", "approval_replayed"], [ask(**p) for p in [*other, allowed(), allowed()]])
            self.assertEqual(1, ran())
        ungated = [(ask(approval_id="a", effect=effect()), ran()) for *_, ask, effect, ran in surfaces(gate=None)]
        self.assertEqual([("approval_gate_unconfigured", 0)] * 2, ungated)

    def test_a_live_plugin_host_admits_only_granted_exports_and_every_call_asks_it_again(self):
        grants, said, revoked = {"good": ("read",), "exits": ("read",), "bare": ()}, [], "plugin_permission_revoked"
        tool = lambda name, needs=("plugin.read",), **more: {"name": name, "needs": needs, "handler": lambda args: name, **more}
        module = lambda *specs: SimpleNamespace(mcp_tools=lambda: list(specs))
        active = {"good": module(tool("a"), tool("b", ("plugin.write",)), tool("c", ()), tool("d", inputSchema={"type": "string"}), 7,
                                 {"name": "e", "needs": ("plugin.read",)}, tool("f", ("host.exec",)), tool("no/x"), tool("g", inputSchema=PLAIN)),
                  "exits": SimpleNamespace(mcp_tools=raises(SystemExit(1))), "bare": module(tool("a"))}
        loader = SimpleNamespace(permissions=grants.get, active_plugins=lambda: [SimpleNamespace(plugin_id=p, module=m) for p, m in active.items()])
        host, registry = SimpleNamespace(loader=loader, health=CoreHealth(), gate=None, core=None), plugins.PluginToolRegistry()
        served = lambda: [tool.name for tool in registry.tool_descriptors()]
        self.assertEqual((2, ["plugin_good_a", "plugin_good_g"]), (got(registry.bind_plugin_host, host), served()))
        ask = lambda **more: buy(registry, plugin_id="good", tool_name="a", **more)
        for grants["good"] in (("read",), (), ("write",), ("read", "write")):
            said.append(ask())
        said.append(ask(requested_capabilities="plugin.write"))  # a wider live grant widens no tool admitted before it
        del active["good"]
        said.append(ask())
        host.health.poison("elsewhere")
        self.assertEqual(["ok", revoked, revoked, "ok", "undeclared_capability", revoked, "core_poisoned_restart_required"], [*said, ask()])

    def test_the_socket_methods_pass_the_gate_and_the_authorizer_and_leave_with_the_service(self):
        asked, state, fail = [], SimpleNamespace(open=True, inside=0, verdict=None), raises(LookupError("x"))
        def move(step):
            state.inside += step if state.open else 0
            return state.open
        hooks = SimpleNamespace(gate=SimpleNamespace(enter=lambda: move(1), leave=lambda: move(-1)),
                                authorize=lambda who, method, params: asked.append((who.kind, method)) or state.verdict)
        ran = lambda place: lambda method, params: fail() if method == "ext.mcp.call" else {"code": "ok", "at": place, "inside": state.inside}
        runtime = SimpleNamespace(dispatch=ran("runtime"), bind_control=id, bind_host_persistence=id, close=lambda: None)
        service = mcp_hooks.MCPOrchestrationService(SimpleNamespace(dispatch=ran("sessions")), runtime=runtime)
        original, plugin = lambda *args: args, control_hooks.Principal("plugin", "p")
        control = SimpleNamespace(_answer=original, _hooks=hooks)
        with mock.patch.object(service, "_load_extensions_configs", id):
            service.start(SimpleNamespace(control=control))
        ask, inside = lambda method, who=None: control._answer(method, {}, 0, who), lambda place: {"code": "ok", "at": place, "inside": 1}
        self.rows([(("run.list", {}, 0, plugin), "run.list", plugin), ({"code": "scope_refused", "detail": "relayed"}, "ext.tools.list", {}),
                   (inside("runtime"), "ext.plugin.call", plugin), (inside("sessions"), "subagent.spawn"), ("LookupError: x", "ext.mcp.call")], ask)
        state.verdict = {"code": "scope_refused", "detail": "no"}
        self.assertEqual((state.verdict, 0), (ask("ext.codemode.run"), state.inside))
        self.assertEqual("plugin ext.plugin.call owner subagent.spawn owner ext.mcp.call owner ext.codemode.run", " ".join(sum(asked, ())))
        state.open = False
        self.assertEqual(({"code": "unavailable", "detail": "daemon_closing"}, 4), (ask("ext.codemode.run"), len(asked)))
        service.stop()
        self.assertEqual((True, False, False), (control._answer is original, hasattr(control, "_mcp_provider"), service.ready))


class ContentionTests(Contract):
    def test_identical_commands_in_flight_run_once_and_different_ones_never_wait_for_each_other(self):
        ran, meet, poll, key = [], threading.Barrier(4, timeout=HANG), threading.Event(), (INSTALL_TENANT, TURN, ID)
        def handler(ctx, params):
            ran.append(params["command_id"])
            if params["command_id"] != ID:
                meet.wait()  # all four are inside their handlers at once
            for _ in range(HANG * 200):  # the first may commit only once its seven rivals are counted into the slot
                if params["command_id"] != ID or len(ran) > 1 or table._slots.get(key, [None, 8])[1] == 8 or poll.wait(0.005):
                    break
            return {"code": "ok", "n": len(ran)}
        table = method_table({TURN: handler})
        self.assertEqual([{"code": "ok", "n": 1}] * 8, race(*[lambda: send(table, TURN, {"command_id": ID})] * 8))
        self.assertEqual(([ID], 8, {}), (ran, table.store.opened, table._slots))
        answers = race(*[lambda n=n: send(table, TURN, {"command_id": f"other-{n:04}"}) for n in range(4)])
        self.assertEqual((["ok"] * 4, 5, {}), ([answer["code"] for answer in answers], len(table.store.receipts), table._slots))

    def test_one_approval_and_one_tool_name_have_one_winner_each(self):
        for index, gate in enumerate([ApprovalGate(*OPERATOR), ApprovalGate(*OPERATOR)]):
            _, _, ask, effect, ran = surfaces(gate=gate)[index]
            approval, digest = gate.request(effect())
            gate.decide(approval, digest, "op", True)
            answers = race(*[lambda: ask(approval_id=approval, effect=effect())] * 8)
            self.assertEqual(({"ok": 1, "approval_replayed": 7}, 1), (Counter(answers), ran()))
        for _ in range(20):
            registry, rivals = plugins.PluginToolRegistry(), [f"p{n}" for n in range(8)]
            entries = race(*[lambda rival=rival: add(registry, plugin_id=rival, mcp_name="shared") for rival in rivals])
            won, served = [entry.plugin_id for entry in entries if type(entry) is not str], registry.lookup_by_mcp_name("shared")
            self.assertEqual((won, won), ([served.plugin_id], [rival for rival in rivals if buy(registry, plugin_id=rival) == "ok"]))

    def test_a_runtime_many_threads_ask_for_at_once_is_built_once(self):
        built, rivals, real = [], threading.Semaphore(0), threading.RLock()
        class Lock:  # counts who reached the lock, so the builder can wait until every rival asked too
            __enter__ = lambda self: (rivals.release(), real.acquire())
            __exit__ = lambda self, *exc: real.release()
        service = mcp_hooks.MCPOrchestrationService(SimpleNamespace())
        service._lock = Lock()
        build = lambda: built.append([rivals.acquire(timeout=HANG) for _ in range(8 if not built else 0)]) or object()
        with mock.patch("recursion_core.control.mcp._ext_dispatch.ExtensionRuntime", build):
            runtimes = race(*[lambda: service.runtime] * 8)
        self.assertEqual(([[True] * 8], 1), (built, len({id(runtime) for runtime in runtimes})))

    def test_the_verdict_on_one_threads_floats_never_reaches_a_line_another_thread_is_reading(self):
        begun, over = threading.Event(), threading.Event()
        def isfinite(value):  # the finite line is held half read until the other one has been judged
            return begun.set() is None and over.wait(HANG) if value == 1.5 else not begun.wait(HANG)
        with mock.patch.object(framing, "math", SimpleNamespace(isfinite=isfinite)):
            lines = race(lambda: framing.decode_line_with_finite(b"[1.5]"), lambda: (framing.decode_line_with_finite(b"[1e999]"), over.set())[0])
        self.assertEqual([(framing.Frame([1.5]), True), (framing.Frame([float("inf")]), False)], lines)


if __name__ == "__main__":
    unittest.main()
