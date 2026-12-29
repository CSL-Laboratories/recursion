"""Offline contracts across run tools, control methods, command families and their owners."""

from __future__ import annotations

import io
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from queue import SimpleQueue
from types import MappingProxyType
from unittest.mock import MagicMock, Mock

from recursion_core.approvals import hooks as approvals
from recursion_core.control import api, cli, commands, hooks, mcp_tools, methods, recovery
from recursion_core.control.registry import InMemoryRunRegistry, KillTree, REMOVED
from recursion_core.control_transport.framing import decode_body, encode_frame
from recursion_core.daemon.control_adapter import DaemonControl


V1 = Path(__file__).absolute().parents[4] / "schemas" / "control" / "v1"


def daemon(owner):
    registry = InMemoryRunRegistry()
    control = api.ControlAPI(registry, None, None, lambda: 1)
    return DaemonControl(control, registry, None, None, ".", hooks=owner)


class Contract(unittest.TestCase):
    def assertRefusal(self, answer, code, **fields):
        expected = {"code": code, **fields}
        self.assertIs(type(answer), dict)
        self.assertEqual(answer, expected)
        self.assertIn(code, recovery.CATALOGUE)
        self.assertEqual(recovery.most_specific(answer), code)
        row = recovery.lookup(code, answer)
        self.assertEqual(row["code"], code)
        self.assertTrue(row["next_steps"])
        frame = encode_frame(answer)
        self.assertEqual(int.from_bytes(frame[:4], "big"), len(frame) - 4)
        self.assertEqual(decode_body(frame[4:]), expected)


class RunDispatch(Contract):
    def setUp(self):
        self.registry = Mock(spec=InMemoryRunRegistry, wraps=InMemoryRunRegistry())
        self.kill = Mock(spec=KillTree)
        self.kill.confirm.return_value = REMOVED
        self.launch = Mock(return_value={"cgroup": "group-a"})
        self.control = api.ControlAPI(self.registry, self.kill, self.launch, lambda: 10,
                                      new_run_id=lambda: "run-a")
        self.client = Mock(spec=api.ControlAPI, wraps=self.control)
        self.examples = {
            "run.start": dict(tenant="t", engine="codex", prompt="ask \u2603", client_key="k"),
            "run.status": dict(run_id="run-a"),
            "run.stop": dict(run_id="run-a"),
            "run.list": dict(limit=1, after="run-a"),
        }

    def assertIdle(self):
        self.assertEqual(self.registry.mock_calls, [])
        self.assertEqual(self.kill.mock_calls, [])
        self.launch.assert_not_called()
        self.client.call.assert_not_called()

    def assertInvalid(self, method, params, detail):
        original = deepcopy(params)
        answer = self.control.call(method, params)
        self.assertRefusal(answer, "request_invalid", detail=detail)
        tool = "recursion_" + method.replace(".", "_")
        result = mcp_tools.call_tool(self.client, tool, params)
        self.assertEqual(result, {
            "isError": True, "structuredContent": answer,
            "content": [{"type": "text", "text": json.dumps(answer, sort_keys=True)}],
        })
        self.assertIs(result["isError"], True)
        self.assertEqual(params, original)
        self.assertIdle()

    def test_every_advertised_field_is_checked_on_both_paths(self):
        # The legacy start tool requires an engine even when a routing lane can choose one.
        required = {"run.start": ["tenant", "engine", "prompt"], "run.list": [],
                    "run.status": ["run_id"], "run.stop": ["run_id"]}
        schemas = {tool["name"]: tool["inputSchema"] for tool in mcp_tools.descriptors()}
        for method, valid in self.examples.items():
            schema = schemas["recursion_" + method.replace(".", "_")]
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual(schema.get("required", []), required[method])
            self.assertEqual(set(schema["properties"]), set(valid))
            for field in required[method]:
                with self.subTest(method=method, missing=field):
                    self.assertInvalid(method, {k: v for k, v in valid.items() if k != field}, field)
                    self.assertInvalid(method, {**valid, field: None}, field)
            for field, spec in schema["properties"].items():
                self.assertEqual(spec["type"], "integer" if field == "limit" else "string")
                wrong = (True, 1.0, "1", [], {}) if field == "limit" else (False, 1, [], {}, "\ud800")
                for value in wrong:
                    with self.subTest(method=method, field=field, value=value):
                        self.assertInvalid(method, {**valid, field: value}, field)

    def test_cross_method_fields_and_non_objects_never_reach_a_handler(self):
        fields = set().union(*self.examples.values())
        for method, valid in self.examples.items():
            for other in sorted((fields - valid.keys()) | {"principal", "command_id"}):
                with self.subTest(method=method, extra=other):
                    self.assertInvalid(method, {**valid, other: None}, "arguments_invalid")
            for params in (False, 1, "", [], list(valid.items()), {1: "value"}, {**valid, None: 1}):
                with self.subTest(method=method, params=params):
                    self.assertInvalid(method, params, "arguments_invalid")

    def test_first_error_does_not_depend_on_object_order(self):
        for method, params, detail in (
            ("run.start", dict(extra=1, client_key=[], prompt={}, engine=1), "tenant"),
            ("run.start", dict(extra=1, prompt=[], tenant="t", engine=False), "engine"),
            ("run.start", dict(extra=1, engine="e", tenant="t", client_key={}), "prompt"),
            ("run.list", dict(extra=1, after=[], limit=0), "limit"),
            ("run.stop", dict(extra=1, run_id={}), "run_id"),
            ("run.status", {"run_id": [], 1: None}, "arguments_invalid"),
        ):
            with self.subTest(method=method, detail=detail):
                self.assertInvalid(method, params, detail)
                self.assertInvalid(method, dict(reversed(params.items())), detail)

    def test_near_misses_are_never_normalized_into_live_methods(self):
        table = hooks.compose().methods
        for method in ("RUN.START", "run.stop ", "run.list\n", "run.status.more", "session.l\u0131st"):
            with self.subTest(method=method):
                for answer in (self.control.call(method, self.examples["run.start"]),
                               table.dispatch(method, {}, hooks.OWNER, None)):
                    self.assertRefusal(answer, "method_unknown", detail=method)
                tool = "recursion_" + method.replace(".", "_")
                reply = mcp_tools.call_tool(self.client, tool, {})
                self.assertEqual(set(reply), {"content", "isError"})
                self.assertIs(reply["isError"], True)
                item, = reply["content"]
                self.assertEqual(item["type"], "text")
                self.assertRefusal(json.loads(item["text"]), "method_unknown", detail=tool)
        self.assertIdle()

    def test_wire_shape_errors_precede_peer_lookup_and_method_dispatch(self):
        server = DaemonControl(self.control, self.registry, None, self.launch, ".")
        for message in ({}, {"method": None}, {"method": []}, {"method": {}},
                        *({"method": "run.list", "params": p} for p in (False, 1, [], [["limit", 1]], ""))):
            with self.subTest(message=message):
                request = decode_body(encode_frame(dict(message, op="control"))[4:])
                reply = server.handle(request, None)
                self.assertEqual(reply, {"ok": False, "error": {"code": "request_invalid"}})
                self.assertRefusal(reply["error"], "request_invalid")
        self.assertIdle()

    def test_valid_tools_route_once_and_reads_own_their_results(self):
        def invoke(method, params):
            self.client.reset_mock()
            tool = "recursion_" + method.replace(".", "_")
            result = mcp_tools.call_tool(self.client, tool, MappingProxyType(params))
            self.client.call.assert_called_once_with(method, params)
            self.assertIs(result["isError"], False)
            self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
            return result["structuredContent"]

        start = self.examples["run.start"]
        launched = invoke("run.start", start)
        self.assertEqual(launched["code"], "started")
        self.launch.assert_called_once_with(dict(start, run_id="run-a"))
        stored = self.registry.get("run-a")
        self.assertEqual(stored["state"], "running")
        self.assertEqual(stored["start_key"]["client_key"], "k")
        for _ in range(2):
            status = invoke("run.status", self.examples["run.status"])
            page = invoke("run.list", {"limit": 1})
            self.assertEqual(status, {"code": "ok", "run": stored})
            self.assertEqual(page, {"code": "ok", "runs": [stored]})
            status["run"]["start_key"].clear()
            page["runs"][0]["members"].append({"pid": 17})
            self.assertEqual(self.registry.get("run-a"), stored)
        self.assertEqual(invoke("run.list", self.examples["run.list"]), {"code": "ok", "runs": []})
        self.assertEqual(self.kill.mock_calls, [])
        self.assertEqual(invoke("run.stop", self.examples["run.stop"])["code"], "stopped")
        self.kill.request_stop.assert_called_once_with("group-a")
        self.assertEqual(self.registry.get("run-a")["state"], "stopped")
        self.launch.assert_called_once()

    def test_backend_exceptions_have_stable_public_names_and_no_private_values(self):
        for method, operation, exc in (("run.start", "find_start", KeyError),
                                       ("run.status", "get", AttributeError),
                                       ("run.stop", "get", TypeError),
                                       ("run.list", "list_page", KeyError)):
            with self.subTest(method=method):
                getattr(self.registry, operation).side_effect = exc("private value")
                public = "list" if operation == "list_page" else operation
                answer = self.control.call(method, self.examples[method])
                self.assertRefusal(answer, "registry_unavailable", detail=f"{public}:{exc.__name__}")
        self.launch.assert_not_called()
        self.assertEqual(self.kill.mock_calls, [])


class ApprovalDispatch(Contract):
    """Use the installed handlers with a transaction spy for an empty approval store."""

    def setUp(self):
        self.owner = hooks.Hooks()
        approvals.register(self.owner)
        self.owner.freeze()
        self.store = MagicMock()
        self.tx = self.store.transaction.return_value.__enter__.return_value
        self.tx.receipt_get.return_value = None
        self.tx.execute.return_value = []
        approvals.queue_of(self.owner).attach(self.store)
        self.owner.methods.store = self.store
        self.server = daemon(self.owner)

    def assertRejected(self, method, params, detail):
        self.store.reset_mock()
        before = deepcopy(params)
        answer = self.server.call(method, params)
        self.assertRefusal(answer, "request_invalid", detail=detail)
        self.assertEqual(params, before)
        self.assertEqual(self.owner.gate.admitted, 0)
        self.tx.execute.assert_not_called()
        self.tx.receipt_put.assert_not_called()
        if method == "approval.list" or detail in ("command_id", "params"):
            self.store.transaction.assert_not_called()
        else:
            self.tx.receipt_get.assert_called_once_with("install", method, params["command_id"])
            exit_call = self.store.transaction.return_value.__exit__
            exit_call.assert_called_once()
            self.assertIs(exit_call.call_args.args[0], methods.NotAccepted)

    def test_published_required_fields_and_extras_cannot_consume_a_command_id(self):
        schemas = json.loads((V1 / "methods.v1.json").read_text(encoding="utf-8"))["$defs"]
        opening = dict(command_id="cmd-0001", approval_id="apr-17", surface="cli")
        answering = dict(opening, answer="deny", digest="a" * 64, expected_revision=1)
        for method, valid in (("approval.open", opening), ("approval.answer", answering)):
            schema = schemas["params." + method]
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual(set(valid), set(schema["required"]))
            for key in schema["required"]:
                with self.subTest(method=method, field=key):
                    self.assertRejected(method, {k: v for k, v in valid.items() if k != key}, key)
                    for value in (None, True, [], {}):
                        self.assertRejected(method, {**valid, key: value}, key)
            for extra in ({"owner": None, "actor": "a"}, {"actor": "a", "owner": None}):
                self.assertRejected(method, {**valid, **extra}, "actor")
            self.assertRejected(method, list(valid.items()), "params")
            self.assertRejected(method, dict(valid, extra=float("inf")), "params")

            # The same id on a whole request reaches the queue and records its answer.
            self.store.reset_mock()
            answer = self.server.call(method, valid)
            self.assertRefusal(answer, "approval_unknown", approval_id="apr-17")
            self.tx.execute.assert_called_once()
            self.tx.receipt_put.assert_called_once_with(
                "install", method, "cmd-0001", methods.payload_digest(valid), answer)

    def test_read_validation_precedes_any_store_access(self):
        valid = dict(session_id="ses-1", after="apr-1", state="pending", limit=1)
        for key in valid:
            for value in (False, [], {}):
                with self.subTest(field=key, value=value):
                    self.assertRejected("approval.list", {**valid, key: value}, key)
        self.assertRejected("approval.list", dict(valid, command_id="cmd-1234"), "command_id")
        self.assertEqual(self.server.call("approval.list", valid), {"code": "ok", "approvals": []})
        self.tx.execute.assert_called_once()
        self.tx.receipt_get.assert_not_called()
        self.tx.receipt_put.assert_not_called()

    def test_cli_family_routes_a_bad_cursor_to_the_registered_read(self):
        for table in (self.owner.commands, cli.shipped_commands()):
            out, err = io.StringIO(), io.StringIO()
            status = cli.main(["approval", "list", "--after", "run-1"], self.server, out, err, table)
            self.assertEqual((status, err.getvalue()), (1, ""))
            self.assertRefusal(json.loads(out.getvalue()), "request_invalid", detail="after")
        self.store.transaction.assert_not_called()


class Ownership(Contract):
    def test_tool_inventory_edits_do_not_change_sibling_schemas_or_later_queries(self):
        original = deepcopy(mcp_tools.TOOLS)
        tools = mcp_tools.descriptors()
        expected = deepcopy(tools)
        self.assertEqual([tool["name"] for tool in tools], [
            "recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop",
        ])
        # Status and stop share a schema at registration. Each published entry must own its copy.
        status, stop = tools[1], tools[3]
        status["inputSchema"]["properties"]["run_id"]["minLength"] = 0
        status["inputSchema"]["required"].clear()
        status["annotations"]["readOnlyHint"] = False
        self.assertEqual(stop, expected[3])
        self.assertEqual(tools[0], expected[0])
        self.assertEqual(mcp_tools.TOOLS, original)
        self.assertEqual(mcp_tools.descriptors(), expected)

    def test_inventory_is_a_fresh_ordered_view_of_just_this_composition(self):
        published = json.loads((V1 / "methods.table.v1.json").read_text(encoding="utf-8"))
        mandatory = {"run.start", "run.status", "run.list", "run.stop",
                     "route.list", "plugin.list", "methods.list"}
        installed = ("session.turn", "session.list", "session.status", "approval.list",
                     "approval.open", "approval.answer", "plugin.call", "doctor")
        first, bare, second = hooks.compose(), hooks.bare(), hooks.compose()
        self.assertIsNot(approvals.queue_of(first), approvals.queue_of(second))
        self.assertEqual(commands.BUILT_IN, ("list", "status", "stop", "start", "conditions"))
        for owner, added, families in ((first, installed, ("approval",)), (bare, (), ()),
                                       (second, installed, ("approval",))):
            self.assertEqual(owner.commands.names(), families)
            self.assertEqual(owner.methods.registered(), added)
            live = mandatory.union(added)
            expected = {
                "code": "ok", "table_version": published["table_version"],
                "methods": [{"name": row["name"], "beta": row["beta"], "implemented": row["name"] in live}
                            for row in published["methods"]],
            }
            server = daemon(owner)
            answer = server.call("methods.list")
            self.assertEqual(answer, expected)
            answer["methods"][0].clear()
            answer["methods"].pop()
            self.assertEqual(server.call("methods.list"), expected)
            self.assertEqual(owner.gate.admitted, 0)
        self.assertEqual(daemon(first).call("session.list"), {"code": "ok", "sessions": []})
        self.assertRefusal(bare.methods.dispatch("session.list", {}, hooks.OWNER, None),
                           "unsupported", detail="not_implemented")

    def test_failed_family_claims_leave_no_alias_and_preserve_the_original_dispatch(self):
        owner = hooks.Hooks()
        seen = []

        def parser(family):
            family.add_parser("show", aliases=["view"])

        def report(args, client):
            seen.append((args.command, client))
            return 4

        owner.commands.register(("show", "view"), parser, report)
        for taken in ("view", *commands.BUILT_IN):
            with self.subTest(taken=taken), self.assertRaises(commands.CommandTableError):
                owner.commands.register(("spare", taken), parser, self.fail)
            self.assertEqual(owner.commands.names(), ("show", "view"))
            self.assertNotIn("spare", owner.commands)
        owner.commands.register(("spare",), lambda family: family.add_parser("spare"),
                                lambda args, client: 3)
        owner.freeze()
        with self.assertRaises(commands.CommandTableError):
            owner.commands.register(("later",), parser, report)
        self.assertEqual(owner.commands.names(), ("show", "view", "spare"))
        client = object()
        for name, code in (("view", 4), ("spare", 3), ("show", 4)):
            self.assertEqual(cli.main([name], client, io.StringIO(), io.StringIO(), owner.commands), code)
        self.assertEqual(seen, [("view", client), ("show", client)])
        self.assertEqual(hooks.bare().commands.names(), ())

    def test_hook_and_method_collisions_cannot_redirect_nested_reads(self):
        left, right = hooks.Hooks(), hooks.Hooks()
        for owner, label in ((left, "left"), (right, "right")):
            owner.set("authorize", lambda principal, method, params, label=label:
                      ("scope_refused", label) if method == "session.list" else None)
            owner.methods.register("session.list", self.fail)
            owner.methods.register("doctor", lambda ctx, params: ctx.call("session.list"))
        before = left.methods.registered()
        with self.assertRaises(hooks.HookError):
            left.set("authorize", lambda *args: None)
        with self.assertRaises(methods.MethodTableError):
            left.methods.register("doctor", self.fail)
        left.freeze()
        with self.assertRaises(hooks.HookError):
            left.set("page_methods", lambda: {"doctor"})
        with self.assertRaises(methods.MethodTableError):
            left.methods.register("budget.show", self.fail)
        self.assertEqual(before, ("session.list", "doctor"))
        self.assertEqual(left.methods.registered(), before)
        self.assertEqual(right.methods.registered(), before)
        right.methods.register("budget.show", lambda ctx, params: {"code": "ok"})
        right.freeze()
        self.assertEqual(right.methods.registered(), ("session.list", "budget.show", "doctor"))
        for owner, label in ((left, "left"), (right, "right"), (left, "left")):
            self.assertRefusal(daemon(owner).call("doctor"), "scope_refused", detail=label)
            self.assertEqual(owner.gate.admitted, 0)
        self.assertEqual(daemon(right).call("budget.show"), {"code": "ok"})
        self.assertNotIn("budget.show", left.methods.implemented())

    def test_rejected_start_claim_does_not_reserve_fields_or_engine_choice(self):
        owner = hooks.Hooks()
        owner.start_registrant("workspace", ("folder",), ("workspace",),
                               lambda principal, params: {"workspace": params["folder"]})
        with self.assertRaises(hooks.HookError):
            owner.start_registrant("routing", ("bad",), ("route_entry", "workspace"),
                                   self.fail, chooses_engine=True)
        self.assertFalse(owner.engine_may_be_chosen)
        self.assertEqual(owner.declared_fields(), {"folder"})
        owner.start_registrant("routing", ("model",), ("route_entry",),
                               lambda principal, params: {"route_entry": params["model"]}, chooses_engine=True)
        owner.freeze()
        request = dict(folder="work", model="engine-a", owner="forged", bad=True)
        self.assertEqual(owner.declared_present(request), {"folder": "work", "model": "engine-a"})
        launch, error = owner.launch_snapshot(hooks.OWNER, request)
        self.assertIsNone(error)
        self.assertEqual((launch["workspace"], launch["route_entry"], launch["owner"]), ("work", "engine-a", "host"))
        self.assertFalse(hooks.bare().start_on)


class ConcurrentDispatch(Contract):
    def test_nested_reads_share_one_admission_and_keep_callbacks_with_the_caller(self):
        workers = 6
        meeting = threading.Barrier(workers, timeout=3)
        completed = SimpleQueue()

        def build(label):
            owner = hooks.Hooks()

            def read(ctx, params):
                token = params["token"]
                ctx.after_commit(lambda: completed.put((label, token, threading.get_ident())))
                # All nested handlers remain inside until every one has sampled its own gate.
                meeting.wait()
                count = owner.gate.admitted
                meeting.wait()
                return {"code": "ok", "owner": label, "token": token, "admitted": count}

            owner.methods.register("session.status", read)
            owner.methods.register("session.list", lambda ctx, params: ctx.call("session.status", params))
            owner.freeze()
            return owner, daemon(owner)

        pairs = [build("one"), build("two")]

        def query(i):
            _, server = pairs[i % 2]
            return threading.get_ident(), server.call("session.list", {"token": i})

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(query, range(workers)))
        self.assertEqual(len({ident for ident, _ in results}), workers)
        expected = []
        for i, (ident, answer) in enumerate(results):
            label = ("one", "two")[i % 2]
            self.assertEqual(answer, {"code": "ok", "owner": label, "token": i, "admitted": workers // 2})
            expected.append((label, i, ident))
        self.assertCountEqual([completed.get_nowait() for _ in results], expected)
        self.assertTrue(completed.empty())
        for owner, _ in pairs:
            self.assertEqual(owner.gate.admitted, 0)

    def test_concurrent_readers_can_edit_only_their_own_run_snapshot(self):
        workers = 8
        meeting = threading.Barrier(workers, timeout=3)
        registries = [InMemoryRunRegistry([{"run_id": "shared", "tenant": name, "state": "running",
                                           "launch": {"tags": [name]}}]) for name in ("red", "blue")]
        controls = [api.ControlAPI(reg, None, None, lambda: 0) for reg in registries]
        before = [reg.list() for reg in registries]

        def read(i):
            control = controls[i % 2]
            meeting.wait()
            if i % 4 < 2:
                row = control.call("run.status", {"run_id": "shared"})["run"]
            else:
                row, = control.call("run.list", {"limit": 1})["runs"]
            row["launch"]["tags"].append(i)
            refusal = control.call("run.stop", {"run_id": "shared", "extra": i})
            meeting.wait()
            return row, refusal

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(read, range(workers)))
        for i, (row, refusal) in enumerate(results):
            name = ("red", "blue")[i % 2]
            self.assertEqual((row["tenant"], row["launch"]["tags"]), (name, [name, i]))
            self.assertRefusal(refusal, "request_invalid", detail="arguments_invalid")
        for reg, original in zip(registries, before):
            self.assertEqual(reg.list(), original)
            self.assertEqual(reg.locks.held_keys(), [])


if __name__ == "__main__":
    unittest.main()
