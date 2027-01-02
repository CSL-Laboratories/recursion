"""Contract tests for the headless dynamic-widget surface translator (``ext.surface.*``)."""

from __future__ import annotations

import ast
import json
import os
import re
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import recovery
from recursion_core.control.mcp import _ext_surface_translator as st
from recursion_core.control.mcp import extension_tools, hooks as mcp_hooks
from recursion_core.control.mcp.tools import check_arguments
from recursion_core.daemon import plugins as daemon_plugins
from recursion_core.daemon._crossos_plugins import _LazyEmptyLinuxPluginHost
from recursion_core.daemon.control_adapter import DaemonControl

WAIT_S = 30.0
QUARTET = ["recursion_surface_inspect", "recursion_surface_read", "recursion_surface_patch",
           "recursion_surface_pin_request"]
STAMP = "2026-03-04T05:06:07Z"


def estimated_tokens(text: str) -> int:
    """Upper estimate: whitespace fields, UTF-8 bytes / 4, and word runs plus punctuation marks."""
    parts = re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text)
    return max(len(text.split()), (len(text.encode("utf-8")) + 3) // 4, sum((len(p) + 3) // 4 for p in parts))


def metric(node_id: str = "m0", **over) -> dict:
    return {"kind": "metric", "id": node_id, "label": "Latency", "value": 0, "unit": "ms", "as_of": STAMP, **over}


def document(*nodes: dict, **over) -> dict:
    return {"v": st.DOC_VERSION, "ring": "S1", "title": "Build", "nodes": list(nodes) or [metric()], **over}


def full_document() -> dict:
    return document(
        {"kind": "table", "id": "t", "title": "Jobs", "columns": ["job", "ok"], "rows": [["lint", True], ["unit", None]]},
        {"kind": "progress", "id": "p", "label": "Tests", "value": 3, "total": 10},
        {"kind": "approval", "id": "a", "label": "Ship", "detail": "tag v1", "decision": "pending", "deadline": STAMP},
        {"kind": "diff", "id": "d", "path": "a.py", "added": 1, "removed": 1, "lines": ["-x = 1", "+x = 2"]},
        metric("m"),
    )


class SurfaceCase(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 100.0
        self.tr = st.SurfaceTranslator(clock=lambda: self.now)

    def create(self, surface_id: str = "w", doc: dict | None = None, tr: st.SurfaceTranslator | None = None) -> dict:
        reply = (tr or self.tr).surface_patch(surface_id, 0, document=doc or document())
        self.assertEqual(("ok", "CREATED"), (reply["code"], reply["status"]), reply)
        return reply

    def refused(self, doc: dict) -> tuple[str, str]:
        reply = self.tr.surface_patch("refused", 0, document=doc)
        self.assertEqual("UNKNOWN_SURFACE", self.tr.surface_read("refused")["status"])
        return reply["code"], reply["status"]


class QuartetContractTest(SurfaceCase):
    def test_static_quartet_budget_return_shapes_and_recoverable_codes(self) -> None:
        tools = extension_tools.surface_translator_tool_table()
        self.assertEqual(QUARTET, [t.name for t in tools])
        visible = [{"name": t.name, "description": t.descriptor["description"], "parameters": t.input_schema}
                   for t in tools]
        total = sum(estimated_tokens(json.dumps(item, separators=(",", ":"))) for item in visible)
        self.assertLessEqual(total, 450)
        self.create()
        ok_args = {"inspect": {}, "read": {"surface_id": "w"}, "pin_request": {"surface_id": "w", "base_rev": 2},
                   "patch": {"surface_id": "w", "base_rev": 1, "changes": {"/nodes/0/value": 5}}}
        by_verb = {e["method"].rsplit(".", 1)[1]: e for e in extension_tools.SURFACE_TRANSLATOR_TOOLS}
        for verb in ("inspect", "read", "patch", "pin_request"):
            entry, params = by_verb[verb], ok_args[verb]
            self.assertTrue(entry["description"].endswith("Returns " + " ".join(entry["returns"])))
            self.assertIsNone(check_arguments(entry["inputSchema"], params))
            reply = self.tr.call(entry["method"], params)
            self.assertEqual("ok", reply["code"], reply)
            # Strictness the compact schema leaves out is enforced by the handler, with the same shape.
            bad = self.tr.call(entry["method"], {**params, "surprise": 1})
            self.assertEqual(("request_invalid", "INVALID_REQUEST"), (bad["code"], bad["status"]))
            for answer in (reply, bad):
                self.assertLessEqual(set(entry["returns"]), set(answer))
        self.assertLessEqual(set(st.STATUS_CODES.values()) - {"ok"}, set(recovery.CATALOGUE))

    def test_module_is_stdlib_only(self) -> None:
        tree = ast.parse(Path(st.__file__).read_text(encoding="utf-8"))
        names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {("." * n.level) + (n.module or "") for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual([], sorted(n for n in names if n.startswith((".", "recursion_core"))))

    def test_opt_in_is_symmetric_and_never_listed_as_host_tools(self) -> None:
        runtime = extension_tools.ExtensionRuntime()
        self.addCleanup(runtime.close)

        class Socket:
            call = staticmethod(runtime.dispatch)

        def names(**kw) -> tuple[list[str], list[str]]:
            table = extension_tools.composed_extension_tool_table
            return ([t.name for t in table(runtime=runtime, **kw)], [t.name for t in table(Socket(), query_api=True, **kw)])

        env = extension_tools.SURFACE_TRANSLATOR_ENV
        self.assertEqual("RECURSION_MCP_SURFACE_TRANSLATOR", env)
        with mock.patch.dict(os.environ):
            os.environ.pop(env, None)
            base, sock = names(environ={})
            self.assertEqual(base, sock)
            self.assertFalse(set(QUARTET) & set(base))
            self.assertNotIn("surface_tools", runtime.dispatch("ext.tools.list"))
            for kw in ({"environ": {env: "1"}}, {"environ": {}, "include_surface_translator": True}):
                self.assertEqual((base + QUARTET, base + QUARTET), names(**kw))
            os.environ[env] = "1"  # the daemon's own opt-in reaches both clients
            self.assertEqual((base + QUARTET, base + QUARTET), names(environ={}))
            del os.environ[env]
            runtime.enable_surface_tools(True)
            self.assertEqual((base + QUARTET, base + QUARTET), names(environ={}))
            self.assertEqual((base, base), names(environ={env: "0"}))
            listed = runtime.dispatch("ext.tools.list")
            self.assertEqual(([], QUARTET), (listed["host_tools"], listed["surface_tools"]))
            runtime.enable_host_tools(True)
            self.assertEqual(["recursion_ext_computer_use", "recursion_ext_host_persistence"],
                             runtime.dispatch("ext.tools.list")["host_tools"])
            bundle = extension_tools.cached_direct_loop_tool_bundle
            kw = {"is_socket": False, "extensions_enabled": True}
            self.assertLessEqual(set(QUARTET), bundle(None, environ={env: "1"}, **kw)[2])
            self.assertFalse(set(QUARTET) & bundle(None, environ={}, **kw)[2])
        spoof = {"name": QUARTET[0], "inputSchema": {"type": "object"}}
        self.assertFalse(set(QUARTET) & {t.name for t in extension_tools.composed_extension_tool_table(
            plugin_tools=[spoof], environ={})})

    def test_lazy_composed_daemon_lists_the_same_surface_tools_in_process_and_over_the_socket(self) -> None:
        env, table = extension_tools.SURFACE_TRANSLATOR_ENV, extension_tools.composed_extension_tool_table
        bundle = extension_tools.cached_direct_loop_tool_bundle
        # The real host is built for Linux only; what matters here is that discovery never builds one.
        host = SimpleNamespace(loader=None, _modules={}, close=lambda: None)
        for flag, expected in (("1", set(QUARTET)), ("0", set()), (None, set())):
            with self.subTest(flag=flag), mock.patch.dict(os.environ), \
                    mock.patch.object(daemon_plugins, "PluginHost", return_value=host):
                os.environ.pop(env, None)
                if flag is not None:
                    os.environ[env] = flag
                plugins = _LazyEmptyLinuxPluginHost(Path("config"), Path("state"), {})
                self.addCleanup(plugins.close)
                control = DaemonControl(None, None, None, None, "state", plugins=plugins)
                provider = mcp_hooks.MCPOrchestrationService()
                provider._attach_control(control)
                self.addCleanup(provider._detach_control)

                class Socket:  # a socket client holds no provider: it can only ask the daemon
                    call = staticmethod(control.call)

                # The caller's own environment says nothing; the daemon process's does.
                inproc = {t.name for t in table(control, environ={})}
                direct = bundle(control, is_socket=False, extensions_enabled=True, environ={})[2]
                refused = {t.name for t in table(control, environ={env: "0"})}
                self.assertIsNone(provider._runtime)  # discovery left the daemon lazy
                self.assertIsNone(plugins._host)
                socket = {t.name for t in table(Socket(), query_api=True, environ={})}
                self.addCleanup(provider.runtime.close)
                self.assertEqual(expected, set(QUARTET) & socket)
                self.assertEqual((socket, socket), (inproc, direct))
                self.assertFalse(set(QUARTET) & refused)
                self.assertEqual(socket, {t.name for t in table(control, environ={})})  # and once it is built

    def test_quartet_dispatches_through_the_runtime_and_control_methods(self) -> None:
        runtime = extension_tools.ExtensionRuntime()
        with ThreadPoolExecutor(16) as pool:
            seen = list(pool.map(lambda _i: runtime.surface_translator, range(64)))
        self.assertEqual(1, len({id(item) for item in seen}))
        service = mcp_hooks.MCPOrchestrationService(runtime=runtime)
        methods = {entry["method"] for entry in extension_tools.SURFACE_TRANSLATOR_TOOLS}
        self.assertLessEqual(methods, mcp_hooks.SOCKET_METHODS)
        create = {"surface_id": "w", "base_rev": 0, "document": document()}
        self.assertEqual("CREATED", service.dispatch_socket_method("ext.surface.patch", create)["status"])
        call = extension_tools.make_dispatcher(runtime=runtime, tools=extension_tools.surface_translator_tool_table())
        self.assertEqual(document(), call(None, QUARTET[1], {"surface_id": "w"})["structuredContent"]["document"])
        self.assertTrue(call(None, QUARTET[2], {"surface_id": "w", "base_rev": 9, "changes": {}})["isError"])
        # Only the host object can confirm: no dispatched method reaches it.
        self.assertEqual("method_unknown", runtime.dispatch("ext.surface.confirm_pin", {"pin_id": "x"})["code"])
        runtime.close()
        self.assertEqual("STOPPED", seen[0].surface_patch("w", 1, changes={"/nodes/0/value": 1})["status"])

    def test_closed_runtime_keeps_its_surface_translator_stopped(self) -> None:
        create = {"surface_id": "w", "base_rev": 0, "document": document()}
        change = {"surface_id": "w", "base_rev": 1, "changes": {"/nodes/0/value": 1}}
        unused, used = extension_tools.ExtensionRuntime(), extension_tools.ExtensionRuntime()
        unused.close()  # before any surface call, so the translator is first built after close
        self.assertEqual("STOPPED", unused.dispatch("ext.surface.patch", create)["status"])
        self.assertEqual([], unused.dispatch("ext.surface.inspect", {})["surfaces"])
        self.assertEqual("CREATED", used.dispatch("ext.surface.patch", create)["status"])
        used.close()
        for late in (change, {**create, "surface_id": "new"}):
            self.assertEqual("STOPPED", used.dispatch("ext.surface.patch", late)["status"])
        kept = used.dispatch("ext.surface.read", {"surface_id": "w"})
        self.assertEqual((document(), 1), (kept["document"], kept["state_rev"]))


class DocumentProfileTest(SurfaceCase):
    def test_closed_catalog_limits_and_calendar(self) -> None:
        self.create("all", full_document())
        self.assertEqual(full_document(), self.tr.surface_read("all")["document"])
        self.assertEqual(sorted(st.CATALOG), ["approval", "diff", "metric", "progress", "table"])
        invalid = ("request_invalid", "INVALID_DOCUMENT")
        deep: list = []
        for _ in range(9):
            deep = [deep]
        for bad in (
            document({"kind": "html", "id": "h", "body": "x"}), document(metric(extra=1)), document(metric(), metric()),
            document(*(metric(f"m{i}") for i in range(65))), document(metric(value=deep)), document(metric(value=True)),
            document(metric(value=float("nan"))), document(metric(label="a\u202eb")), document(metric(label="\ud800")),
            document({"kind": "progress", "id": "p", "label": "P", "value": 11, "total": 10}),
        ):
            self.assertEqual(invalid, self.refused(bad))
        for stamp in ("2026-02-30T00:00:00Z", "2025-02-29T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:00:60Z",
                      STAMP + "\n", "2026-01-01 00:00:00Z", "2026-01-01T00:00:00", "2026-01-01T00:00:00+24:00"):
            self.assertEqual(invalid, self.refused(document(metric(as_of=stamp))), stamp)
        self.create("leap", document(metric(as_of="2028-02-29T23:59:59.5-05:30")))
        lines = ["y" * 1000] * 15
        edge = document({"kind": "diff", "id": "d", "path": "p", "added": 0, "removed": 0, "lines": [*lines, "\u00e9"]})
        room = st.MAX_DOC_BYTES - len(st.canonical_bytes(edge))
        edge["nodes"][0]["lines"][-1] += "y" * room
        self.assertEqual(st.MAX_DOC_BYTES, len(st.canonical_bytes(edge)))
        self.create("edge", edge)
        edge["nodes"][0]["lines"][-1] += "y"
        self.assertEqual(invalid, self.refused(edge))

    def test_measured_leaf_host_only_and_invalid_host_ring(self) -> None:
        for ring in ("S0", "s0", " S0 ", "\uff33\uff10"):
            self.assertEqual(("scope_refused", "INVALID_HOST_RING"), self.refused(document(ring=ring)))
            self.assertEqual(("scope_refused", "INVALID_HOST_RING"), self.refused(document(metric(ring=ring))))
        self.assertEqual(("request_invalid", "INVALID_DOCUMENT"), self.refused(document(ring="S2")))
        guard = ("scope_refused", "measured_leaf_host_only")
        self.assertEqual(guard, self.refused(document(metric(measured=12))))
        self.create(doc=document(metric(), metric("m1")))
        path = "/nodes/0/measured"
        for stage in range(2):  # before and after the host has recorded a measurement
            rev = self.tr.surface_read("w")["state_rev"]
            agent = self.tr.surface_patch("w", rev, changes={"/nodes/0/value": 7, path: 7})
            self.assertEqual(guard, (agent["code"], agent["status"]))
            self.assertEqual(guard[1], self.tr.apply_human_edit("w", path, 7)["status"])
            self.assertEqual(rev, self.tr.surface_read("w")["state_rev"])
            if not stage:
                self.assertEqual("OK", self.tr.record_measured("w", "m0", 41.5)["status"])
        self.assertEqual("INVALID_DOCUMENT", self.tr.record_measured("w", "m0", float("nan"))["status"])
        self.assertEqual([metric(measured=41.5), metric("m1")], self.tr.surface_read("w")["document"]["nodes"])
        # An agent cannot author or patch a human decision either, nor change what identifies a node.
        self.create("all", full_document())
        decided = self.tr.surface_patch("all", 1, changes={"/nodes/2/decision": "approved"})
        self.assertEqual("decision_leaf_human_only", decided["status"])
        self.assertEqual("OK", self.tr.apply_human_edit("all", "/nodes/2/decision", "denied")["status"])
        for path in ("/ring", "/nodes/0/id", "/nodes/0/kind", "/nodes/0", "/nodes/00/title", "/nodes/-1/title", "title"):
            self.assertEqual("INVALID_PATCH", self.tr.surface_patch("all", 2, changes={path: "S0"})["status"], path)


class HumanFirstTest(SurfaceCase):
    def test_sixteen_threads_human_first_cas_with_untrusted_deltas(self) -> None:
        humans, rounds = 8, 12
        self.create(doc=document(*(metric(f"m{i}") for i in range(humans + 1))))
        self.tr.apply_human_edit("w", "/nodes/0/value", 99)  # revision 1 is stale before the race starts
        barrier = threading.Barrier(16)
        def human(index: int) -> list[str]:
            barrier.wait(WAIT_S)
            return [self.tr.apply_human_edit("w", f"/nodes/{index}/value", n)["status"] for n in range(1, rounds + 1)]

        def agent(index: int) -> list[dict]:
            out = []
            barrier.wait(WAIT_S)
            for n in range(rounds):
                # A blind writer at revision 1 tries to clobber every human leaf.
                changes = {f"/nodes/{i}/value": -1 - n for i in range(humans)}
                out.append(self.tr.surface_patch("w", 1, changes=changes))
                rev = self.tr.surface_read("w")["state_rev"]
                self.tr.surface_patch("w", rev, changes={f"/nodes/{humans}/value": index * 100 + n})
            return out

        with ThreadPoolExecutor(16) as pool:
            people = [pool.submit(human, i) for i in range(humans)]
            agents = [pool.submit(agent, i) for i in range(16 - humans)]
            human_status = [s for f in people for s in f.result(WAIT_S)]
            stale = [reply for f in agents for reply in f.result(WAIT_S)]
        self.assertEqual({"OK"}, set(human_status))
        final = self.tr.surface_read("w")
        losses = [i for i in range(humans) if final["document"]["nodes"][i]["value"] != rounds]
        self.assertEqual([], losses)
        last = self.tr.surface_patch("w", 1, changes={"/nodes/0/value": -1})
        self.assertEqual(final["state_rev"], last["state_rev"])
        for reply in [*stale, last]:
            self.assertEqual(("conflict", "RESYNC_REQUIRED"), (reply["code"], reply["status"]))
            deltas = reply["user_deltas"]
            self.assertTrue(deltas)
            revs = [d["last_rev"] for d in deltas]
            self.assertEqual(sorted(set(revs)), revs)
            for delta in deltas:
                self.assertEqual(
                    ("surface.user_delta", "untrusted_ui:w", "TOOL_DATA_ONLY", True, "volatile_tail"),
                    (delta["type"], delta["principal"], delta["trust_boundary"], delta["visible"], delta["cache_tier"]))
        replay: dict[int, int] = {}
        for delta in last["user_deltas"]:
            for op in delta["patch"]:
                self.assertEqual("replace", op["op"])
                replay[int(op["path"].split("/")[2])] = op["value"]
        self.assertEqual(dict.fromkeys(range(humans), rounds), replay)

    def test_coalescing_window_undo_target_and_lossless_delta_queue(self) -> None:
        self.create()
        path = "/nodes/0/value"
        self.assertIsNone(self.tr.surface_read("w")["undo_target_rev"])
        self.assertEqual(2, self.tr.apply_human_edit("w", path, 1)["undo_target_rev"])
        seen = self.tr.user_deltas()
        self.now += 0.1
        self.assertEqual(3, self.tr.apply_human_edit("w", path, 2)["undo_target_rev"])
        queued = self.tr.user_deltas(after=seen["next_seq"])["events"]
        self.assertEqual([(2, 3, 2)], [(e["first_rev"], e["last_rev"], e["patch"][0]["value"]) for e in queued])
        self.now += 0.2
        self.tr.apply_human_edit("w", path, 3)
        self.assertEqual([(2, 3), (4, 4)], [(e["first_rev"], e["last_rev"]) for e in self.tr.user_deltas()["events"]])
        for restored in (2, 0):
            self.assertEqual("OK", self.tr.undo_human_edit("w")["status"])
            self.assertEqual(restored, self.tr.surface_read("w")["document"]["nodes"][0]["value"])
        self.assertEqual("NOTHING_TO_UNDO", self.tr.undo_human_edit("w")["status"])
        # A later agent write supersedes the human edit, so undo must not roll the agent back.
        rev = self.tr.apply_human_edit("w", path, 4)["state_rev"]
        self.assertEqual("OK", self.tr.surface_patch("w", rev, changes={path: 8})["status"])
        self.assertIsNone(self.tr.surface_read("w")["undo_target_rev"])
        for n in range(st.LOG_MAX + 5):
            self.now += 1
            self.tr.apply_human_edit("w", path, 100 + n)
        late = self.tr.surface_patch("w", 1, changes={path: 0})
        self.assertEqual(("RESYNC_REQUIRED", True), (late["status"], late["read_required"]))
        self.assertTrue(self.tr.user_deltas(after=1)["lost"])


class PinAndStopTest(SurfaceCase):
    def pin(self, rev: int) -> str:
        asked = self.tr.surface_pin_request("w", rev)
        self.assertEqual(("ok", "PENDING_HUMAN"), (asked["code"], asked["status"]), asked)
        return asked["pin_id"]

    def test_pin_binds_state_rev_and_tree_epoch_and_quarantines_drift(self) -> None:
        self.create()
        value, label = "/nodes/0/value", "/nodes/0/label"
        first = self.pin(1)
        self.assertEqual("EPHEMERAL", self.tr.surface_read("w")["lifecycle"])
        self.assertEqual({"surface_id": "w", "widget_digest": self.tr.surface_read("w")["widget_digest"], "state_rev": 1,
                          "workspace_tree_epoch": 0, "stop_epoch": 0}, self.tr.pending_pins()[0]["binding"])
        self.tr.apply_human_edit("w", value, 1)
        self.assertEqual("STALE", self.tr.confirm_pin(first)["status"])
        self.assertEqual("RESYNC_REQUIRED", self.tr.surface_pin_request("w", 1)["status"])
        moved = self.pin(2)
        self.tr.advance_workspace_tree()
        self.assertEqual("QUARANTINED", self.tr.confirm_pin(moved)["status"])
        self.assertEqual("PINNED", self.tr.confirm_pin(self.pin(2))["status"])
        self.assertEqual("author_grant_severed", self.tr.surface_patch("w", 2, changes={value: 3})["status"])
        self.tr.apply_human_edit("w", value, 2)  # data moves; the confirmed definition does not
        self.assertEqual("PINNED", self.tr.surface_read("w")["lifecycle"])
        self.tr.apply_human_edit("w", label, "Renamed")
        self.assertEqual("QUARANTINED", self.tr.surface_read("w")["lifecycle"])
        self.assertEqual("PINNED", self.tr.confirm_pin(self.pin(4))["status"])
        self.tr.advance_workspace_tree()
        self.assertEqual("QUARANTINED", self.tr.surface_read("w")["lifecycle"])
        self.assertEqual("author_grant_severed", self.tr.surface_patch("w", 4, changes={value: 3})["status"])
        # A replaced request cannot be confirmed, and a reused name never returns to an old revision.
        replaced = self.pin(4)
        self.tr.apply_human_edit("w", value, 9)
        current = self.pin(5)
        self.assertEqual(["UNKNOWN_PIN", "PINNED"], [self.tr.confirm_pin(pin)["status"] for pin in (replaced, current)])
        self.tr.discard("w")
        self.assertEqual(6, self.create()["state_rev"])
        reused = self.tr.surface_patch("w", 5, changes={value: 3})
        self.assertEqual(("RESYNC_REQUIRED", [], True), tuple(reused[k] for k in ("status", "user_deltas", "read_required")))

    def test_bool_base_rev_is_not_revision_one(self) -> None:
        self.create()  # at revision 1, which True equals
        for bad in (True, 1.0):
            asked = self.tr.surface_pin_request("w", bad)
            self.assertEqual(("INVALID_REV", False), (asked["status"], "pin_id" in asked), bad)
            held = self.tr.reserve_effect("w", bad)
            self.assertEqual(("STALE", False), (held["status"], "ticket" in held), bad)
            patched = self.tr.surface_patch("w", bad, changes={"/nodes/0/value": 1})
            self.assertEqual("INVALID_REQUEST", patched["status"], bad)
        self.assertEqual([], self.tr.pending_pins())
        self.assertEqual("RESERVED", self.tr.reserve_effect("w", 1)["status"])
        self.pin(1)

    def test_stop_epoch_fence_has_zero_post_stop_commits(self) -> None:
        self.create(doc=document(*(metric(f"m{i}") for i in range(8))))
        self.create("quiet")  # never written, so the storm's MAX_EFFECTS cleanup cannot drop its ticket
        held = self.tr.reserve_effect("quiet", 1)["ticket"]
        pending = self.pin(1)
        running, stopped = threading.Barrier(9), threading.Event()
        def writer(index: int) -> tuple[int, int]:
            running.wait(WAIT_S)
            before = after = spare = 0
            while spare < 20:
                late = stopped.is_set()  # read first: a commit counted late began after stop() returned
                spare += late
                rev = self.tr.surface_read("w")["state_rev"]
                reply = self.tr.surface_patch("w", rev, changes={f"/nodes/{index}/value": rev})
                ticket = self.tr.reserve_effect("w", reply.get("state_rev")).get("ticket")
                done = (reply["status"] == "OK") + (self.tr.commit_effect(ticket)["status"] == "COMMITTED")
                self.tr.settle_effect(ticket, "SUCCEEDED")
                before, after = (before, after + done) if late else (before + done, after)
            return before, after
        with ThreadPoolExecutor(8) as pool:
            writers = [pool.submit(writer, i) for i in range(8)]
            running.wait(WAIT_S)
            while self.tr.surface_read("w")["state_rev"] < 20:
                pass
            epoch = self.tr.stop()
            rev_at_stop = self.tr.surface_read("w")["state_rev"]
            stopped.set()
            results = [w.result(WAIT_S) for w in writers]
        self.assertGreater(sum(before for before, _ in results), 0)
        post_stop_commits = sum(after for _, after in results)
        self.assertEqual((1, 0, rev_at_stop), (epoch, post_stop_commits, self.tr.surface_read("w")["state_rev"]))
        self.assertEqual("STOPPED", self.tr.surface_patch("new", 0, document=document())["status"])
        self.assertEqual("OK", self.tr.apply_human_edit("w", "/nodes/0/value", -5)["status"])
        self.tr.resume()  # a new epoch never revives what the old one reserved
        self.assertEqual(("STOPPED", "STOPPED"),
                         (self.tr.commit_effect(held)["status"], self.tr.confirm_pin(pending)["status"]))

    def test_stalled_audit_latches_degraded_and_outcome_unknown(self) -> None:
        for stop_first in (False, True):
            entered, release, stall = threading.Event(), threading.Event(), threading.Event()
            self.addCleanup(release.set)
            def sink(_record: dict, entered=entered, release=release, stall=stall) -> None:
                if stall.is_set():
                    entered.set()
                    release.wait(WAIT_S)

            tr = st.SurfaceTranslator(audit=sink, audit_timeout_s=WAIT_S if stop_first else 0.5)
            self.create(tr=tr)
            done = tr.reserve_effect("w", 1)["ticket"]
            stuck = tr.reserve_effect("w", 1)["ticket"]
            self.assertEqual("COMMITTED", tr.commit_effect(done)["status"])
            self.assertEqual([(done, "DISPATCHED")], [(e["ticket"], e["state"]) for e in tr.effects()])
            stall.set()
            with ThreadPoolExecutor(1) as pool:
                blocked = pool.submit(tr.commit_effect, stuck)
                self.assertTrue(entered.wait(WAIT_S))
                if stop_first:
                    tr.stop()  # returns while the sink is still blocked
                    self.assertFalse(blocked.done())
                    release.set()
                self.assertEqual("STOPPED" if stop_first else "AUDIT_DEGRADED", blocked.result(WAIT_S)["status"])
            self.assertEqual("AUDIT_DEGRADED", tr.surface_inspect()["audit_state"])
            self.assertEqual([(done, "OUTCOME_UNKNOWN")], [(e["ticket"], e["state"]) for e in tr.effects()])
            if not stop_first:  # fail closed while latched: nothing new is sent to the stalled sink
                entered.clear()
                pin = tr.surface_pin_request("w", 1)["pin_id"]
                self.assertEqual("AUDIT_DEGRADED", tr.confirm_pin(pin)["status"])
                self.assertFalse(entered.is_set())
            self.assertEqual("SUCCEEDED", tr.settle_effect(done, "SUCCEEDED")["status"])

    def test_lifecycle_defaults_idle_collapse_and_capacity(self) -> None:
        keys = ("expected_reuse", "max_ephemeral_widgets", "idle_collapse_turns")
        config, limits = st.SurfaceLifecycleConfig(), self.tr.surface_inspect()["limits"]
        self.assertEqual((2, 4, 5), tuple(getattr(config, k) for k in keys))
        self.assertEqual((2, 4, 5), tuple(limits[k] for k in keys))
        self.assertEqual("LOW_REUSE", self.tr.surface_patch("once", 0, document=document(expected_reuse=1))["status"])
        self.create("w", document(expected_reuse=2))
        self.assertEqual([[], [], [], [], ["w"]], [self.tr.advance_turn() for _ in range(5)])
        self.assertEqual("OK", self.tr.apply_human_edit("w", "/nodes/0/value", 6)["status"])
        self.assertEqual("EPHEMERAL", self.tr.surface_read("w")["lifecycle"])
        for n in range(4):  # the fourth folds the stalest untouched widget, never the human-edited one
            self.create(f"x{n}")
        state = {s["surface_id"]: s["lifecycle"] for s in self.tr.surface_inspect()["surfaces"]}
        self.assertEqual(("EPHEMERAL", "COLLAPSED"), (state["w"], state["x0"]))
        self.assertEqual(4, list(state.values()).count("EPHEMERAL"))
        for n in range(1, 4):
            self.tr.apply_human_edit(f"x{n}", "/nodes/0/value", 1)
        self.assertEqual("WIDGET_LIMIT", self.tr.surface_patch("y", 0, document=document())["status"])


if __name__ == "__main__":
    unittest.main()
