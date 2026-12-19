"""Production-boundary tests for the scoped daemon engine-MCP Unix socket and lineage guard."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.client import SocketAPI
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp import socket_check
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.control_transport import UnixControlServer, with_ping_health
from recursion_core.daemon import Daemon, Registry, control_adapter as adapter, launcher
from recursion_core.daemon._mcp_endpoint import (
    ENGINE_MCP_ALLOWED_METHODS,
    ENGINE_MCP_SOCKET_NAME,
    MAX_LINEAGE_DEPTH,
    EngineMcpHandler,
    PeerCgroupUnreadable,
    RunLineageStore,
    admit_engine_mcp_peer,
    build_engine_mcp_server,
    peer_run_id,
    prepare_route_mcp_request,
)
from recursion_core.routes import contract as route_contract

_IS_NATIVE_POSIX = (
    os.name != "nt"
    and sys.platform != "win32"
    and hasattr(os, "geteuid")
    and hasattr(socket, "AF_UNIX")
)
_IS_LINUX_LAUNCHER = (
    _IS_NATIVE_POSIX
    and hasattr(os, "mkfifo")
    and hasattr(os, "pidfd_open")
    and launcher.termios is not None
    and hasattr(launcher.termios, "FIONREAD")
)


def _cgroup_for_run(run_id: str) -> str:
    return f"0::/user.slice/user-1000.slice/user@1000.service/app.slice/recursion-run-{run_id}.service\n"


class _FakeKillTree:
    def __init__(self) -> None:
        self.stopped: list[str] = []

    def request_stop(self, cgroup: str) -> None:
        self.stopped.append(cgroup)

    def confirm(self, cgroup: str, timeout_s: float) -> str:
        return EMPTY


def _make_control_harness(tmp: Path):
    """Build a real InMemoryRunRegistry + ControlAPI + DaemonControl + MCPOrchestrationService."""
    reg = InMemoryRunRegistry()
    kill_tree = _FakeKillTree()
    launched_reqs: list[dict] = []

    def starter(params: dict) -> dict:
        launched_reqs.append(dict(params))
        return {"cgroup": f"/sys/fs/cgroup/user.slice/app.slice/recursion-run-{params['run_id']}.service"}

    api = ControlAPI(reg, kill_tree, starter, lambda: 1000.0)
    daemon = types.SimpleNamespace(
        registry=types.SimpleNamespace(get=lambda _rid: (_ for _ in ()).throw(KeyError(_rid))),
        closed=False,
    )
    stub_starter = types.SimpleNamespace(results={})
    hooks = control_hooks.Hooks()
    mcp_provider = mcp_hooks.install(hooks)
    hooks.freeze()
    control = adapter.DaemonControl(api, reg, daemon, stub_starter, tmp, routes={}, hooks=hooks)
    ctx = control_hooks.ServiceContext(
        daemon=daemon,
        registry=daemon.registry,
        control_registry=reg,
        control=control,
        store=None,
        state_dir=tmp,
        clock=lambda: 1000.0,
        closing=hooks.closing,
    )
    hooks.start_services(ctx)
    lineage = RunLineageStore(state_dir=tmp)
    handler = EngineMcpHandler(control, lineage=lineage)
    return control, handler, lineage, kill_tree, mcp_provider, hooks, ctx, launched_reqs


class PeerRunIdAndAdmissionTest(unittest.TestCase):
    def test_peer_run_id_parses_v2_v1_sub_cgroup_and_non_run(self) -> None:
        with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup") as reader:
            reader.return_value = _cgroup_for_run("run-parent1")
            self.assertEqual("run-parent1", peer_run_id(4242))

            reader.return_value = (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                "recursion-run-run-parent2.service/mcp-child\n"
            )
            self.assertEqual("run-parent2", peer_run_id(4242))

            reader.return_value = (
                "1:name=systemd:/user.slice/recursion-run-run_abc-9.service\n"
                "0::/user.slice/recursion-run-run_abc-9.service\n"
            )
            self.assertEqual("run_abc-9", peer_run_id(4242))

            reader.return_value = "0::/user.slice/user-1000.slice/session-2.scope\n"
            self.assertIsNone(peer_run_id(4242))

    def test_peer_run_id_and_admit_fail_closed_on_invalid_or_unreadable_cgroup(self) -> None:
        for bad_pid in (None, 0, -1, True, "123"):
            with self.subTest(bad_pid=bad_pid):
                with self.assertRaises(PeerCgroupUnreadable):
                    peer_run_id(bad_pid)
                self.assertFalse(admit_engine_mcp_peer(types.SimpleNamespace(pid=bad_pid)))

        with mock.patch(
            "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
            side_effect=PeerCgroupUnreadable("cgroup_unreadable:FileNotFoundError"),
        ):
            with self.assertRaises(PeerCgroupUnreadable):
                peer_run_id(99999)
            self.assertFalse(admit_engine_mcp_peer(types.SimpleNamespace(pid=99999)))

        malformed_cases = (
            "not-a-valid-cgroup-line\n",
            "0::/user.slice/recursion-run-bad..name.service\n",
            "0::/user.slice/recursion-run-wrong.scope\n",
            "1:name=systemd:/recursion-run-a.service\n0::/recursion-run-b.service\n",
        )
        for bad_text in malformed_cases:
            with self.subTest(bad_text=bad_text.strip()):
                with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=bad_text):
                    with self.assertRaises(PeerCgroupUnreadable):
                        peer_run_id(4242)
                    self.assertFalse(admit_engine_mcp_peer(types.SimpleNamespace(pid=4242)))

        with mock.patch(
            "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
            return_value=_cgroup_for_run("run-good"),
        ):
            self.assertTrue(admit_engine_mcp_peer(types.SimpleNamespace(pid=4242)))
            if hasattr(os, "geteuid"):
                self.assertFalse(admit_engine_mcp_peer(types.SimpleNamespace(pid=4242, uid=os.geteuid() + 1)))
                self.assertTrue(admit_engine_mcp_peer(types.SimpleNamespace(pid=4242, uid=os.geteuid())))


class EngineMcpHandlerScopingAndLineageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-mcp-ep-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (
            self.control,
            self.handler,
            self.lineage,
            self.kill_tree,
            self.mcp_provider,
            self.hooks,
            self.ctx,
            self.launched_reqs,
        ) = _make_control_harness(self.tmp)
        self.addCleanup(lambda: (self.hooks.begin_close(), self.hooks.finish_close(self.ctx)))

    def _conn(self, pid: int = 4242):
        uid = os.geteuid() if hasattr(os, "geteuid") else None
        peer = types.SimpleNamespace(pid=pid) if uid is None else types.SimpleNamespace(pid=pid, uid=uid)
        return types.SimpleNamespace(peer=peer)

    def test_owner_control_refuses_run_unit_while_engine_mcp_admits_allowlist(self) -> None:
        conn = self._conn(4242)
        with (
            mock.patch.object(adapter, "peer_is_engine", return_value=True),
            mock.patch(
                "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
                return_value=_cgroup_for_run("run-parent"),
            ),
        ):
            # Owner-only DaemonControl.handle still rejects run-unit peers identically.
            owner_ans = self.control.handle({"op": "control", "method": "run.list", "params": {"limit": 1}}, conn)
            self.assertEqual(
                {"ok": False, "error": {"code": "scope_refused", "detail": "peer is inside a run unit"}},
                owner_ans,
            )

            # Scoped EngineMcpHandler admits run.list on the engine-MCP socket.
            mcp_ans = self.handler.handle({"op": "control", "method": "run.list", "params": {"limit": 1}}, conn)
            self.assertTrue(mcp_ans["ok"], mcp_ans)
            self.assertEqual("ok", mcp_ans["result"]["code"])

            # Non-control op, malformed params, and relayed_for are refused.
            self.assertEqual(
                "unknown_op",
                self.handler.handle({"op": "ping"}, conn)["error"]["code"],
            )
            self.assertEqual(
                "request_invalid",
                self.handler.handle({"op": "control", "method": 123, "params": {}}, conn)["error"]["code"],
            )
            relayed = self.handler.handle(
                {"op": "control", "method": "run.list", "params": {}, "relayed_for": "device-1"}, conn,
            )
            self.assertEqual("scope_refused", relayed["error"]["code"])

        # Unreadable /proc/<pid>/cgroup fails closed with scope_refused.
        with mock.patch(
            "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
            side_effect=PeerCgroupUnreadable("cgroup_unreadable:OSError"),
        ):
            unreadable = self.handler.handle({"op": "control", "method": "run.list", "params": {}}, conn)
            self.assertEqual(
                {"ok": False, "error": {"code": "scope_refused", "detail": "peer cgroup unreadable"}},
                unreadable,
            )

    def test_privileged_owner_methods_always_refused_on_engine_mcp_socket(self) -> None:
        conn = self._conn(4242)
        privileged = (
            "approval.decide",
            "approval.list",
            "approval.request",
            "daemon.stop",
            "daemon.shutdown",
            "settings.set",
            "plugin.install",
            "plugin.uninstall",
            "plugin.call",
            "flight.capture",
            "flight.replay",
            "methods.list",
            "session.stop",
        )
        for cg_text in (_cgroup_for_run("run-parent"), "0::/user.slice/session-1.scope\n"):
            with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=cg_text):
                for method in privileged:
                    self.assertNotIn(method, ENGINE_MCP_ALLOWED_METHODS)
                    ans = self.handler.handle({"op": "control", "method": method, "params": {}}, conn)
                    self.assertEqual(
                        {
                            "ok": False,
                            "error": {
                                "code": "scope_refused",
                                "detail": "method_not_admitted_on_engine_mcp_socket",
                            },
                        },
                        ans,
                        method,
                    )

    def test_lineage_binding_descendant_stop_and_anti_spoofing(self) -> None:
        conn_parent = self._conn(5001)
        conn_child = self._conn(5002)

        # Owner starts unrelated owner run (with client_key) and a sibling run.
        owner_run = self.control.call(
            "run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "owner", "client_key": "owner-k1"},
        )
        sibling_run = self.control.call(
            "run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "sibling"},
        )
        parent_run = self.control.call(
            "run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "parent"},
        )
        owner_id = owner_run["run"]["run_id"]
        sibling_id = sibling_run["run"]["run_id"]
        parent_id = parent_run["run"]["run_id"]

        with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=_cgroup_for_run(parent_id)):
            # 1. run.start binds parent_run_id = caller_run_id even when caller tries to spoof parent_run_id.
            started = self.handler.handle(
                {
                    "op": "control",
                    "method": "run.start",
                    "params": {
                        "tenant": "t1",
                        "engine": "codex",
                        "prompt": "child task",
                        "parent_run_id": owner_id,
                    },
                },
                conn_parent,
            )
            self.assertTrue(started["ok"], started)
            self.assertEqual("started", started["result"]["code"])
            self.assertEqual(parent_id, started["result"]["parent_run_id"])
            child_id = started["result"]["run"]["run_id"]
            self.assertTrue(self.lineage.is_descendant(parent_id, child_id, control=self.control))

            # Forged on-disk parent_run.json under state_dir/runs/ is never trusted for lineage
            # (same-UID engine children can write to state_dir), and fresh daemon restart fails closed.
            forged_dir = self.tmp / "runs" / owner_id
            forged_dir.mkdir(parents=True, exist_ok=True)
            (forged_dir / "parent_run.json").write_text(
                json.dumps({"run_id": owner_id, "parent_run_id": parent_id}), encoding="utf-8",
            )
            self.assertFalse(self.lineage.is_descendant(parent_id, owner_id, control=self.control))
            restarted = RunLineageStore(state_dir=self.tmp)
            self.assertIsNone(restarted.parent_of(child_id))
            self.assertIsNone(restarted.parent_of(owner_id))
            self.assertFalse(restarted.is_descendant(parent_id, owner_id))
            self.assertFalse((self.tmp / "runs" / child_id / "parent_run.json").exists())

            # 2. Cross-lineage client_key adoption attack is refused.
            adopt = self.handler.handle(
                {
                    "op": "control",
                    "method": "run.start",
                    "params": {"tenant": "t1", "engine": "claude_code", "prompt": "owner", "client_key": "owner-k1"},
                },
                conn_parent,
            )
            self.assertEqual("scope_refused", adopt["result"]["code"])
            self.assertEqual("client_key_outside_caller_lineage", adopt["result"]["detail"])
            self.assertFalse(self.lineage.is_descendant(parent_id, owner_id, control=self.control))

            # 3. Foreign run_id on ext.* calls is refused.
            for ext_method in ("ext.codemode.run", "ext.plugin.call", "ext.computer_use"):
                bad_ext = self.handler.handle(
                    {"op": "control", "method": ext_method, "params": {"run_id": owner_id}}, conn_parent,
                )
                self.assertEqual("scope_refused", bad_ext["result"]["code"], ext_method)
                self.assertEqual("run_id_outside_caller_lineage", bad_ext["result"]["detail"])

            # 4. subagent.spawn forces parent_run_id = caller_run_id (cannot spoof owner_id).
            self.mcp_provider.orchestrator.register_root_thread(root_run_id=parent_id, thread_id="thr-p1")
            spawned = self.handler.handle(
                {
                    "op": "control",
                    "method": "subagent.spawn",
                    "params": {
                        "parent_run_id": owner_id,
                        "thread_id": "thr-p1",
                        "target_engine": "codex",
                        "role": "reviewer",
                        "prompt": "check diff",
                    },
                },
                conn_parent,
            )
            self.assertTrue(spawned["ok"], spawned)
            self.assertEqual("ok", spawned["result"]["code"], spawned)
            self.assertEqual(parent_id, spawned["result"]["parent_run_id"])

            # 5. run.stop refuses unrelated owner, sibling, self, and unknown runs.
            for forbidden_target in (owner_id, sibling_id, parent_id, "run-nonexistent"):
                stopped = self.handler.handle(
                    {"op": "control", "method": "run.stop", "params": {"run_id": forbidden_target}}, conn_parent,
                )
                self.assertEqual("scope_refused", stopped["result"]["code"], forbidden_target)
                self.assertEqual("run_stop_requires_descendant_lineage", stopped["result"]["detail"])

        # 6. Child spawns grandchild; child cannot stop its own parent; parent can stop both grandchild and child.
        with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=_cgroup_for_run(child_id)):
            gc = self.handler.handle(
                {
                    "op": "control",
                    "method": "run.start",
                    "params": {"tenant": "t1", "engine": "codex", "prompt": "grandchild"},
                },
                conn_child,
            )
            self.assertEqual("started", gc["result"]["code"])
            self.assertEqual(child_id, gc["result"]["parent_run_id"])
            grandchild_id = gc["result"]["run"]["run_id"]

            stop_parent = self.handler.handle(
                {"op": "control", "method": "run.stop", "params": {"run_id": parent_id}}, conn_child,
            )
            self.assertEqual("scope_refused", stop_parent["result"]["code"])

        with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=_cgroup_for_run(parent_id)):
            stop_gc = self.handler.handle(
                {"op": "control", "method": "run.stop", "params": {"run_id": grandchild_id}}, conn_parent,
            )
            self.assertEqual("stopped", stop_gc["result"]["code"], stop_gc)
            stop_child = self.handler.handle(
                {"op": "control", "method": "run.stop", "params": {"run_id": child_id}}, conn_parent,
            )
            self.assertEqual("stopped", stop_child["result"]["code"], stop_child)

        # 7. Lineage depth cap refuses run.start past MAX_LINEAGE_DEPTH.
        chain = [f"run-depth-{i}" for i in range(MAX_LINEAGE_DEPTH + 1)]
        for idx in range(MAX_LINEAGE_DEPTH):
            self.assertTrue(self.lineage.record_child(chain[idx], chain[idx + 1]))
        with mock.patch("recursion_core.daemon._mcp_endpoint._read_proc_cgroup", return_value=_cgroup_for_run(chain[-1])):
            too_deep = self.handler.handle(
                {
                    "op": "control",
                    "method": "run.start",
                    "params": {"tenant": "t1", "engine": "codex", "prompt": "deep"},
                },
                conn_parent,
            )
            self.assertEqual("scope_refused", too_deep["result"]["code"])
            self.assertEqual("lineage_depth_exceeded", too_deep["result"]["detail"])


class RouteStarterMcpSocketRoutingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-starter-mcp-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_prepare_route_mcp_request_routes_to_engine_mcp_and_blocks_owner_socket(self) -> None:
        owner_sock = "/run/user/1000/recursion/control.sock"
        engine_sock = "/run/user/1000/recursion/mcp.sock"

        # 1. Default inactive route stays completely untouched.
        req_plain = {"route": {"engine": "claude_code", "model": "m1"}}
        self.assertIsNone(
            prepare_route_mcp_request(req_plain, run_id="run-1", engine_mcp_socket=engine_sock, control_socket=owner_sock)
        )
        self.assertNotIn("mcp_socket", req_plain["route"])

        # 2. inject_mcp=True with unset socket routes to engine_mcp_socket.
        req_optin = {"route": {"engine": "claude_code", "model": "m1", "inject_mcp": True}}
        self.assertIsNone(
            prepare_route_mcp_request(req_optin, run_id="run-2", engine_mcp_socket=engine_sock, control_socket=owner_sock)
        )
        self.assertEqual(engine_sock, req_optin["route"]["mcp_socket"])

        # 3. Route explicitly pointing at owner-only control.sock is rewritten to engine_mcp_socket.
        req_owner = {"route": {"engine": "claude_code", "model": "m1", "mcp_socket": "/run/user/1000/recursion/./control.sock"}}
        self.assertIsNone(
            prepare_route_mcp_request(req_owner, run_id="run-3", engine_mcp_socket=engine_sock, control_socket=owner_sock)
        )
        self.assertEqual(engine_sock, req_owner["route"]["mcp_socket"])

        # 4. Parent env pointing at owner-only control.sock is overridden with engine_mcp_socket.
        req_env = {"route": {"engine": "grok", "model": "m1"}}
        self.assertIsNone(
            prepare_route_mcp_request(
                req_env,
                run_id="run-4",
                engine_mcp_socket=engine_sock,
                control_socket=owner_sock,
                environ={"RECURSION_CONTROL_SOCKET": owner_sock},
            )
        )
        self.assertEqual(engine_sock, req_env["route"]["mcp_socket"])

        # 5. Explicit opt-out (inject_mcp=False) never injects a socket.
        req_off = {"route": {"engine": "claude_code", "model": "m1", "inject_mcp": False}}
        self.assertIsNone(
            prepare_route_mcp_request(
                req_off,
                run_id="run-5",
                engine_mcp_socket=engine_sock,
                control_socket=owner_sock,
                environ={"RECURSION_CONTROL_SOCKET": owner_sock},
            )
        )
        self.assertNotIn("mcp_socket", req_off["route"])

        # 6. Pointing at owner-only control.sock with NO engine_mcp_socket refuses launch cleanly.
        req_broken = {"route": {"engine": "claude_code", "model": "m1", "inject_mcp": True, "mcp_socket": owner_sock}}
        err = prepare_route_mcp_request(
            req_broken, run_id="run-6", engine_mcp_socket=None, control_socket=owner_sock,
        )
        self.assertEqual((route_contract.LAUNCH_REFUSED, "owner_control_socket_not_admitted_for_engine_mcp"), err)

    def test_route_starter_injects_engine_mcp_socket_and_refuses_unadmitted_owner_socket(self) -> None:
        owner_sock = "/run/user/1000/recursion/control.sock"
        engine_sock = "/run/user/1000/recursion/mcp.sock"
        seen_requests: list[dict] = []

        class _StubService:
            def handle(self, req: dict) -> dict:
                seen_requests.append(dict(req))
                return {"status": "ok", "text": "done"}

        routes_ok = {
            "claude_code": {
                "route": {"engine": "claude_code", "model": "m1", "connection": {"kind": "subscription", "id": "s1"}, "inject_mcp": True},
                "deadline_s": 10.0,
            }
        }
        starter_ok = adapter.RouteStarter(
            _StubService(),
            routes_ok,
            types.SimpleNamespace(closed=False),
            self.tmp,
            engine_mcp_socket=engine_sock,
            control_socket=owner_sock,
        )
        with self.assertRaises(adapter.StartRefused):
            starter_ok({"run_id": "run-st-1", "tenant": "t1", "engine": "claude_code", "prompt": "hi"})
        self.assertEqual(1, len(seen_requests))
        self.assertEqual(engine_sock, seen_requests[0]["route"]["mcp_socket"])

        routes_bad = {
            "claude_code": {
                "route": {"engine": "claude_code", "model": "m1", "connection": {"kind": "subscription", "id": "s1"},
                          "inject_mcp": True, "mcp_socket": owner_sock},
                "deadline_s": 10.0,
            }
        }
        starter_bad = adapter.RouteStarter(
            _StubService(),
            routes_bad,
            types.SimpleNamespace(closed=False),
            self.tmp,
            engine_mcp_socket=None,
            control_socket=owner_sock,
        )
        with self.assertRaises(adapter.StartRefused) as caught:
            starter_bad({"run_id": "run-st-2", "tenant": "t1", "engine": "claude_code", "prompt": "hi"})
        self.assertEqual(route_contract.LAUNCH_REFUSED, caught.exception.code)
        self.assertEqual("owner_control_socket_not_admitted_for_engine_mcp", caught.exception.detail)
        self.assertEqual(1, len(seen_requests))


@unittest.skipUnless(_IS_LINUX_LAUNCHER, "SO_PEERCRED pid and /proc/<pid>/cgroup admission require Linux")
class LiveUnixEngineMcpEndpointTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-mcp-live-"))
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_run_unit_peer_rejected_on_owner_socket_and_served_end_to_end_on_engine_mcp_socket(self) -> None:
        state_dir = self.tmp / "state"
        rt_dir = self.tmp / "rt"
        state_dir.mkdir(mode=0o700)
        rt_dir.mkdir(mode=0o700)
        control, _h, lineage, _kt, _prov, hooks, ctx, _launched = _make_control_harness(state_dir)
        self.addCleanup(lambda: (hooks.begin_close(), hooks.finish_close(ctx)))

        owner_run = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "owner"})
        parent_run = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "parent"})
        owner_id, parent_id = owner_run["run"]["run_id"], parent_run["run"]["run_id"]

        owner_server = UnixControlServer(rt_dir, with_ping_health(control.handle), admit=adapter.admit_peer)
        mcp_server = build_engine_mcp_server(rt_dir, control, lineage=lineage)
        owner_server.start()
        self.addCleanup(owner_server.close)
        mcp_server.start()
        self.addCleanup(mcp_server.close)

        self.assertEqual(0o700, stat.S_IMODE(os.lstat(rt_dir).st_mode))
        self.assertEqual(0o600, stat.S_IMODE(os.lstat(mcp_server.path).st_mode))
        self.assertEqual(str(rt_dir / ENGINE_MCP_SOCKET_NAME), mcp_server.path)
        self.assertLess(len(os.fsencode(mcp_server.path)), len(os.fsencode(owner_server.path)))

        with (
            mock.patch.object(adapter, "peer_is_engine", return_value=True),
            mock.patch(
                "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
                return_value=_cgroup_for_run(parent_id),
            ),
        ):
            # 1. Owner-only control.sock STILL rejects peers inside recursion-run-*.service.
            owner_ans = SocketAPI(owner_server.path, timeout_s=5).call("run.list", {"limit": 1})
            self.assertEqual(
                {"code": "control_api_unavailable", "delivered": False, "detail": "daemon:scope_refused"},
                owner_ans,
            )
            with self.assertRaises(socket_check.SocketCheckFailed) as owner_chk:
                socket_check.check({"RECURSION_CONTROL_SOCKET": owner_server.path})
            self.assertEqual("daemon_unreachable", owner_chk.exception.reason)
            self.assertIn("daemon:scope_refused", owner_chk.exception.detail)

            # 2. Scoped engine-mcp/control.sock passes socket_check.check() cleanly.
            checked = socket_check.check({"RECURSION_CONTROL_SOCKET": mcp_server.path})
            self.assertEqual("ok", checked.call("run.list", {"limit": 1})["code"])

            # 3. Privileged method (approval.decide) is refused on engine-mcp/control.sock.
            priv_ans = SocketAPI(mcp_server.path, timeout_s=5).call("approval.decide", {"decision": "allow"})
            self.assertEqual("daemon:scope_refused", priv_ans["detail"])

            # 4. Live MCP server (control.mcp.__main__) serves initialize, tools/list, run.start, and scoped run.stop.
            rpc_lines = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "engine-child", "version": "1.0"},
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "recursion_run_list", "arguments": {"limit": 5}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "recursion_run_start",
                        "arguments": {"tenant": "t1", "engine": "codex", "prompt": "from-mcp"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "recursion_run_stop", "arguments": {"run_id": owner_id}},
                },
            ]
            raw_in = ("\n".join(json.dumps(msg) for msg in rpc_lines) + "\n").encode("utf-8")
            out = io.BytesIO()
            err = io.StringIO()
            rc = mcp_entry.main(
                ["--socket", mcp_server.path],
                environ={"RECURSION_MCP_EXTENSIONS": "0"},
                stdin=io.BytesIO(raw_in),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(mcp_entry.EXIT_OK, rc, err.getvalue())
            replies = {
                msg["id"]: msg
                for msg in (json.loads(line) for line in out.getvalue().decode("utf-8").splitlines() if line.strip())
                if "id" in msg
            }
            self.assertEqual("2025-06-18", replies[1]["result"]["protocolVersion"])
            tool_names = {t["name"] for t in replies[2]["result"]["tools"]}
            self.assertIn("recursion_run_list", tool_names)
            self.assertIn("recursion_run_start", tool_names)
            self.assertFalse(replies[3]["result"]["isError"])
            self.assertEqual("ok", replies[3]["result"]["structuredContent"]["code"])
            self.assertFalse(replies[4]["result"]["isError"])
            start_body = replies[4]["result"]["structuredContent"]
            self.assertEqual(("started", parent_id), (start_body["code"], start_body["parent_run_id"]))
            child_id = start_body["run"]["run_id"]
            self.assertTrue(replies[5]["result"]["isError"])
            self.assertEqual("scope_refused", replies[5]["result"]["structuredContent"]["code"])

            # 5. Stopping the child spawned in step 4 succeeds over engine-mcp/control.sock.
            stop_child = SocketAPI(mcp_server.path, timeout_s=5).call("run.stop", {"run_id": child_id})
            self.assertEqual("stopped", stop_child["code"], stop_child)

    @unittest.skipUnless(_IS_LINUX_LAUNCHER, "compose_control requires Linux launcher platform")
    def test_compose_control_wires_engine_mcp_socket_lifecycle_and_starter(self) -> None:
        state_dir = self.tmp / "comp-state"
        rt_dir = self.tmp / "comp-rt"
        cfg_dir = self.tmp / "comp-cfg"
        for d in (state_dir, rt_dir, cfg_dir):
            d.mkdir(mode=0o700)
        daemon = Daemon(Registry(state_dir), launcher.EngineUnitManager(), boot_id=lambda: "boot-mcp-1")
        self.addCleanup(daemon.close)
        composed = adapter.compose_control(
            daemon,
            state_dir,
            environ={"XDG_RUNTIME_DIR": str(rt_dir), "XDG_CONFIG_HOME": str(cfg_dir), "PATH": "/usr/bin:/bin"},
            routes={},
        )
        try:
            expected = str(rt_dir / "recursion" / ENGINE_MCP_SOCKET_NAME)
            self.assertEqual(expected, composed.engine_mcp_socket)
            self.assertIsNotNone(composed.mcp_server)
            self.assertEqual(expected, composed.control.starter._engine_mcp_socket)
            self.assertEqual(composed.server.path, composed.control.starter._control_socket)
            self.assertTrue(os.path.exists(expected))
            with (
                mock.patch.object(adapter, "peer_is_engine", return_value=True),
                mock.patch(
                    "recursion_core.daemon._mcp_endpoint._read_proc_cgroup",
                    return_value=_cgroup_for_run("run-comp-parent"),
                ),
            ):
                with self.assertRaises(socket_check.SocketCheckFailed) as owner_chk:
                    socket_check.check({"RECURSION_CONTROL_SOCKET": composed.server.path})
                self.assertIn("daemon:scope_refused", owner_chk.exception.detail)
                checked = socket_check.check({"RECURSION_CONTROL_SOCKET": expected})
                self.assertEqual("ok", checked.call("run.list", {"limit": 1})["code"])
        finally:
            composed.close()
        self.assertFalse(os.path.exists(expected))

    @unittest.skipUnless(_IS_LINUX_LAUNCHER, "compose_control requires Linux launcher platform")
    def test_compose_control_preserves_long_runtime_socket_paths_up_to_107_bytes(self) -> None:
        # Codex P2 regression: a 104-byte owner control.sock path (valid <= 107 bytes) must start cleanly.
        state_dir = self.tmp / "long-state"
        cfg_dir = self.tmp / "long-cfg"
        for d in (state_dir, cfg_dir):
            d.mkdir(mode=0o700)
        base = Path(tempfile.mkdtemp(prefix="rec-l-"))
        self.addCleanup(lambda: shutil.rmtree(base, ignore_errors=True))
        os.chmod(base, 0o700)
        # Pad XDG_RUNTIME_DIR so <xdg>/recursion/control.sock is exactly 104 bytes (97..107 range).
        suffix_len = 104 - len(os.fsencode(str(base))) - len("/recursion/control.sock") - 1
        self.assertGreater(suffix_len, 4)
        long_xdg = base / ("a" * suffix_len)
        long_xdg.mkdir(mode=0o700)
        owner_expected = str(long_xdg / "recursion" / "control.sock")
        self.assertEqual(104, len(os.fsencode(owner_expected)))
        daemon = Daemon(Registry(state_dir), launcher.EngineUnitManager(), boot_id=lambda: "boot-long-1")
        self.addCleanup(daemon.close)
        composed = adapter.compose_control(
            daemon,
            state_dir,
            environ={"XDG_RUNTIME_DIR": str(long_xdg), "XDG_CONFIG_HOME": str(cfg_dir), "PATH": "/usr/bin:/bin"},
            routes={},
        )
        try:
            self.assertEqual(owner_expected, composed.server.path)
            self.assertEqual(str(long_xdg / "recursion" / ENGINE_MCP_SOCKET_NAME), composed.engine_mcp_socket)
            self.assertEqual(100, len(os.fsencode(composed.engine_mcp_socket)))
            self.assertTrue(os.path.exists(composed.engine_mcp_socket))
        finally:
            composed.close()
        self.assertFalse(os.path.exists(composed.engine_mcp_socket))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
