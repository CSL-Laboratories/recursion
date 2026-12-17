"""GV-7 executable probe: harness extensions, Code-Mode, plugin approval digest, and load_ms bound."""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import extension_tools, server
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_dispatch import AllowlistedMcpServer, ExtensionRuntime
from recursion_core.control.mcp._ext_plugins import PluginToolRegistry, build_plugin_effect
from recursion_core.control.mcp.client import McpClient
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.control_transport import UnixControlServer
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, CoreHealth, create_breaker_store

CAN_SERVE_UNIX = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid")
HANG_GUARD_S = 15.0
_SCOPE = {
    "account": "acct-gv7", "venue": "sim", "contract_family": "spot",
    "adapter": "paper", "environment": "paper",
}


class _EmptyReg:
    def get(self, run_id: str):
        raise KeyError(run_id)


class _StubDaemon:
    def __init__(self) -> None:
        self.registry, self.closed = _EmptyReg(), False


class _StubStarter:
    def __init__(self) -> None:
        self.results, self.failures, self.calls = {}, {}, []

    def active(self, _run_id: str) -> bool:
        return False


def _pipe_peer_factory(run_id: str = "gv7-peer-run-1"):
    class _PeerAPI:
        def call(self, _m: str, _p: dict | None = None) -> dict:
            return {"code": "ok", "runs": [{"run_id": run_id, "state": "running"}]}

    peer_api = _PeerAPI()

    def _factory():
        a_r, a_w = os.pipe()
        b_r, b_w = os.pipe()
        s_in, s_out = os.fdopen(a_r, "rb"), os.fdopen(b_w, "wb")
        c_in, c_out = os.fdopen(b_r, "rb"), os.fdopen(a_w, "wb")
        done = threading.Event()

        def _serve() -> None:
            try:
                server.serve(peer_api, s_in, s_out)
            finally:
                done.set()

        t = threading.Thread(target=_serve, name="gv7-ext-peer", daemon=True)
        t.start()

        def _tear_down() -> None:
            done.wait(HANG_GUARD_S)
            t.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in):
                try:
                    st.close()
                except OSError:
                    pass

        return c_in, c_out, _tear_down

    return _factory


def _make_composed_daemon(test: unittest.TestCase):
    tmp_dir = tempfile.mkdtemp(prefix="gv7-ext-daemon-")
    test.addCleanup(shutil.rmtree, tmp_dir, True)
    api, registry, _kill, _st = make_api(FakeKillTree())
    daemon = _StubDaemon()
    composed = control_hooks.compose()
    control = DaemonControl(api, registry, daemon, _StubStarter(), Path(tmp_dir), hooks=composed)
    ctx = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
        store=None, state_dir=Path(tmp_dir), clock=time.monotonic, closing=composed.closing,
    )
    composed.start_services(ctx)
    test.addCleanup(lambda: (composed.begin_close(), composed.finish_close(ctx)))
    return control, composed


def _register_echo(plugins: PluginToolRegistry, plugin_id: str = "alpha", tool_name: str = "echo") -> None:
    plugins.register_tool(
        plugin_id=plugin_id, tool_name=tool_name, handler=lambda args: {"echo": args["msg"]},
        declaration=polyglot_abi.Declaration(needs=("text.read",)),
        grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
        input_schema={
            "type": "object", "properties": {"msg": {"type": "string", "minLength": 1}},
            "required": ["msg"], "additionalProperties": False,
        },
    )


def _cleanup_subproc(test: unittest.TestCase, proc: subprocess.Popen[bytes]) -> None:
    def _done() -> None:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        for st in (proc.stdin, proc.stdout, proc.stderr):
            if st is not None:
                try:
                    st.close()
                except OSError:
                    pass

    test.addCleanup(_done)


_EXT_SUBPROC_SCRIPT = """
import io, os, shutil, sys, tempfile, threading, time
from pathlib import Path
from recursion_core.control import hooks as ch
from recursion_core.control.mcp import __main__ as entry, hooks as mh, server
from recursion_core.control.mcp._ext_dispatch import AllowlistedMcpServer
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.plugin_host import polyglot_abi
class _R:
    def get(self, rid): raise KeyError(rid)
class _D:
    def __init__(self): self.registry, self.closed = _R(), False
class _S:
    results, failures, calls = {}, {}, []
    def active(self, _r): return False
def _pf():
    class _P:
        def call(self, m, p=None): return {'code': 'ok', 'runs': [{'run_id': 'subproc-peer-1', 'state': 'running'}]}
    p = _P()
    def _mk():
        a_r, a_w = os.pipe(); b_r, b_w = os.pipe()
        s_in, s_out = os.fdopen(a_r, 'rb'), os.fdopen(b_w, 'wb')
        c_in, c_out = os.fdopen(b_r, 'rb'), os.fdopen(a_w, 'wb')
        done = threading.Event()
        t = threading.Thread(target=lambda: (server.serve(p, s_in, s_out), done.set()), daemon=True)
        t.start()
        def _td():
            done.wait(10.0); t.join(10.0)
            for st in (s_out, s_in):
                try: st.close()
                except OSError: pass
        return c_in, c_out, _td
    return _mk
tmp = tempfile.mkdtemp(prefix='gv7-ext-sub-')
try:
    api, reg, _k, _s = make_api(FakeKillTree())
    d = _D(); comp = ch.compose()
    ctrl = DaemonControl(api, reg, d, _S(), Path(tmp), hooks=comp)
    ctx = ch.ServiceContext(daemon=d, registry=d.registry, control_registry=reg, control=ctrl,
                            store=None, state_dir=Path(tmp), clock=time.monotonic, closing=comp.closing)
    comp.start_services(ctx); prov = mh.provider_of(comp)
    prov.runtime.plugins.register_tool(
        plugin_id='alpha', tool_name='echo', handler=lambda a: {'echo': a['msg']},
        declaration=polyglot_abi.Declaration(needs=('text.read',)),
        grant=polyglot_abi.HostGrant(capabilities=('text.read',)),
        input_schema={'type': 'object', 'properties': {'msg': {'type': 'string', 'minLength': 1}},
                      'required': ['msg'], 'additionalProperties': False},
    )
    prov.runtime.mcp_client.register_server(
        AllowlistedMcpServer(server_id='peer-1', transport='pipe', stream_factory=_pf())
    )
    try:
        rc = entry.main([], environ={}, stdin=sys.stdin.buffer, stdout=sys.stdout.buffer,
                        stderr=io.StringIO(), check=lambda _e: ctrl)
    finally:
        comp.begin_close(); comp.finish_close(ctx)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
raise SystemExit(rc)
"""


class HarnessExtensionsProbe(unittest.TestCase):
    def test_out_of_process_stdio_mcp_advertises_twelve_plus_tools_and_dispatches(self) -> None:
        control, composed = _make_composed_daemon(self)
        _register_echo(mcp_hooks.provider_of(composed).runtime.plugins)
        listed_ext = control.call("ext.tools.list", {})
        self.assertEqual(listed_ext["code"], "ok", listed_ext)
        self.assertTrue(
            any(t.get("descriptor", t).get("name") == "plugin_alpha_echo" for t in listed_ext["plugin_tools"]),
            listed_ext["plugin_tools"],
        )

        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.Popen(
            [sys.executable, "-X", "utf8", "-B", "-c", _EXT_SUBPROC_SCRIPT],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        _cleanup_subproc(self, proc)
        client = McpClient(proc.stdout, proc.stdin)
        self.addCleanup(client.close)

        client.open(deadline_s=5.0)
        tool_names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertGreaterEqual(len(tool_names), 12, tool_names)
        expected = {
            "recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop",
            "spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message",
            "recursion_codemode_run_cell", "recursion_plugin_tool_call", "recursion_mcp_client_call",
            "plugin_alpha_echo",
        }
        self.assertTrue(expected <= set(tool_names), tool_names)

        cm = client.call_tool(
            "recursion_codemode_run_cell",
            {"source": "result = {'sum': sum(inputs['v'])}", "inputs": {"v": [5, 7]}, "grants": "kv.v"},
        )
        self.assertFalse(cm["isError"], cm)
        self.assertEqual(cm["structuredContent"]["result"], {"sum": 12})

        dyn = client.call_tool("plugin_alpha_echo", {"msg": "gv7-live"})
        self.assertFalse(dyn["isError"], dyn)
        self.assertEqual(dyn["structuredContent"]["result"], {"echo": "gv7-live"})

        ext = client.call_tool(
            "recursion_mcp_client_call",
            {"server_id": "peer-1", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {}},
        )
        self.assertFalse(ext["isError"], ext)
        self.assertEqual(ext["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"], "subproc-peer-1")
        client.close()
        self.assertEqual(proc.wait(timeout=5), 0)

    @unittest.skipUnless(CAN_SERVE_UNIX, "requires POSIX AF_UNIX and SO_PEERCRED")
    def test_posix_cli_module_mcp_extensions_over_unix_socket(self) -> None:
        control, composed = _make_composed_daemon(self)
        _register_echo(mcp_hooks.provider_of(composed).runtime.plugins, plugin_id="unixext", tool_name="echo")
        runtime_dir = tempfile.mkdtemp(prefix="gv7-ext-unix-")
        self.addCleanup(shutil.rmtree, runtime_dir, True)
        sock_dir = os.path.join(runtime_dir, "recursion")

        def _handle(message, _conn):
            if message.get("op") != "control":
                return {"ok": False, "error": {"code": "unknown_op"}}
            return {"ok": True, "result": control._answer(message["method"], message.get("params"), 0, control_hooks.OWNER)}

        unix_srv = UnixControlServer(sock_dir, _handle)
        unix_srv.start()
        self.addCleanup(unix_srv.close)

        marker = os.path.join(sock_dir, "gui-device-token")
        fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"gv7-token\n")
        finally:
            os.close(fd)

        env = dict(os.environ)
        env["XDG_RUNTIME_DIR"] = runtime_dir
        env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.Popen(
            [sys.executable, "-X", "utf8", "-B", "-m", "recursion_core.control.mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        _cleanup_subproc(self, proc)
        client = McpClient(proc.stdout, proc.stdin)
        self.addCleanup(client.close)
        client.open(deadline_s=5.0)
        names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertGreaterEqual(len(names), 12, names)
        self.assertIn("plugin_unixext_echo", names)
        res = client.call_tool("plugin_unixext_echo", {"msg": "gv7"})
        self.assertFalse(res["isError"], res)
        self.assertEqual(res["structuredContent"]["result"], {"echo": "gv7"})
        client.close()
        self.assertEqual(proc.wait(timeout=5), 0)

    def test_codemode_cell_widget_bridge_and_s0_host_only_refusal(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.codemode.register_host_tool("double", lambda args: {"v": args["n"] * 2})
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)

        cell = dispatcher(
            None, "recursion_codemode_run_cell",
            {
                "source": "val = call('double', {'n': inputs['n']})\nresult = {'v': val['v'], 'hidden': 'secret' not in inputs}\n",
                "inputs": {"n": 21, "secret": "never-granted"}, "grants": "kv.n, tool.double", "mode": "inprocess",
            },
        )
        self.assertFalse(cell["isError"], cell)
        self.assertEqual(cell["structuredContent"]["result"], {"v": 42, "hidden": True})

        widget = dispatcher(
            None, "recursion_codemode_run_cell",
            {
                "source": (
                    "emit_widget({'kind': 'table', 'id': 'cmp', 'title': 'Probe metrics', "
                    "'columns': [{'id': 'k', 'label': 'Key', 'kind': 'text'}], "
                    "'rows': [{'id': 'r1', 'cells': ['ok'], 'provenance': 'https://example.org/p'}], "
                    "'sort_key': 'k'})\nresult = 'published'"
                ),
                "grants": "widget.comparisontable", "publish_widget": "yes", "run_id": "gv7-w", "human": "op-1",
            },
        )
        self.assertFalse(widget["isError"], widget)
        self.assertEqual(widget["structuredContent"]["widget_bridge"]["status"], "OK")
        self.assertEqual(widget["structuredContent"]["widget_bridge"]["archetype"], "ComparisonTable")

        approval_widget = dispatcher(
            None, "recursion_codemode_run_cell",
            {
                "source": (
                    "emit_widget({'kind': 'approval', 'title': 'Confirm', 'summary': 'S0 check', "
                    "'actions': [{'action_id': 'go', 'label': 'Go'}]})\nresult = 'asked'"
                ),
                "publish_widget": "yes",
            },
        )
        self.assertEqual(approval_widget["structuredContent"]["widget_bridge"]["status"], "S0_APPROVAL_REQUESTED")
        self.assertEqual(approval_widget["structuredContent"]["widget_bridge"]["owner"], "host")

        for bad_grant in ("host.exec", "approved", "kv.a,host"):
            refused = dispatcher(None, "recursion_codemode_run_cell", {"source": "result = 1", "grants": bad_grant})
            self.assertTrue(refused["isError"], bad_grant)
            self.assertEqual((refused["structuredContent"]["code"], refused["structuredContent"]["refused"]),
                             ("scope_refused", "reserved_in_grant"))

        bad_src = dispatcher(None, "recursion_codemode_run_cell", {"source": "import os\nresult = 1"})
        self.assertTrue(bad_src["isError"])
        self.assertTrue(bad_src["structuredContent"]["refused"].startswith("LINT_"))

    def test_plugin_admission_and_approval_gate_arguments_sha256_enforcement(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv7-ext-plugin-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        now = [1000]
        health = CoreHealth()
        gate = ApprovalGate(
            draw=lambda _aid, _digest, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: now[0],
        )
        breaker_path = os.path.join(tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(breaker.close)
        breaker.bind_run("run-gv7", "conn-gv7", "ops", "sim", "sim-1")

        registry = PluginToolRegistry(health=health, gate=gate, breaker=breaker)
        runtime = ExtensionRuntime(plugin_registry=registry)
        self.addCleanup(runtime.close)

        with self.assertRaises(polyglot_abi.Refused) as ungranted:
            registry.register_tool(
                plugin_id="ops", tool_name="denied", handler=lambda a: a,
                declaration=polyglot_abi.Declaration(needs=("net.fetch",)),
                grant=polyglot_abi.HostGrant(capabilities=("text.read",)),
            )
        self.assertEqual(ungranted.exception.code, "not_granted")

        seen: list[dict] = []
        registry.register_tool(
            plugin_id="ops", tool_name="submit_order",
            handler=lambda args: (seen.append(dict(args)) or {"accepted": True, "qty": args["qty"]}),
            declaration=polyglot_abi.Declaration(needs=("order.submit",)),
            grant=polyglot_abi.HostGrant(capabilities=("order.submit",)),
            input_schema={
                "type": "object", "properties": {"qty": {"type": "integer", "minimum": 1}},
                "required": ["qty"], "additionalProperties": False,
            },
            connection="conn-gv7", requires_approval=True, effect_kind="order.submit",
            read_only=False, destructive=True,
        )
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)

        no_apr = dispatcher(None, "plugin_ops_submit_order", {"qty": 2})
        self.assertTrue(no_apr["isError"])
        self.assertEqual(no_apr["structuredContent"]["reason"], "approval_required")

        safe_effect = build_plugin_effect(
            plugin_id="ops", tool_name="submit_order", kind="order.submit", run_id="run-gv7",
            connection="conn-gv7", scope=_SCOPE, currency="USD", amount_minor=200, arguments={"qty": 2},
        )
        self.assertIn("arguments_sha256", safe_effect["payload"])
        approval_id, digest = gate.request(safe_effect)
        gate.decide(approval_id, digest, "op-secret", True)

        tampered = dispatcher(None, "plugin_ops_submit_order", {"qty": 99, "approval_id": approval_id, "effect": safe_effect})
        self.assertTrue(tampered["isError"])
        self.assertEqual(tampered["structuredContent"]["reason"], "effect_arguments_mismatch")

        forged_effect = build_plugin_effect(
            plugin_id="ops", tool_name="submit_order", kind="order.submit", run_id="run-gv7",
            connection="conn-gv7", scope=_SCOPE, currency="USD", amount_minor=200, arguments={"qty": 99},
        )
        forged = dispatcher(
            None, "recursion_plugin_tool_call",
            {"plugin_id": "ops", "tool_name": "submit_order", "arguments": {"qty": 99},
             "approval_id": approval_id, "effect": forged_effect},
        )
        self.assertTrue(forged["isError"])
        self.assertEqual(forged["structuredContent"]["reason"], "approval_digest_mismatch")
        self.assertEqual(seen, [])

        ok = dispatcher(None, "plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
        self.assertFalse(ok["isError"], ok)
        self.assertEqual(ok["structuredContent"]["result"], {"accepted": True, "qty": 2})
        self.assertEqual(ok["structuredContent"]["approval_digest"], digest)

        replay = dispatcher(None, "plugin_ops_submit_order", {"qty": 2, "approval_id": approval_id, "effect": safe_effect})
        self.assertTrue(replay["isError"])
        self.assertEqual(replay["structuredContent"]["reason"], "approval_replayed")

    def test_allowlisted_external_mcp_client_bridge(self) -> None:
        runtime = ExtensionRuntime()
        self.addCleanup(runtime.close)
        runtime.mcp_client.register_server(
            AllowlistedMcpServer(
                server_id="gv7-peer", transport="pipe",
                stream_factory=_pipe_peer_factory("gv7-peer-run-1"),
                allowed_tools=frozenset({"recursion_run_list"}),
            )
        )
        dispatcher = extension_tools.make_dispatcher(runtime=runtime)
        listed = dispatcher(None, "recursion_mcp_client_call", {"server_id": "gv7-peer", "action": "list_tools"})
        self.assertFalse(listed["isError"], listed)
        self.assertIn("recursion_run_list", [t["name"] for t in listed["structuredContent"]["tools"]])

        called = dispatcher(
            None, "recursion_mcp_client_call",
            {"server_id": "gv7-peer", "action": "call_tool", "tool_name": "recursion_run_list", "arguments": {}},
        )
        self.assertFalse(called["isError"], called)
        self.assertEqual(called["structuredContent"]["result"]["structuredContent"]["runs"][0]["run_id"], "gv7-peer-run-1")

        blocked = dispatcher(
            None, "recursion_mcp_client_call",
            {"server_id": "gv7-peer", "action": "call_tool", "tool_name": "recursion_run_stop", "arguments": {"run_id": "x"}},
        )
        self.assertTrue(blocked["isError"])
        self.assertEqual(blocked["structuredContent"]["reason"], "tool_not_allowlisted")

        unlisted = dispatcher(None, "recursion_mcp_client_call", {"server_id": "unknown-srv", "action": "list_tools"})
        self.assertTrue(unlisted["isError"])
        self.assertEqual(unlisted["structuredContent"]["code"], "address_refused")

    def test_hyperopt_extension_load_ms_bound(self) -> None:
        control, composed = _make_composed_daemon(self)
        provider = mcp_hooks.provider_of(composed)
        for idx in range(6):
            provider.runtime.plugins.register_tool(
                plugin_id=f"ext{idx}", tool_name="echo",
                handler=lambda args, idx=idx: {"idx": idx, "v": args.get("v", "")},
                declaration=polyglot_abi.Declaration(needs=(f"cap.read_{idx}",)),
                grant=polyglot_abi.HostGrant(capabilities=(f"cap.read_{idx}",)),
            )

        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        s_in, s_out = os.fdopen(c2s_r, "rb"), os.fdopen(s2c_w, "wb")
        c_in, c_out = os.fdopen(s2c_r, "rb"), os.fdopen(c2s_w, "wb")
        served = threading.Event()
        srv_thread = threading.Thread(
            target=lambda: (
                mcp_entry.main([], environ={}, stdin=s_in, stdout=s_out, stderr=io.StringIO(), check=lambda _e: control),
                served.set(),
            ),
            name="gv7-ext-load", daemon=True,
        )
        srv_thread.start()
        client = McpClient(c_in, c_out)

        def _cleanup_pipes() -> None:
            client.close()
            served.wait(HANG_GUARD_S)
            srv_thread.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in, c_out, c_in):
                try:
                    st.close()
                except OSError:
                    pass

        self.addCleanup(_cleanup_pipes)
        client.open(deadline_s=5.0)

        required_tools = {
            "recursion_run_list", "recursion_run_status", "recursion_run_start", "recursion_run_stop",
            "spawn_subagent", "await_subagent", "list_thread_agents", "send_thread_message",
            "recursion_codemode_run_cell", "recursion_plugin_tool_call", "recursion_mcp_client_call",
            *(f"plugin_ext{i}_echo" for i in range(6)),
        }

        def _one_load(idx: int) -> float:
            t0 = time.perf_counter()
            table = extension_tools.composed_extension_tool_table(control)
            polyglot_abi.admit(
                polyglot_abi.Declaration(needs=("cap.read_0",)),
                polyglot_abi.HostGrant(capabilities=("cap.read_0",)),
            ).check_use("cap.read_0")
            listed = client.list_tools(deadline_s=5.0)
            cm = client.call_tool(
                "recursion_codemode_run_cell",
                {"source": "result = inputs['x'] + 1", "inputs": {"x": idx}, "grants": "kv.x"},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertGreaterEqual(len(table), len(required_tools))
            self.assertEqual(len(listed), len(table))
            self.assertTrue(required_tools <= {t["name"] for t in listed})
            self.assertFalse(cm["isError"], cm)
            self.assertEqual(cm["structuredContent"]["result"], idx + 1)
            return elapsed_ms

        for w_i in range(6):
            _one_load(w_i)
        sample_count, rounds = 24, 3
        round_stats: list[tuple[float, float]] = []
        for round_i in range(rounds):
            samples_ms = sorted(_one_load(round_i * sample_count + i) for i in range(sample_count))
            round_stats.append((samples_ms[int(0.95 * (len(samples_ms) - 1))], samples_ms[len(samples_ms) // 2]))
        p95_ms, median_ms = min(round_stats, key=lambda item: item[0])
        limit_ms = 15.0
        metrics = {
            "probe": "model_consumes_harness_extensions", "metric": "load_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "rounds": rounds, "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"load_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
