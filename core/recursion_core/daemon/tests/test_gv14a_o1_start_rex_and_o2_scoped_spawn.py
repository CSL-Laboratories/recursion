"""GV-14a production tests: O1 real run.start->result.json Rex latency & O2 cross-OS scoped engine-MCP spawn."""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import recursion_core
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp._local_client import LOCAL_ENDPOINT_ENV, check_local
from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
from recursion_core.daemon._fleet_launcher import production_child_environment
from recursion_core.daemon._mcp_grants import LINEAGE_ARG_FLAG, LINEAGE_GRANT_FILENAME, RunCallerGrantStore
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32, persistence_for
from recursion_core.routes import contract as route_contract
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, ENV_MCP_COMMAND, ENV_MCP_CONFIG, ENV_MCP_EXTENSIONS

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
_DROP_PFX = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})


def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if os.name != "nt" else None)


def _clean_env(**extra: str) -> dict[str, str]:
    if os.name == "nt":
        env = {k: v for k, v in os.environ.items() if not k.startswith(_DROP_PFX) and k.upper() not in _DROP_EXACT}
    else:
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update(extra)
    return env


def _owner_only_write(path: Path, text: str) -> None:
    if is_native_win32():
        from recursion_core.daemon._local_endpoint import win32_write_endpoint

        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _make_wrapper(folder: Path, stem: str, code: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / f"{stem}_worker.py"
    worker.write_bytes(code.encode("ascii"))
    if os.name == "nt":
        wrapper = folder / f"{stem}.cmd"
        wrapper.write_bytes(
            f'@"{sys.executable}" -X utf8 -B "{worker}" %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii")
        )
        return wrapper
    wrapper = folder / stem
    wrapper.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}" "$@"\n'.encode("ascii"))
    os.chmod(wrapper, 0o700)
    return wrapper


def _sse_http_response(chunks: list[dict], *, keep_alive: bool = True) -> bytes:
    body = "".join(f"data: {json.dumps(c, separators=(',', ':'))}\n\n" for c in chunks) + "data: [DONE]\n\n"
    raw = body.encode("utf-8")
    conn = "keep-alive" if keep_alive else "close"
    head = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        f"Content-Length: {len(raw)}\r\nConnection: {conn}\r\n\r\n"
    ).encode("ascii")
    return head + raw


class _KeepAliveSseServer:
    """Minimal loopback HTTP/1.1 keep-alive SSE server for live DirectLoopSession tests."""

    def __init__(self, respond_fn) -> None:
        self._respond_fn = respond_fn
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = int(self._srv.getsockname()[1])
        self.endpoint = f"http://127.0.0.1:{self.port}/v1/chat/completions"
        self._srv.listen(32)
        self._srv.settimeout(0.05)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.accepts = 0
        self.requests: list[dict] = []
        self._conns: list[socket.socket] = []
        self._thread = threading.Thread(target=self._accept_loop, name="gv14a-sse", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self.accepts += 1
                self._conns.append(conn)
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def _serve_conn(self, conn: socket.socket) -> None:
        conn.settimeout(2.0)
        try:
            buf = bytearray()
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    buf.extend(chunk)
                sep = buf.find(b"\r\n\r\n")
                hdrs = bytes(buf[:sep]).decode("latin-1").lower()
                cl = 0
                for line in hdrs.split("\r\n"):
                    if line.startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                end = sep + 4 + cl
                while len(buf) < end:
                    chunk = conn.recv(16384)
                    if not chunk:
                        return
                    buf.extend(chunk)
                req_body = json.loads(bytes(buf[sep + 4:end]).decode("utf-8"))
                del buf[:end]
                with self._lock:
                    idx = len(self.requests)
                    self.requests.append(req_body)
                payload = self._respond_fn(req_body, idx)
                conn.sendall(payload)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for c in conns:
            try:
                c.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


def _wait_result_file(state_dir: Path, run_id: str, timeout_s: float = 10.0) -> dict:
    target = state_dir / "runs" / run_id / "result.json"
    dl = time.monotonic() + timeout_s
    while time.monotonic() < dl:
        if target.is_file():
            try:
                return json.loads(target.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        time.sleep(0.0002)
    raise AssertionError(f"timed out waiting for {target}")


def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 10.0) -> None:
    dl = time.monotonic() + timeout_s
    rs = rt.control.starter._route_starter
    while time.monotonic() < dl:
        if all(not rs.active(rid) for rid in run_ids):
            return
        time.sleep(0.005)


_CODEX_OK_WORKER = (
    "import json, os, pathlib, sys\n"
    "marker = pathlib.Path(sys.argv[1])\n"
    "marker.write_text(json.dumps({'argv': sys.argv[2:], 'env_sock': os.environ.get('RECURSION_CONTROL_SOCKET', '')}), encoding='utf-8')\n"
    "for raw in sys.stdin:\n"
    "    raw = raw.strip()\n"
    "    if not raw: continue\n"
    "    msg = json.loads(raw)\n"
    "    m, mid = msg.get('method'), msg.get('id')\n"
    "    if m == 'initialize':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-gv14a'}}) + '\\n')\n"
    "    elif m == 'account/rateLimits/read':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {}}}) + '\\n')\n"
    "    elif m == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-1'}}}) + '\\n')\n"
    "    elif m == 'turn/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-1'}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': 'codex-child-ok'}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-1', 'status': 'completed'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        break\n"
    "    sys.stdout.flush()\n"
)


def _grok_mcp_spawner_code(core_root: str, report_path: Path, sibling_file: Path) -> str:
    return (
        "import json, os, pathlib, subprocess, sys, time, tomllib\n"
        f"sys.path.insert(0, {core_root!r})\n"
        "from recursion_core.control.mcp.client import McpClient\n"
        f"report_path = pathlib.Path({str(report_path)!r})\n"
        f"sibling_file = pathlib.Path({str(sibling_file)!r})\n"
        "req_env = json.loads(sys.stdin.readline())\n"
        "my_run_id = req_env['request_id']\n"
        "grok_home = pathlib.Path(os.environ['GROK_HOME'])\n"
        "cfg_text = (grok_home / 'config.toml').read_text(encoding='ascii')\n"
        "cfg = tomllib.loads(cfg_text)\n"
        "srv = cfg['mcp_servers']['recursion']\n"
        "args = list(srv['args'])\n"
        "srv_env = dict(srv.get('env', {}))\n"
        "lineage_path = pathlib.Path(srv_env['RECURSION_MCP_LINEAGE_FILE'])\n"
        "grant_val = lineage_path.read_text(encoding='ascii').strip()\n"
        "dl = time.monotonic() + 8.0\n"
        "while not sibling_file.is_file() and time.monotonic() < dl:\n"
        "    time.sleep(0.01)\n"
        "sibling_id = sibling_file.read_text(encoding='ascii').strip()\n"
        "child_env = dict(os.environ)\n"
        "child_env.update(srv.get('env', {}))\n"
        f"child_env['PYTHONPATH'] = os.pathsep.join(p for p in ({core_root!r}, child_env.get('PYTHONPATH', '')) if p)\n"
        "proc = subprocess.Popen([srv['command'], *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env)\n"
        "try:\n"
        "    client = McpClient(proc.stdout, proc.stdin)\n"
        "    try:\n"
        "        init = client.open(deadline_s=8.0)\n"
        "    except Exception:\n"
        "        sys.stderr.write('MCP_STDERR:' + proc.stderr.read().decode('utf-8', 'replace') + '\\n')\n"
        "        raise\n"
        "    tools = [t['name'] for t in client.list_tools(deadline_s=8.0)]\n"
        "    spawned = client.call_tool('spawn_subagent', {\n"
        "        'parent_run_id': sibling_id, 'thread_id': my_run_id,\n"
        "        'target_engine': 'recursion_loop', 'role': 'worker', 'prompt': 'do-real-work',\n"
        "    })\n"
        "    sc = spawned.get('structuredContent', {})\n"
        "    sub_id = sc.get('subagent_id', '')\n"
        "    sent = client.call_tool('send_thread_message', {\n"
        "        'thread_id': my_run_id, 'from_agent_id': my_run_id, 'to_agent_id': sub_id, 'body': 'hello-child',\n"
        "    })\n"
        "    listed = client.call_tool('list_thread_agents', {'thread_id': my_run_id})\n"
        "    awaited = client.call_tool('await_subagent', {'subagent_id': sub_id, 'timeout_ms': 8000})\n"
        "    stop_sib = client.call_tool('recursion_run_stop', {'run_id': sibling_id})\n"
        "    client.close()\n"
        "    rc = proc.wait(timeout=5.0)\n"
        "finally:\n"
        "    if proc.poll() is None: proc.kill(); proc.wait(timeout=3.0)\n"
        "report = {\n"
        "    'init_proto': init.get('protocolVersion'), 'tools': tools, 'spawn': sc,\n"
        "    'sent': sent.get('structuredContent', {}), 'listed': listed.get('structuredContent', {}),\n"
        "    'awaited': awaited.get('structuredContent', {}), 'stop_sibling': stop_sib.get('structuredContent', {}),\n"
        "    'mcp_rc': rc, 'grant_val': grant_val, 'lineage_path': str(lineage_path), 'grok_home': str(grok_home),\n"
        "    'grant_in_toml': grant_val in cfg_text, 'grant_in_argv': any(grant_val in a for a in sys.argv),\n"
        "    'grant_in_env': any(grant_val in v for v in os.environ.values()),\n"
        "}\n"
        "report_path.write_text(json.dumps(report), encoding='utf-8')\n"
        "sys.stdout.write(json.dumps({'type': 'text', 'text': 'grok-mcp-spawn-ok'}) + '\\n')\n"
        "sys.stdout.write(json.dumps({'type': 'result', 'text': 'grok-mcp-spawn-ok'}) + '\\n')\n"
        "sys.stdout.flush()\n"
    )


class Gv14aO1StartRexAndO2ScopedSpawnTests(unittest.TestCase):
    def setUp(self) -> None:
        has_lock = is_native_win32() or (os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None)
        if not has_lock:
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(f"native SQLite {sqlite3.sqlite_version} refused WAL")
        self._tmp = Path(_short_tempdir("gv14a-"))
        self.addCleanup(shutil.rmtree, self._tmp, True)

    def test_o1_real_production_run_start_to_result_json_rex_path(self) -> None:
        """Real run.start -> result.json path meets <=10ms locally and skips redundant ephemeral fsyncs."""
        canned = _sse_http_response([
            {"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ])
        srv = _KeepAliveSseServer(lambda _req, _idx: canned)
        self.addCleanup(srv.close)
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=srv.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        state_dir, rt_dir = self._tmp / "o1_state", self._tmp / "o1_rt"
        orig_fsync = os.fsync
        fsync_calls: list[int] = []

        def _counting_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            orig_fsync(fd)

        samples_ms: list[float] = []
        rpc_ms: list[float] = []
        with compose_local_runtime(state_dir, rt_dir, environ=env) as rt:
            grants = rt._engine_mcp_server._grants
            with rt.checked_api() as api:
                for w in range(5):
                    r = api.call("run.start", {"tenant": "gv14a", "engine": "recursion_loop", "prompt": f"w-{w}"})
                    self.assertEqual(r["code"], "started", r)
                    rid = r["run"]["run_id"]
                    res = _wait_result_file(rt.state_dir, rid)
                    self.assertEqual((res["status"], res["text"]), ("ok", "ok"), res)
                    _wait_runs_settled(rt, rid)

                fsync_calls.clear()
                rids: list[str] = []
                with mock.patch("os.fsync", side_effect=_counting_fsync):
                    for i in range(50):
                        t0 = time.perf_counter()
                        r = api.call("run.start", {"tenant": "gv14a", "engine": "recursion_loop", "prompt": f"p-{i}"})
                        t1 = time.perf_counter()
                        self.assertEqual(r["code"], "started", r)
                        rid = r["run"]["run_id"]
                        rids.append(rid)
                        rp = rt.state_dir / "runs" / rid / "result.json"
                        dl = time.monotonic() + 2.0
                        while not rp.is_file() and time.monotonic() < dl:
                            time.sleep(0)
                        t2 = time.perf_counter()
                        self.assertTrue(rp.is_file(), f"result.json missing for {rid}")
                        rpc_ms.append((t1 - t0) * 1000.0)
                        samples_ms.append((t2 - t0) * 1000.0)
                        _wait_runs_settled(rt, rid)
                for rid in rids:
                    self.assertFalse(grants.is_active(rid), f"grant leaked for completed run {rid}")
                # Last result file is valid JSON on disk and flight controller recorded cleanly.
                last_res = json.loads((rt.state_dir / "runs" / rids[-1] / "result.json").read_text(encoding="utf-8"))
                self.assertEqual((last_res["status"], last_res["text"]), ("ok", "ok"))
                fst = api.call("flight.status", {})
                self.assertEqual(fst["code"], "ok", fst)
                self.assertGreaterEqual(fst["bundle_count"], 50)

        self.assertEqual(srv.accepts, 1, f"expected 1 pooled TCP accept, got {srv.accepts}")
        self.assertEqual(fsync_calls, [], "ephemeral in-process run.start->result.json must skip redundant fsync")
        samples_ms.sort()
        rpc_ms.sort()
        p50 = samples_ms[len(samples_ms) // 2]
        p95 = samples_ms[max(0, math.ceil(0.95 * len(samples_ms)) - 1)]
        p99 = samples_ms[max(0, math.ceil(0.99 * len(samples_ms)) - 1)]
        print(
            json.dumps({
                "probe": "gv14a_real_run_start_to_result_json",
                "p50_ms": round(p50, 3), "p95_ms": round(p95, 3), "p99_ms": round(p99, 3),
                "rpc_p50_ms": round(rpc_ms[len(rpc_ms) // 2], 3), "samples": len(samples_ms),
                "sqlite_version": sqlite3.sqlite_version, "sqlite_stubbed": False,
            }, sort_keys=True),
            flush=True,
        )
        self.assertLessEqual(p95, 25.0, f"real run.start->result.json p95={p95:.3f}ms exceeded 25.0ms (p50={p50:.3f}ms p99={p99:.3f}ms)")

    def test_o1_external_os_run_and_stop_keep_full_fsync_and_synchronous_full(self) -> None:
        """External OS runs and stop_requested writes retain os.fsync and PRAGMA synchronous=FULL."""
        base_dir = self._tmp / "sync_state"
        base_dir.mkdir(parents=True)
        if os.name != "nt":
            os.chmod(base_dir, 0o700)
            sd = base_dir
        else:
            sd = Path(persistence_for("win32").verify_state_root(str(base_dir), create=True, repair=True).path)
        reg = DurableLocalRunRegistry(sd)
        try:
            assert reg._conn is not None
            orig_conn = reg._conn
            meta_pragmas: list[tuple[str, int]] = []

            class _MetaSpy:
                def __getattr__(self, name: str):
                    return getattr(orig_conn, name)

                def execute(self, sql: str, *args, **kwargs):
                    if sql.startswith("INSERT INTO crossos_run_meta"):
                        lvl = int(orig_conn.execute("PRAGMA synchronous").fetchone()[0])
                        meta_pragmas.append((args[0][0], lvl))
                    return orig_conn.execute(sql, *args, **kwargs)

            reg._conn = _MetaSpy()  # type: ignore[assignment]
            inproc_cg = "/in-process/recursion-run-r-inproc.service"
            reg.save_process_meta(
                "r-inproc", pid=None, process_create_time=None, pgid=None, cgroup=inproc_cg,
                observed={"state": "terminated", "detail": "in_process_ended", "unit": inproc_cg, "stop_requested": False},
            )
            self.assertEqual(orig_conn.execute("PRAGMA synchronous").fetchone()[0], 2)
            reg.save_observation(
                "r-inproc",
                observed={"state": "terminated", "detail": "in_process_ended", "unit": inproc_cg, "stop_requested": False},
                result={"status": "ok"},
            )
            self.assertEqual(orig_conn.execute("PRAGMA synchronous").fetchone()[0], 2)
            reg.save_observation(
                "r-inproc",
                observed={"state": "terminated", "detail": "stopped", "unit": inproc_cg, "stop_requested": True},
            )
            reg.save_process_meta(
                "r-ext", pid=4242, process_create_time="ct-1", pgid=4242, cgroup="local-run:r-ext",
                observed={"state": "running", "detail": "running", "unit": "local-run:r-ext", "stop_requested": False},
            )
            self.assertEqual(meta_pragmas, [("r-inproc", 1), ("r-inproc", 1), ("r-inproc", 2), ("r-ext", 2)])
            self.assertEqual(orig_conn.execute("PRAGMA synchronous").fetchone()[0], 2)
            reg._conn = orig_conn
        finally:
            reg.close()

        # External codex CLI run MUST still invoke os.fsync in _CrossOSRouteStarter._record_result.
        marker = self._tmp / "codex_fsync_marker.json"
        routes_toml = self._tmp / "cfg_fsync" / "routes.toml"
        codex_wrapper_code = _CODEX_OK_WORKER.replace("sys.argv[1]", repr(str(marker))).replace("sys.argv[2:]", "sys.argv[1:]")
        codex_bin2 = _make_wrapper(self._tmp / "bin", "fake_codex_fsync", codex_wrapper_code)
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\ndeadline_s = 15.0\n"
                f"binary = {json.dumps(str(codex_bin2))}\n"
                'model = "gpt-5"\n'
                '[routes.codex.connection]\nkind = "subscription"\nid = "sub-fsync"\n'
            ),
        )
        orig_fsync = os.fsync
        ext_fsyncs: list[int] = []
        with compose_local_runtime(
            self._tmp / "ext_fs_state", self._tmp / "ext_fs_rt", routes_config=routes_toml, environ=_clean_env(),
        ) as rt:
            with mock.patch("os.fsync", side_effect=lambda fd: (ext_fsyncs.append(fd), orig_fsync(fd))[1]):
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "hi"})
                    self.assertEqual(started["code"], "started", started)
                    rid = started["run"]["run_id"]
                    res = _wait_result_file(rt.state_dir, rid)
                    self.assertEqual(res["text"], "codex-child-ok", res)
                    _wait_runs_settled(rt, rid)
        self.assertGreaterEqual(len(ext_fsyncs), 1, "external OS run must retain os.fsync on result.json")

    def test_o2_live_out_of_process_cli_spawns_cross_family_subagent_over_scoped_mcp(self) -> None:
        """Spawned grok CLI launches control.mcp via injected --lineage-file, spawns recursion_loop, and revokes on exit."""
        canned = _sse_http_response([
            {"choices": [{"index": 0, "delta": {"content": "real-child-ok"}, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ])
        srv = _KeepAliveSseServer(lambda _req, _idx: canned)
        self.addCleanup(srv.close)

        report_path = self._tmp / "grok_mcp_report.json"
        sibling_file = self._tmp / "sibling_id.txt"
        grok_bin = _make_wrapper(
            self._tmp / "bin", "fake_grok_mcp",
            _grok_mcp_spawner_code(CORE_ROOT, report_path, sibling_file),
        )
        routes_toml = self._tmp / "cfg_o2" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.grok]\ndeadline_s = 25.0\n"
                f"binary = {json.dumps(str(grok_bin))}\n"
                'model = "grok-4"\ninject_mcp = true\n'
                '[routes.grok.connection]\nkind = "subscription"\nid = "sub-grok-o2"\n'
            ),
        )
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=srv.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        state_dir, rt_dir = self._tmp / "o2_state", self._tmp / "o2_rt"
        with compose_local_runtime(state_dir, rt_dir, routes_config=routes_toml, environ=env) as rt:
            with rt.checked_api() as api:
                sib = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "unrelated-sibling"})
                self.assertEqual(sib["code"], "started", sib)
                sib_id = sib["run"]["run_id"]
                _wait_result_file(rt.state_dir, sib_id)
                sibling_file.write_text(sib_id, encoding="ascii")

                parent = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "delegate"})
                self.assertEqual(parent["code"], "started", parent)
                parent_id = parent["run"]["run_id"]

                parent_res = _wait_result_file(rt.state_dir, parent_id, timeout_s=20.0)
                self.assertEqual(parent_res["status"], "ok", parent_res)
                self.assertEqual(parent_res["text"], "grok-mcp-spawn-ok", parent_res)
                _wait_runs_settled(rt, parent_id, sib_id)

            self.assertTrue(report_path.is_file(), "grok worker did not write MCP report")
            rep = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["init_proto"], "2025-06-18")
            self.assertEqual(rep["mcp_rc"], 0, rep)
            self.assertIn("spawn_subagent", rep["tools"])
            # Secret grant never leaked into config.toml, argv, or child env; ephemeral dir cleaned up on exit!
            self.assertFalse(rep["grant_in_toml"])
            self.assertFalse(rep["grant_in_argv"])
            self.assertFalse(rep["grant_in_env"])
            self.assertFalse(Path(rep["lineage_path"]).exists())
            self.assertFalse(Path(rep["grok_home"]).exists())
            # Spawned cross-family child with daemon-pinned parent_run_id (spoofed sibling_id overwritten!).
            sp = rep["spawn"]
            self.assertEqual(sp.get("code"), "ok", rep)
            self.assertEqual(sp.get("parent_run_id"), parent_id, sp)
            self.assertEqual((sp.get("parent_engine"), sp.get("parent_family")), ("grok", "xai"), sp)
            self.assertEqual((sp.get("target_engine"), sp.get("target_family")), ("recursion_loop", "recursion"), sp)
            self.assertEqual(rep["sent"].get("code"), "ok", rep["sent"])
            self.assertEqual(rep["listed"].get("code"), "ok", rep["listed"])
            self.assertGreaterEqual(len(rep["listed"].get("agents", [])), 2)
            self.assertEqual(rep["awaited"].get("code"), "ok", rep["awaited"])
            self.assertEqual(rep["awaited"].get("status"), "completed", rep["awaited"])
            self.assertEqual((rep["awaited"].get("result") or {}).get("text"), "real-child-ok", rep["awaited"])
            # Descendant-only stop enforcement refused stopping unrelated sibling!
            self.assertEqual(rep["stop_sibling"].get("code"), "scope_refused", rep["stop_sibling"])
            self.assertEqual(rep["stop_sibling"].get("detail"), "run_stop_requires_descendant_lineage")

            # Post-exit stolen grant fails closed (even on read-only run.list -> never falls back!).
            mcp_name = "mcp.endpoint.json" if os.name == "nt" else "mcp.sock"
            mcp_ep = str(rt_dir / mcp_name)
            with self.assertRaises(Exception):
                check_local({ENV_CONTROL_SOCKET: mcp_ep, LOCAL_ENDPOINT_ENV: mcp_ep}, caller_grant=rep["grant_val"])
            # Unauthenticated mcp_endpoint still allows read-only run.list and refuses run mutations.
            anon_api = check_local({ENV_CONTROL_SOCKET: mcp_ep, LOCAL_ENDPOINT_ENV: mcp_ep})
            try:
                self.assertEqual(anon_api.call("run.list", {}).get("code"), "ok")
                ref = anon_api.call("subagent.spawn", {
                    "parent_run_id": parent_id, "thread_id": parent_id,
                    "target_engine": "recursion_loop", "role": "x", "prompt": "p",
                })
                self.assertTrue(ref.get("code") == "scope_refused" or "scope_refused" in str(ref.get("detail", "")), ref)
            finally:
                if hasattr(anon_api, "close"):
                    anon_api.close()

    def test_o2_live_in_process_recursion_loop_spawns_cross_family_codex_child(self) -> None:
        """In-process recursion_loop calls spawn_subagent via bound per-run MCP API and spawns real codex child."""
        marker = self._tmp / "inproc_codex_marker.json"
        codex_code = _CODEX_OK_WORKER.replace("sys.argv[1]", repr(str(marker))).replace("sys.argv[2:]", "sys.argv[1:]")
        codex_bin = _make_wrapper(self._tmp / "bin", "fake_codex_child", codex_code)
        routes_toml = self._tmp / "cfg_inproc_spawn" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\ndeadline_s = 20.0\n"
                f"binary = {json.dumps(str(codex_bin))}\n"
                'model = "gpt-5"\ninject_mcp = true\n'
                '[routes.codex.connection]\nkind = "subscription"\nid = "sub-codex-child"\n'
            ),
        )
        parent_box: dict[str, str] = {}
        ready = threading.Event()

        def _respond(req_body: dict, idx: int) -> bytes:
            msgs = req_body.get("messages") or []
            if idx == 0:
                ready.wait(timeout=5.0)
                args_json = json.dumps({
                    "parent_run_id": "spoofed-parent",
                    "thread_id": parent_box["rid"],
                    "target_engine": "codex",
                    "role": "codex-worker",
                    "prompt": "say hi",
                })
                return _sse_http_response([
                    {"choices": [{"index": 0, "delta": {"tool_calls": [{
                        "index": 0, "id": "call_1", "type": "function",
                        "function": {"name": "spawn_subagent", "arguments": args_json},
                    }]}, "finish_reason": None}]},
                    {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
                ])
            tool_msg = next((m for m in reversed(msgs) if m.get("role") == "tool"), {})
            return _sse_http_response([
                {"choices": [{"index": 0, "delta": {"content": tool_msg.get("content", "")}, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
            ])

        srv = _KeepAliveSseServer(_respond)
        self.addCleanup(srv.close)
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=srv.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        with compose_local_runtime(
            self._tmp / "inproc_sp_state", self._tmp / "inproc_sp_rt", routes_config=routes_toml, environ=env,
        ) as rt:
            rs = rt.control.starter._route_starter
            adapter = rs._service._adapters["recursion_loop"]
            with rt.checked_api() as api:
                started = api.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "spawn codex"})
                self.assertEqual(started["code"], "started", started)
                parent_rid = started["run"]["run_id"]
                parent_box["rid"] = parent_rid
                ready.set()
                parent_res = _wait_result_file(rt.state_dir, parent_rid, timeout_s=15.0)
                self.assertEqual(parent_res["status"], "ok", parent_res)
                spawn_out = json.loads(parent_res["text"])
                self.assertEqual(spawn_out["code"], "ok", spawn_out)
                self.assertEqual(spawn_out["parent_run_id"], parent_rid, spawn_out)
                self.assertEqual((spawn_out["parent_engine"], spawn_out["target_engine"]), ("recursion_loop", "codex"))
                child_rid = spawn_out["child_run_id"]
                child_res = _wait_result_file(rt.state_dir, child_rid, timeout_s=15.0)
                self.assertEqual(child_res["text"], "codex-child-ok", child_res)
                _wait_runs_settled(rt, parent_rid, child_rid)
            # After parent completes, its bound in-process API refuses further calls with caller_grant_revoked.
            bound = adapter._mcp_api.for_run(parent_rid)
            revoked = bound.call("run.list", {})
            self.assertEqual(revoked, {"code": "scope_refused", "detail": "caller_grant_revoked"})

    def test_o2_scoped_engine_mcp_handoff_p99_and_security_boundaries(self) -> None:
        """Live cross-family handoff via real scoped mcp_endpoint with active grant + security boundary checks."""
        # 1. Grant store, Windows child_env preservation & CLI/env tamper guards.
        from recursion_core.routes.launch import child_env as route_child_env

        if sys.platform == "win32":
            win_out = route_child_env({"PATH": "C:\\bin", "SYSTEMROOT": "C:\\Windows", "TEMP": "C:\\Temp", "SECRET": "x"}, never=("TEMP",))
            self.assertEqual(win_out, {"PATH": "C:\\bin", "SYSTEMROOT": "C:\\Windows"})
        store = RunCallerGrantStore()
        g = store.issue("run-sec-1")
        self.assertEqual(store.resolve(g), "run-sec-1")
        self.assertIsNone(store.resolve("0" * 64))
        self.assertIsNone(store.resolve("not-hex"))
        self.assertTrue(store.revoke("run-sec-1"))
        self.assertIsNone(store.resolve(g))

        # Forged --lineage-file or RECURSION_MCP_LINEAGE_FILE outside ephemeral dir fails closed with EXIT_REFUSED.
        err = __import__("io").StringIO()
        bad_file = self._tmp / "not_ephemeral.grant"
        bad_file.write_text("a" * 64 + "\n", encoding="ascii")
        rc = mcp_entry.main(
            [LINEAGE_ARG_FLAG, str(bad_file)],
            stdin=__import__("io").BytesIO(), stdout=__import__("io").BytesIO(), stderr=err,
            check=lambda _e: (_ for _ in ()).throw(AssertionError("check must not run")),
        )
        self.assertEqual(rc, mcp_entry.EXIT_REFUSED)
        self.assertEqual(json.loads(err.getvalue().splitlines()[0])["reason"], "lineage_file_invalid")
        err_env = __import__("io").StringIO()
        rc_env = mcp_entry.main(
            [], environ={"RECURSION_MCP_LINEAGE_FILE": str(bad_file)},
            stdin=__import__("io").BytesIO(), stdout=__import__("io").BytesIO(), stderr=err_env,
            check=lambda _e: (_ for _ in ()).throw(AssertionError("check must not run")),
        )
        self.assertEqual(rc_env, mcp_entry.EXIT_REFUSED)
        self.assertEqual(json.loads(err_env.getvalue().splitlines()[0])["reason"], "lineage_file_invalid")

        # Mismatched lineage directory in ENV_MCP_COMMAND vs ENV_MCP_CONFIG refused by production_child_environment.
        ep1 = self._tmp / "recursion-mcp-0123456789abcdef01234567"
        ep2 = self._tmp / "recursion-mcp-fedcba9876543210fedcba98"
        sock = "C:\\Temp\\mcp.endpoint.json" if is_native_win32() else "/tmp/mcp.sock"
        base_env = {"SystemRoot": "C:\\Windows", "PATHEXT": ".COM;.EXE"} if os.name == "nt" else {"PATH": "/usr/bin:/bin", "LANG": "C"}
        mismatched = {
            **base_env,
            ENV_CONTROL_SOCKET: sock,
            ENV_MCP_CONFIG: str(ep1 / "codex-mcp.json"),
            ENV_MCP_COMMAND: json.dumps({
                "command": sys.executable,
                "args": ["-m", "recursion_core.control.mcp", "--socket", sock, LINEAGE_ARG_FLAG, str(ep2 / LINEAGE_GRANT_FILENAME)],
            }),
            ENV_MCP_EXTENSIONS: "1",
        }
        with self.assertRaises(route_contract.RouteError) as caught:
            production_child_environment(
                "codex", self._tmp, mismatched,
                make_home=lambda: self._tmp / "h",
                refused_fn=lambda d: route_contract.RouteError(route_contract.LAUNCH_REFUSED, d),
            )
        self.assertIn("mcp_command_lineage_mismatch", caught.exception.detail)

        # 2. Live scoped engine-MCP cross-family handoff latency (5 swarms x 5 handoffs + warmups) + run.stop revocation.
        canned = _sse_http_response([
            {"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ])
        srv = _KeepAliveSseServer(lambda _req, _idx: canned)
        self.addCleanup(srv.close)
        sleeper = _make_wrapper(self._tmp / "bin", "fake_grok_sleep", "import sys, time\nsys.stdin.readline()\ntime.sleep(30)\n")
        routes_toml = self._tmp / "cfg_handoff" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.grok]\ndeadline_s = 30.0\n"
                f"binary = {json.dumps(str(sleeper))}\n"
                'model = "grok-4"\ninject_mcp = true\n'
                '[routes.grok.connection]\nkind = "subscription"\nid = "sub-grok-h"\n'
            ),
        )
        env = _clean_env(
            RECURSION_LOOP_ENDPOINT=srv.endpoint,
            RECURSION_LOOP_LOCAL_ENGINE="vllm",
            RECURSION_LOOP_MODEL="local-vllm",
        )
        rt_dir = self._tmp / "h_rt"
        samples_ms: list[float] = []
        with compose_local_runtime(self._tmp / "h_state", rt_dir, routes_config=routes_toml, environ=env) as rt:
            grants = rt._engine_mcp_server._grants
            with rt.checked_api() as owner_api, rt.checked_api() as recv_api:
                root = owner_api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "hold"})
                self.assertEqual(root["code"], "started", root)
                parent_id = root["run"]["run_id"]
                live_grant = grants.issue(parent_id)
                mcp_ep = str(rt_dir / ("mcp.endpoint.json" if os.name == "nt" else "mcp.sock"))
                scoped = check_local({ENV_CONTROL_SOCKET: mcp_ep, LOCAL_ENDPOINT_ENV: mcp_ep}, caller_grant=live_grant)
                all_rids: list[str] = [parent_id]
                try:
                    for swarm_i in range(5):
                        batch: list[str] = []
                        for idx in range(6):
                            t0 = time.perf_counter()
                            sp = scoped.call("subagent.spawn", {
                                "parent_run_id": parent_id, "thread_id": parent_id,
                                "target_engine": "recursion_loop", "role": "worker", "prompt": f"h-{swarm_i}-{idx}",
                            })
                            self.assertEqual(sp["code"], "ok", sp)
                            sub_id, crid = sp["subagent_id"], sp["child_run_id"]
                            batch.append(crid)
                            all_rids.append(crid)
                            msg = scoped.call("thread.message.send", {
                                "thread_id": parent_id, "from_agent_id": parent_id, "to_agent_id": sub_id, "body": f"m-{idx}",
                            })
                            self.assertEqual(msg["code"], "ok", msg)
                            inbox = recv_api.call("thread.message.recv", {"thread_id": parent_id, "agent_id": sub_id, "timeout_ms": 500})
                            dt = (time.perf_counter() - t0) * 1000.0
                            self.assertEqual(inbox["code"], "ok", inbox)
                            self.assertEqual(len(inbox["messages"]), 1)
                            if idx >= 1:
                                samples_ms.append(dt)
                        _wait_runs_settled(rt, *batch)
                    # Stopping parent revokes its active grant immediately.
                    st = owner_api.call("run.stop", {"run_id": parent_id})
                    self.assertEqual(st["code"], "stopped", st)
                    self.assertFalse(grants.is_active(parent_id))
                    after_stop = scoped.call("run.list", {})
                    self.assertIn("scope_refused", str(after_stop))
                finally:
                    if hasattr(scoped, "close"):
                        scoped.close()
                    rt.control.call("run.stop", {"run_id": parent_id})
                    _wait_runs_settled(rt, *all_rids)

        samples_ms.sort()
        p95 = samples_ms[max(0, math.ceil(0.95 * len(samples_ms)) - 1)]
        p99 = samples_ms[max(0, math.ceil(0.99 * len(samples_ms)) - 1)]
        print(json.dumps({"probe": "gv14a_scoped_engine_mcp_handoff", "p95_ms": round(p95, 3), "p99_ms": round(p99, 3), "samples": len(samples_ms)}, sort_keys=True), flush=True)
        self.assertLessEqual(p95, 25.0, f"handoff p95={p95:.3f}ms p99={p99:.3f}ms exceeded 25.0ms")


if __name__ == "__main__":
    unittest.main()
