"""GV-28 daemon startup, durable transitions, lazy records and deferred work."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import time
import unittest
import zlib
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.events import db as events_db
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos.persistence import is_native_win32, persistence_for

CORE = Path(__file__).resolve().parents[3]
SIMULATED_WINDOWS = os.name == "nt" and not is_native_win32()
NATIVE = unittest.skipIf(SIMULATED_WINDOWS, "requires native OS services")


def _isolated(code, *args, prelude=""):
    if SIMULATED_WINDOWS:
        raise unittest.SkipTest("an isolated child would lose the Windows simulation")
    cmd = [sys.executable, "-I", "-S", "-B"]
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        cmd.extend(("-X", "gil=0"))
    body = "import sys\nsys.path.insert(0, sys.argv[1])\n" + prelude + textwrap.dedent(code)
    keys = ("PATH", "HOME", "SYSTEMROOT", "LOCALAPPDATA", "USERPROFILE", "TEMP", "TMP", "TMPDIR")
    env = {k: os.environ[k] for k in keys if k in os.environ}
    # Python 3.14 preloads linecache for -c before the first line of user code.
    with tempfile.TemporaryDirectory(prefix="gv28-") as tmp:
        script = Path(tmp) / "probe.py"
        script.write_text(body, encoding="ascii", newline="\n")
        child = subprocess.run([*cmd, str(script), str(CORE), *args], env=env,
                               capture_output=True, text=True, timeout=60)
    if child.returncode:
        raise AssertionError(f"child exited {child.returncode}\n{child.stdout}{child.stderr}")


class ShardCheckTests(unittest.TestCase):
    def test_share_3(self):
        relative = Path(__file__).resolve().relative_to(CORE).as_posix()
        self.assertEqual(zlib.crc32(relative.encode("utf-8")) % 6, 3)


class StartupTests(unittest.TestCase):
    def test_gc_active_at_runtime_import_and_restored_on_cli_error(self):
        _isolated("""
            import gc
            from recursion_core import _entrypoints
            from recursion_core.daemon import _crossos_cli, _win32_qos as qos

            name = "recursion_core.daemon.crossos_runtime"
            assert name not in sys.modules and qos._GC_ACTIVE == 0
            gc.set_threshold(701, 11, 12)
            before = gc.get_threshold()
            seen = []

            class ObserveImport:
                def find_spec(self, fullname, path, target=None):
                    if fullname == name:
                        seen.append(("import", qos._GC_ACTIVE, gc.get_threshold()))

            def fail(*args, **kwargs):
                seen.append(("cli", qos._GC_ACTIVE, gc.get_threshold()))
                raise RuntimeError("cli failed")

            sys.meta_path.insert(0, ObserveImport())
            _crossos_cli.run_local_serve_cli = fail
            try:
                _entrypoints._local_serve(["--once"])
            except RuntimeError as exc:
                assert str(exc) == "cli failed", exc
            else:
                raise AssertionError("CLI failure swallowed")
            assert qos._GC_ACTIVE == 0 and gc.get_threshold() == before
            tuned = seen[0][2]
            assert tuned[0] > before[0], seen
            assert seen == [("import", 1, tuned), ("cli", 1, tuned)], seen
        """)

    def test_compose_acquires_its_own_reference_before_hooks_and_unwinds(self):
        _isolated("""
            import gc
            from recursion_core.daemon import crossos_runtime as rt, _win32_qos as qos

            def state():
                return (qos._GC_ACTIVE, gc.get_threshold(), qos._GIL_ACTIVE,
                        sys.getswitchinterval(), qos._TIMER_ACTIVE)

            before = state()
            qos.enter_daemon_gc_tuning()
            outer = state()
            steps = []

            def enter():
                steps.append("enter")
                return qos.enter_daemon_runtime_tuning()

            def fail(**kwargs):
                steps.append("hooks")
                assert qos._GC_ACTIVE == 2 and gc.get_threshold() == outer[1]
                raise RuntimeError("hooks failed")

            rt.enter_daemon_runtime_tuning = enter
            rt._compose_crossos_hooks = fail
            try:
                rt.compose_local_runtime("state", "runtime")
            except RuntimeError as exc:
                assert str(exc) == "hooks failed", exc
            else:
                raise AssertionError("hook failure swallowed")
            assert steps == ["enter", "hooks"], steps
            assert state() == outer, (state(), outer)
            qos.leave_daemon_gc_tuning()
            assert state() == before, (state(), before)
        """)

    @NATIVE
    def test_cold_local_serve_once(self):
        if events_db.sqlite_wal_affected(sqlite_wal_stub.FOUND):
            self.skipTest("the unstubbed daemon refuses this SQLite WAL version")
        with tempfile.TemporaryDirectory(prefix="gv28-") as root:
            _isolated("""
                from recursion_core import _entrypoints
                root = sys.argv[2]
                rc = _entrypoints.main(["local-serve", "--once", "--state-dir", root + "/state",
                                        "--runtime-dir", root + "/rt", "--config-dir", root + "/config"])
                assert rc == 0, rc
                snapshot = frozenset(sys.modules)
                forbidden = {
                    "dataclasses", "typing", "inspect", "dis", "ast", "tokenize", "linecache", "numbers",
                    "recursion_core.shown_address", "recursion_core.child_env.policy",
                    "recursion_core.routes.claude_code", "recursion_core.routes.codex",
                    "recursion_core.routing", "recursion_core.remote", "recursion_core.plugin_security",
                    "recursion_core.control.client", "recursion_core.control.commands.approval",
                    "recursion_core.daemon._crossos_plugin_host", "recursion_core.daemon._mcp_endpoint",
                }
                if sys.platform.startswith("linux"):
                    forbidden.update(("ctypes", "recursion_core.daemon._local_transport_helpers"))
                assert not snapshot & forbidden, sorted(snapshot & forbidden)
            """, root)

    def test_engine_names_stay_lazy_and_replacements_keep_their_place(self):
        _isolated("""
            from recursion_core.routes.engines import EngineTable
            table = EngineTable()
            names = ("claude_code", "codex")
            modules = {"recursion_core.routes." + name for name in names}
            assert table.names() == names and all(name in table for name in names)
            assert "grok" not in table
            other = EngineTable()
            other.register("grok", dict)
            other.register("claude_code", list, replace=True)
            assert not modules.intersection(sys.modules)
            items = tuple(table.items())
            assert modules.issubset(sys.modules)
            from recursion_core.routes.claude_code import ClaudeCodeAdapter
            from recursion_core.routes.codex import CodexAdapter
            assert items == (("claude_code", ClaudeCodeAdapter), ("codex", CodexAdapter))
            assert other.names() == (*names, "grok")
            assert tuple(other.items()) == (("claude_code", list), ("codex", CodexAdapter), ("grok", dict))
        """)

    def test_positive_real_seconds(self):
        from fractions import Fraction
        from recursion_core.control_transport.unix import _seconds

        self.assertEqual(_seconds("timeout", Fraction(1, 2)), 0.5)
        for bad in (True, False, 0, -1, float("nan"), float("inf")):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                _seconds("timeout", bad)

    @NATIVE
    def test_empty_recovery_uses_one_transaction_unless_a_step_is_custom(self):
        from recursion_core.approvals.queue import ApprovalQueue, rows

        with closing(events_db.FakeStore()) as store:
            queue = ApprovalQueue(clock=lambda: 1_700_000_000.0)
            queue.attach(store)
            with patch.object(store, "transaction", wraps=store.transaction) as tx:
                result = queue.recover()
                self.assertEqual(tx.call_count, 1)
                self.assertFalse(result["running"])
                for key in ("closed", "retired", "expired", "told"):
                    self.assertEqual(result[key], [])
                for obj, name in ((rows, "unresolved_engine"), (rows, "due"), (rows, "unshown"),
                                  (queue, "sweep"), (queue, "_offer_unshown")):
                    with self.subTest(step=name), patch.object(obj, name, wraps=getattr(obj, name)) as step:
                        tx.reset_mock()
                        self.assertEqual(queue.recover(), result)
                        step.assert_called_once()
                        self.assertEqual(tx.call_count, 3)


@NATIVE
class RegistryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv28-")))
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        if is_native_win32():
            verified = persistence_for("win32").verify_state_root(str(self.state), create=True, repair=True)
            self.state = Path(verified.path)

    @staticmethod
    def _start(rid, engine="recursion_loop"):
        key = dict(tenant="t", client_key=rid, engine=engine, prompt_sha256="a" * 64)
        return dict(run_id=rid, tenant="t", engine=engine, state="starting", start_key=key)

    def _registry(self, defer):
        from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry

        registry = self.enterContext(closing(DurableLocalRunRegistry(self.state, defer_ephemeral_runs=defer)))
        conn = registry._conn
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        levels = self.levels = []

        class ObserveCommit:
            def __getattr__(self, name):
                return getattr(conn, name)

            def commit(self):
                if conn.in_transaction:
                    levels.append(conn.execute("PRAGMA synchronous").fetchone()[0])
                return conn.commit()

        registry._conn = ObserveCommit()
        return registry

    def _put(self, registry, record, level):
        self.levels.clear()
        stored = registry.put(record)
        self.assertEqual(self.levels, [level], record)
        self.assertEqual(registry._conn.execute("PRAGMA synchronous").fetchone(), (2,))
        return stored

    def test_strict_keyed_start_is_full(self):
        reg = self._registry(False)
        self._put(reg, self._start("strict"), 2)
        self.assertIs(reg.is_durable_inproc("strict"), True)

    def test_only_keyed_in_process_start_relaxes_and_is_already_durable(self):
        from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry

        reg = self._registry(True)
        start = self._put(reg, self._start("loop"), 1)
        self.assertIs(reg.is_durable_inproc("loop"), True)
        # Open a separate reader before any shutdown drain or later FULL commit.
        with closing(DurableLocalRunRegistry(self.state, defer_ephemeral_runs=True)) as reopened:
            self.assertEqual(reopened.get("loop"), start)
            self.assertEqual(reopened.find_start("t", "loop"), start)
        running = self._put(reg, dict(start, state="running", cgroup="/in-process/recursion-run-loop.service"), 2)
        self.assertIs(reg.is_durable_inproc("loop"), True)
        proof = dict(proof="empty", member_ids=[], generation=running["generation"],
                     cgroup=running["cgroup"], cgroup_marker=running["cgroup_marker"])
        stop = dict(requested=True, outcome="stopped", reason="empty")
        self._put(reg, dict(running, state="stopped", stop=stop, stop_attestation=proof), 2)
        self.assertIs(reg.is_durable_inproc("loop"), False)
        other = self._put(reg, self._start("failed"), 1)
        self._put(reg, dict(other, state="start_failed"), 2)
        self.assertIs(reg.is_durable_inproc("failed"), False)
        self._put(reg, self._start("external", "codex"), 2)

    def test_version_one_schema_matches_both_upserts(self):
        from recursion_core.daemon import _crossos_store as store
        from recursion_core.daemon._ephem_sqlite_flusher import _META_UPSERT, _RUN_UPSERT

        self.assertEqual(store._RUNS_SCHEMA_VERSION, 1)
        runs = ("run_id", "record_json", "updated_at")
        meta = ("run_id", "pid", "process_create_time", "pgid", "cgroup", "observed_json", "result_json",
                "exit_code", "member_pids_json", "updated_at")
        with (closing(sqlite3.connect(":memory:")) as schema,
              closing(store._init_runs_conn(str(self.state / "runs.sqlite3"))) as conn):
            # Check the raw DDL too, before any migration can fill in a missing column.
            schema.executescript(store._RUNS_SCHEMA_SQL)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (store._RUNS_SCHEMA_VERSION,))
            for table, columns, sql, values in (
                ("crossos_runs", runs, _RUN_UPSERT, ("r", "{}", 12.0)),
                ("crossos_run_meta", meta, _META_UPSERT, ("r", 7, "stamp", 8, "cg", "{}", "null", 5, "[]", 13.0)),
            ):
                with self.subTest(table=table):
                    for db in (schema, conn):
                        actual = tuple(row[1] for row in db.execute(f"PRAGMA table_info({table})"))
                        self.assertEqual(actual, columns)
                    conn.execute(sql, values)
                    self.assertEqual(conn.execute(f"SELECT * FROM {table}").fetchone(), values)


class DirectLoopTests(unittest.TestCase):
    def test_default_bridge_is_resolved_during_execution_from_a_snapshot(self):
        _isolated("""
            import time
            from recursion_core.routes.engines import recursion_loop as loop

            class Api:
                def for_run(self, rid):
                    assert rid == "gv28"
                    return self

                def call(self, *args, **kwargs):
                    raise AssertionError("unexpected MCP call")

            module = "recursion_core.routes._mcp_inject"
            socket = "/runtime/engine.sock"
            seen = []

            def run_turn(session, prompt, **kwargs):
                seen.append(session.mcp_bridge)
                return {"code": None}

            loop.DirectLoopSession.run_turn = run_turn
            for wired in (False, True):
                options = dict(mcp_api=Api(), mcp_socket=socket) if wired else {}
                route = dict(model="local", connection=dict(kind="subscription", id="test"))
                if wired:
                    route.update(inject_mcp=True)
                request = dict(request_id="gv28", route=route, prompt="test")
                adapter = loop.RecursionLoopAdapter(None, time.monotonic, None, {},
                                                    endpoint="http://127.0.0.1:1", **options)
                try:
                    early, execute, abort = adapter.prepare_run(request, time.monotonic() + 30)
                    assert early is None and callable(execute) and callable(abort), early
                    assert module not in sys.modules
                    request["route"].update(mcp_api=object(), mcp_socket="/other.sock", inject_mcp=True)
                    result = execute()
                    assert result["code"] is None, result
                    if wired:
                        assert module in sys.modules
                        assert isinstance(seen[-1], sys.modules[module].DirectLoopMcpBridge)
                        assert seen[-1].socket_path == socket and seen[-1].tools
                    else:
                        assert seen == [None] and module not in sys.modules
                finally:
                    adapter.close()
        """)

    def test_unwired_route_request_skips_mcp_endpoint(self):
        _isolated("""
            from recursion_core.daemon.control_adapter import RouteStarter
            route = dict(engine="recursion_loop", model="local", connection=dict(kind="subscription", id="t"))
            entry = {"route": route, "deadline_s": 30}
            starter = RouteStarter(None, {"recursion_loop": entry}, None, ".", environ={})
            starter.configure_mcp(engine_mcp_socket=None, control_socket=None, lineage=None, lineage_provider=None)
            params = dict(engine="recursion_loop", tenant="t", prompt="hi", run_id="run-gv28")
            request, workspace = starter._route_request(params, dict)
            assert request["route"] == route and request["route"] is not route and workspace is None
            assert "recursion_core.daemon._mcp_endpoint" not in sys.modules
        """)

    def _adapter(self, **options):
        from recursion_core.daemon._in_process_launcher import InProcessLoopLauncher
        from recursion_core.routes.engines.recursion_loop import RecursionLoopAdapter

        launcher = InProcessLoopLauncher()
        adapter = RecursionLoopAdapter(launcher, time.monotonic, None, {}, endpoint="http://127.0.0.1:1", **options)
        self.addCleanup(adapter.close)
        return adapter, launcher

    @staticmethod
    def _request(**options):
        route = dict(model="local", connection=dict(kind="subscription", id="test"), **options)
        return dict(request_id="gv28", prompt="test", route=route)

    def test_invalid_options_refused_before_handle_creation(self):
        from recursion_core.routes import contract

        defaults = dict(mcp_api=SimpleNamespace(call=lambda: None), mcp_socket="/runtime/engine.sock")
        for config, options, detail in (
            (defaults, {"inject_mcp": "bad"}, "mcp_inject_flag_invalid"),
            (defaults, {"mcp_extensions": "bad"}, "mcp_extensions_invalid"),
            ({}, {"inject_mcp": True}, "mcp_socket_missing"),
            (defaults, {"mcp_socket": "other.sock"}, "mcp_socket_not_absolute"),
            (defaults, {"mcp_socket": "/runtime/../other.sock"}, "mcp_socket_traversal"),
            (defaults, {"control_socket": "relative.sock"}, "mcp_socket_not_absolute"),
            (defaults, {"mcp_api": object()}, "mcp_api_invalid"),
            ({"mcp_api": object()}, {"inject_mcp": True}, "mcp_api_invalid"),
        ):
            with self.subTest(options=options):
                adapter, launcher = self._adapter(**config)
                result, execute, abort = adapter.prepare_run(self._request(**options), time.monotonic() + 10)
                self.assertEqual((result["code"], result["detail"]), (contract.LAUNCH_REFUSED, detail))
                self.assertEqual((execute, abort, launcher.active_run_ids()), (None, None, ()))

    @NATIVE
    def test_unavailable_socket_overrides_are_checked_synchronously(self):
        from recursion_core.routes import contract

        with tempfile.TemporaryDirectory(prefix="gv28-") as root:
            default = str(Path(root) / "engine.sock")
            override = str(Path(root) / "other.sock")
            for key in ("mcp_socket", "control_socket"):
                with self.subTest(key=key):
                    adapter, launcher = self._adapter(mcp_socket=default)
                    request = self._request(inject_mcp=True, **{key: override})
                    result, execute, abort = adapter.prepare_run(request, time.monotonic() + 10)
                    self.assertEqual(result["code"], contract.LAUNCH_REFUSED)
                    self.assertTrue(result["detail"].startswith("mcp_socket_check_failed:"), result)
                    self.assertEqual((execute, abort, launcher.active_run_ids()), (None, None, ()))

    def test_explicit_socket_override_propagates_bridge_refusal_before_launch(self):
        from recursion_core.routes import _mcp_inject, contract

        # Even a syntactically valid override must go through full admission on the calling thread.
        api = SimpleNamespace(call=lambda: None)
        adapter, launcher = self._adapter(mcp_api=api, mcp_socket="/runtime/engine.sock")
        for key in ("mcp_socket", "control_socket"):
            with self.subTest(key=key):
                request = self._request(inject_mcp=True, **{key: "/runtime/other.sock"})
                error = _mcp_inject.McpInjectionError("override refused")
                with patch.object(_mcp_inject, "build_direct_loop_mcp_bridge", side_effect=error) as build:
                    result, execute, abort = adapter.prepare_run(request, time.monotonic() + 10)
                build.assert_called_once()
                self.assertEqual(build.call_args.kwargs["socket_path"], "/runtime/other.sock")
                self.assertEqual((result["code"], result["detail"]), (contract.LAUNCH_REFUSED, error.detail))
                self.assertEqual((execute, abort, launcher.active_run_ids()), (None, None, ()))

    def test_deferred_error_completes_and_releases_handle(self):
        from recursion_core.routes import _mcp_inject, contract

        adapter, launcher = self._adapter(mcp_api=SimpleNamespace(call=lambda: None), mcp_socket="/runtime/engine.sock")
        error = contract.RouteError(contract.LAUNCH_REFUSED, "bridge unavailable")
        with patch.object(_mcp_inject, "resolve_direct_loop_mcp", side_effect=error) as resolve:
            request = self._request(inject_mcp=True, mcp_socket="/runtime/engine.sock")
            early, execute, _ = adapter.prepare_run(request, time.monotonic() + 10)
            self.assertIsNone(early)
            resolve.assert_not_called()
            handle = launcher.get_active_handle("gv28")
            self.assertIsNone(handle.exit_code)
            result = execute()
            resolve.assert_called_once()
        self.assertEqual((result["code"], result["detail"]), (error.code, error.detail))
        self.assertEqual(handle.exit_code, 1)
        self.assertTrue(handle.closed)
        self.assertEqual(launcher.active_run_ids(), ())


_RECORDS = """
from recursion_core.control._lazy_record import replace_record
from recursion_core.control.hooks import Refusal, Principal, LaunchContext, ServiceContext
from recursion_core.control_transport.handlers import Connection
from recursion_core.control_transport.peercred import PeerCred
from recursion_core.daemon._crossos_registry import CrossOSObservedRow
from recursion_core.daemon._ephem_sqlite_flusher import _FrozenRunJson, _FrozenMetaRow
from recursion_core.daemon._win32_result_publish import RenameCapableTempFile
from recursion_core.win32.paths import Probe

principal = Principal("owner")
peer = PeerCred(11, 12, 13)
conn = Connection(1, peer)
records = (
    Refusal("denied"), principal, LaunchContext({}, None, None, None, "s", "t", "owner", {}, principal),
    ServiceContext(), conn, peer, CrossOSObservedRow("running", "", "unit"),
    _FrozenRunJson("{}"), _FrozenMetaRow(("r", 2)), RenameCapableTempFile(0), Probe(True, False, None, None),
)
for obj in records:
    clone = replace_record(obj)
    assert clone == obj and clone is not obj
assert replace_record(principal, id="other") == Principal("owner", "other")
assert principal.id is None
conn.state["seen"] = True
assert Connection(2, peer).state == {}
assert "dataclasses" not in sys.modules
"""


class LazyRecordTests(unittest.TestCase):
    def test_construction_then_stdlib_reflection_and_round_trips(self):
        _isolated("""
            import copy, dataclasses as dc, pickle
            for obj in records:
                cls = type(obj)
                fields = cls.__dataclass_fields__
                assert dc.is_dataclass(cls) and dc.is_dataclass(obj), cls
                assert fields is obj.__dataclass_fields__
                assert tuple(fields) == tuple(cls.__annotations__), cls
                assert tuple(fields.values()) == dc.fields(obj) == dc.fields(cls)
                assert all(isinstance(f, dc.Field) and f.name == k for k, f in fields.items())
                values = {k: getattr(obj, k) for k in fields}
                expected = {k: dc.asdict(v) if dc.is_dataclass(v) else v for k, v in values.items()}
                assert dc.asdict(obj) == expected, cls
                assert dc.astuple(obj) == tuple(dc.astuple(v) if dc.is_dataclass(v) else v for v in values.values())
                for clone in (dc.replace(obj), copy.copy(obj), copy.deepcopy(obj), pickle.loads(pickle.dumps(obj))):
                    assert type(clone) is cls and clone == obj and clone is not obj, cls
                    assert dc.asdict(clone) == expected, cls
                frozen = cls not in (Connection, ServiceContext)
                assert cls.__dataclass_params__.frozen is frozen
                if frozen:
                    key = next(iter(fields))
                    for op in (lambda: setattr(obj, key, None), lambda: delattr(obj, key)):
                        try:
                            op()
                        except dc.FrozenInstanceError:
                            pass
                        else:
                            raise AssertionError(cls)
                if cls in (_FrozenRunJson, _FrozenMetaRow, RenameCapableTempFile):
                    assert not hasattr(obj, "__dict__"), cls
            assert dc.replace(principal, id="new") == replace_record(principal, id="new")
            assert Connection.__dataclass_fields__["state"].default_factory is dict
            assert copy.copy(conn).state is conn.state and copy.deepcopy(conn).state is not conn.state
            assert not RenameCapableTempFile.__dataclass_fields__["_identity"].init
        """, prelude=_RECORDS)

    def test_concurrent_first_read_publishes_one_field_dict_per_class(self):
        _isolated("""
            import threading
            from concurrent.futures import ThreadPoolExecutor
            barrier = threading.Barrier(8, timeout=15)

            def read(index):
                result = []
                for obj in records:
                    barrier.wait()
                    target = obj if index % 2 else type(obj)
                    fields = target.__dataclass_fields__
                    result.append((fields, tuple(fields.items()), target.__dataclass_params__))
                return result

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(read, range(8)))
            import dataclasses as dc
            for obj, group in zip(records, zip(*results, strict=True), strict=True):
                cls = type(obj)
                for fields, snapshot, params in group:
                    assert type(fields) is dict and fields is cls.__dataclass_fields__, cls
                    assert params is cls.__dataclass_params__
                    assert tuple(k for k, v in snapshot) == tuple(cls.__annotations__)
                    assert all(isinstance(v, dc.Field) and v.name == k and v is fields[k] for k, v in snapshot)
        """, prelude=_RECORDS)


class DeferredFlightTests(unittest.TestCase):
    def test_setter_and_successful_build_cancel_and_clear_timer(self):
        from recursion_core.workspace.hooks import WorkspaceFlightService

        for setter in (True, False):
            with self.subTest(setter=setter):
                svc = WorkspaceFlightService()
                pending = svc._defer_cancel = threading.Event()
                controller = object()
                if setter:
                    svc._flight = controller
                else:
                    with patch.object(svc, "_build_flight", return_value=controller):
                        self.assertIs(svc._ensure_flight(), controller)
                self.assertIs(svc._flight_ctrl, controller)
                self.assertTrue(pending.is_set())
                self.assertIsNone(svc._defer_cancel)

    @NATIVE
    def test_failed_deferred_flush_rearms_and_writes_buffered_start(self):
        from recursion_core.workspace import hooks

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv28-")))
        svc = hooks.WorkspaceFlightService()
        svc.start(SimpleNamespace(state_dir=root))
        self.addCleanup(svc.stop)
        run = dict(run_id="run-gv28", engine="recursion_loop", tenant="t", state="running")
        path = root / "flight" / "bundles" / "run-gv28.json"
        original = svc._ensure_flight
        attempts = []
        retrying, resume = threading.Event(), threading.Event()

        def fail_once():
            attempts.append(svc._defer_cancel)
            if len(attempts) == 1:
                raise OSError("transient flight failure")
            retrying.set()
            if not resume.wait(10):
                raise TimeoutError("retry was never released")
            return original()

        with patch.object(hooks, "_FLIGHT_DEFER_FLUSH_S", 0), patch.object(svc, "_ensure_flight", fail_once):
            svc._on_run_event("run.start", dict(engine="recursion_loop", tenant="t", prompt="hi"),
                              dict(code="started", run=run))
            try:
                self.assertTrue(retrying.wait(10), "no retry after failed flush")
                self.assertEqual(len(svc._pending_flight_events), 1)
                self.assertFalse(path.exists())
                self.assertIsNotNone(attempts[0])
                self.assertIsNot(attempts[0], attempts[1])
                self.assertIs(svc._defer_cancel, attempts[1])
                self.assertFalse(attempts[1].is_set())
                retry_thread = svc._defer_thread
            finally:
                resume.set()
            retry_thread.join(10)
            self.assertFalse(retry_thread.is_alive())
        self.assertEqual(len(attempts), 2)
        self.assertIsNone(svc._defer_cancel)
        self.assertIsNone(svc._defer_thread)
        self.assertEqual(svc._pending_flight_events, [])
        self.assertEqual(svc._pending_flight_bytes, 0)
        self.assertEqual(json.loads(path.read_bytes())["bundle"]["run_id"], run["run_id"])


class EgressParityTests(unittest.TestCase):
    def test_url_grammar_and_refusals(self):
        from recursion_core.child_env import _egress_url as url, policy

        self.assertEqual(url._BASE_URL.pattern, policy._BASE_URL.pattern)
        self.assertEqual(url._BASE_URL.flags, policy._BASE_URL.flags)
        groups = {
            None: ("https://example.test", "HTTP://localhost:1", "https://api.example.test:65535/v1/a..b",
                   "http://[::1]:8080/v1", "https://[2001:db8::1]/", "https://[::ffff:8.8.8.8]"),
            "base_url_userinfo": ("https://u@example.test", "http://a:b@[::1]:80", "https://@host"),
            "base_url_malformed": (
                "", "ftp://host", "https://", "http://host?q=1", "https://host#part", "https://host/\n",
                "http://[:::]", "http://[1:2:3]", "http://[127.0.0.1]", "http://[::1", "http://::1]",
                "http://[fe80::1%zone]", "https://host:0", "https://host:65536", "http://host:100000",
                "http://host:-1", "http://host:", "https://host/..", "http://host/v1/../secret",
            ),
        }
        for expected, urls in groups.items():
            for value in urls:
                with self.subTest(url=value):
                    match = url._BASE_URL.match(value)
                    self.assertEqual(url._base_url_problem(match), expected)
                    self.assertEqual(policy._unsafe_base_url(value), expected)
                    if match:
                        host = match["host"]
                        self.assertEqual(url._bad_bracket_host(host), policy._bad_bracket_host(host))

    def test_alternate_ipv4_forms_are_parsed_consistently_and_refused_before_dns(self):
        from recursion_core.child_env import _egress_url as url, egress_broker as broker, policy

        for host, canonical in (
            ("127.1", "127.0.0.1"), ("127.0.1", "127.0.0.1"), ("2130706433", "127.0.0.1"),
            ("0x7f000001", "127.0.0.1"), ("0x7f.0.0.1", "127.0.0.1"), ("0177.0.0.1", "127.0.0.1"),
            ("0251.0376.0251.0376", "169.254.169.254"), ("0xa9fea9fe", "169.254.169.254"),
            ("0x08080808", "8.8.8.8"),
        ):
            with self.subTest(host=host):
                parsed = url._parse_host_ip(host)
                self.assertEqual(str(parsed), canonical)
                self.assertEqual(policy._host_addresses(host), policy._ip_forms(parsed))
                self.assertIsNone(url._parse_ip(host))
                with self.assertRaises(broker.EgressRefused) as exc:
                    broker.validate_egress("https://" + host, env={})
                self.assertEqual(exc.exception.cause, "host_obfuscated")
        for host in ("example.test", "256.1.1.1", "1.2.3.4.5", "4294967296", "08.0.0.1", "0xgg", "1..2"):
            with self.subTest(host=host):
                self.assertIsNone(url._parse_host_ip(host))
                self.assertEqual(policy._host_addresses(host), set())
                self.assertEqual(url.validate_ip_address(host), "ip_malformed")

    def test_literal_forms_and_https_ssrf_decisions(self):
        from recursion_core.child_env import _egress_url as url, egress_broker as broker, policy

        groups = {
            "ssrf_metadata_refused": ("169.254.169.254", "169.254.170.2", "100.100.100.200",
                                      "fd00:ec2::254", "::ffff:169.254.169.254"),
            "ssrf_link_local_refused": ("169.254.1.2", "fe80::2"),
            "ssrf_cgnat_refused": ("100.64.0.1", "100.127.255.255", "::ffff:100.64.0.1"),
            "ssrf_private_ip_refused": ("10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.2",
                                        "fc00::1", "fd12::1", "::ffff:10.0.0.1"),
            "ssrf_loopback_refused": ("127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"),
            "ssrf_reserved_ip_refused": ("0.0.0.0", "::", "224.0.0.1", "ff02::1", "64:ff9b::808:808",
                                         "64:ff9b:1::1", "::8.8.8.8"),
            None: ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"),
        }
        for cause, hosts in groups.items():
            for host in hosts:
                with self.subTest(host=host):
                    parsed = url._parse_host_ip(host)
                    self.assertEqual(parsed, url._parse_ip(host))
                    self.assertEqual(policy._host_addresses(host), policy._ip_forms(parsed))
                    literal = f"[{host}]" if ":" in host else host
                    self.assertEqual(policy._loopback_host(literal), cause == "ssrf_loopback_refused")
                    self.assertEqual(url.validate_ip_address(literal), cause)
                    target = "https://" + literal
                    rules = broker.EgressPolicy(allowed_https_hosts=frozenset({host}), resolve_dns=False)
                    if cause is None:
                        accepted = broker.validate_egress(target, policy=rules, env={})
                        self.assertEqual(accepted.resolved_ips, (str(parsed),))
                    else:
                        with self.assertRaises(broker.EgressRefused) as exc:
                            broker.validate_egress(target, policy=rules, env={})
                        self.assertEqual(exc.exception.cause, cause)


class FlightFrameTests(unittest.TestCase):
    record = dict(seq=1, turn_id="turn-gv28", kind="turn", at="2026-01-01T00:00:00.000Z",
                  payload={"text": "test"}, refs={})

    def test_omitted_defaults_load_codec_on_first_frame(self):
        _isolated("""
            from recursion_core.events import hooks
            assert "recursion_core.events.turn_codec" not in sys.modules
            frame, digest = hooks.encode_flight_frame(record)
            from recursion_core.events import turn_codec as codec
            assert frame == codec.encode_frame(record, codec.GENESIS, codec=codec.CODEC_ZLIB)
            assert digest == codec.frame_digest(frame)
            assert hooks.decode_flight_frame(frame) == record
        """, prelude=f"record = {self.record!r}\n")

    def test_explicit_none_reaches_codec_and_is_refused(self):
        from recursion_core.events import hooks, turn_codec

        frame, _ = hooks.encode_flight_frame(self.record)
        for key, reason in (("prev_digest", "prev_digest_invalid"), ("codec", "codec_unknown"),
                            ("expected_prev", "predecessor_mismatch")):
            with self.subTest(key=key):
                with self.assertRaises(turn_codec.TurnFrameError) as caught:
                    if key == "expected_prev":
                        hooks.decode_flight_frame(frame, expected_prev=None)
                    else:
                        hooks.encode_flight_frame(self.record, **{key: None})
                self.assertEqual(caught.exception.reason, reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
