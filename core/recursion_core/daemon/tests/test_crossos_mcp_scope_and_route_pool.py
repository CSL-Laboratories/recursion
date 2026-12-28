"""Tests for cross-OS engine MCP grant scope, peer admission, and route worker pool locks."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_mcp_scope as mcp_scope
from recursion_core.daemon import _crossos_routes as routes
from recursion_core.daemon import _mcp_endpoint as endpoint
from recursion_core.daemon._in_process_launcher import InProcessHandle
from recursion_core.daemon._mcp_grants import RunCallerGrantStore
from recursion_core.daemon._run_context import RunContext
from recursion_core.daemon.control_adapter import _wire_size
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


class _StrSubclass(str):
    pass


class _RecordingControl:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, int]] = []

    def _answer(self, method, params, reserved, _caller):
        payload = dict(params or {})
        self.calls.append((method, payload, reserved))
        return {"code": "ok", "method": method, "params": payload}


class ScopedMcpGrantScopeTests(unittest.TestCase):
    _NON_LIVENESS_METHODS = (
        "ext.codemode.run",
        "ext.plugin.call",
        "ext.computer_use",
        "ext.mcp.call",
        "ext.host.persistence",
        "ext.tools.list",
        "subagent.spawn",
        "subagent.await",
        "thread.agents.list",
        "thread.message.send",
        "run.start",
        "run.stop",
        "run.status",
        "route.list",
        "plugin.list",
        "plugin.status",
    )

    def test_grantless_requests_refuse_all_non_liveness_methods(self) -> None:
        for with_grants in (True, False):
            control = _RecordingControl()
            grants = RunCallerGrantStore() if with_grants else None
            api = routes._ScopedMcpAPI(control, grants=grants)
            expected_detail = "caller_grant_required" if with_grants else "caller_lineage_unavailable"

            for method in self._NON_LIVENESS_METHODS:
                wire = api.handle({"op": "control", "method": method, "params": {"run_id": "run-victim"}}, None)
                self.assertFalse(wire["ok"], (with_grants, method, wire))
                self.assertEqual(wire["error"]["code"], "scope_refused", (with_grants, method, wire))
                self.assertEqual(wire["error"]["detail"], expected_detail, (with_grants, method, wire))

                direct = api.call(method, {"run_id": "run-victim"})
                self.assertEqual(direct["code"], "scope_refused", (with_grants, method, direct))
                self.assertEqual(direct["detail"], expected_detail, (with_grants, method, direct))

            self.assertEqual(control.calls, [])

    def test_explicit_null_invalid_or_revoked_grant_refused_even_for_run_list(self) -> None:
        control = _RecordingControl()
        grants = RunCallerGrantStore()
        revoked = grants.issue("run-revoked")
        grants.revoke("run-revoked")
        api = routes._ScopedMcpAPI(control, grants=grants)

        for bad_grant in (None, "", "not-a-grant", 123, revoked):
            reply = api.handle(
                {"op": "control", "method": "run.list", "params": {}, "caller_grant": bad_grant},
                None,
            )
            self.assertFalse(reply["ok"], (bad_grant, reply))
            self.assertEqual(reply["error"]["code"], "scope_refused")
            self.assertEqual(reply["error"]["detail"], "caller_grant_invalid_or_revoked")
        self.assertEqual(control.calls, [])

    def test_active_grant_enforces_lineage_and_revocation_on_ext_methods(self) -> None:
        control = _RecordingControl()
        grants = RunCallerGrantStore()
        api = routes._ScopedMcpAPI(control, grants=grants)
        tok = grants.issue("run-parent")
        api._lineage.record_child("run-parent", "run-child")

        for method in ("ext.codemode.run", "ext.plugin.call", "ext.computer_use"):
            foreign = api.handle(
                {"op": "control", "method": method, "params": {"run_id": "run-victim"}, "caller_grant": tok},
                None,
            )
            self.assertTrue(foreign["ok"], foreign)
            self.assertEqual(foreign["result"]["code"], "scope_refused", foreign)
            self.assertEqual(foreign["result"]["detail"], "run_id_outside_caller_lineage", foreign)

            own = api.handle(
                {"op": "control", "method": method, "params": {"run_id": "run-parent"}, "caller_grant": tok},
                None,
            )
            self.assertTrue(own["ok"], own)
            self.assertEqual(own["result"]["code"], "ok", own)

            child = api.handle(
                {"op": "control", "method": method, "params": {"run_id": "run-child"}, "caller_grant": tok},
                None,
            )
            self.assertTrue(child["ok"], child)
            self.assertEqual(child["result"]["code"], "ok", child)

        self.assertEqual(len(control.calls), 6)
        grants.revoke("run-parent")
        after_revoke = api.handle(
            {"op": "control", "method": "ext.codemode.run", "params": {"run_id": "run-parent"}, "caller_grant": tok},
            None,
        )
        self.assertFalse(after_revoke["ok"])
        self.assertEqual(after_revoke["error"]["detail"], "caller_grant_invalid_or_revoked")

    def test_grantless_run_list_accounts_for_wire_id_reserved_bytes(self) -> None:
        control = _RecordingControl()
        api = routes._ScopedMcpAPI(control, grants=RunCallerGrantStore())
        req_id = "req-123456789"
        expected_reserved = _wire_size(req_id) + len(',"id":')

        reply = api.handle({"op": "control", "id": req_id, "method": "run.list", "params": {"limit": 1}}, None)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["result"]["code"], "ok")
        self.assertEqual(len(control.calls), 1)
        self.assertEqual(control.calls[0], ("run.list", {"limit": 1}, expected_reserved))

    def test_rejects_subclass_op_method_and_non_dict_params(self) -> None:
        control = _RecordingControl()
        api = routes._ScopedMcpAPI(control, grants=RunCallerGrantStore())

        bad_op = api.handle({"op": _StrSubclass("control"), "method": "run.list", "params": {}}, None)
        self.assertFalse(bad_op["ok"])
        self.assertEqual(bad_op["error"]["code"], "scope_refused")

        bad_method = api.handle({"op": "control", "method": _StrSubclass("run.list"), "params": {}}, None)
        self.assertFalse(bad_method["ok"])
        self.assertEqual(bad_method["error"]["code"], "request_invalid")

        bad_params = api.handle({"op": "control", "method": "run.list", "params": ["not-a-dict"]}, None)
        self.assertFalse(bad_params["ok"])
        self.assertEqual(bad_params["error"]["code"], "request_invalid")

        direct_sub = api.call(_StrSubclass("run.list"), {})
        self.assertEqual(direct_sub["code"], "scope_refused")
        self.assertEqual(api.call("run.list", ["bad"])["code"], "request_invalid")

        grants = api._grants
        assert grants is not None
        grants.issue("run-a")
        call_as_sub = api.call_as("run-a", _StrSubclass("run.list"), {})
        self.assertEqual(call_as_sub["code"], "scope_refused")
        self.assertEqual(api.call_as("run-a", "run.list", ["bad"])["code"], "request_invalid")
        self.assertEqual(control.calls, [])


class PeerAdmissionTests(unittest.TestCase):
    def test_same_uid_peer_admission_checks_exact_int_uid(self) -> None:
        expected = os.geteuid() if hasattr(os, "geteuid") else 0
        self.assertTrue(mcp_scope._admit_same_uid_peer(SimpleNamespace(uid=expected)))
        self.assertFalse(mcp_scope._admit_same_uid_peer(SimpleNamespace(uid=expected + 1)))
        self.assertFalse(mcp_scope._admit_same_uid_peer(SimpleNamespace(uid=None)))
        self.assertFalse(mcp_scope._admit_same_uid_peer(SimpleNamespace(uid=True)))
        self.assertFalse(mcp_scope._admit_same_uid_peer(SimpleNamespace()))

    def test_build_engine_mcp_admit_selects_platform_callback(self) -> None:
        with mock.patch.object(mcp_scope.sys, "platform", "linux"):
            self.assertIs(mcp_scope._build_engine_mcp_admit(), endpoint.admit_engine_mcp_peer)
        with mock.patch.object(mcp_scope.sys, "platform", "win32"):
            self.assertIs(mcp_scope._build_engine_mcp_admit(), mcp_scope._admit_same_uid_peer)
        with mock.patch.object(mcp_scope.sys, "platform", "darwin"):
            self.assertIs(mcp_scope._build_engine_mcp_admit(), mcp_scope._admit_same_uid_peer)

    def test_handle_enforces_peer_uid_and_linux_cgroup_lineage(self) -> None:
        control = _RecordingControl()
        grants = RunCallerGrantStore()
        api = routes._ScopedMcpAPI(control, grants=grants)
        expected = os.geteuid() if hasattr(os, "geteuid") else 0

        missing_peer_err = api.handle({"op": "control", "method": "run.list", "params": {}}, SimpleNamespace(peer=None))
        self.assertFalse(missing_peer_err["ok"])
        self.assertEqual(missing_peer_err["error"]["detail"], "peer_credentials_missing")

        bad_uid_conn = SimpleNamespace(peer=SimpleNamespace(uid=expected + 1, pid=4242))
        uid_err = api.handle({"op": "control", "method": "run.list", "params": {}}, bad_uid_conn)
        self.assertFalse(uid_err["ok"])
        self.assertEqual(uid_err["error"]["detail"], "peer_uid_mismatch")

        tok_other = grants.issue("run-other")
        tok_self = grants.issue("run-self")
        conn = SimpleNamespace(peer=SimpleNamespace(uid=expected, pid=4242), state={"transport": "unix"})

        with mock.patch.object(mcp_scope.sys, "platform", "linux"):
            with mock.patch.object(endpoint, "_read_proc_cgroup", side_effect=endpoint.PeerCgroupUnreadable("denied")):
                cg_err = api.handle({"op": "control", "method": "run.list", "params": {}}, conn)
                self.assertFalse(cg_err["ok"])
                self.assertEqual(cg_err["error"]["detail"], "peer_cgroup_unreadable")

            self_cg = "0::/user.slice/recursion-run-run-self.service\n"
            with mock.patch.object(endpoint, "_read_proc_cgroup", return_value=self_cg):
                mismatch = api.handle(
                    {"op": "control", "method": "run.list", "params": {}, "caller_grant": tok_other},
                    conn,
                )
                self.assertFalse(mismatch["ok"])
                self.assertEqual(mismatch["error"]["detail"], "caller_grant_cgroup_mismatch")

                matched = api.handle(
                    {"op": "control", "method": "run.list", "params": {}, "caller_grant": tok_self},
                    conn,
                )
                self.assertTrue(matched["ok"], matched)

                grants.revoke("run-self")
                revoked_anon = api.handle({"op": "control", "method": "run.list", "params": {}}, conn)
                self.assertFalse(revoked_anon["ok"])
                self.assertEqual(revoked_anon["error"]["detail"], "caller_grant_revoked")

    def test_crossos_routes_import_keeps_mcp_endpoint_unloaded(self) -> None:
        env = dict(os.environ)
        core_dir = str(Path(__file__).resolve().parents[3])
        env["PYTHONPATH"] = os.pathsep.join(p for p in (core_dir, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                (
                    "import sys; "
                    "import recursion_core.daemon._crossos_routes as r; "
                    "assert 'recursion_core.daemon._mcp_endpoint' not in sys.modules; "
                    "assert 'typing' not in sys.modules; "
                    "assert hasattr(r, '_ScopedMcpAPI')"
                ),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

    def test_build_crossos_route_starter_wires_admit_on_lazy_mcp_server(self) -> None:
        captured_kwargs: dict[str, object] = {}

        class _FakeServer:
            def __init__(self, directory, handler, **kwargs) -> None:
                captured_kwargs.update(kwargs)
                self.path = os.path.join(os.fspath(directory), str(kwargs.get("name", "mcp.sock")))

            def start(self) -> None:
                pass

            def close(self) -> None:
                pass

        with tempfile.TemporaryDirectory(prefix="mcp-admit-") as td:
            root = Path(td)
            state_dir, runtime_dir = root / "state", root / "runtime"
            state_dir.mkdir()
            runtime_dir.mkdir()
            hooks = SimpleNamespace(engines=SimpleNamespace(items=lambda: [("recursion_loop", None)]))
            daemon = SimpleNamespace(manager=SimpleNamespace())
            starter = SimpleNamespace(record_result_and_notify=lambda *_a: None)
            control = SimpleNamespace(add_run_observer=lambda *_a: None)
            with mock.patch.object(routes, "LocalControlServer", _FakeServer):
                route_starter, mcp_server = routes.build_crossos_route_starter(
                    state_dir=state_dir,
                    runtime_dir=runtime_dir,
                    routes={},
                    routes_config=None,
                    environ={},
                    credentials=None,
                    hooks=hooks,
                    daemon=daemon,
                    kill_tree=None,
                    reconciler=None,
                    starter=starter,
                    control=control,
                    clock=time.monotonic,
                    control_socket=str(runtime_dir / "control.sock"),
                )
                try:
                    self.assertEqual(captured_kwargs, {})
                    mcp_server.ensure_started()
                    admit = captured_kwargs.get("admit")
                    self.assertTrue(callable(admit), captured_kwargs)
                finally:
                    mcp_server.close()
                    route_starter.close()


class RouteWorkerPoolAndStarterLockTests(unittest.TestCase):
    def test_timeout_vs_submit_drains_stale_permit_without_killing_worker(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=2, idle_timeout_s=5.0)
        self.addCleanup(pool.close)
        slot = routes._WorkerSlot()
        real_sem = slot.wake
        second_done = threading.Event()
        third_done = threading.Event()
        tids: list[int] = []
        events: list[object] = []
        race_injected = False

        class _RacySemaphore:
            def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
                nonlocal race_injected
                if timeout is not None and not race_injected:
                    race_injected = True
                    events.append("timeout_race")
                    # Simulate acquire timing out just before submit() assigns a task and releases wake.
                    pool.submit(_second)
                    return False
                if timeout is not None:
                    return real_sem.acquire(timeout=timeout)
                drained = real_sem.acquire(blocking=blocking)
                if blocking is False:
                    events.append(("drain", drained))
                return drained

            def release(self) -> None:
                real_sem.release()

        def _first() -> None:
            tids.append(threading.get_ident())

        def _second() -> None:
            events.append("second_run")
            tids.append(threading.get_ident())
            second_done.set()

        def _third() -> None:
            tids.append(threading.get_ident())
            third_done.set()

        slot.wake = _RacySemaphore()
        with mock.patch.object(routes, "_WorkerSlot", return_value=slot):
            pool.submit(_first)
            self.assertTrue(second_done.wait(timeout=3.0))
            deadline = time.monotonic() + 2.0
            while len(pool._idle) != 1 and time.monotonic() < deadline:
                time.sleep(0.005)
            # Nonblocking drain must consume the leftover permit before the second task runs.
            self.assertIn(("drain", True), events, events)
            self.assertLess(events.index(("drain", True)), events.index("second_run"), events)
            self.assertEqual(len(pool._idle), 1)
            self.assertFalse(real_sem.acquire(blocking=False))
            pool.submit(_third)
            self.assertTrue(third_done.wait(timeout=3.0))

        self.assertEqual(len(tids), 3)
        self.assertEqual(len(set(tids)), 1, tids)

    def test_task_exception_does_not_terminate_warm_worker(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=1, idle_timeout_s=5.0)
        self.addCleanup(pool.close)
        first_tid: list[int] = []
        second_tid: list[int] = []
        done = threading.Event()

        def _boom() -> None:
            first_tid.append(threading.get_ident())
            raise RuntimeError("transient_worker_error")

        def _ok() -> None:
            second_tid.append(threading.get_ident())
            done.set()

        with mock.patch.object(routes.log, "exception") as log_exc:
            pool.submit(_boom)
            deadline = time.monotonic() + 2.0
            while (not first_tid or len(pool._idle) != 1) and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(len(pool._idle), 1)
            pool.submit(_ok)
            self.assertTrue(done.wait(timeout=3.0))
            log_exc.assert_called_once()

        self.assertEqual(first_tid, second_tid)

    def test_wake_acquire_exception_before_submit_removes_slot_from_idle_list(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=1, idle_timeout_s=5.0)
        self.addCleanup(pool.close)
        slot = routes._WorkerSlot()
        slot.wake = SimpleNamespace(
            acquire=mock.Mock(side_effect=KeyboardInterrupt("abort")),
            release=lambda: None,
        )
        with mock.patch.object(routes, "_WorkerSlot", return_value=slot):
            with self.assertRaises(KeyboardInterrupt):
                pool._run(lambda: None, ())
        self.assertIsNone(slot.task)
        self.assertEqual(pool._idle, [])

    def test_wake_acquire_exception_after_submit_executes_accepted_task_once(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=1, idle_timeout_s=5.0)
        self.addCleanup(pool.close)
        slot = routes._WorkerSlot()
        real_sem = slot.wake
        executed: list[str] = []

        class _InterruptAfterAssign:
            def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
                pool.submit(executed.append, "accepted")
                # Consume real permit as if wake returned just as an interrupt was delivered.
                real_sem.acquire(blocking=False)
                raise InterruptedError("interrupted_on_wake")

            def release(self) -> None:
                real_sem.release()

        slot.wake = _InterruptAfterAssign()
        with mock.patch.object(routes, "_WorkerSlot", return_value=slot):
            with self.assertRaises(InterruptedError):
                pool._run(executed.append, ("first",))
        self.assertEqual(executed, ["first", "accepted"])
        self.assertIsNone(slot.task)
        self.assertEqual(pool._idle, [])

        after_done = threading.Event()
        pool.submit(after_done.set)
        self.assertTrue(after_done.wait(timeout=3.0))

    def test_wake_acquire_drain_exception_still_executes_accepted_task_once(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=1, idle_timeout_s=5.0)
        self.addCleanup(pool.close)
        slot = routes._WorkerSlot()
        executed: list[str] = []

        class _InterruptOnDrain:
            def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
                if timeout is not None:
                    pool.submit(executed.append, "accepted_after_timeout")
                    return False
                raise InterruptedError("interrupted_on_drain")

            def release(self) -> None:
                pass

        slot.wake = _InterruptOnDrain()
        with mock.patch.object(routes, "_WorkerSlot", return_value=slot):
            with self.assertRaises(InterruptedError):
                pool._run(executed.append, ("first",))
        self.assertEqual(executed, ["first", "accepted_after_timeout"])
        self.assertIsNone(slot.task)
        self.assertEqual(pool._idle, [])

    def test_worker_pool_concurrent_stress_timeout_reuse_and_close(self) -> None:
        pool = routes._RouteWorkerPool(max_idle=4, idle_timeout_s=0.002)
        total = 320
        done_lock = threading.Lock()
        done_count = 0
        all_done = threading.Event()

        def _work() -> None:
            nonlocal done_count
            with done_lock:
                done_count += 1
                if done_count == total:
                    all_done.set()

        barrier = threading.Barrier(16)
        errors: list[BaseException] = []

        def _submitter() -> None:
            try:
                barrier.wait(timeout=5.0)
                for _ in range(total // 16):
                    pool.submit(_work)
                    time.sleep(0.0005)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=_submitter) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
        self.assertEqual(errors, [])
        self.assertTrue(all_done.wait(timeout=10.0), f"done={done_count}/{total}")
        pool.close()
        with self.assertRaises(RuntimeError):
            pool.submit(_work)

    def test_inproc_publishing_lock_consistency_under_concurrent_transitions(self) -> None:
        class _TrackingLock:
            def __init__(self) -> None:
                self._inner = threading.Lock()
                self._owner: int | None = None

            def __enter__(self) -> _TrackingLock:
                self._inner.acquire()
                self._owner = threading.get_ident()
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                self._owner = None
                self._inner.release()

            def held_by_current(self) -> bool:
                return self._owner == threading.get_ident()

        class _LockCheckedCtx(RunContext):
            def __init__(self, run_id: str, lock: _TrackingLock, record: list[tuple[str, bool]]) -> None:
                object.__setattr__(self, "_check_lock", None)
                object.__setattr__(self, "_check_record", record)
                super().__init__(run_id)
                object.__setattr__(self, "_check_lock", lock)

            def __getattribute__(self, name: str):
                if name == "_publish_failed_marked":
                    lock = object.__getattribute__(self, "_check_lock")
                    if lock is not None:
                        object.__getattribute__(self, "_check_record").append(("read_failed", lock.held_by_current()))
                return super().__getattribute__(name)

            def __setattr__(self, name: str, value) -> None:
                if name == "_publish_failed_marked":
                    lock = object.__getattribute__(self, "_check_lock")
                    if lock is not None:
                        object.__getattribute__(self, "_check_record").append(("write_failed", lock.held_by_current()))
                super().__setattr__(name, value)

        class _LockCheckedHandle(InProcessHandle):
            def __init__(self, run_id: str, lock: _TrackingLock, record: list[tuple[str, bool]]) -> None:
                object.__setattr__(self, "_check_lock", None)
                object.__setattr__(self, "_check_record", record)
                super().__init__(run_id, "recursion_loop")
                object.__setattr__(self, "_check_lock", lock)

            def __getattribute__(self, name: str):
                if name == "_result_written":
                    lock = object.__getattribute__(self, "_check_lock")
                    if lock is not None:
                        object.__getattribute__(self, "_check_record").append(("read_written", lock.held_by_current()))
                return super().__getattribute__(name)

            def __setattr__(self, name: str, value) -> None:
                if name == "_result_written":
                    lock = object.__getattribute__(self, "_check_lock")
                    if lock is not None:
                        object.__getattribute__(self, "_check_record").append(("write_written", lock.held_by_current()))
                super().__setattr__(name, value)

        with tempfile.TemporaryDirectory(prefix="starter-lock-") as td:
            root = Path(td)
            (root / "runs" / "run-race-fail").mkdir(parents=True)
            (root / "runs" / "run-race-ok").mkdir(parents=True)
            launcher = SimpleNamespace(mark_publish_failed=lambda _rid: True)
            starter = routes._CrossOSRouteStarter(
                None, {}, SimpleNamespace(), root, exit_grace_s=0, inproc_launcher=launcher,
            )
            self.addCleanup(starter.close)
            tracked_lock = _TrackingLock()
            starter._lock = tracked_lock
            accesses: list[tuple[str, bool]] = []

            proc_fail = InProcessHandle("run-race-fail", "recursion_loop")
            ctx_fail = _LockCheckedCtx("run-race-fail", tracked_lock, accesses)
            ctx_fail.process = proc_fail
            ctx_fail.cgroup = "/in-process/recursion-run-run-race-fail.service"

            proc_ok = _LockCheckedHandle("run-race-ok", tracked_lock, accesses)
            ctx_ok = RunContext("run-race-ok")
            ctx_ok.process = proc_ok
            ctx_ok.cgroup = "/in-process/recursion-run-run-race-ok.service"
            with starter._lock:
                starter._active["run-race-fail"] = ctx_fail
                starter._active["run-race-ok"] = ctx_ok

            self.assertTrue(starter.is_inproc_publishing("run-race-fail"))
            self.assertTrue(starter.is_inproc_publishing("run-race-ok"))

            stop = threading.Event()
            read_counts = [0] * 8
            monotonic_violations: list[tuple[str, int]] = []
            errors: list[BaseException] = []
            readers: list[threading.Thread] = []

            def _reader(idx: int) -> None:
                seen_fail_false = False
                seen_ok_false = False
                try:
                    while not stop.is_set():
                        pub_fail = starter.is_inproc_publishing("run-race-fail")
                        pub_ok = starter.is_inproc_publishing("run-race-ok")
                        read_counts[idx] += 1
                        if seen_fail_false and pub_fail:
                            monotonic_violations.append(("run-race-fail", idx))
                        if not pub_fail:
                            seen_fail_false = True
                        if seen_ok_false and pub_ok:
                            monotonic_violations.append(("run-race-ok", idx))
                        if not pub_ok:
                            seen_ok_false = True
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            try:
                readers = [threading.Thread(target=_reader, args=(i,)) for i in range(8)]
                for t in readers:
                    t.start()
                time.sleep(0.02)
                starter._on_result_publish_failed("run-race-fail")
                self.assertFalse(starter.is_inproc_publishing("run-race-fail"))
                with starter._lock:
                    self.assertTrue(ctx_fail._publish_failed_marked)

                self.assertTrue(starter._record_result("run-race-ok", {"status": "ok", "text": "done"}))
                self.assertFalse(starter.is_inproc_publishing("run-race-ok"))
                with starter._lock:
                    self.assertTrue(proc_ok._result_written)
            finally:
                stop.set()
                for t in readers:
                    if t.ident is not None:
                        t.join(timeout=5.0)

            for t in readers:
                self.assertFalse(t.is_alive(), f"reader thread {t.name} did not exit")
            self.assertEqual(errors, [])
            self.assertEqual(monotonic_violations, [])
            self.assertTrue(all(c > 0 for c in read_counts), read_counts)
            self.assertIn(("write_failed", True), accesses)
            self.assertIn(("write_written", True), accesses)
            unlocked = [kind for kind, held in accesses if not held]
            self.assertEqual(unlocked, [], f"unlocked publication flag accesses: {unlocked[:10]}")


if __name__ == "__main__":
    unittest.main()
