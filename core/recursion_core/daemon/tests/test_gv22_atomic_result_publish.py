"""GV-22 regression coverage for result visibility, native publication, worker QoS and GC."""
import ctypes, gc, json, os, sys, tempfile, threading, time, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_daemon, _crossos_routes as routes, _crossos_store as store
from recursion_core.daemon import _win32_qos as qos, _win32_result_publish as publish
from recursion_core.daemon._crossos_registry import CrossOSExitReconciler
from recursion_core.daemon._in_process_launcher import InProcessHandle, _BoundedOutputWriter
from recursion_core.daemon._mcp_grants import RunCallerGrantStore
from recursion_core.daemon.control_adapter import DaemonControl, RouteStarter
from recursion_core.daemon.crossos_runtime import _CrossOSStarter
from recursion_core.daemon.launcher import RunContext
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge, _subagent_outcome_for_run
from recursion_core.sessions.subagents import CrossFamilyOrchestrator
from recursion_core.workspace import hooks as workspace
from recursion_core.workspace._flight_schema import _run_terminal_state

if is_native_win32():
    from recursion_core.win32 import _api as wapi

class RoutePublicationTests(unittest.TestCase):
    rid = "run-gv22"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv22-route-")))
        self.dst = self.root / "runs" / self.rid / "result.json"
        self.dst.parent.mkdir(parents=True)
        self.tmp = self.dst.with_name("result.json.tmp")
        self.grants = RunCallerGrantStore()
        self.token = self.grants.issue(self.rid)
        self.starter = routes._CrossOSRouteStarter(None, {}, SimpleNamespace(), self.root, exit_grace_s=0, grants=self.grants)
        self.addCleanup(self.starter.close)
        self.ctx, self.proc = RunContext(self.rid), InProcessHandle(self.rid, "recursion_loop")
        self.addCleanup(self.proc.close)
        self.ctx.launched(f"/in-process/recursion-run-{self.rid}.service", self.proc)
        self.starter._active[self.rid] = self.ctx
        self.facade = _CrossOSStarter()
        self.facade._route_starter = self.starter
        self.observer, self.forwarded = mock.Mock(), mock.Mock()
        self.facade.add_result_observer(self.forwarded)
        for callback in (self.grants.revoke_result, self.facade.record_result_and_notify, self.observer):
            self.starter.add_result_observer(callback)
        self.result = {"status": "ok", "text": "complete"}

    def _attach_slot(self, mint=True, *, conventional=False):
        if is_native_win32():
            dh = wapi.Api().open_root(str(self.dst.parent))
            create = store._win32_create_result_tmp if conventional else publish.create_rename_capable_slot_tmp
            slot = create(dh) if mint else None
            self.proc._output_writer = _BoundedOutputWriter(pre_minted=(self.dst.parent, dh, slot), keep_dir_handle=True)
            if mint: self.assertIsInstance(slot, int if conventional else publish.RenameCapableTempFile)
            return dh, slot

    def _check_unpublished(self):
        self.assertIs(self.ctx.result, self.result)
        self.assertTrue(self.proc.closed and not self.proc._result_written)
        self.assertEqual(self.proc.take_result_handles(), (None, None))
        for starter in (self.starter, self.facade): self.assertNotIn(self.rid, starter.results)
        self.observer.assert_not_called()
        self.forwarded.assert_not_called()
        self.assertIsNone(self.grants.resolve(self.token))
        self.assertFalse(self.dst.exists() or self.tmp.exists())

    def _fail_route(self, interrupt=None):
        with (mock.patch.object(self.starter, "_record_result", wraps=self.starter._record_result) as record,
              self.assertLogs(routes.log, "ERROR")):
            self.starter._after_route(self.ctx, self.result, interrupt)
        record.assert_called_once_with(self.rid, self.result)
        self.assertIs(self.ctx._publish_ok, False)
        self._check_unpublished()

    def test_write_failure(self):
        detail, hooks, orch = "result_publish_failed", routes.control_hooks.Hooks(), CrossFamilyOrchestrator()
        flight = workspace.install(hooks, workspace.WorkspaceFlightService())
        run = dict(run_id=self.rid, state="running", tenant="t", engine="recursion_loop", start_key={"client_key": "k"})
        self.result = dict(status="error", code="engine_error", text="unpublished")
        daemon, registry = self.starter._daemon, {self.rid: dict(run, result=self.result)}
        daemon.registry = SimpleNamespace(state=mock.Mock())
        control = self.starter._control = DaemonControl(None, registry, daemon, self.starter, self.root, hooks=hooks)
        flight.start(SimpleNamespace(control=control))
        self.addCleanup(flight.stop)
        bridge = DaemonSessionsBridge(orch, control=control)
        seen = mock.Mock(wraps=bridge.on_run_event)
        control.add_run_observer(seen)
        self.addCleanup(control.remove_run_observer, seen)
        root = orch.store.create_session(engine="codex", tenant="t")
        sub = orch.store.register_subagent(parent_run_id=root.session_id, parent_thread_id=root.thread_id,
                                           target_engine=run["engine"], role="worker", prompt="go")
        def start(method, params):
            self.assertEqual(method, "run.start")
            self._fail_route()
            return {"code": "started", "run": run}
        self.enterContext(mock.patch.object(control, "call", start))
        self._attach_slot()
        with (mock.patch.object(store, "_win32_write_all", return_value=False) if is_native_win32()
              else mock.patch.object(os, "write", side_effect=OSError)):
            bridge._call_run_start(tenant="t", engine=run["engine"], prompt="go", client_key="k",
                                   owner=("subagent", sub.subagent_id, "t"))
        daemon.registry.state.assert_called_once_with(self.rid, "terminated", detail)
        seen.assert_called_once()
        view = seen.call_args.args[2]["run"]
        self.assertNotIn("result", view)
        self.assertEqual(bridge._run_states[self.rid], "ended")
        sub = orch.store.get_subagent(sub.subagent_id)
        self.assertEqual((sub.status, sub.result, sub.error), ("failed", None, detail))
        self.assertEqual(_subagent_outcome_for_run(dict(view, output="tail")), ("failed", None, detail))
        self.assertEqual(_run_terminal_state("run.status", {"run": view}), (detail, True))
        for rid in (self.rid, "live", "observed"):
            entry = dict(view if rid == "observed" else run, run_id=rid)
            control._flight_observers.notify("run.start", {}, dict(code="started", run=entry))
            if rid == "live":
                flight._flight.on_run_event("run.status", {}, {"run": dict(view, run_id=rid, result=self.result)})
            bundle = flight._flight._bundles[rid][0]
            finish = bundle.steps[-1]
            self.assertEqual((bundle.outcome, finish.tool, finish.exit_code), ("fail", "daemon.run.finish", 1))
            self.assertEqual(finish.args["terminal_state"], detail)
            self.assertTrue(json.loads(finish.output)["failed"])
            self.assertNotIn("/run/result.json", bundle.boundary.write_set)
            self.assertNotIn("unpublished", repr(bundle))

    def test_rename_failure_on_interrupted_route(self):
        self._attach_slot()
        with (mock.patch.object(store, "rename_temp_handle_in_place", return_value=False) if is_native_win32()
              else mock.patch.object(os, "replace", side_effect=OSError)):
            self._fail_route(KeyboardInterrupt())
        self.assertEqual(self.proc.fenced, ["route_interrupted"])

    def test_bad_json_closes_unused_slot(self):
        self._attach_slot()
        self.result["text"] = object()
        self.starter._inproc_launcher = SimpleNamespace(mark_publish_failed=mock.Mock(return_value=None))
        self._fail_route()
        self.starter._inproc_launcher.mark_publish_failed.assert_called_once_with(self.rid)

    def _drive_interrupted(self):
        with (mock.patch.object(self.starter, "_record_result", wraps=self.starter._record_result) as write,
              self.assertLogs(level="ERROR"), self.assertRaises(KeyboardInterrupt)):
            self.starter._drive_prepared(self.ctx, lambda: self.result)
        write.assert_called_once()

    def test_interrupt_during_publication_never_retries(self):
        s = self.starter
        with (mock.patch.object(routes, "is_native_win32", return_value=False),
              mock.patch.object(os, "replace", side_effect=KeyboardInterrupt),
              mock.patch.object(s, "_on_result_publish_failed", wraps=s._on_result_publish_failed) as failed):
            self._drive_interrupted()
        failed.assert_called_once_with(self.rid)
        self._check_unpublished()

    def test_interrupt_after_publication_notifies_once(self):
        self._attach_slot()
        with mock.patch.object(self.ctx, "finished", wraps=self.ctx.finished, side_effect=[KeyboardInterrupt, mock.DEFAULT]):
            self._drive_interrupted()
        self.assertIs(self.ctx.result, self.result)
        self._check_notified()

    def _check_notified(self):
        self.assertEqual(self.facade.results[self.rid], self.result)
        self.observer.assert_called_once_with(self.rid, self.result)
        self.forwarded.assert_called_once_with(self.rid, self.result)

    def test_interrupt_recovery_rejects_unpublished_result(self):
        self._attach_slot()
        with mock.patch.object(self.starter, "_record_result", side_effect=KeyboardInterrupt), self.assertLogs(level="ERROR"):
            self.starter._after_interrupt(self.ctx, self.result)
        self._check_unpublished()
        self.assertEqual(self.proc.fenced, ["route_interrupted"])

    def test_interrupted_failure_hook_cannot_prevent_settlement(self):
        def revoke_then_interrupt(rid):
            self.grants.revoke(rid)
            raise KeyboardInterrupt
        with (mock.patch.object(self.starter, "_record_result", return_value=False),
              mock.patch.object(self.starter, "_on_result_publish_failed", side_effect=revoke_then_interrupt),
              self.assertLogs(level="ERROR")):
            self.starter._after_interrupt(self.ctx, self.result)
        self._check_unpublished()

    def test_ordinary_routes_retain_memory_fallback(self):
        self.ctx.cgroup = "/external"
        for starter in (self.starter, RouteStarter(None, {}, None, self.root)):
            with self.subTest(starter=type(starter)), self.assertLogs(level="ERROR"):
                self.assertIs(starter._record_result(self.rid, object()), False)
                self.assertIn(self.rid, starter.results)
                self.assertFalse(self.tmp.exists())
        self.assertTrue(self.facade.has_recorded_result(self.rid))
        self.assertFalse(self.facade.claim_result(self.rid, {}))

    def _check_fallback(self):
        self.assertFalse(self.ctx._publish_ok)
        self.assertEqual(self.starter.results[self.rid], self.result)
        self._check_notified()

    def test_ordinary_write_error_reaches_facade(self):
        f, rid, meta = self.facade, self.rid, {"observed": {"state": "running"}}
        self.ctx.cgroup, self.result = "/external", dict(status="error", code="engine_error", text="original")
        reg = SimpleNamespace(get=lambda _: {"state": "running"}, get_meta=lambda _: meta,
                              save_observation=lambda _, **fields: meta.update(fields))
        f.set_reconciler(CrossOSExitReconciler(reg, mock.Mock(_lock=threading.Lock(), _runs={}), f))
        self.starter._active.clear()
        def finish_route(_, run_id, fallback, **kwargs):
            self.starter._active[run_id] = self.ctx
            with mock.patch.object(os, "fsync", side_effect=OSError), self.assertLogs(level="ERROR"):
                self.starter._after_route(self.ctx, self.result, None)
            self.starter._active.pop(run_id, None)
            return fallback
        with mock.patch.object(_crossos_daemon, "enrich_natural_exit_result", finish_route):
            f._reconciler._record_natural_exit(rid, self.ctx.cgroup, 0)
        f.record_result_and_notify(rid, {"status": "ok"})
        self._check_fallback()
        self.assertEqual((meta["result"], meta["exit_code"]), (self.result, 0))

    def test_metadata_failure_still_notifies(self):
        f, reg = self.facade, mock.Mock()
        f.set_reconciler(SimpleNamespace(_registry=reg))
        f._revoke_grant = mock.Mock(side_effect=RuntimeError)
        for method in ("save_observation", "persist_in_process_result"):
            f._daemon_registry = reg if method == "persist_in_process_result" else None
            getattr(reg, method).side_effect = OSError
            with self.subTest(method=method), self.assertLogs(level="WARNING"):
                f.record_result_and_notify(method, self.result)
                getattr(reg, method).assert_called_once()
                self.forwarded.assert_called_once_with(method, self.result)
                self.assertEqual(f.results[method], self.result)
                self.forwarded.reset_mock()

    def test_interrupted_delivery_retries_original_result(self):
        f, rid = self.facade, self.rid
        for error in (RuntimeError, KeyboardInterrupt):
            with mock.patch.object(f._result_observers, "notify", side_effect=error), self.assertRaises(error):
                f.record_result_and_notify(rid, self.result)
            self.assertNotIn(rid, f._notifying_results | f._notified_results)
        f.record_result_and_notify(rid, {})
        self.forwarded.assert_called_once_with(rid, self.result)

    def test_inproc_publishing(self):
        for proc, written, expected in ((self.proc, False, True), (self.proc, True, False), (object(), False, False)):
            self.ctx.process, self.proc._result_written = proc, written
            for starter in (self.starter, self.facade):
                self.assertIs(starter.is_inproc_publishing(self.rid), expected)
                self.assertFalse(starter.is_inproc_publishing("inactive"))

    def _start_inproc(self, lookup):
        s = self.starter
        s._active.clear()
        s._daemon._registry = SimpleNamespace(is_durable_inproc=lookup)
        s._routes["recursion_loop"] = {"deadline_s": 1, "route": {"engine": "recursion_loop"}}
        with mock.patch.object(s._worker_pool, "submit", lambda _, ctx, req: ctx.launched(self.ctx.cgroup, self.proc)):
            s._start_in_process(dict(run_id=self.rid, tenant="t", engine="recursion_loop", prompt="go"))
        self.ctx = s._active[self.rid]

    def test_lookup_error_fails_closed(self):
        self._start_inproc(mock.Mock(side_effect=RuntimeError))
        self.assertIs(self.ctx._inproc_durable, False)
        with self._publication_window(ok=False):
            self._fail_route()
            self.assertFalse(routes._win32_atomic_write_result_rel.call_args.kwargs["publish_hardlink"])

    def test_durable_fallback_after_stop_pending(self):
        s, durable = self.starter, {self.rid}
        self._start_inproc(durable.__contains__)
        durable.clear()
        with self._publication_window(ok=False), self.assertLogs(routes.log, "ERROR"):
            s._after_route(self.ctx, self.result, None)
            self.assertTrue(routes._win32_atomic_write_result_rel.call_args.kwargs["publish_hardlink"])
            routes._win32_atomic_write_result.assert_not_called()
        self._check_fallback()

    def test_success_notifies_only_after_readable_publication(self):
        self._attach_slot()
        observed = []
        self.starter.add_result_observer(lambda *_: observed.append((self.proc._result_written, self.dst.read_bytes())))
        self.starter._after_route(self.ctx, self.result, None)
        self.assertEqual(observed, [(True, json.dumps(self.result, sort_keys=True).encode())])
        self._check_notified()
        self.assertTrue(self.proc.closed)
        self.assertFalse(self.tmp.exists())

    @contextmanager
    def _publication_window(self, *, ok=True, dir_closed=True, fallback=False):
        events = []
        pool = SimpleNamespace(begin_publish=lambda: events.append("begin"), end_publish=lambda: events.append("end"))
        setattr(self.starter, "_launcher" if fallback else "_inproc_launcher", SimpleNamespace(_slot_pool=pool))
        self.starter.add_result_observer(lambda *_: events.append("notify"))
        def write(dh, raw, **kwargs):
            events.append("write")
            self.assertEqual((dh, kwargs["path"], json.loads(raw)), (42, self.dst, self.result))
            if ok and "published_slot" in kwargs:
                kwargs["published_slot"].append(SimpleNamespace(discard_renamed=lambda *_: True))
            return ok
        def close(dh):
            self.assertEqual(dh, 42)
            events.append("close")
            return dir_closed
        with (mock.patch.object(routes, "is_native_win32", return_value=True),
              mock.patch.object(self.proc, "take_result_handles", side_effect=lambda: (None if self.proc.closed else 42, None)),
              mock.patch.object(routes, "_get_win32_fs", return_value={"k32": SimpleNamespace(CloseHandle=close)}),
              mock.patch.object(routes, "_win32_atomic_write_result_rel", side_effect=write),
              mock.patch.object(routes, "_win32_atomic_write_result", side_effect=AssertionError("path fallback"))):
            yield pool, events

    def test_window_ends_after_dir_close_before_observers(self):
        with self._publication_window() as (_, events):
            self.starter._after_route(self.ctx, self.result, KeyboardInterrupt())
        self.assertEqual(events, ["begin", "write", "close", "end", "notify"])
        self.assertTrue(self.proc.closed and self.proc._result_written)

    def _failed_window(self, **kwargs):
        with self._publication_window(**kwargs) as (_, events):
            self._fail_route()
        self.assertEqual(events, ["begin", "write", "close", "end"])

    def test_window_ends_after_failed_write_no_path_fallback(self): self._failed_window(ok=False, fallback=True)
    def test_window_ends_after_directory_close_failure(self):
        with self._publication_window(dir_closed=False) as (_, events), self.assertLogs(routes.log, "WARNING"):
            self.starter._after_route(self.ctx, self.result, None)
        self.assertEqual(events, ["begin", "write", "close", "end", "notify"])

    def test_failed_begin_has_no_end(self):
        with self._publication_window() as (pool, events):
            pool.begin_publish = mock.Mock(side_effect=RuntimeError)
            self._fail_route()
        self.assertEqual(events, [])

    def test_path_write_refusal_has_no_os_open_fallback(self):
        with (mock.patch.object(routes, "is_native_win32", return_value=True),
              mock.patch.object(routes, "_win32_atomic_write_result", return_value=False) as write,
              mock.patch.object(os, "open", side_effect=AssertionError("unexpected pathname retry"))):
            self._fail_route()
        write.assert_called_once()

    @contextmanager
    def _close_failure(self, target=None, error=None):
        close, failed = wapi._kernel32.CloseHandle, []
        def fail_once(h):
            status = close(h)
            if target is None or (h == target and not failed):
                self.assertTrue(status)
                failed.append(h)
                if error: raise error
                return 0
            return status
        with mock.patch.object(wapi._kernel32, "CloseHandle", side_effect=fail_once):
            yield
        self.assertEqual(len(failed), 1)

    def test_interrupted_handle_transfer_releases_both(self):
        fn, trace = self.starter._publish_win32_inproc, sys.gettrace()
        def interrupt(frame, event, arg):
            if frame.f_code is fn.__code__ and event == "line" and frame.f_locals.get("tmp_h") == 43:
                raise KeyboardInterrupt
            return interrupt
        with self._publication_window() as (pool, events), mock.patch.object(routes, "_win32_delete_and_close") as discard:
            self.proc.take_result_handles.side_effect = lambda: (42, 43)
            pool.release_debt = mock.Mock()
            with self.assertRaises(KeyboardInterrupt):
                sys.settrace(interrupt)
                try: fn(self.ctx, self.dst, b"")
                finally: sys.settrace(trace)
            discard.assert_called_once_with(43)
            pool.release_debt.assert_called_once_with(self.rid)
            self.assertEqual(events, ["begin", "close", "end"])

    @unittest.skipUnless(is_native_win32(), "native CloseHandle")
    def _rollback(self, target, error=None):
        handles = self._attach_slot(target != "internal") if target else (None, None)
        handle = handles[1].handle if target == "slot" else handles[0]
        with self._close_failure(handle, error):
            if not error: return self._fail_route()
            self._drive_interrupted()
            self.assertIs(self.ctx._publish_ok, False)
            self._check_unpublished()
    def test_path_close_failure_revokes_and_removes_temp(self): self._rollback(None)
    def test_slot_close_failure_revokes_and_removes_result(self): self._rollback("slot")

    @unittest.skipUnless(is_native_win32(), "native directory close")
    def _committed(self, durable, error=None, *, conventional=False, preopened=True, unknown_id=False):
        self.ctx._inproc_durable = durable
        cm = mock.patch.object(publish, "_file_id", return_value=None) if unknown_id else nullcontext()
        with cm:
            dh, _ = self._attach_slot(preopened and not durable, conventional=conventional)
        with self._close_failure(dh, error), self.assertLogs(routes.log, "WARNING") as logs:
            if error is KeyboardInterrupt: self._drive_interrupted()
            else: self.starter._after_route(self.ctx, self.result, None)
        self.assertIn("committed but directory close failed", logs.output[0])
        self.assertTrue(self.ctx._publish_ok and self.proc._result_written)
        self.assertEqual(json.loads(self.dst.read_bytes()), self.result)
        self._check_notified()
    def test_directory_close_failure_keeps_committed_result(self): self._committed(False)
    def test_internal_slot_directory_close_failure(self): self._committed(False, preopened=False)
    def test_interrupted_directory_close_keeps_committed_result(self): self._committed(False, KeyboardInterrupt)
    def test_conventional_ephemeral_directory_close_failure(self): self._committed(False, conventional=True)
    def test_committed_hardlink_directory_close_failure(self): self._committed(True)
    def test_interrupted_committed_hardlink(self): self._committed(True, KeyboardInterrupt)
    def test_unknown_identity_directory_close_failure(self): self._committed(False, unknown_id=True)
    def test_unknown_identity_directory_close_exception(self): self._committed(False, RuntimeError, unknown_id=True)
    def test_unknown_identity_interrupted_close(self): self._committed(False, KeyboardInterrupt, unknown_id=True)

    def test_natural_exit_persistence_error_unclaims_for_retry(self):
        st, res = _CrossOSStarter(), {"status": "ok", "exit_code": 0}
        self.assertTrue(st.claim_result(self.rid, res))
        st.unclaim_result(self.rid, res)
        self.assertFalse(st.has_recorded_result(self.rid))
        self.assertTrue(st.claim_result(self.rid, res))
    def test_is_inproc_publishing_false_after_publish_failure_handled(self):
        self.ctx._publish_failed_handled = True
        self.assertFalse(self.starter.is_inproc_publishing(self.rid))
    @unittest.skipUnless(is_native_win32(), "native durable publication")
    def test_durable_route_discards_rename_slot_before_opening_conventional_temp(self):
        dh, slot = self._attach_slot()
        self.starter._daemon._registry = SimpleNamespace(is_durable_inproc=lambda rid: rid == self.rid)
        with (mock.patch.object(routes, "_win32_delete_and_close", wraps=store._win32_delete_and_close) as discard,
              mock.patch.object(routes, "_win32_atomic_write_result_rel", wraps=store._win32_atomic_write_result_rel) as write):
            self.starter._after_route(self.ctx, self.result, None)
        discard.assert_called_once_with(slot)
        write.assert_called_once_with(dh, self.dst.read_bytes(), preopened_tmp=None, path=self.dst, publish_hardlink=True)
        self.assertTrue(self.proc._result_written)
@unittest.skipUnless(is_native_win32(), "native Windows handles")
class NativeResultTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv22-nt-")))
        self.api = wapi.Api(); self.dh = self.api.open_root(str(self.root))
        self.addCleanup(self.api.release_handle, self.dh)
        self.dst, self.tmp = self.root / "result.json", self.root / "result.json.tmp"

    def _slot(self):
        slot = publish.create_rename_capable_slot_tmp(self.dh)
        self.assertIsInstance(slot, publish.RenameCapableTempFile)
        return slot

    def _write(self, data, slot=None, *, durable=False, path=True):
        return store._win32_atomic_write_result_rel(self.dh, data, preopened_tmp=slot,
                                                    path=self.dst if path else None, publish_hardlink=durable)

    def _assert_closed(self, h):
        info = wapi._BY_HANDLE_FILE_INFORMATION()
        self.assertFalse(wapi._kernel32.GetFileInformationByHandle(h, ctypes.byref(info)))
        self.assertEqual(ctypes.get_last_error(), 6)  # ERROR_INVALID_HANDLE

    def test_slot_creation_and_delete_on_close(self):
        self.assertIsNone(publish.create_rename_capable_slot_tmp(None))
        with mock.patch.object(wapi, "_nt_open", wraps=wapi._nt_open) as opened:
            slot = self._slot()
        try:
            flags = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
            opened.assert_called_once_with(self.dh, "result.json.tmp", 0x40110000, wapi.FILE_CREATE, flags,
                                           attributes=0x100, share=wapi.FILE_SHARE_NO_DELETE)
            for h in (slot, slot.handle): self.assertEqual(publish.unwrap_win32_handle(h), slot.handle)
            self.assertIsNone(publish.unwrap_win32_handle(None))
            self.assertTrue(self.tmp.stat().st_file_attributes & 0x100)
            self.assertEqual(Path(store._win32_handle_path(slot)).name, self.tmp.name)
            self.assertIsNone(publish.create_rename_capable_slot_tmp(self.dh))
        finally:
            with mock.patch.object(store, "_win32_handle_path", side_effect=AssertionError("unnecessary path")):
                store._win32_delete_and_close(slot)
        self._assert_closed(slot.handle)
        self.assertFalse(self.tmp.exists())

    def test_invalid_slots_and_failure_status(self):
        for h in (None, 0, wapi._INVALID):
            with mock.patch.object(wapi, "_nt_open", return_value=(0, h)):
                self.assertIsNone(publish.create_rename_capable_slot_tmp(self.dh))
            self.assertFalse(publish.rename_temp_handle_in_place(h))
            self.assertFalse(publish.mark_handle_delete_on_close(h))
        for err in (OSError(), wapi.Win32Refused("path_refused")):
            with mock.patch.object(wapi, "_nt_open", side_effect=err):
                self.assertIsNone(publish.create_rename_capable_slot_tmp(self.dh))

    def test_safe_leaf_and_same_directory_rename(self):
        slot = self._slot()
        try:
            bad = (None, b"x", "", ".", "..", "a\\b", "a/b", "a:stream", "a\x00b", "\ud800", "x" * 32768)
            with mock.patch.object(publish, "ensure_nt_set_information_file", side_effect=AssertionError("unsafe name")):
                for leaf in bad:
                    self.assertIs(publish.rename_temp_handle_in_place(slot, leaf), False)
            self.assertTrue(self.tmp.is_file())
            self.assertTrue(publish.rename_temp_handle_in_place(slot))
            self.assertFalse(self.tmp.exists())
        finally: store._win32_close_handle(slot)
        self.assertEqual(self.dst.read_bytes(), b"")

    def test_short_leaf_and_string_rollback(self):
        slot = self._slot()
        try:
            self.assertTrue(publish.rename_temp_handle_in_place(slot, "a"))
            self.assertTrue((self.root / "a").exists())
            self.assertTrue(publish.rename_temp_handle_in_place(slot))
        finally: store._win32_close_handle(slot)
        self.assertFalse(publish.RenameCapableTempFile(0).discard_renamed(self.dh, None))
        with mock.patch.object(publish, "mark_handle_delete_on_close", return_value=False):
            self.assertFalse(slot.discard_renamed(self.dh, None))
        self.assertTrue(self.dst.exists())
        self.assertTrue(slot.discard_renamed(None, str(self.dst)))
        self.assertFalse(self.dst.exists())

    def test_existing_result_is_never_overwritten(self):
        self.dst.write_bytes(b"original")
        slot = self._slot()
        try:
            self.assertFalse(publish.rename_temp_handle_in_place(slot.handle, replace_if_exists=False))
            self.assertTrue(self.tmp.is_file())
        finally: store._win32_delete_and_close(slot)
        slot = self._slot()
        self.assertFalse(self._write(b"replacement", slot))
        self._assert_closed(slot.handle)
        self.assertEqual(self.dst.read_bytes(), b"original")
        self.assertFalse(self.tmp.exists())

    def test_reentrant_requests_have_distinct_buffers_and_status_blocks(self):
        live = []
        def reenter(handle, iosb, buf, length, kind):
            address, status_addr = ctypes.cast(buf, ctypes.c_void_p).value, ctypes.addressof(iosb._obj)
            self.assertNotIn(address, live)
            self.assertNotIn(status_addr, live)
            if handle == 3: return 0x80000000
            live.extend([address, status_addr])
            before = ctypes.string_at(address, length)
            if handle == 1:
                self.assertEqual(kind, 10)
                self.assertTrue(publish.mark_handle_delete_on_close(2))
            else:
                self.assertEqual(kind, 13)
                self.assertFalse(publish.mark_handle_delete_on_close(3))
            self.assertEqual(ctypes.string_at(address, length), before)
            return 0x40000000
        with mock.patch.object(publish, "ensure_nt_set_information_file", return_value=reenter):
            self.assertTrue(publish.rename_temp_handle_in_place(1, "a"))

    def test_real_two_argument_dispatch_and_close_before_return(self):
        for path in (True, False):
            slot, payload = self._slot(), b"exact\x00bytes"
            with mock.patch.object(store, "_win32_replace_result_file", wraps=store._win32_replace_result_file) as spy:
                self.assertIs(self._write(payload, slot, path=path), True)
            self._assert_closed(slot.handle)
            spy.assert_called_once()
            src, dst = spy.call_args.args
            self.assertIs(src, slot)
            self.assertEqual(Path(dst).name, "result.json")
            self.assertEqual(self.dst.read_bytes(), payload)
            self.assertFalse(self.tmp.exists())
            self.dst.unlink()

    def test_write_failure_and_disposition_fallback(self):
        for disposition in (publish.mark_handle_delete_on_close, lambda _: False):
            slot = self._slot()
            with (mock.patch.object(store, "_win32_write_all", return_value=False),
                  mock.patch.object(store, "mark_handle_delete_on_close", side_effect=disposition)):
                self.assertFalse(self._write(b"data", slot))
            self._assert_closed(slot.handle)
            self.assertFalse(self.tmp.exists() or self.dst.exists())

    def test_close_failure_is_never_success(self):
        close = wapi._kernel32.CloseHandle
        def fail_after_close(h):
            self.assertTrue(close(h))
            return 0
        for durable in (True, False):
            slot = store._win32_create_result_tmp(self.dh) if durable else self._slot()
            with mock.patch.object(wapi._kernel32, "CloseHandle", side_effect=fail_after_close):
                self.assertIs(self._write(b"data", slot, durable=durable), False)
            self._assert_closed(publish.unwrap_win32_handle(slot))
            self.assertFalse(self.tmp.exists() or self.dst.exists())

    def test_failed_close_never_deletes_a_different_file_at_the_destination(self):
        slot = self._slot()
        close = wapi._kernel32.CloseHandle
        other = self.root / "other"
        other.write_bytes(b"keep")
        def replace_after_close(h):
            status = close(h)
            if h == slot.handle and other.exists():
                self.assertTrue(status)
                os.replace(other, self.dst)
                return 0
            return status
        with mock.patch.object(wapi._kernel32, "CloseHandle", side_effect=replace_after_close):
            self.assertFalse(self._write(b"old", slot))
        self.assertEqual(self.dst.read_bytes(), b"keep")

    def test_durable_refuses_delete_capable_slot_and_opens_without_delete(self):
        slot = self._slot()
        self.assertFalse(self._write(b"discard", slot, durable=True))
        self._assert_closed(slot.handle)
        self.assertFalse(self.tmp.exists() or self.dst.exists())
        with (mock.patch.object(wapi, "_nt_open", wraps=wapi._nt_open) as opened,
              mock.patch.object(store, "create_rename_capable_slot_tmp", side_effect=AssertionError("DELETE access")),
              mock.patch.object(store, "_win32_publish_result_file", wraps=store._win32_publish_result_file) as linked):
            self.assertTrue(self._write(b"keyed", durable=True))
        self.assertEqual(opened.call_args.args[2:4], (0x40100000, wapi.FILE_CREATE))
        self.assertEqual(opened.call_args.kwargs, {"attributes": 0x100, "share": wapi.FILE_SHARE_ALL})
        linked.assert_called_once_with(self.tmp, self.dst)
        self.assertEqual(self.dst.read_bytes(), b"keyed")
        self.assertFalse(self.tmp.exists())

    def _read_shared(self):
        h = wapi._kernel32.CreateFileW(str(self.dst), wapi.GENERIC_READ, wapi.FILE_SHARE_ALL, None, wapi.OPEN_EXISTING, 0, None)
        if h in (0, None, wapi._INVALID): raise ctypes.WinError(ctypes.get_last_error())
        try: return self.api.read_handle_bounded(h, 131072, strict_limit=True)
        finally: self.api.release_handle(h)

    def _stress(self, count, *, shared=False, after_return=False, durable=False):
        read = self._read_shared if shared else self.dst.read_bytes
        def spin(ready):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try: return read()
                except FileNotFoundError: ready.set()
                except PermissionError:
                    if shared or durable: raise
                time.sleep(0)
            raise TimeoutError("reader did not observe publication")
        with ThreadPoolExecutor(max_workers=1) as readers:
            for i in range(count):
                payload = json.dumps({"i": i, "text": "x" * 70000}).encode()
                if not after_return:
                    ready = threading.Event()
                    future = readers.submit(spin, ready)
                    self.assertTrue(ready.wait(5))
                self.assertTrue(self._write(payload, durable=durable))
                if after_return: future = readers.submit(read)
                self.assertEqual(future.result(timeout=6), payload, f"iteration {i}")
                self.assertFalse(self.tmp.exists())
                self.dst.unlink()

    def test_read_immediately_after_return(self): self._stress(200, after_return=True)
    def test_spinning_share_all_reader(self): self._stress(150, shared=True)
    def test_spinning_python_reader_with_bounded_sharing_retry(self): self._stress(150)
    def test_spinning_durable_reader_without_sharing_retry(self): self._stress(60, durable=True)

    def test_read_handle_bounded(self):
        def read(limit, **kwargs):
            flags = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
            _, h = wapi._nt_open(self.dh, self.dst.name, wapi.GENERIC_READ | wapi.SYNCHRONIZE, wapi.FILE_OPEN, flags)
            self.assertIsNotNone(h)
            try: return self.api.read_handle_bounded(h, limit, **kwargs)
            finally: self.api.release_handle(h)
        data = b"a\x00b\x00c"
        self.dst.write_bytes(data)
        for options in ({"regular_file": True}, {"hint_size": len(data)}):
            self.assertEqual(read(64, **options), data)
        self.assertEqual(read(3, hint_size=2), data[:4])
        for options in ({"regular_file": True}, {"hint_size": len(data)}, {"hint_size": 1}, {}):
            with self.assertRaises(wapi.Win32Refused) as refused:
                read(3, strict_limit=True, **options)
            self.assertEqual(refused.exception.reason, "file_too_large")
        large = bytes(range(256)) * 550
        self.dst.write_bytes(large)
        self.assertEqual(read(len(large), strict_limit=True), large)
        self.assertEqual(read(len(large), hint_size=8), large)
        self.assertEqual(read(65537), large[:65538])

    def test_live_owner_and_dacl_match_cached_descriptor(self):
        from recursion_core.win32.paths import protected_sddl
        h = self.api.create_dir(self.dh, "protected", protected_sddl(self.api.current_user_sid()))
        self.addCleanup(self.api.release_handle, h)
        with mock.patch.object(wapi, "_NATIVE_WIN32_DLLS", False), mock.patch.object(wapi, "_NATIVE_ADVAPI32", False):
            expected = self.api.read_security_cached(h)
        with mock.patch.object(wapi, "_SD_CACHE", {}):
            self.assertEqual(self.api.read_security_cached(h), expected)
            size = wapi._TLS.sd_len.value
            self.assertTrue(wapi._SD_MIN_LENGTH <= size <= len(wapi._TLS.sd_buf))
            self.assertEqual(wapi._SD_CACHE[wapi._TLS.sd_buf[:size]], expected)
            self.assertEqual(self.api.read_security_cached(h), expected)

class WorkerQosTests(unittest.TestCase):
    @contextmanager
    def _windows(self, kernel):
        with (mock.patch.object(sys, "platform", "win32"), mock.patch.object(os, "name", "nt"),
              mock.patch.object(ctypes, "windll", object(), create=True),
              mock.patch.object(ctypes, "WinDLL", return_value=kernel, create=True) as dll):
            yield dll

    def test_platform_and_loader_guards(self):
        with self._windows(mock.Mock()) as dll:
            for module, field, value in (
                (sys, "platform", "linux"), (os, "name", "posix"), (ctypes, "windll", None), (ctypes, "WinDLL", None),
            ):
                with self.subTest(field=field), mock.patch.object(module, field, value):
                    self.assertIs(qos.apply_win32_worker_qos(), False)
            dll.assert_not_called()

    def test_thread_information_and_optional_priority(self):
        for elevate in (True, False):
            kernel = mock.Mock(**{"GetCurrentThread.return_value": 123})
            kernel.SetThreadInformation.return_value = kernel.SetThreadPriority.return_value = 1
            with self._windows(kernel) as dll:
                self.assertIs(qos.apply_win32_worker_qos(elevate_priority=elevate), True)
            dll.assert_called_once_with("kernel32", use_last_error=True)
            kernel.GetCurrentThread.assert_called_once_with()
            kernel.SetThreadInformation.assert_called_once()
            handle, info_class, ptr, size = kernel.SetThreadInformation.call_args.args
            state = ptr._obj
            self.assertEqual((handle, info_class, size), (123, 3, ctypes.sizeof(state)))
            self.assertEqual((state.Version, state.ControlMask, state.StateMask), (1, 1, 0))
            if elevate: kernel.SetThreadPriority.assert_called_once_with(123, 1)
            else: kernel.SetThreadPriority.assert_not_called()
            kernel.SetPriorityClass.assert_not_called()
            kernel.SetProcessInformation.assert_not_called()

    def test_win32_errors_and_refusals_are_best_effort(self):
        for method in ("SetThreadInformation", "SetThreadPriority"):
            for error in (None, OSError, AttributeError, ValueError):
                kernel = mock.Mock(**{"GetCurrentThread.return_value": 123})
                getattr(kernel, method).configure_mock(side_effect=error, return_value=0)
                with self.subTest(method=method, error=error), self._windows(kernel):
                    self.assertIs(qos.apply_win32_worker_qos(), False)
                kernel.SetThreadPriority.assert_called_once_with(123, 1)
        with self._windows(None) as dll:
            dll.side_effect = OSError
            self.assertIs(qos.apply_win32_worker_qos(), False)

    def test_process_application_records_refusal_and_forced_success(self):
        kernel = mock.Mock(**{"SetProcessInformation.side_effect": [0, 1]})
        with mock.patch.object(qos, "_APPLIED", None), self._windows(kernel):
            self.assertIsNone(qos.process_qos_applied())
            self.assertFalse(qos.opt_out_win32_ecoqos())
            self.assertIs(qos.process_qos_applied(), False)
            self.assertFalse(qos.opt_out_win32_ecoqos())
            self.assertTrue(qos.opt_out_win32_ecoqos(force=True))
            self.assertIs(qos.process_qos_applied(), True)
        self.assertEqual(kernel.SetProcessInformation.call_count, 2)

    def test_qos_argument_error_still_runs_first_task(self):
        pool, ran = routes._RouteWorkerPool(), threading.Event()
        self.addCleanup(pool.close)
        with mock.patch.object(routes, "apply_win32_worker_qos", side_effect=ctypes.ArgumentError):
            pool.submit(ran.set)
            self.assertTrue(ran.wait(5))

    def test_qos_applies_once_before_first_job_across_worker_reuse(self):
        pool, slot, events = routes._RouteWorkerPool(), routes._WorkerSlot(), []
        self.addCleanup(pool.close)
        def wake(*, timeout):
            if len(events) == 2: pool.submit(events.append, "second")
            else: pool.close()
        slot.wake = SimpleNamespace(acquire=wake, release=lambda: None)
        with (mock.patch.object(routes, "_WorkerSlot", return_value=slot),
              mock.patch.object(routes, "apply_win32_worker_qos", side_effect=lambda **_: events.append("qos")) as apply):
            pool._run(events.append, ("first",))
        apply.assert_called_once_with(elevate_priority=True)
        self.assertEqual(events, ["qos", "first", "second"])

    @unittest.skipUnless(is_native_win32(), "native Windows thread QoS")
    def test_live_worker_does_not_change_process_priority(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetPriorityClass.argtypes = (ctypes.c_void_p,)
        kernel.GetPriorityClass.restype = ctypes.c_uint32
        handle = wapi._kernel32.GetCurrentProcess()
        before = kernel.GetPriorityClass(handle)
        self.assertNotEqual(before, 0)
        with ThreadPoolExecutor(max_workers=1) as pool:
            self.assertIs(pool.submit(qos.apply_win32_worker_qos).result(timeout=5), True)
        self.assertEqual(kernel.GetPriorityClass(handle), before)

class DaemonGcFloorTests(unittest.TestCase):
    def _exercise(self, base, expected, *, version=(3, 12), gil=True, windows=True):
        current = list(base)
        def set_threshold(t0, t1, t2):
            current[:] = (t0, t1, t2 if base[2] else 0)  # Two-generation GC ignores threshold 2.
        with (mock.patch.multiple(qos, _GC_ACTIVE=0, _GC_SAVED_THRESHOLD=None, _GC_MODIFIED=False),
              mock.patch.object(sys, "platform", "win32" if windows else "linux"),
              mock.patch.object(os, "name", "nt" if windows else "posix"),
              mock.patch.object(sys, "version_info", (*version, 16, "final", 0)),
              mock.patch.object(sys, "_is_gil_enabled", return_value=gil, create=True),
              mock.patch.object(gc, "get_threshold", side_effect=lambda: tuple(current)),
              mock.patch.object(gc, "set_threshold", side_effect=set_threshold) as setter):
            self.assertTrue(qos.enter_daemon_gc_tuning())
            self.assertEqual(gc.get_threshold(), expected)
            self.assertEqual(qos._GC_MODIFIED, expected != base)
            try:
                with self.assertRaisesRegex(RuntimeError, "nested"):
                    qos.enter_daemon_gc_tuning()
                    try:
                        self.assertEqual(qos._GC_ACTIVE, 2)
                        raise RuntimeError("nested")
                    finally: qos.leave_daemon_gc_tuning()
                self.assertEqual(qos._GC_ACTIVE, 1)
                self.assertEqual(gc.get_threshold(), expected)
            finally: qos.leave_daemon_gc_tuning()
            self.assertEqual(gc.get_threshold(), base)
            self.assertEqual(setter.call_count, 0 if expected == base else 2)
            self.assertEqual((qos._GC_ACTIVE, qos._GC_SAVED_THRESHOLD, qos._GC_MODIFIED), (0, None, False))

    def test_native_312_floor_and_preserved_caller_settings(self):
        for b, e in (((700, 10, 10), (250000, 20, 20)), ((0, 10, 10), (0, 10, 10)),
                     ((300000, 30, 30), (300000, 30, 30)), ((300000, 10, 25), (300000, 20, 25))):
            self._exercise(b, e)
    def test_other_collectors_and_platforms(self):
        self._exercise((700, 10, 10), (250000, 10, 10), gil=False)
        self._exercise((700, 10, 10), (10000, 20, 20), windows=False)
        self._exercise((700, 10, 10), (10000, 20, 20), version=(3, 13))
        self._exercise((700, 10, 0), (10000, 20, 0))
        self._exercise((700, 10, 0), (10000, 20, 0), version=(3, 14))
if __name__ == "__main__": unittest.main()
