"""Boundary checks and controlled interleavings for wall, bridge and wire."""

import io
import json
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes as w
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.approvals import effect_card
from recursion_core.fleet import wire_admission as wire
from recursion_core.plugin_host import wall_linux as wall
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge
from recursion_core.sessions.subagents import CrossFamilyOrchestrator


class WallTests(unittest.TestCase):
    def test_concurrent_misses_recheck_capacity(self):
        # All four readers sample the last free slot before anyone inserts.
        gate = threading.Barrier(4, timeout=10)
        local = threading.local()

        class Seen(dict):
            def __len__(self):
                size = super().__len__()
                if getattr(local, "first", False):
                    local.first = False
                    gate.wait()
                return size

        raw = Path(wall.ALLOW_LIST_FILE).read_bytes()
        seen = Seen(oldest=None)

        def read(i):
            local.first = True
            return wall._read_allow_list_parts(i)

        with mock.patch.multiple(wall, _ALLOW_SEEN=seen, _ALLOW_SEEN_MAX=2,
                                 _ALLOW_OPTIONS={}, _ALLOW_FUTEX={}, _ALLOW_DIGESTS={}), \
                mock.patch.object(wall, "open", lambda i, mode: io.BytesIO(raw + b" " * i), create=True), \
                ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(read, range(4)))
            self.assertEqual(len(seen), 2)
            self.assertNotIn("oldest", seen)
            for i, (_, options, futex, digests) in enumerate(results):
                self.assertEqual(wall._ALLOW_OPTIONS[i], options)
                self.assertEqual(wall._ALLOW_FUTEX[i], futex)
                self.assertEqual(wall._ALLOW_DIGESTS[i], digests)

    def test_same_key_misses_evict_once(self):
        paused, resume = threading.Event(), threading.Event()
        local = threading.local()

        class Seen(dict):
            def __len__(self):
                if getattr(local, "pause", False):
                    local.pause = False
                    paused.set()
                    if not resume.wait(10):
                        raise TimeoutError
                return super().__len__()

        def read():
            local.pause = True
            return wall._read_allow_list_parts(wall.ALLOW_LIST_FILE)

        seen = Seen(first=None, second=None)
        with mock.patch.multiple(wall, _ALLOW_SEEN=seen, _ALLOW_SEEN_MAX=2,
                                 _ALLOW_OPTIONS={}, _ALLOW_FUTEX={}, _ALLOW_DIGESTS={}), \
                ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(read)
            try:
                self.assertTrue(paused.wait(10))
                other = wall._read_allow_list_parts(wall.ALLOW_LIST_FILE)
            finally:
                resume.set()
            self.assertEqual(task.result(), other)
            self.assertEqual(len(seen), 2)
            self.assertEqual(next(iter(seen)), "second")

    def test_cache_and_path_metadata_share_one_write_lock(self):
        lock = getattr(wall, "_ALLOW_WRITE", threading.RLock())
        writes = []

        class Audit(dict):
            def __setitem__(self, key, value):
                writes.append(lock._is_owned())
                super().__setitem__(key, value)

            def __delitem__(self, key):
                writes.append(lock._is_owned())
                super().__delitem__(key)

        with mock.patch.multiple(wall, _ALLOW_SEEN=Audit(old=None), _ALLOW_SEEN_MAX=1, _ALLOW_OPTIONS=Audit(),
                                 _ALLOW_FUTEX=Audit(), _ALLOW_DIGESTS=Audit()):
            for _ in range(2):
                wall._read_allow_list_parts(wall.ALLOW_LIST_FILE)
        # One eviction, one insertion and three path updates per read.
        self.assertEqual(writes, [True] * 8)

    def test_non_integer_thread_count_is_unknown(self):
        message = wall.WORDS["threads_unknown"]
        self.assertNotIn(message, wall.why_not_proven({"threads": 1}))
        for count in (True, 1.0):
            with self.subTest(count=count):
                self.assertIn(message, wall.why_not_proven({"threads": count}))

    def test_probe_requires_one_integer_thread(self):
        state = dict(seen_at_wall={"numbers": [], "maps": []}, kept=[], failed=None,
                     allow_in_force={"rows_not_shipped": [], "rows_taken_out": []},
                     scopes=list(wall.EXPECTED_SCOPES_ABI6))
        held = dict.fromkeys(wall.HELD_KINDS, "refused_by_filter")
        writes = {kind: wall.expected_write_outcome(kind, 6) for kind in wall.WRITE_KINDS}
        with mock.patch.multiple(
            wall, _STATE=state, _libc=lambda: None, _landlock_abi=lambda _: 6,
            platform=SimpleNamespace(machine=lambda: "x86_64"), _threads_now=mock.Mock(side_effect=[1, True, 1.0]),
            _descriptors_unaccounted=lambda: [], _descriptors_open_for_write=lambda: [],
            _descriptor_count=lambda: 3, _named_kinds=lambda _: [], _held_objects=lambda: (held, {}),
            _refused=lambda _: True, _write_outcomes=lambda *_: writes,
        ):
            self.assertIs(wall.probe_wall("canary", 1)["proven"], True)
            for count in (True, 1.0):
                with self.subTest(count=count):
                    record = wall.probe_wall("canary", 1)
                    self.assertIs(record["proven"], False)
                    self.assertIsNone(record["proven_over"])

    def test_wait_choice_needs_collections_of_ids(self):
        expected = wall.WORDS["shared_wait_row_unreadable"].format(row=wall.SHARED_WAIT_ROW)
        for value in ("alpha", b"alpha"):
            for plugins, installed in ((value, None), (["alpha"], value)):
                with self.subTest(plugins=plugins, installed=installed):
                    with self.assertRaises(wall.WallRefused) as caught:
                        wall.shared_wait_for(plugins, ["alpha"], installed)
                    self.assertEqual((caught.exception.code, caught.exception.detail),
                                     ("wall_choice_refused", expected))
        for make in (list, tuple, set, iter):
            choice = wall.shared_wait_for(make(["alpha"]), ["alpha", "beta"], make(["alpha"]))
            self.assertEqual(choice["refused_for"], ["alpha"])
            self.assertEqual(choice["not_installed"], ["beta"])

    def test_null_descriptor_lifetime_on_dup_error(self):
        trim = getattr(wall, "_c" + "lose_all_but")
        for fd in (9, 0):
            with self.subTest(fd=fd):
                os_api = mock.Mock()
                os_api.open.return_value = fd
                os_api.dup2.side_effect = OSError("dup failed")
                release = getattr(os_api, "c" + "lose")
                with mock.patch.multiple(wall, os=os_api, _libc=lambda: None, _arch=lambda: "x86_64",
                                         _call=lambda *_: (0, 0)):
                    with self.assertRaisesRegex(OSError, "dup failed"):
                        trim([])
                os_api.dup2.assert_called_once_with(fd, 1 if fd == 0 else 0)
                if fd == 0:
                    release.assert_not_called()
                else:
                    release.assert_called_once_with(fd)


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.control = SimpleNamespace(call=mock.Mock())
        self.bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(), control=self.control)
        self.store = self.bridge.orchestrator.store
        self.session = self.store.create_session(engine="codex", session_id="root")
        self.turn = dict(session_id="root", engine="codex", prompt="work", client_key="turn")

    def interleave(self, worker, change):
        entered, resume = threading.Event(), threading.Event()

        def pause():
            entered.set()
            if not resume.wait(10):
                raise TimeoutError

        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(worker, pause)
            try:
                self.assertTrue(entered.wait(10))
                change()
            finally:
                resume.set()
            return task.result(timeout=10)

    def test_stale_registry_read_cannot_commit(self):
        bridge = self.bridge
        for change in ("runs", "cache", "pending", "session"):
            with self.subTest(change=change):
                bridge._session_runs = {"root": ["run"]}
                bridge._run_states = {"run": "running"}
                bridge._pending_turn_sessions.clear()
                reads = []

                def refresh(pause):
                    def get(rid):
                        reads.append((rid, bridge._lock._is_owned(), self.store._lock._is_owned()))
                        pause()
                        return {"run_id": rid, "state": "ended"}

                    bridge._registry = SimpleNamespace(get=get)
                    bridge._recompute_session_status("root")

                def update():
                    with bridge._lock:
                        if change == "runs":
                            bridge._session_runs["root"].append("other")
                        elif change == "cache":
                            bridge._run_states["run"] = "stop_pending"
                        elif change == "pending":
                            bridge._pending_turn_sessions["root"] = 1
                        else:
                            self.store.mark_session_status("root", "active")

                self.interleave(refresh, update)
                self.assertEqual(reads, [("run", False, False)])
                self.assertEqual(self.store.get_session("root").status, "active")
                expected = "stop_pending" if change == "cache" else "running"
                self.assertEqual(bridge._run_states["run"], expected)

    def test_snapshot_order_and_atomic_store_transition(self):
        bridge = self.bridge
        log = []
        mark = self.store.mark_session_status
        get = self.store.get_session

        class Runs(dict):
            def get(self, key, default=None):
                log.append("runs")
                return super().get(key, default)

        def read(sid):
            log.append("session")
            return get(sid)

        def publish(sid, status):
            log.append((sid, status, bridge._lock._is_owned(), self.store._lock._is_owned()))
            return mark(sid, status)

        bridge._session_runs = Runs(root=["run"])
        bridge._run_states["run"] = "running"
        with mock.patch.object(self.store, "get_session", read), \
                mock.patch.object(self.store, "mark_session_status", publish):
            bridge._recompute_session_status("root", _observed={"run": {"state": "ended"}})
        self.assertEqual(log[0], "session")
        self.assertEqual(log[-1], ("root", "ended", True, True))
        self.assertEqual(bridge._run_states["run"], "ended")
        self.assertEqual(get("root").status, "ended")

    def test_stop_reply_cannot_revive_a_terminal_run(self):
        bridge = self.bridge
        for terminal in ("ended", "stopped"):
            for raises in (False, True):
                with self.subTest(terminal=terminal, raises=raises):
                    bridge._pending_aborted_runs["root"] = ["run"]
                    bridge._run_states["run"] = "running"

                    def stop(pause):
                        def reply(method, params):
                            pause()
                            if raises:
                                raise OSError("stop unavailable")
                            return {"code": "pending"}

                        self.control.call.side_effect = reply
                        return bridge.stop_session_runs(self.session)

                    def finish():
                        with bridge._lock:
                            bridge._run_states["run"] = terminal

                    result = self.interleave(stop, finish)
                    self.assertEqual(result, {"code": "ended", "stopped_runs": []})
                    self.assertEqual(bridge._run_states["run"], terminal)
                    self.assertNotIn("root", bridge._pending_aborted_runs)

    def test_late_pending_event_preserves_terminal_state(self):
        for state in ("ended", "stopped", "failed", "lost_reboot", "start_failed"):
            with self.subTest(state=state):
                self.bridge._run_states["run"] = state
                self.bridge.on_run_event("run.stop", {"run_id": "run"}, {"code": "pending"})
                self.assertEqual(self.bridge._run_states["run"], state)

    def test_failed_start_is_not_hydrated_as_a_root(self):
        run = dict(run_id="child", state="start_failed", engine="codex")
        self.control.call.return_value = {"code": "start_failed", "run": run}
        self.assertEqual(self.bridge.start_turn_run(self.turn)["code"], "start_failed")
        self.bridge.sync_run_record(run)
        self.assertIsNone(self.store.get_session("child"))
        self.assertEqual(self.bridge._managed_runs["child"], ("failed_start", "root", "default"))
        self.assertNotIn("child", self.bridge._session_runs.get("root", ()))
        self.assertFalse(self.bridge._pending_turn_sessions)

    def test_failure_unlinks_early_observation_and_retry_reclaims_run(self):
        bridge = self.bridge

        def start(method, params):
            run = dict(run_id="child", state="starting", engine="codex",
                       start_key={"client_key": params["client_key"]})
            bridge.sync_run_record(run)
            self.assertEqual(bridge._session_runs["root"], ["child"])
            return {"code": "start_failed", "run_id": "child"}

        self.control.call.side_effect = start
        self.assertEqual(bridge.start_turn_run(self.turn)["code"], "start_failed")
        self.assertNotIn("child", bridge._session_runs.get("root", ()))
        bridge.sync_run_record(dict(run_id="child", state="start_failed", engine="codex"))
        self.assertIs(self.store.get_session("root"), self.session)
        self.control.call.side_effect = None
        self.control.call.return_value = {"code": "started", "run": {"run_id": "child", "state": "running"}}
        launched = bridge.start_turn_run(self.turn)
        launched["commit"]()
        self.assertEqual(bridge._managed_runs["child"], ("session_turn", "root", "default"))
        self.assertEqual(bridge._session_runs["root"], ["child"])
        self.assertEqual(bridge._run_states["child"], "running")
        self.assertIsNone(self.store.get_session("child"))

    def test_retry_can_replace_cached_start_failure(self):
        self.bridge._run_states["child"] = "start_failed"
        self.bridge._managed_runs["child"] = ("failed_start", "root", "default")
        self.control.call.return_value = {"code": "start_unconfirmed", "run_id": "child"}
        launch = self.bridge.start_turn_run(self.turn)
        launch["commit"]()
        self.assertEqual(self.bridge._run_states["child"], "starting")
        self.assertEqual(self.bridge._managed_runs["child"], ("session_turn", "root", "default"))
        self.assertIs(self.store.get_session("root"), self.session)

    def test_uncertain_observation_defers_session_end(self):
        self.bridge._session_runs["root"] = ["first", "second"]
        self.bridge._run_states.update(first="ended", second="running")
        self.bridge._registry = {"second": {"state": "unknown"}}
        self.bridge._recompute_session_status("root")
        self.assertEqual(self.bridge._run_states["second"], "unknown")
        self.assertIs(self.store.get_session("root"), self.session)
        self.bridge._registry["second"] = {"state": "ended"}
        self.bridge._recompute_session_status("root")
        self.assertEqual(self.store.get_session("root").status, "ended")

    def test_start_errors_restore_depth_and_remove_issued_key(self):
        bridge = self.bridge
        owner = ("subagent", "child", "default")
        bridge._tls.internal_start = 2

        def fail(*args):
            self.assertEqual(bridge._issued_keys, {"key": owner})
            self.assertEqual(bridge._tls.internal_start, 3)
            raise RuntimeError("unavailable")

        self.control.call.side_effect = fail
        for registry in (SimpleNamespace(ephemeral_in_process_commit=fail), None):
            with self.subTest(registry=registry):
                bridge._registry = registry
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    bridge._call_run_start(tenant="default", engine="codex", prompt="work",
                                           client_key="key", owner=owner)
                self.assertEqual((bridge._tls.internal_start, bridge._issued_keys), (2, {}))
        self.control.call.assert_called_once()

    def test_start_key_retired_only_after_ownership_is_recorded(self):
        bridge = self.bridge
        retired = []

        class Keys(dict):
            def pop(self, key, default=None):
                retired.append((bridge._lock._is_owned(), bridge._managed_runs.get("child")))
                return super().pop(key, default)

        bridge._issued_keys = Keys()
        self.control.call.return_value = {"code": "start_failed", "run_id": "child"}
        bridge.start_turn_run(self.turn)
        self.assertEqual(retired, [(True, ("failed_start", "root", "default"))])
        self.assertFalse(bridge._issued_keys)

    def test_competing_turn_callbacks_claim_once_under_lock(self):
        bridge = self.bridge
        self.control.call.return_value = {"code": "started", "run_id": "child"}
        launch = bridge.start_turn_run(self.turn)
        self.control.call.return_value = {"code": "stopped"}
        gate = threading.Barrier(8, timeout=10)
        lock, entrants = bridge._lock, set()

        class AuditedLock:
            def __enter__(self):
                lock.acquire()
                entrants.add(threading.get_ident())

            def __exit__(self, *exc):
                lock.release()

        def compete(index):
            gate.wait()
            launch["commit" if index % 2 else "abort"]()

        with mock.patch.object(bridge, "_lock", AuditedLock()), \
                mock.patch.object(bridge, "_release_pending_turn", wraps=bridge._release_pending_turn) as release, \
                ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(compete, range(8)))
        release.assert_called_once_with("root")
        self.assertEqual(len(entrants), 8)
        self.assertFalse(bridge._pending_turn_sessions)
        kind = bridge._managed_runs["child"][0]
        self.assertIn(kind, ("aborted_turn", "session_turn"))
        self.assertEqual(self.control.call.call_count, 2 if kind == "aborted_turn" else 1)


class WireTests(unittest.TestCase):
    def refused(self, fn, *args, detail=None, **kwargs):
        with self.assertRaises(Exception) as caught:
            fn(*args, **kwargs)
        self.assertIsInstance(caught.exception, wire.WireAdmissionError)
        self.assertEqual(caught.exception.code, wire.E_WIRE_ADMISSION)
        if detail is not None:
            self.assertEqual(caught.exception.detail, detail)

    def test_frame_limit_checked_before_frame_size(self):
        frame = {"schema": wire.EFFECT_CARD_SCHEMA}
        raw = json.dumps(frame).encode()
        self.assertEqual(wire.admit_wire_frame(raw, max_bytes=len(raw)), frame)
        self.refused(wire.admit_wire_frame, raw, max_bytes=len(raw) - 1, detail="invalid frame size")
        for limit in (True, 0, -1, float(len(raw)), float("nan"), float("inf"), wire.MAX_FRAME_BYTES + 1):
            with self.subTest(limit=limit):
                self.refused(wire.admit_wire_frame, raw, max_bytes=limit, detail="invalid max_bytes")

    def test_override_time_inputs_checked_before_verification(self):
        doc = dict(issued_at_ms=0, gate={"kind": "security"}, effect={"action": "go", "params": {}})
        card = SimpleNamespace(canonical=effect_card.jcs_bytes(doc))
        answer = SimpleNamespace(decision="approve", issued_at_ms=0)
        options = dict(expected_action="go", expected_params={}, replay_ledger=Path("ledger"),
                       trusted_proposers={"agent": "key"}, trusted_approvers={"human": "key"})
        with mock.patch.object(effect_card, "verify", return_value=card) as verify, \
                mock.patch.object(effect_card, "verify_approval", return_value=answer) as approve:
            for field in ("now_ms", "card_ttl_ms"):
                for value in (True, False, -1, 0.0, float("nan"), float("inf"), float("-inf")):
                    with self.subTest(field=field, value=value):
                        times = dict(now_ms=0, card_ttl_ms=2)
                        times[field] = value
                        with self.assertRaises(ValueError):
                            wire.verify_override_approval(b"card", b"answer", **options, **times)
                        verify.assert_not_called()
                        approve.assert_not_called()
            result = wire.verify_override_approval(b"card", b"answer", **options, now_ms=0, card_ttl_ms=0)
            self.assertIs(result, answer)
            approve.assert_called_once()

    def test_adapter_and_airlock_identity(self):
        class Name(str):
            pass

        airlock = mock.Mock()
        controller = wire.FleetAdmissionController(airlock=airlock)
        for adapter, agent in ((" \t", "agent"), (Name("acp"), "agent"), ("acp", Name("agent")),
                               ("acp", True), ("acp", 7), ("acp", b"agent"), ("acp", "")):
            with self.subTest(adapter=adapter, agent=agent):
                self.refused(controller.admit_turn, adapter, agent_id=agent)
        self.assertEqual(controller.inflight, 0)
        airlock.check_turn.assert_not_called()
        decision = controller.admit_turn("acp", agent_id="agent")
        self.assertTrue(decision.admitted)
        controller.release_turn(decision)

    def test_probe_boolean_and_token_count_types(self):
        controller = wire.FleetAdmissionController()
        report = wire.ProbeReport("acp", "worker", "0" * 64, "1", True, "epoch")
        for changes in (dict(handshake_ok=1), dict(handshake_ok="yes"), dict(tokens_spent=False),
                        dict(tokens_spent=0.0), dict(tokens_spent=None), dict(tokens_spent="")):
            with self.subTest(changes=changes):
                self.refused(controller.admit_turn, "acp", probe_report=replace(report, **changes))
        self.assertEqual(controller.inflight, 0)
        decision = controller.admit_turn("acp", probe_report=report)
        self.assertEqual(decision.schema_epoch, "epoch")
        controller.release_turn(decision)

    def test_terminal_types_precede_exit_handling(self):
        for args in (({}, True, False), (None, False, True), ({}, True, 0.0), ({}, 1, 0),
                     (None, None, 2), ([], False, 3), ("bad", True, 0)):
            with self.subTest(args=args):
                self.refused(wire.evaluate_terminal_invariant, *args)
        frame = MappingProxyType({"stopReason": "done"})
        result = wire.evaluate_terminal_invariant(frame, True, 0)
        self.assertTrue(result.ok)
        self.assertEqual(result.stop_reason, "done")
        self.assertFalse(wire.evaluate_terminal_invariant(None, False, 1).ok)

    def test_windows_handle_types_and_cleanup(self):
        api, crt = mock.Mock(), mock.Mock()
        token = 2**33 + 7 if sys.maxsize > 2**32 else 7
        api.CreateFileW.return_value = token
        api.GetFileInformationByHandle.return_value = True
        api.GetFileType.side_effect = [1, 0]
        release = getattr(api, "C" + "loseHandle")
        crt.open_osfhandle.return_value = 12
        library = SimpleNamespace(WinDLL=mock.Mock(return_value=api))
        with mock.patch.dict(sys.modules, msvcrt=crt):
            self.assertEqual(wire._windows_fd("worker", library), 12)
            release.assert_not_called()
            with self.assertRaises(wire.WireAdmissionError) as caught:
                wire._windows_fd("worker", library)
        self.assertEqual(caught.exception.code, wire.E_WIRE_FINGERPRINT)
        crt.open_osfhandle.assert_called_once()
        self.assertEqual(crt.open_osfhandle.call_args.args[0], token)
        release.assert_called_once()
        for fn, args, result in ((api.GetFileInformationByHandle, [w.HANDLE, w.LPDWORD], w.BOOL),
                                 (api.GetFileType, [w.HANDLE], w.DWORD), (release, [w.HANDLE], w.BOOL)):
            with self.subTest(fn=fn):
                self.assertEqual(fn.argtypes, args)
                self.assertIs(fn.restype, result)
                self.assertEqual(fn.call_args.args[0].value, token)

    def test_spawn_rejects_scalar_or_empty_arguments(self):
        slot = wire.SpawnSlot("one")
        for argv in ("worker", b"worker", 5, None, iter(())):
            with self.subTest(argv=argv):
                self.refused(wire.prepare_wire_spawn, argv, slot=slot, detail="invalid spawn slot")

    def test_spawn_checks_every_descriptor_and_keeps_one_shot_inputs(self):
        slot = wire.SpawnSlot("one")
        for fd in (True, False, 2.0, "4", None):
            with self.subTest(fd=fd):
                self.refused(wire.prepare_wire_spawn, ["worker"], slot=slot, pass_fds=iter([3, fd]),
                             detail="invalid spawn slot")
        self.refused(wire.prepare_wire_spawn, iter(["worker"]), slot=slot, pass_fds=iter([3, -1]),
                     detail="invalid spawn slot")
        spec = wire.prepare_wire_spawn(iter(["worker", "arg"]), slot=slot, pass_fds=iter([4, 7]))
        self.assertEqual(spec.target, "worker")
        self.assertEqual(spec.argv, ("worker", "arg"))
        self.assertEqual(spec.keep_fds, (0, 1, 2, 4, 7))


if __name__ == "__main__":
    unittest.main()
