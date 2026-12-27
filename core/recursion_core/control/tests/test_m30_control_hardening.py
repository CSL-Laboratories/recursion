"""Control races, strict identities and resource cleanup."""
import copy
import io
import stat
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from recursion_core.control import api, credentials, hooks, methods, registry as reg
from recursion_core.control.tests import test_seams as seams
from recursion_core.control_transport import _unix_server_lifecycle as lifecycle, unix


class StartTests(unittest.TestCase):
    def setUp(self):
        self.params = dict(tenant="t", engine="e", prompt="hello", client_key="key")
        self.registry = reg.InMemoryRunRegistry()
        self.launch = Mock(side_effect=RuntimeError)
        self.api = api.ControlAPI(self.registry, None, self.launch, lambda: 1, new_run_id=lambda: "run")
        self.assertEqual(self.api.start(self.params)["code"], "start_failed")
        self.launch.side_effect = None
        self.launch.return_value = {"cgroup": "second"}

    def running(self, snapshot):
        self.registry.commit_gate = None
        self.registry.put(dict(self.registry.get("run"), state="running", cgroup="first"))

    def check_retry(self):
        result = self.api.start(self.params)
        self.assertTrue(result["duplicate"])
        self.assertEqual(result["run"]["cgroup"], "first")
        self.assertEqual(self.launch.call_count, 1)

    def test_transition_after_retry_decision(self):
        retry = self.api._retry

        def race(snapshot):
            answer = retry(snapshot)
            if answer is None:
                self.running(snapshot)
            return answer

        with patch.object(self.api, "_retry", race):
            self.check_retry()

    def test_transition_during_cas(self):
        self.registry.commit_gate = self.running
        self.check_retry()

    def test_tenant_changes_during_cas(self):
        def move(snapshot):
            self.registry.commit_gate = None
            self.registry.put(dict(self.registry.get("run"), tenant="other"))
        self.registry.commit_gate = move
        self.assertEqual(self.api.start(self.params), dict(code="request_invalid", detail="client_key_reused"))
        self.assertEqual(self.launch.call_count, 1)

    def test_failed_marker_cannot_relaunch_another_generation(self):
        self.launch.side_effect = RuntimeError
        with patch.object(self.api, "_try_put", return_value=False):
            self.assertFalse(self.api.start(self.params)["recorded"])
        self.registry.put(dict(self.registry.get("run"), state="start_failed"))
        other = api.ControlAPI(self.registry, None, lambda p: {}, lambda: 2)
        self.assertEqual(other.start(self.params)["code"], "start_unconfirmed")
        self.assertEqual(self.api.start(self.params)["code"], "start_unconfirmed")
        self.assertEqual(self.launch.call_count, 2)

    def test_lock_tuple_is_unambiguous(self):
        self.assertNotEqual(api._start_lock_key(("a\0b", "c")), api._start_lock_key(("a", "b\0c")))

    def test_close_error_releases_successor_once(self):
        with patch.object(api, "os", O_NOFOLLOW=1, O_DIRECTORY=2, O_CLOEXEC=4, O_RDONLY=0) as ops:
            ops.open.side_effect = [7, 8]
            ops.close.side_effect = [OSError, None]
            with self.assertRaises(OSError):
                self.api._open_nofollow("root", ("child",))
            self.assertEqual(ops.close.call_args_list, [call(7), call(8)])


class ControlTests(unittest.TestCase):
    def test_stop_during_failed_start_survives_retry(self):
        entered, release = threading.Event(), threading.Event()

        def fail(params):
            entered.set()
            release.wait(10)
            raise RuntimeError("launch failed")

        params = dict(tenant="t", engine="e", prompt="hello", client_key="key")
        registry = reg.InMemoryRunRegistry()
        starter = Mock(side_effect=fail)
        control = api.ControlAPI(registry, None, starter, lambda: 1, new_run_id=lambda: "run")
        with ThreadPoolExecutor(1) as pool:
            start = pool.submit(control.call, "run.start", params)
            try:
                self.assertTrue(entered.wait(5))
                generation = registry.get("run")["generation"]
                stop = control.call("run.stop", {"run_id": "run"})
                self.assertEqual((stop["code"], stop["reason"]), ("pending", "cgroup_unknown"))
                pending = registry.get("run")
                self.assertGreater(pending["generation"], generation)
                self.assertEqual(pending["state"], "starting")
                self.assertIsNone(pending["cgroup"])
                self.assertIsNotNone(pending["stop"])
            finally:
                release.set()
            result = start.result(5)
        self.assertEqual(result["code"], "start_failed")
        self.assertIs(result["recorded"], True)
        record = registry.get("run")
        self.assertEqual(record["state"], "start_failed")
        self.assertEqual(record["stop"], pending["stop"])
        self.assertEqual(control.call("run.status", {"run_id": "run"})["run"]["state"], "start_failed")
        for client in (control, api.ControlAPI(registry, None, starter, lambda: 2)):
            retry = client.call("run.start", params)
            self.assertEqual((retry["code"], retry["detail"]), ("start_failed", "stop_requested"))
            self.assertIs(retry["duplicate"], True)
        starter.assert_called_once()

    def test_digest_tenant_handler_and_replay_agree(self):
        store = seams.FakeStore()
        self.addCleanup(store.close)
        class Alias(dict):
            def __deepcopy__(self, memo):
                return self
        class NoCopy(list):
            __deepcopy__ = Mock(side_effect=copy.Error)
        given = dict(seams.TURN, items=NoCopy([Alias(tenant="first")]))
        original = dict(seams.TURN, items=[{"tenant": "first"}])
        digest = methods.payload_digest
        seen = []

        def mutate(params):
            result = digest(params)
            given["items"][0]["tenant"] = "second"
            given["command_id"] = "cmd-other"
            return result

        def tenant(principal, params):
            return params["items"][0]["tenant"]

        def handler(ctx, params):
            seen.append(copy.deepcopy(params))
            return dict(code="ok", value=tenant(None, params))

        table = seams.table_with(store, tenant, **{"session.turn": handler})
        with patch.object(methods, "payload_digest", mutate):
            answer = table.dispatch("session.turn", given, hooks.OWNER, None)
        self.assertEqual(answer["value"], "first")
        self.assertEqual(table.dispatch("session.turn", original, hooks.OWNER, None), answer)
        self.assertEqual(seen, [original])
        deep = None
        for _ in range(1100):
            deep = [deep]
        for key, detail in [("short", "command_id"), ("cmd-0001", "params")]:
            result = table.dispatch("session.turn", dict(command_id=key, data=deep), hooks.OWNER, None)
            self.assertEqual(result, dict(code="request_invalid", detail=detail))

    def test_scopes_use_time_after_refresh(self):
        store = object.__new__(credentials.CredentialStore)
        store._lock = threading.Lock()
        store._grants = {"grant": dict(kind="plugin", id="p", revoked_at=None, expires_at=2, scopes=["read"])}
        for read, args in [(store.grant_scopes, ("grant", "plugin", "p")), (store.held, ("plugin", "p"))]:
            store._now = Mock(return_value=1)
            store._refresh = lambda: setattr(store._now, "return_value", 2)
            with self.subTest(method=read.__name__):
                self.assertEqual(read(*args), frozenset())

    def test_duplicate_store_keys_refused(self):
        store = object.__new__(credentials.CredentialStore)
        store._path, store._uid = "file", 1
        with patch.object(credentials, "os", O_NOFOLLOW=1, O_NONBLOCK=2, O_RDONLY=0, O_CLOEXEC=4) as ops:
            ops.fstat.return_value.st_uid = 1
            ops.fstat.return_value.st_mode = stat.S_IFREG | 0o600
            ops.fdopen.return_value = io.BytesIO(b'{"version":2,"version":1,"credentials":[]}')
            with self.assertRaisesRegex(credentials.CredentialStoreError, "JSON"):
                store._load()

    def test_source_fault_is_redacted(self):
        service = hooks.Hooks()
        service._single["credentials"] = Mock(side_effect=RuntimeError("sensitive value"))
        with self.assertLogs(hooks.__name__, "WARNING") as logs, self.assertRaises(KeyError):
            service.credentials("conn", "name")
        self.assertIn("RuntimeError", logs.output[0])
        self.assertNotIn("sensitive value", logs.output[0])
        self.assertIsNone(logs.records[0].exc_info)

    def test_order_rechecked_on_wake(self):
        table = reg.OwnerLockTable()
        table.acquire("other", ["a"])
        waiting, wait = threading.Event(), table._cv.wait
        with patch.object(table._cv, "wait", lambda: waiting.set() or wait()), ThreadPoolExecutor(1) as pool:
            pending = pool.submit(table.acquire, "owner", ["a"])
            try:
                self.assertTrue(waiting.wait(5))
                table.acquire("owner", ["z"])
                with self.assertRaises(reg.LockOrderError):
                    pending.result(5)
            finally:
                table.release("other", ["a"])

    def test_strict_generation_and_pid(self):
        record = dict(run_id="r", state="running", cgroup="cg")
        for bad, op, error in [
            (False, lambda r, x: r.put(dict(run_id="other", generation=x)), reg.StaleGeneration),
            (True, lambda r, x: r.put(dict(record, generation=x)), reg.StaleGeneration),
            (True, lambda r, x: r.join_member("r", x, "m", 3), reg.StaleGeneration),
            (True, lambda r, x: r.join_member("r", 1, "m", x), reg.JoinRefused),
        ]:
            with self.subTest(operation=op), self.assertRaises(error):
                op(reg.InMemoryRunRegistry([record]), bad)

    def test_invalid_snapshot_fields_are_not_reused(self):
        row = dict(run_id="r", state="running", cgroup="cg")
        for bad in (True, 0, -1):
            with self.assertRaises(reg.StaleGeneration):
                reg.InMemoryRunRegistry([dict(row, generation=bad)])
        for member in (dict(member_id="m", pid=True), "bad", 123):
            with self.subTest(member=member, source="snapshot"), self.assertRaises(reg.JoinRefused):
                reg.InMemoryRunRegistry([dict(row, members=[member])])
            with self.subTest(member=member, source="put"), self.assertRaises(reg.JoinRefused):
                reg.InMemoryRunRegistry().put(dict(row, members=[member]))

    def test_proof_generation_is_not_a_boolean(self):
        registry = reg.InMemoryRunRegistry()
        row = registry.put(dict(run_id="r", state="running", cgroup="cg"))
        proof = dict(proof="empty", cgroup="cg", cgroup_marker=row["cgroup_marker"],
                     member_ids=[], generation=True)
        stopped = dict(row, state="stopped", stop_attestation=proof)
        for generation in (True, 0, -1):
            with self.assertRaises(reg.StopUnattested):
                reg.InMemoryRunRegistry([dict(stopped, stop_attestation=dict(proof, generation=generation))])
        with self.assertRaises(reg.StopUnattested):
            reg.InMemoryRunRegistry([dict(stopped, stop_attestation=dict(proof, generation=1, member_ids=["m"]),
                                          members=[dict(member_id="m", pid=None)])])
        with self.subTest("commit"), self.assertRaises(reg.StopUnattested):
            registry.put(stopped)


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        self.ops = self.enterContext(patch.object(lifecycle, "os"))
        self.ops.lstat.return_value = SimpleNamespace(st_dev=1, st_ino=2)
        self.server = self.fresh()

    def fresh(self):
        self.ops.reset_mock()
        return SimpleNamespace(_lock=threading.Lock(), _lock_fd=7, _sock=Mock(), _path="socket",
                               _stop=threading.Event(), _thread=None, _workers=set(), _conns=set(),
                               _cleanup_lock=threading.Lock(), _worker_conns={}, _close_on_retire=None,
                               _idle_timeout_s=1, _bound=(1, 2))

    def test_live_threads_keep_lock_until_retry(self):
        for role in ("worker", "accept"):
            with self.subTest(role=role):
                server = self.fresh()
                thread = Mock(ident=77)
                thread.is_alive.return_value = True
                server._thread = thread if role == "accept" else None
                server._workers = {thread} if role == "worker" else set()
                lifecycle.close_server(server)
                thread.join.assert_called_once_with(timeout=5.0 if role == "accept" else 2.0)
                self.ops.unlink.assert_not_called()
                self.ops.close.assert_not_called()
                self.assertEqual(server._lock_fd, 7)
                self.assertIs(server._close_on_retire, True)
                thread.is_alive.return_value = False
                lifecycle.close_server(server)
                self.ops.unlink.assert_called_once()
                self.ops.close.assert_called_once_with(7)

    def test_release_waits_for_unlink(self):
        release = threading.Thread(target=lifecycle.release_server_lock, args=(self.server,))
        def unlink(path):
            self.assertTrue(self.server._cleanup_lock.locked())
            release.start()
            release.join(0.1)
            self.ops.close.assert_not_called()
        self.ops.unlink.side_effect = unlink
        lifecycle.close_server(self.server, release_lock=False)
        release.join(5)
        self.ops.close.assert_called_once_with(7)

    def test_timeout_then_release_on_accept_retirement(self):
        self.server._thread = Mock(ident=77)
        lifecycle.close_server(self.server, release_lock=False)
        self.assertIs(self.server._close_on_retire, False)
        lifecycle.release_server_lock(self.server)
        self.ops.close.assert_not_called()
        lifecycle.retire_server_thread(self.server)
        self.ops.unlink.assert_called_once()
        self.ops.close.assert_called_once_with(7)

    def test_handler_keeps_reply_socket_until_retirement(self):
        me, conn = threading.current_thread(), Mock()
        self.server._workers.add(me)
        self.server._worker_conns[me] = conn
        self.server._conns.add(conn)
        lifecycle.close_server(self.server)
        conn.shutdown.assert_not_called()
        lifecycle.retire_server_thread(self.server, conn)
        self.ops.close.assert_called_once_with(7)

    def test_cleanup_error_releases_lock(self):
        for error in (OSError, PermissionError):
            with self.subTest(error=error):
                server = self.fresh()
                failing = server._sock.close if error is OSError else self.ops.unlink
                failing.side_effect = error
                self.assertRaises(error, lifecycle.close_server, server)
                self.ops.close.assert_called_once_with(7)

    def test_connection_limits_are_counts(self):
        with (patch.object(unix, "refuse_remote_bind", return_value="folder"),
              patch.object(unix, "require_unix_transport"), patch.object(unix.os, "geteuid", create=True)):
            self.assertRaises(ValueError, unix.UnixControlServer, "folder", Mock(), priority=1, reserved_connections=1)
            for field in ("max_connections", "reserved_connections"):
                for bad in (True, 1.5):
                    with self.subTest(field=field, bad=bad), self.assertRaises(ValueError):
                        unix.UnixControlServer("folder", Mock(), priority=Mock(), **{field: bad})


if __name__ == "__main__":
    unittest.main()
