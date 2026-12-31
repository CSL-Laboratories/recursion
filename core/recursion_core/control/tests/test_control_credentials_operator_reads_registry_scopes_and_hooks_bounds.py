"""Contract: the control plane's credential store, scopes, run registry, operator reads, MCP hooks and approval and
setup commands let go of what they hold when they are interrupted, read a bounded amount, and decide by exact values,
never by one that only compares, counts or looks like the right one.

Every test runs on every platform with nothing skipped: the credential store runs on a POSIX stand-in over real files,
and sockets, peers and interpreters are in-memory stand-ins. No store of events is opened.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.approvals import effects
from recursion_core.control import credentials as creds
from recursion_core.control import hooks as control_hooks
from recursion_core.control import operator_reads_socket as transport
from recursion_core.control.commands import approval as approval_command
from recursion_core.control.commands import setup as setup_command
from recursion_core.control.credentials import CredentialRefused, CredentialStore, CredentialStoreError
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.methods import NotAccepted
from recursion_core.control.methods import approval as approval_methods
from recursion_core.control.operator_reads import OperatorReads
from recursion_core.control.registry import InMemoryRunRegistry, OwnerLockTable, StopUnattested
from recursion_core.control.scopes import Authorizer
from recursion_core.daemon_install import InstallRefused

POSITIONS = "operator.positions.inspect"
UID = 1000


class Twin(str):
    """A str whose hash and comparison are those of another one; it is written out as its own text."""

    def __new__(cls, text: str, claimed: str):
        made = super().__new__(cls, text)
        made.claimed = claimed
        return made

    def __eq__(self, other) -> bool:
        return other == self.claimed

    def __ne__(self, other) -> bool:
        return other != self.claimed

    def __hash__(self) -> int:
        return hash(self.claimed)

    def __deepcopy__(self, memo) -> Twin:
        return self


# -- the credential store ---------------------------------------------------------------------------------------
class Reader:
    """A file object that notes how much each ``read`` asked for."""

    def __init__(self, handle, asked: list) -> None:
        self.handle, self.asked = handle, asked

    def __enter__(self) -> Reader:
        return self

    def __exit__(self, *exc_info) -> None:
        self.handle.close()

    def read(self, size: int = -1) -> bytes:
        self.asked.append(size)
        return self.handle.read(size)


class PosixOS:
    """This host's ``os`` as the store needs it: every file is this user's and owner-only, a folder can be opened to
    be synced, and each descriptor no file object has taken over is in ``held`` until it is closed."""

    name, O_NOFOLLOW, O_NONBLOCK = "posix", 0, 0

    def __init__(self) -> None:
        self.held: set[int] = set()
        self.asked: list[int] = []
        self.fdopen_raises: BaseException | None = None

    def __getattr__(self, name: str):
        return getattr(os, name)

    def getuid(self) -> int:
        return UID

    def _node(self, st):
        kind = stat.S_IFMT(st.st_mode)
        return SimpleNamespace(st_mode=kind | (0o700 if stat.S_ISDIR(kind) else 0o600), st_uid=UID, st_dev=st.st_dev,
                               st_ino=st.st_ino, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=0)

    def lstat(self, path):
        return self._node(os.lstat(path))

    def stat(self, path, *, follow_symlinks: bool = True):
        return self._node(os.stat(path, follow_symlinks=follow_symlinks))

    def fstat(self, fd: int):
        return self._node(os.fstat(fd))

    def open(self, path, flags: int, mode: int = 0o777) -> int:
        folder = os.path.isdir(path)
        fd = os.open(os.devnull if folder else path, os.O_RDONLY if folder else flags, mode)
        self.held.add(fd)
        return fd

    def close(self, fd: int) -> None:
        self.held.discard(fd)
        os.close(fd)

    def fsync(self, fd: int) -> None:
        """Nothing here outlives the test."""

    def fdopen(self, fd: int, mode: str):
        if self.fdopen_raises is not None and mode == "wb":
            raise self.fdopen_raises
        self.held.discard(fd)
        handle = os.fdopen(fd, mode)
        return Reader(handle, self.asked) if mode == "rb" else handle


class CredentialStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.os, self.unlock_raises = PosixOS(), None
        self.addCleanup(lambda: [os.close(fd) for fd in self.os.held])   # what a defect leaked, so the folder goes

        def flock(fd: int, operation: int) -> None:
            if operation == 8 and self.unlock_raises is not None:
                raise self.unlock_raises

        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=flock)
        self.enterContext(mock.patch.multiple(creds, os=self.os, fcntl=fcntl))
        self.path = os.path.join(self.folder, "store", "credentials.json")

    def store(self, wall=lambda: 1000) -> CredentialStore:
        return CredentialStore(self.path, wall=wall)

    def test_a_clock_that_is_not_a_number_never_makes_an_expired_token_live(self) -> None:
        token, grant = self.store().mint("plugin", "alpha", ["read"], expires_at=2000)
        self.assertEqual(self.store(wall=lambda: 1999.5).verify(token, peer="p").token_id, grant.token_id)
        for answer in (True, False, "7", b"7"):     # int() takes each: a time at which nothing has expired yet
            store = self.store(wall=lambda answer=answer: answer)
            with self.subTest(answer=answer):
                with self.assertLogs(creds.__name__, "ERROR"), self.assertRaises(CredentialRefused) as caught:
                    store.verify(token, peer="p")
                self.assertEqual(caught.exception.detail, "store_unavailable")
                for ask in (lambda: store.held("plugin", "alpha"),
                            lambda: store.grant_scopes(grant.token_id, "plugin", "alpha"),
                            lambda: store.mint("plugin", "beta", ["read"])):
                    with self.assertRaises(CredentialStoreError):
                        ask()
                self.assertIsNotNone(store.revoke(self.store().mint("agent", "a", ["read"])[1].token_id).revoked_at)

    def test_a_write_whose_file_object_cannot_be_made_leaves_no_descriptor_and_no_file(self) -> None:
        store = self.store()
        for error in (MemoryError(), KeyboardInterrupt()):
            self.os.fdopen_raises = error
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                store.mint("device", "phone", ["read"])
            self.assertEqual(self.os.held, set())
            self.assertEqual(os.listdir(os.path.dirname(self.path)), [".credentials.json.lock"])
        self.os.fdopen_raises = None
        self.assertEqual(store.verify(store.mint("device", "phone", ["read"])[0], peer="p").id, "phone")
        self.assertEqual(self.os.held, set())

    def test_an_interrupted_unlock_still_closes_the_lock(self) -> None:
        store = self.store()
        for error, raised in ((KeyboardInterrupt(), True), (OSError(), False)):
            self.unlock_raises = error
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(KeyboardInterrupt) if raised else contextlib.nullcontext():
                    store.mint("device", "phone", ["read"])
                self.assertEqual(self.os.held, set())
        self.unlock_raises = None
        self.assertEqual(len(store.grants()), 2)    # each was written before its lock was let go

    def test_the_store_is_read_up_to_a_bound_and_refused_past_it(self) -> None:
        self.store().mint("device", "phone", ["read"])
        self.os.asked.clear()
        self.assertEqual(len(self.store().grants()), 1)
        self.assertTrue(self.os.asked)
        for size in self.os.asked:
            self.assertGreater(size, 0, "the whole file was read, however long it is")
        with mock.patch.object(creds, "MAX_STORE_BYTES", 64, create=True):
            with self.assertRaisesRegex(CredentialStoreError, "too large"):
                self.store()
        self.assertEqual(self.os.held, set())

    def test_a_full_store_mints_nothing_more_and_still_revokes(self) -> None:
        store = self.store()
        tokens = [store.mint("device", f"d{n}", ["read"]) for n in range(2)]
        with mock.patch.object(creds, "MAX_GRANTS", 2, create=True):
            with self.assertRaises(CredentialStoreError):
                store.mint("device", "d2", ["read"])
            self.assertEqual([grant.id for grant in store.grants()], ["d0", "d1"])
            store.revoke(tokens[0][1].token_id)
            with self.assertLogs(creds.__name__, "WARNING"), self.assertRaises(CredentialRefused) as caught:
                store.verify(tokens[0][0], peer="p")
            self.assertEqual(caught.exception.detail, "token_revoked")
            self.assertEqual(store.verify(tokens[1][0], peer="p").id, "d1")


# -- scopes: who may stop a run -----------------------------------------------------------------------------------
class StopScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        launch = {"owner": "alpha", "session_id": "s1"}
        self.runs: dict = {"mine": {"launch": launch}, "victim": {"launch": {"owner": "beta", "session_id": "s2"}}}
        held = SimpleNamespace(held=lambda kind, pid: frozenset({"run"}),
                               grant_scopes=lambda grant, kind, pid: frozenset({"run"}))
        self.auth = Authorizer(scope_of=lambda method: "run", credentials=held,
                               run_record=lambda run_id: self.runs.get(run_id))
        self.principals = {
            "run_not_owned": SimpleNamespace(kind="plugin", id="alpha", in_run_unit=False),
            "run_outside_session": SimpleNamespace(kind="session", id="s1", in_run_unit=False, grant="g")}

    def refused(self, params) -> None:
        for detail, principal in self.principals.items():
            with self.subTest(kind=principal.kind):
                verdict = self.auth(principal, "run.stop", params)
                self.assertIsNotNone(verdict, "a stop of another's run was let through")
                self.assertEqual(verdict[0], "scope_refused")
                self.assertIn(verdict[1], (detail, "run_not_owned"))

    def test_a_run_id_that_finds_one_run_and_names_another_stops_neither(self) -> None:
        self.refused({"run_id": Twin("victim", "mine")})
        for principal in self.principals.values():
            self.assertIsNone(self.auth(principal, "run.stop", {"run_id": "mine"}))

    def test_params_or_a_record_that_answer_get_their_own_way_stop_nothing(self) -> None:
        class Two(dict):
            def get(self, key, default=None):
                return {"run_id": "mine", "launch": {"owner": "alpha", "session_id": "s1"}}.get(key, default)

        self.refused(Two(run_id="victim"))
        self.runs["victim"] = Two(self.runs["victim"])
        self.refused({"run_id": "victim"})


# -- the run registry ---------------------------------------------------------------------------------------------
def run(run_id: str = "r", **fields) -> dict:
    return {"run_id": run_id, "tenant": "t", "state": "running", "cgroup": f"/cg/{run_id}", **fields}


def stopping(row: dict, **proof) -> dict:
    """``row`` with a stop whose attestation covers it, but for what ``proof`` replaces."""

    attestation = {"proof": "empty", "cgroup": row["cgroup"], "cgroup_marker": row["cgroup_marker"],
                   "member_ids": sorted(member["member_id"] for member in row["members"]),
                   "generation": row["generation"]}
    return {**row, "state": "stopped", "stop_attestation": {**attestation, **proof}}


class RegistryTests(unittest.TestCase):
    def test_a_release_given_one_key_as_a_str_does_not_drop_the_locks_its_letters_name(self) -> None:
        table = OwnerLockTable()
        table.acquire("owner", ["a", "b"])
        for keys in ("ab", b"ab", ""):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                table.release("owner", keys)
        self.assertEqual(table.held_keys(), ["a", "b"])
        table.release("owner", ["a", "b"])
        self.assertEqual(table.held_keys(), [])

    def test_a_snapshot_that_names_a_run_twice_does_not_reopen_its_stop(self) -> None:
        registry = InMemoryRunRegistry([run()])
        stopped = registry.put(stopping(registry.get("r")))
        for rows in ([stopped, run()], [run(), stopped], [run(), run()]):
            with self.assertRaises(ValueError):
                InMemoryRunRegistry(rows)
        self.assertEqual(InMemoryRunRegistry([stopped, run("s")]).get("r")["state"], "stopped")

    def test_a_state_that_compares_as_one_word_and_reads_as_another_is_refused(self) -> None:
        registry = InMemoryRunRegistry([run()])
        row = registry.get("r")
        for state in (Twin("stopped", "running"), mock.ANY, 1):     # stopped, with no proof, to whoever reads it
            with self.assertRaises(ValueError):
                registry.put({**row, "state": state})
            with self.assertRaises(ValueError):
                InMemoryRunRegistry([run(state=state)])
        stopped = registry.put(stopping(row))
        with self.assertRaises(ValueError):                         # running again, to whoever reads it
            registry.put({**stopped, "state": Twin("running", "stopped")})
        self.assertEqual(json.dumps(registry.get("r")["state"]), '"stopped"')

    def test_a_stop_is_attested_by_exact_text_for_exactly_its_members(self) -> None:
        class AnyList(list):
            def __eq__(self, other) -> bool:
                return True

            def __deepcopy__(self, memo) -> AnyList:
                return self

        registry = InMemoryRunRegistry([run(members=[{"member_id": "m", "pid": 7}])], processes=lambda pid: False)
        row = registry.get("r")
        marker = row["cgroup_marker"]
        for proof in ({"cgroup": Twin("/cg/other", "/cg/r")}, {"cgroup_marker": Twin("cg-99", marker)},
                      {"member_ids": AnyList(["other"])}):
            with self.subTest(field=next(iter(proof))):
                with self.assertRaises(StopUnattested):
                    registry.put(stopping(row, **proof))
                self.assertEqual(registry.get("r"), row)
        for name, value in (("cgroup", Twin("/cg/other", "/cg/r")), ("cgroup_marker", Twin("cg-99", marker))):
            with self.subTest(record=name), self.assertRaises(ValueError):
                registry.put(stopping({**row, name: value}))
        self.assertEqual(registry.put(stopping(row))["state"], "stopped")

    def test_a_marker_a_writer_names_for_the_same_cgroup_is_not_given_to_another(self) -> None:
        registry = InMemoryRunRegistry([run("a")])
        self.assertEqual(registry.put({**registry.get("a"), "cgroup_marker": "cg-2"})["cgroup_marker"], "cg-2")
        self.assertNotEqual(registry.put(run("b"))["cgroup_marker"], "cg-2")
        self.assertEqual(registry.put({**registry.get("a"), "cgroup_marker": 5})["cgroup_marker"], "cg-2")

    def test_a_marker_only_a_stops_proof_holds_is_not_given_to_another_cgroup(self) -> None:
        old = stopping({**run("z"), "generation": 1, "cgroup_marker": "cg-1", "members": []})
        del old["cgroup_marker"]
        registry = InMemoryRunRegistry([run("a"), old])
        self.assertEqual(registry.get("z")["cgroup_marker"], "cg-1")
        self.assertNotEqual(registry.get("a")["cgroup_marker"], "cg-1")

    def test_reaping_a_stopped_run_keeps_the_proof_it_is_loaded_by(self) -> None:
        members = [{"member_id": "m", "pid": 7}]
        old = stopping({**run(), "generation": 1, "cgroup_marker": "cg-1", "members": members})
        registry = InMemoryRunRegistry([old, run("live", members=members)], processes=lambda pid: False)
        self.assertEqual(len(registry.reap_orphans(lambda pid: False)), 2)
        row = registry.get("r")
        self.assertEqual((row["state"], row["members"], row["generation"]), ("stopped", [], 2))
        self.assertEqual(row["stop_attestation"], old["stop_attestation"])
        self.assertEqual(InMemoryRunRegistry([row]).get("r"), row)          # a restart takes its own snapshot back
        self.assertEqual(registry.put({**row, "engine": "e"})["engine"], "e")
        self.assertIsNone(registry.get("live")["stop_attestation"])


# -- the operator reads and their socket --------------------------------------------------------------------------
class OperatorReadsTests(unittest.TestCase):
    def test_an_answer_shares_nothing_with_its_source_or_the_next_answer(self) -> None:
        row, note, profile = {"a": 1}, {"list": [1]}, {"profile_id": "p", "more": [1]}
        reads = OperatorReads({"positions": lambda: {"venue": "paper", "rows": [row], "extra": {"note": note}}},
                              profile=profile)
        first, fresh = reads.call(POSITIONS), reads.call(POSITIONS)
        first["result"]["positions"][0]["a"] = 2
        first["result"]["note"]["list"].append(2)
        first["profile"]["more"].append(2)
        profile["more"].append(3)
        self.assertEqual((row, note), ({"a": 1}, {"list": [1]}))
        second = reads.call(POSITIONS)
        self.assertEqual((second["result"], second["profile"]), (fresh["result"], fresh["profile"]))
        self.assertEqual(second["profile"]["more"], [1])


class Accepting:
    """A listener that hands over one connection, then has its server stop."""

    def __init__(self, server, conn) -> None:
        self.server, self.conn = server, conn

    def accept(self):
        self.server._stop.set()
        return self.conn, None


class OperatorSocketTests(unittest.TestCase):
    def accepts(self, server, conn) -> None:
        server._uid, server._listener = UID, Accepting(server, conn)
        server._accept_loop()

    @staticmethod
    def server(**kwargs) -> transport.OperatorReadsServer:
        return transport.OperatorReadsServer(OperatorReads(), **{"peer_uid": lambda conn: UID, **kwargs})

    @staticmethod
    def platform(make_socket, **names):
        sockets = SimpleNamespace(socket=make_socket, SOCK_STREAM=1)
        return mock.patch.multiple(transport, _AF_UNIX=1, _SO_PEERCRED=17, _getuid=lambda: UID, socket=sockets,
                                   _peer_uid=lambda conn: UID, **names)

    def test_a_close_interrupted_while_it_waits_lets_go_of_every_socket_and_the_lock(self) -> None:
        for waits in ("_thread", "_workers"):
            server, listener, conn, released = self.server(), mock.Mock(), mock.Mock(), []
            server._listener, server._start_lock, server._path = listener, (-1, (0, 0)), "/nonexistent/w4bv/x.sock"
            server._conns.add(conn)
            waiting = mock.Mock(join=mock.Mock(side_effect=KeyboardInterrupt))
            setattr(server, waits, waiting if waits == "_thread" else [waiting])
            with self.subTest(waits=waits):
                with mock.patch.object(transport, "_release_start_lock", lambda path, held: released.append(held)):
                    with self.assertRaises(KeyboardInterrupt):
                        server.close()
                listener.close.assert_called_once_with()
                conn.shutdown.assert_called_once()
                self.assertEqual(released, [(-1, (0, 0))])

    def test_a_worker_there_is_no_memory_for_costs_one_connection_not_the_server(self) -> None:
        for failing in ("start", "__init__"):
            server, conn = self.server(max_connections=1), mock.Mock()
            with self.subTest(failing=failing):
                with mock.patch.object(threading.Thread, failing, side_effect=MemoryError):
                    self.accepts(server, conn)
                self.assertEqual(json.loads(conn.send.call_args.args[0])["code"], "busy")
                conn.close.assert_called_once_with()
                self.assertEqual((server._conns, server._workers), (set(), []))
                self.assertTrue(server._slots.acquire(blocking=False))

    def test_a_refusal_that_cannot_be_written_closes_its_connection_and_serving_goes_on(self) -> None:
        server, conn = self.server(peer_uid=lambda conn: UID + 1), mock.Mock()
        with mock.patch.object(server, "_encode", side_effect=MemoryError):
            self.accepts(server, conn)
        conn.close.assert_called_once_with()

    def test_an_interrupted_peer_check_closes_the_connection(self) -> None:
        for error in (SystemExit, KeyboardInterrupt):
            conn = mock.Mock()
            with self.subTest(error=error.__name__):
                with self.assertRaises(error):
                    self.accepts(self.server(peer_uid=mock.Mock(side_effect=error)), conn)
                conn.close.assert_called_once_with()
                conn.send.assert_not_called()

    def test_no_reply_is_over_the_cap_whatever_the_profile(self) -> None:
        big = "x" * transport.MAX_REPLY_BYTES
        for profile, shown in (({"profile_id": big}, None), ({"profile_id": "p"}, "p")):
            server, conn = transport.OperatorReadsServer(OperatorReads(profile=profile), max_connections=1), mock.Mock()
            server._answer = lambda conn: {"rows": big}
            self.assertTrue(server._slots.acquire(blocking=False))
            server._serve(conn)
            data = conn.sendall.call_args.args[0]
            self.assertLessEqual(len(data), transport.MAX_REPLY_BYTES)
            reply = json.loads(data)
            self.assertEqual((reply["code"], reply["profile"]["profile_id"]), ("reply_too_large", shown))
            server._reject(conn, "busy")            # a refusal keeps its own code, whatever had to be left out of it
            reply = json.loads(conn.send.call_args.args[0])
            self.assertEqual((reply["code"], reply["profile"]["profile_id"]), ("busy", shown))

    def test_a_path_no_socket_file_can_have_is_refused_before_anything_is_made(self) -> None:
        for path in ("/run/w4bv/a\0b.sock", "\0abstract", "/run/w4bv/\ud800.sock", 5):
            made: list = []
            names = {"fcntl": object(), "_secure_dir": lambda directory, uid, made=made: made.append(directory)}
            with self.subTest(path=repr(path)), self.platform(mock.Mock(side_effect=AssertionError), **names):
                with self.assertRaises(transport.SocketUnsafe):
                    transport.OperatorReadsServer(OperatorReads(), path).start()
                self.assertEqual(made, [])

    def test_the_client_asks_no_abstract_or_cut_short_address(self) -> None:
        for path, answered in (("\0abstract", False), ("/run/x.sock\0junk", False), ("/run/x.sock", True)):
            conn = mock.Mock(recv=mock.Mock(return_value=b'{"code":"ok"}\n'))
            with self.subTest(path=repr(path)), self.platform(lambda *args, conn=conn: conn):
                reply = transport.OperatorReadsClient(path).call(POSITIONS)
                self.assertEqual(conn.connect.called, answered)
                self.assertEqual((reply["code"], reply.get("delivered")),
                                 ("ok", None) if answered else ("control_api_unavailable", False))

    def test_a_client_with_no_descriptor_left_sent_nothing_and_says_so(self) -> None:
        with self.platform(mock.Mock(side_effect=OSError(24, "Too many open files"))):
            reply = transport.OperatorReadsClient("/run/x.sock").call(POSITIONS)
        self.assertEqual((reply["code"], reply["delivered"], reply["detail"]),
                         ("control_api_unavailable", False, "connect_failed: OSError"))


# -- the MCP hooks --------------------------------------------------------------------------------------------------
class McpHooksTests(unittest.TestCase):
    def provider(self, name: str = "served") -> mcp_hooks.MCPOrchestrationService:
        orchestrator = SimpleNamespace(dispatch=lambda method, params: {"code": "ok", "by": name})
        return mcp_hooks.MCPOrchestrationService(orchestrator, runtime=mock.Mock())

    @staticmethod
    def control():
        return SimpleNamespace(_answer=lambda *args: {"code": "base"})

    def test_a_peer_inside_a_run_is_refused_with_no_hooks_composed_too(self) -> None:
        control = self.control()
        self.provider()._attach_control(control)
        for inside, code in ((True, "scope_refused"), (None, "scope_refused"), (False, "ok")):
            peer = control_hooks.Principal("session", "s1", in_run_unit=inside)
            for method in ("subagent.spawn", "thread.message.send"):
                with self.subTest(inside=inside, method=method):
                    self.assertEqual(control._answer(method, {}, 0, peer)["code"], code)
        self.assertEqual(control._answer("subagent.spawn", {})["code"], "ok")
        relayed = control._answer("subagent.spawn", {}, 0, object())
        self.assertEqual(relayed, {"code": "scope_refused", "detail": "relayed"})

    def test_a_stopped_service_does_not_answer_again_when_the_one_around_it_stops(self) -> None:
        control, inner, outer = self.control(), self.provider("inner"), self.provider("outer")
        inner._attach_control(control)
        outer._attach_control(control)
        inner.stop()
        self.assertEqual(control._answer("subagent.spawn", {}), {"code": "ok", "by": "outer"})
        outer.stop()
        self.assertEqual(control._answer("subagent.spawn", {}), {"code": "base"})
        inner._attach_control(control)
        self.assertEqual(control._answer("subagent.spawn", {}), {"code": "ok", "by": "inner"})

    def test_an_interrupted_stop_still_closes_the_runtime(self) -> None:
        for error in (KeyboardInterrupt, RuntimeError):
            provider = self.provider()
            provider._runtime.bind_host_persistence.side_effect = error
            with self.subTest(error=error.__name__), self.assertRaises(error):
                provider.stop()
            provider._runtime.close.assert_called_once_with()
            self.assertFalse(provider.ready)

    def test_only_an_exact_false_takes_the_free_threading_gate_away(self) -> None:
        for given, required in ((None, True), (0, True), ("", True), (True, True), (False, False)):
            provider = self.provider()
            provider.configure_plugin_security(gil_probe=object(), require_free_threaded=given)
            applied = provider._runtime.plugins.set_security.call_args.kwargs["require_free_threaded"]
            with self.subTest(given=given):
                self.assertIs(applied, required)
                self.assertIs(provider._pending_plugin_security[2], required)


# -- the approval and setup commands ----------------------------------------------------------------------------------
class ApprovalTests(unittest.TestCase):
    @staticmethod
    def open(text: str) -> tuple[int, str, str]:
        approval = {"state": "pending", "revision": 1, "digest": "d", "rendered": [{"trust": "trusted", "text": text}]}
        client = SimpleNamespace(call=lambda method, params: {"code": "ok", "approval": approval})
        out, err = io.StringIO(), io.StringIO()
        args = SimpleNamespace(approval_action="open", approval_id="apr-1", out=out, err=err)
        return approval_command.dispatch(args, client), out.getvalue(), err.getvalue()

    def test_no_character_the_core_never_shows_raw_reaches_the_terminal(self) -> None:
        for first, last in effects._NOT_SHOWN_RAW:
            for point in {first, last}:
                with self.subTest(point=hex(point)):
                    status, out, err = self.open("pay" + chr(point) + "alice")
                    self.assertEqual((status, out), (1, ""))
                    self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")
                    self.assertTrue(approval_command._sanitize_segment(chr(point)).isascii())
            for point in (first - 1, last + 1):     # and the core's list is this one: nothing beside it is refused
                if 0 <= point <= 0x10FFFF and effects._shown_raw(point):
                    self.assertFalse(approval_command._has_unsafe_terminal_chars(chr(point)), hex(point))
        self.assertEqual(self.open("caf\u00e9 \u6771\u4eac")[0], 0)

    def test_a_revision_is_the_digits_open_printed(self) -> None:
        root = argparse.ArgumentParser()
        approval_command.parser(root.add_subparsers())
        answer = ["approval", "answer", "apr-1", "deny", "--digest", "d", "--revision"]
        self.assertEqual(root.parse_args([*answer, "12"]).revision, 12)
        for text in ("1_2", " 12", "12\n", "+12", "\u0661\u0662", "9" * 400, "0", ""):
            with self.subTest(text=text[:9]), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit):
                    root.parse_args([*answer, text])
                self.assertIn("revision must be", err.getvalue())

    def test_a_principal_that_cannot_be_read_is_a_scope_refusal_not_a_failed_handler(self) -> None:
        class Unreadable:
            in_run_unit = False

            def public(self) -> dict:
                raise RuntimeError("no such principal")

        queue = mock.Mock()
        table = approval_methods.handlers(queue)
        ctx = SimpleNamespace(principal=Unreadable(), tx=None, after_commit=None)
        for method in ("approval.open", "approval.answer"):
            with self.subTest(method=method), self.assertRaises(NotAccepted) as caught:
                table[method](ctx, {})
            self.assertEqual(caught.exception.answer, {"code": "scope_refused", "detail": "approve"})
        self.assertEqual(queue.mock_calls, [])


class SetupTests(unittest.TestCase):
    @staticmethod
    def probe(stdout: str) -> dict:
        with mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=0, stdout=stdout)):
            return setup_command.probe_interpreter("/opt/python3.14t")

    def test_an_interpreter_that_answers_no_strict_json_is_a_typed_refusal(self) -> None:
        doubled = '{"free_threaded_build": false, "free_threaded_build": true}'
        for text in (doubled, "[" * 200_000, '{"version": NaN}', '{"version": 1e999}', "", "[]"):
            with self.subTest(text=text[:20]), self.assertRaises(InstallRefused) as caught:
                self.probe(text)
            self.assertEqual(caught.exception.kind, "interpreter_unknown")
        info = {"implementation": "cpython", "version": [3, 14], "free_threaded_build": True, "package": "/p"}
        self.assertEqual(self.probe(json.dumps(info) + "\n"), info)


if __name__ == "__main__":
    unittest.main()
