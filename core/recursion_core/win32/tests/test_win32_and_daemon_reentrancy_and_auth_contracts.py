"""Contracts for six defects: three in the Windows backend and three in the daemon.

* ``_api._read_security`` and ``_api.local_volume`` keep the first call's answer when the same thread
  enters them again (signal handler, audit hook, finalizer) before that answer is copied out.
* ``paths.user_only_dacl`` refuses an ACE with anything in either object GUID field.
* ``CrossOSKillTree.confirm`` answers EMPTY when another caller finalized the run first.
* ``teardown_composition`` releases the socket lock when ``server.close()`` raises, and raises that error.
* The engine-MCP endpoint refuses any uid that is not exactly an ``int``, and a lineage cycle of any length.

No case needs a Windows host: ``_api.py`` is loaded over the recorder of ``test_backend_calls`` with its
native buffer path switched on, so every case runs on every platform.
"""
from __future__ import annotations

import ctypes
import sys
import threading
import types
import unittest
from unittest import mock

from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.control_transport.peercred import PeerCred
from recursion_core.daemon import _crossos_killtree as killtree
from recursion_core.daemon import _mcp_endpoint as endpoint
from recursion_core.daemon._compose_lifecycle import teardown_composition
from recursion_core.win32 import paths
from recursion_core.win32.tests import test_backend_calls as backend_calls

USER = "S-1-5-21-111-222-333-1001"
OTHER = "S-1-5-21-111-222-333-1002"
OUTER, INNER = 7, 9
AUDIT_EVENT = "recursion.test.win32_reentry"
GUID = "bf967aba-0de6-11d0-a285-00aa003049e2"

_AUDIT_ACTION: list = []  # An audit hook cannot be removed, so the one hook does nothing while this is empty.
_AUDIT_INSTALLED: list = []


def _audit_hook(event: str, _args: tuple) -> None:
    if event == AUDIT_EVENT and _AUDIT_ACTION:
        _AUDIT_ACTION.pop()()


def _descriptor(fill: int, length: int) -> bytes:
    """Distinct bytes with the self-relative flag where ``_read_security`` looks for it."""
    return bytes((1, 0, 0, 0x80)) + bytes((fill,)) * (length - 4)


class _NativeWorld(backend_calls._World):
    """The recorder, answering the two native queries per handle and then running ``between`` once."""

    def __init__(self) -> None:
        super().__init__()
        self.between = None
        self.fail_status = 0
        self.descriptors = {OUTER: _descriptor(0x11, 64), INNER: _descriptor(0x22, 96)}
        self.devices = {OUTER: (0x7, 0x10), INNER: (0x7, 0x0)}  # outer: a remote disk; inner: a fixed one
        self.buffers: list[tuple[int, int]] = []

    def _after_answer(self) -> None:
        between, self.between = self.between, None
        if between is not None:
            between()

    def on_NtQuerySecurityObject(self, handle, info, buffer, size, needed):
        self.buffers.append((handle, ctypes.addressof(buffer)))
        if self.fail_status:
            return self.fail_status
        raw = self.descriptors[handle]
        ctypes.memmove(buffer, raw, len(raw))
        needed._obj.value = len(raw)
        self._after_answer()
        return 0

    def on_NtQueryVolumeInformationFile(self, handle, status_block, info, size, kind):
        self.buffers.append((handle, ctypes.addressof(info._obj)))
        if self.fail_status:
            return self.fail_status
        info._obj.DeviceType, info._obj.Characteristics = self.devices[handle]
        self._after_answer()
        return 0


class _NativeBackend(backend_calls._Backend):
    world_class = _NativeWorld

    def setUp(self) -> None:
        super().setUp()
        self.module._NATIVE_WIN32_DLLS = True
        self.answers = {OUTER: (OTHER, f"D:P(A;;FA;;;{OTHER})"), INNER: (USER, f"D:P(A;;FA;;;{USER})")}
        for handle, answer in self.answers.items():
            self.module._SD_CACHE[self.world.descriptors[handle]] = answer
        self.addCleanup(_AUDIT_ACTION.clear)

    def reenter_through_audit_hook(self, action) -> None:
        if not _AUDIT_INSTALLED:
            sys.addaudithook(_audit_hook)
            _AUDIT_INSTALLED.append(True)
        _AUDIT_ACTION.append(action)
        self.world.between = lambda: sys.audit(AUDIT_EVENT)

    def reenter_at_each_line(self, function, outer, inner, expected_outer, expected_inner) -> int:
        """Run ``outer`` once per line of ``function``, entering ``inner`` at that line as a signal handler would."""
        code, line = function.__code__, 0
        while True:
            state = {"left": line, "inner": None}

            def on_line(frame, event, arg, state=state):
                if event == "line":
                    if state["left"] == 0:
                        state["inner"] = inner()
                    state["left"] -= 1
                return on_line

            previous = sys.gettrace()
            sys.settrace(lambda frame, event, arg: on_line if frame.f_code is code else None)
            try:
                answer = outer()
            finally:
                sys.settrace(previous)
            if state["left"] >= 0:
                return line
            self.assertEqual(expected_inner, state["inner"], f"inner call at line event {line}")
            self.assertEqual(expected_outer, answer, f"outer call after reentry at line event {line}")
            line += 1


class ReadSecurityReentrancyTests(_NativeBackend):
    def test_reentry_from_the_native_call_keeps_the_first_owner_and_dacl(self) -> None:
        seen = []
        self.world.between = lambda: seen.append(self.api._read_security(INNER))
        self.assertEqual(self.answers[OUTER], self.api._read_security(OUTER))
        self.assertEqual([self.answers[INNER]], seen)
        (_, outer_buffer), (_, inner_buffer) = self.world.buffers
        self.assertNotEqual(outer_buffer, inner_buffer)

    def test_reentry_from_an_audit_hook_keeps_the_first_owner_and_dacl(self) -> None:
        seen = []
        self.reenter_through_audit_hook(lambda: seen.append(self.api.describe(INNER)))
        first = self.api.describe(OUTER)
        self.assertEqual(self.answers[OUTER], (first.owner, first.dacl))
        self.assertEqual([self.answers[INNER]], [(probe.owner, probe.dacl) for probe in seen])
        self.assertFalse(paths.user_only_dacl(first.dacl, USER), "another handle's DACL answered for this one")

    def test_reentry_at_every_line_keeps_both_answers(self) -> None:
        lines = self.reenter_at_each_line(
            self.module.Api._read_security, lambda: self.api._read_security(OUTER),
            lambda: self.api._read_security(INNER), self.answers[OUTER], self.answers[INNER])
        self.assertGreater(lines, 5)

    def test_nested_reentry_and_failure_leave_the_guard_open(self) -> None:
        def second() -> None:
            self.world.between = lambda: self.assertEqual(self.answers[OUTER], self.api._read_security(OUTER))
            self.assertEqual(self.answers[INNER], self.api._read_security(INNER))

        self.world.between = second
        self.assertEqual(self.answers[OUTER], self.api._read_security(OUTER))
        self.assertEqual(3, len({address for _, address in self.world.buffers}))

        def boom() -> None:
            raise KeyboardInterrupt

        self.world.between = boom
        with self.assertRaises(KeyboardInterrupt):
            self.api._read_security(OUTER)
        self.world.buffers.clear()
        self.assertEqual(self.answers[INNER], self.api._read_security(INNER))
        self.assertEqual([(INNER, ctypes.addressof(self.module._TLS.sd_buf))], self.world.buffers)


class LocalVolumeReentrancyTests(_NativeBackend):
    def test_reentry_from_the_native_call_keeps_a_remote_volume_remote(self) -> None:
        seen = []
        self.world.between = lambda: seen.append(self.api.local_volume(INNER))
        self.assertIs(False, self.api.local_volume(OUTER))
        self.assertEqual([True], seen)

    def test_reentry_from_an_audit_hook_keeps_a_remote_volume_remote(self) -> None:
        seen = []
        self.reenter_through_audit_hook(lambda: seen.append(self.api.local_volume(INNER)))
        self.assertIs(False, self.api.local_volume(OUTER))
        self.assertEqual([True], seen)

    def test_reentry_at_every_line_keeps_both_verdicts(self) -> None:
        for outer, inner in ((OUTER, INNER), (INNER, OUTER)):
            lines = self.reenter_at_each_line(
                self.module.Api.local_volume, lambda: self.api.local_volume(outer),
                lambda: self.api.local_volume(inner), outer == INNER, inner == INNER)
            self.assertGreater(lines, 4)

    def test_a_failed_query_raises_and_leaves_the_guard_open(self) -> None:
        self.world.fail_status = 0xC0000022
        with self.assertRaises(OSError):
            self.api.local_volume(OUTER)
        self.world.fail_status = 0
        self.world.buffers.clear()
        self.assertIs(True, self.api.local_volume(INNER))
        self.assertEqual([(INNER, ctypes.addressof(self.module._TLS.dev))], self.world.buffers)


class ObjectGuidDaclTests(unittest.TestCase):
    BAD_FIELDS = (("bogus", "bogus"), ("bogus", ""), ("", "bogus"), (GUID, ""), ("", GUID), (" ", ""), ("", " "))

    def test_any_object_guid_field_is_refused(self) -> None:
        for object_guid, inherited in self.BAD_FIELDS:
            for rights in ("FA", "0x1f01ff"):
                sddl = f"D:P(A;;{rights};{object_guid};{inherited};{USER})"
                with self.subTest(sddl=sddl):
                    self.assertIs(False, paths.user_only_dacl(sddl, USER))

    def test_the_plain_ace_is_still_accepted(self) -> None:
        self.assertIs(True, paths.user_only_dacl(f"D:P(A;;FA;;;{USER})", USER))
        self.assertIs(True, paths.user_only_dacl(paths.protected_sddl(USER), USER))

    def test_such_a_dacl_is_repaired_and_refused_when_it_stays(self) -> None:
        bad = paths.Probe(True, False, USER, f"D:P(A;;FA;bogus;bogus;{USER})")
        good = paths.Probe(True, False, USER, f"D:P(A;;FA;;;{USER})")
        sddl = paths.protected_sddl(USER)
        real = mock.Mock()
        real.describe.side_effect = [bad, good]
        paths.check_owned(real, 3, USER, sddl)
        self.assertEqual([mock.call(3, sddl)], real.apply_handle.mock_calls)
        real.describe.side_effect = [bad, bad]
        with self.assertRaises(paths.Win32Refused) as refused:
            paths.check_owned(real, 3, USER, sddl)
        self.assertEqual("dacl_refused", refused.exception.reason)


class ConcurrentConfirmTests(unittest.TestCase):
    CGROUP = "recursion-run-race.service"

    def setUp(self) -> None:
        self.tree = killtree.CrossOSKillTree()
        self.closed: list[int] = []
        self.active = 0
        for name, value in (("close_win32_job", self.closed.append),
                            ("_win32_job_active_processes", lambda _job: self.active)):
            patcher = mock.patch.object(killtree, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def register(self, kind: type = killtree.TrackedRun, **fields):
        entry = kind(run_id="race", cgroup=self.CGROUP, **fields)
        self.tree.register(entry)
        return entry

    def elsewhere(self, action):
        """The result of ``action`` run to its end on another thread."""
        out: list = []
        worker = threading.Thread(target=lambda: out.append(action()), daemon=True)
        worker.start()
        worker.join(30)
        self.assertEqual(1, len(out), "the other caller did not finish")
        return out[0]

    def confirm_after_another_caller(self) -> str:
        """Caller A is past its first check when caller B confirms the same run and finalizes it."""
        real, others = killtree._win32_or_cb_alive, []

        def alive(entry):
            if not others:
                others.append(None)
                others[0] = self.elsewhere(lambda: self.tree.confirm(self.CGROUP, 1.0))
            return real(entry)

        with mock.patch.object(killtree, "_win32_or_cb_alive", alive):
            answer = self.tree.confirm(self.CGROUP, 1.0)
        self.assertEqual([EMPTY], others)
        return answer

    def test_a_job_finalized_by_another_caller_is_empty(self) -> None:
        entry = self.register(job_handle=77)
        self.assertEqual(EMPTY, self.confirm_after_another_caller())
        self.assertEqual(([77], 0), (self.closed, entry.confirm_in_flight))

    def test_a_callback_run_finalized_by_another_caller_is_empty(self) -> None:
        exits = []
        self.register(is_alive_fn=lambda: False, terminate_fn=lambda: None, on_exit=lambda: exits.append(1))
        self.assertEqual(EMPTY, self.confirm_after_another_caller())
        self.assertEqual([1], exits)

    def test_callbacks_cleared_between_check_and_call_are_empty(self) -> None:
        tree, elsewhere = self.tree, self.elsewhere

        class Racing(killtree.TrackedRun):
            """Another caller finalizes the run right after the named callback is first read."""

            race_on = ""

            def _read(self, name):
                value = self.__dict__.get(name)
                if value is not None and self.race_on == name:
                    self.race_on = ""
                    elsewhere(lambda: tree._finalize_empty(self))
                return value

            is_alive_fn = property(lambda self: self._read("is_alive_fn"),
                                   lambda self, value: self.__dict__.__setitem__("is_alive_fn", value))
            terminate_fn = property(lambda self: self._read("terminate_fn"),
                                    lambda self, value: self.__dict__.__setitem__("terminate_fn", value))

        for name, alive in (("is_alive_fn", False), ("terminate_fn", True)):
            with self.subTest(callback=name):
                self.tree = tree = killtree.CrossOSKillTree()
                entry = self.register(Racing, is_alive_fn=lambda alive=alive: alive, terminate_fn=lambda: None)
                entry.race_on = name
                try:
                    answer = tree.confirm(self.CGROUP, 1.0)
                except TypeError as exc:
                    self.fail(f"a cleared callback was called: {exc}")
                self.assertEqual(EMPTY, answer)

    def test_a_failed_escalation_on_a_finalized_run_is_empty(self) -> None:
        self.active = 1
        entry = self.register(job_handle=77)

        def terminate(_entry, *, force):
            self.elsewhere(lambda: self.tree._finalize_empty(entry))
            raise LookupError("untracked_cgroup")

        with mock.patch.object(killtree, "_terminate_tree", terminate):
            self.assertEqual(EMPTY, self.tree.confirm(self.CGROUP, 0.05))

    def test_an_unproven_run_is_still_unknown_or_populated(self) -> None:
        self.active = None
        self.register(job_handle=77)
        self.assertEqual(UNKNOWN, self.tree.confirm(self.CGROUP, 0.0))
        self.active = 1
        self.assertEqual(POPULATED, self.tree.confirm(self.CGROUP, 0.0))
        self.tree = killtree.CrossOSKillTree()
        self.active = 0
        self.register(job_handle=78, crash_unverified_tree=True)
        self.assertEqual(UNKNOWN, self.tree.confirm(self.CGROUP, 0.0))
        self.assertEqual([], self.closed)


class _Server:
    """A control server that records its calls and fails where told to."""

    def __init__(self, log: list, name: str, *, deferred: bool = True, close_error=None, release_error=None) -> None:
        self.log, self.name, self.locked = log, name, True
        self.close_error, self.release_error = close_error, release_error
        self.SUPPORTS_DEFERRED_LOCK_RELEASE = deferred

    def close(self, *, release_lock: bool = True) -> None:
        self.log.append(f"{self.name}.close")
        if self.close_error is not None:
            raise self.close_error
        if release_lock:
            self.locked = False

    def release_lock(self) -> None:
        self.log.append(f"{self.name}.release_lock")
        self.locked = False
        if self.release_error is not None:
            raise self.release_error


class TeardownLockReleaseTests(unittest.TestCase):
    def teardown(self, log: list, server: _Server, mcp: _Server | None = None, **errors) -> BaseException | None:
        """Tear down with recorders for everything but the servers; return what was raised."""

        def step(name: str):
            def run(*_args) -> None:
                log.append(name)
                if name in errors:
                    raise errors[name]
            return run

        names = types.SimpleNamespace
        try:
            teardown_composition(
                hooks=names(begin_close=step("begin"), finish_close=step("finish")), context=None, server=server,
                mcp_server=mcp, door=names(close=step("door")), plugins=names(close=step("plugins")),
                breaker=names(close=step("breaker")), hostos_svc=names(release_for_composition=step("host")))
        except BaseException as exc:
            return exc
        return None

    def test_a_failed_close_still_releases_the_lock_last(self) -> None:
        for error in (OSError("close failed"), KeyboardInterrupt()):
            with self.subTest(error=error):
                log: list[str] = []
                server = _Server(log, "server", close_error=error)
                self.assertIs(error, self.teardown(log, server))
                self.assertFalse(server.locked, "the socket lock leaked")
                self.assertEqual(["begin", "server.close", "finish", "door", "plugins", "breaker", "host",
                                  "server.release_lock"], log)

    def test_a_failed_release_never_replaces_the_close_error(self) -> None:
        log: list[str] = []
        error = OSError("close failed")
        server = _Server(log, "server", close_error=error, release_error=ValueError("release failed"))
        self.assertIs(error, self.teardown(log, server))
        self.assertEqual(1, log.count("server.release_lock"))
        self.assertIn("release failed", "\n".join(getattr(error, "__notes__", ())))

    def test_both_sockets_are_released_and_the_first_error_is_raised(self) -> None:
        log: list[str] = []
        first = OSError("mcp close failed")
        mcp = _Server(log, "mcp", close_error=first, release_error=OSError("mcp release failed"))
        server = _Server(log, "server", close_error=OSError("server close failed"))
        self.assertIs(first, self.teardown(log, server, mcp, finish=RuntimeError("finish failed")))
        self.assertEqual((False, False), (mcp.locked, server.locked))
        self.assertEqual(["host", "mcp.release_lock", "server.release_lock"], log[-3:])
        notes = "\n".join(first.__notes__)
        for text in ("server close failed", "finish failed", "mcp release failed"):
            self.assertIn(text, notes)

    def test_a_server_without_deferral_is_released_only_when_close_fails(self) -> None:
        log: list[str] = []
        error = OSError("close failed")
        server = _Server(log, "server", deferred=False, close_error=error)
        self.assertIs(error, self.teardown(log, server))
        self.assertFalse(server.locked)
        log.clear()
        self.assertIsNone(self.teardown(log, _Server(log, "server", deferred=False)))
        self.assertNotIn("server.release_lock", log)

    def test_a_release_error_alone_is_raised(self) -> None:
        log: list[str] = []
        error = OSError("release failed")
        self.assertIs(error, self.teardown(log, _Server(log, "server", release_error=error)))


class _ClaimsToBeInt(type):
    """A metaclass equal to everything: it passes ``type(uid) in (int,)`` but is never ``int`` itself."""

    def __eq__(cls, other: object) -> bool:
        return True

    def __hash__(cls) -> int:
        return hash(int)


class _ForgedUid(metaclass=_ClaimsToBeInt):
    def __eq__(self, other: object) -> bool:
        return True

    __hash__ = None


class _IntSubclass(int):
    pass


class PeerUidTests(unittest.TestCase):
    def setUp(self) -> None:
        for target, name, value in ((endpoint.os, "geteuid", lambda: 1),
                                    (endpoint, "_read_proc_cgroup", lambda _pid: "0::/user.slice/session-1.scope\n")):
            patcher = mock.patch.object(target, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        control = types.SimpleNamespace(_answer=lambda *_args: {"code": "ok"})
        self.handler = endpoint.EngineMcpHandler(control)

    def handled(self, cred: object) -> dict:
        request = {"op": "control", "method": "run.list", "params": {}}
        return self.handler.handle(request, types.SimpleNamespace(peer=cred))

    def test_only_our_exact_int_uid_is_admitted(self) -> None:
        ours = PeerCred(pid=42, uid=1, gid=1)
        self.assertIs(True, endpoint._peer_uid_matches(ours))
        self.assertIs(True, endpoint.admit_engine_mcp_peer(ours))
        self.assertEqual({"ok": True, "result": {"code": "ok"}}, self.handled(ours))

    def test_every_other_uid_fails_closed(self) -> None:
        refusal = {"ok": False, "error": {"code": "scope_refused", "detail": "peer uid mismatch"}}
        for uid in (None, True, False, "1", b"1", 1.0, (1,), _IntSubclass(1), _ForgedUid(), 0, 2, -1):
            cred = PeerCred(pid=42, uid=uid, gid=1)
            with self.subTest(kind=type(uid).__name__, uid=repr(uid)):
                self.assertIs(False, endpoint._peer_uid_matches(cred))
                self.assertIs(False, endpoint.admit_engine_mcp_peer(cred))
                self.assertEqual(refusal, self.handled(cred))

    def test_no_credential_or_no_geteuid_fails_closed(self) -> None:
        self.assertIs(False, endpoint._peer_uid_matches(None))
        with mock.patch.object(endpoint, "os", types.SimpleNamespace()):
            self.assertIs(False, endpoint._peer_uid_matches(PeerCred(pid=42, uid=1, gid=1)))


class LineageCycleTests(unittest.TestCase):
    LENGTHS = (2, 16, 20, 21, 22, 26, 40, 300)

    def chain(self, length: int) -> tuple[endpoint.RunLineageStore, list[str]]:
        store = endpoint.RunLineageStore()
        runs = [f"run-{index}" for index in range(length)]
        for parent, child in zip(runs, runs[1:]):
            self.assertTrue(store.record_child(parent, child))
        return store, runs

    def test_a_cycle_of_any_length_is_refused(self) -> None:
        for length in self.LENGTHS:
            with self.subTest(length=length):
                store, runs = self.chain(length)
                self.assertIs(False, store.record_child(runs[-1], runs[0]))
                self.assertIsNone(store.parent_of(runs[0]))
                self.assertIs(True, store.is_descendant(runs[0], runs[-1]))
                self.assertIs(False, store.is_descendant(runs[-1], runs[0]))
                self.assertEqual((0, length - 1), (store.depth_of(runs[0]), store.depth_of(runs[-1])))
                self.assertIs(True, store.record_child(runs[-1], "run-new"))

    def test_a_cycle_already_present_grants_nothing(self) -> None:
        for length in self.LENGTHS:
            with self.subTest(length=length):
                runs = [f"run-{index}" for index in range(length)]
                records = {child: types.SimpleNamespace(child_run_id=child, parent_run_id=parent)
                           for parent, child in zip(runs, runs[1:] + runs[:1])}
                session = types.SimpleNamespace(_subagents=records)
                control = types.SimpleNamespace(
                    _mcp_provider=types.SimpleNamespace(orchestrator=types.SimpleNamespace(store=session)))
                store = endpoint.RunLineageStore()
                self.assertTrue(store.record_child(runs[0], "run-leaf"))
                for descendant in (runs[1], "run-leaf"):
                    self.assertIs(False, store.is_descendant(runs[0], descendant, control=control))
                    self.assertGreaterEqual(store.depth_of(descendant, control=control), endpoint.MAX_LINEAGE_DEPTH)
                store._parent_by_child.update(zip(runs[1:] + runs[:1], runs))
                self.assertIs(False, store.record_child(runs[0], "run-late"))
                self.assertIsNone(store.parent_of("run-late"))


if __name__ == "__main__":
    unittest.main()
