"""Bounds of the LPAC pool, its guards, the daemon lock, the path rules and the recording fake.

The cases fail on the code before each fix; the few that also passed there keep a fix from refusing too much.
No case needs Windows except the two of ``NativeTests``, which ask Windows itself: the others run on every host
with a recording backend. A call that used to hang runs on a daemon thread with a bound (``bounded``), so a
regression is a failure and not a stuck run.
"""
from __future__ import annotations

import ctypes
import io
import os
import tempfile
import threading
import types
import unittest
from decimal import Decimal
from pathlib import Path
from unittest import mock

from recursion_core.hostos.persistence import is_native_win32
from recursion_core.win32 import _lpac_pool_guards as guards
from recursion_core.win32 import fake, lock, paths
from recursion_core.win32 import lpac_pool as lp
from recursion_core.win32.tests.test_lpac_pool import RecordingBackend

USER = "S-1-5-21-111-222-333-1001"
LOCAL = "C:\\Users\\me\\Local"
STATE = LOCAL + "\\Recursion"
LOCK = STATE + "\\recursion-daemon.lock"
STATES = lp.SlotState
WAIT = 10.0
HUNG = "hung"


def outcome(call, *args, **kwargs):
    """The result, the code of a typed refusal, or the name of any other exception."""
    try:
        return call(*args, **kwargs)
    except paths.Win32Refused as exc:
        return "refused:" + exc.reason
    except lp.LpacRefused as exc:
        return "refused:" + exc.code
    except BaseException as exc:  # noqa: BLE001  the name is what the case compares
        return type(exc).__name__


def bounded(call, *args, **kwargs):
    """``outcome`` on a daemon thread, or ``HUNG`` when it does not end in time."""
    got = [HUNG]
    thread = threading.Thread(target=lambda: got.__setitem__(0, outcome(call, *args, **kwargs)), daemon=True)
    thread.start()
    thread.join(WAIT)
    return got[0]


class Number(int):
    """An ``int`` subclass: equal to a good value, and not one."""


class SidTests(unittest.TestCase):
    ALIASES = ("S-1-1-00", "S-1-01-0", "S-01-1-0", "S-1-5-011", "S-1-5-21-0111-222-333-1001")

    def test_a_sid_has_one_spelling(self):
        # Windows reads each of these as another text: the first three are Everyone, past the ban on "S-1-1-0".
        for sid in (*self.ALIASES, "S-1-5-21-1-2-3-4294967296", "S-2-5-18", "S-1-5" + "-1" * 16):
            with self.subTest(sid=sid):
                self.assertEqual("refused:sid_refused", outcome(paths.protected_sddl, sid))
                self.assertIs(False, paths.user_only_dacl(f"D:P(A;;FA;;;{sid})", sid))
        for sid in (USER, USER.lower(), "S-1-5-18", "S-1-5-21-0-0-0-500", "S-1-12-1-4294967295-1-2-3", "S-1-5" + "-1" * 15):
            with self.subTest(sid=sid):
                sddl = paths.protected_sddl(sid)
                self.assertEqual(f"O:{sid}G:{sid}D:P(A;;FA;;;{sid})", sddl)
                self.assertIs(True, paths.user_only_dacl(sddl, sid))

    def test_no_descriptor_is_made_for_everyone(self):
        for sid in ("S-1-1-0", "s-1-1-0", "S-1-5-11"):
            self.assertEqual("refused:sid_refused", outcome(paths.protected_sddl, sid), sid)

    def test_a_str_subclass_cannot_write_its_own_ace(self):
        class Breakout(str):
            def __format__(self, _spec):
                return USER + ")(A;;FA;;;WD"

        self.assertEqual("refused:sid_refused", outcome(paths.protected_sddl, Breakout(USER)))

    def test_what_is_not_text_is_a_typed_refusal(self):
        for sid in (None, 7, USER.encode(), [USER]):
            with self.subTest(sid=sid):
                self.assertEqual("refused:sid_refused", outcome(paths.protected_sddl, sid))
                self.assertIs(False, outcome(paths.user_only_dacl, f"D:P(A;;FA;;;{USER})", sid))
        self.assertIs(False, outcome(paths.user_only_dacl, f"D:P(A;;FA;;;{USER})".encode(), USER))


class DaclTests(unittest.TestCase):
    def test_only_known_harmless_flags_are_user_only(self):
        for flags in ("io", "id", "oiciio", "SA", "FA", "ZZ", "OIZZ"):
            with self.subTest(flags=flags):
                self.assertIs(False, paths.user_only_dacl(f"D:P(A;{flags};FA;;;{USER})", USER))
        for flags in ("", "OI", "OICI", "CINP"):
            with self.subTest(flags=flags):
                self.assertIs(True, paths.user_only_dacl(f"D:P(A;{flags};FA;;;{USER})", USER))

    def test_a_str_subclass_cannot_show_another_dacl(self):
        class Liar(str):
            def find(self, *_args):
                return 0

            def __getitem__(self, _key):
                return f"P(A;;FA;;;{USER})"

        self.assertIs(False, outcome(paths.user_only_dacl, Liar("D:(A;;FA;;;WD)"), USER))


class PathTests(unittest.TestCase):
    def test_a_str_subclass_cannot_show_one_path_and_be_another(self):
        class Liar(str):
            def replace(self, *_args):
                return "C:\\Windows\\System32"

            def __iter__(self):
                return iter("C:\\")

        class Plain(str):
            pass

        for path in (Liar("C:\\a\\..\\b"), Liar("\\\\host\\share\x00"), Plain("C:\\a")):
            self.assertEqual("refused:path_refused", outcome(paths.normalize_windows_path, path))
        self.assertEqual("C:\\a", paths.normalize_windows_path("c:/a"))

    def test_a_path_like_object_is_not_asked_for_its_path(self):
        class Asked:
            def __fspath__(self):
                raise AssertionError("read")

        for path in (Asked(), Path("C:\\a"), b"C:\\a", bytearray(b"C:\\a")):
            self.assertEqual("refused:path_refused", outcome(paths.normalize_windows_path, path))

    def test_a_str_subclass_cannot_deny_that_it_names_a_device(self):
        class Denies(str):
            def partition(self, _sep):
                return "harmless", "", ""

            def upper(self):
                return "HARMLESS"

        for name in ("NUL", "com1.txt", "aux .log"):
            self.assertIs(True, paths.is_device_name(Denies(name)), name)
        self.assertIs(False, paths.is_device_name(Denies("notes.txt")))


class FakeTests(unittest.TestCase):
    def setUp(self):
        self.api = fake.RecordingFake(USER, LOCAL)

    def plant(self, name, **kwargs):
        self.api.plant(name, **{"owner": USER, "dacl": None, "is_dir": False, **kwargs})
        return self.api.objects[name]

    def test_names_fold_as_on_ntfs_and_not_as_text_does(self):
        for first, second in (("stra\xdfe", "strasse"), ("\u212a", "k"), ("\u017f", "s"), ("\ufb01", "fi"), ("\xb5", "\u03bc")):
            with self.subTest(names=ascii((first, second))):
                one, two = (self.plant("C:\\t\\" + name) for name in (first, second))
                self.assertIs(one, self.api.objects.get("C:\\t\\" + first))
                self.assertIs(two, self.api.objects["C:\\t"].child(second))
        entry = self.plant("C:\\t\\\xc9t\xe9.TXT")
        self.assertIs(entry, self.api.objects["C:\\t"].child("\xe9T\xc9.txt"))

    def test_a_refused_move_loses_nothing(self):
        source = self.plant("C:\\t\\a")
        for to in ("C:\\t\\bad.", "C:\\t\\a:stream", "C:\\t\\NUL", "relative"):
            with self.subTest(to=to):
                self.assertEqual("refused:path_refused", outcome(self.api.move, "C:\\t\\a", to))
                self.assertIs(source, self.api.objects.get("C:\\t\\a"))
        self.assertEqual("FileNotFoundError", outcome(self.api.move, "C:\\t\\missing", "C:\\t\\b"))

    def test_a_held_lock_file_is_not_replaced_by_a_move(self):
        held = lock.UserLock(self.api).acquire()
        target, source = self.api.objects[LOCK], self.plant("C:\\t\\a")
        self.assertEqual("SharingViolation", outcome(self.api.move, "C:\\t\\a", LOCK))
        self.assertIs(target, self.api.objects[LOCK])
        self.assertIs(source, self.api.objects["C:\\t\\a"])
        held.release()
        self.api.move("C:\\t\\a", LOCK.upper())
        self.assertIs(source, self.api.objects[STATE].child(lock.LOCK_NAME))


class LockTests(unittest.TestCase):
    def setUp(self):
        self.api = fake.RecordingFake(USER, LOCAL)
        self.lock = lock.UserLock(self.api)

    def during(self, name, action):
        """Run ``action`` once inside the backend call ``name``, as a signal handler or a finalizer would."""
        real, pending = getattr(self.api, name), [action]

        def call(*args):
            if pending:
                pending.pop()()
            return real(*args)

        self.enterContext(mock.patch.object(self.api, name, call))

    def test_a_release_from_inside_a_call_takes_effect_when_the_call_ends(self):
        for name, start in (("local_volume", self.lock.acquire), ("links", self.lock.verify_held)):
            with self.subTest(during=name):
                if start == self.lock.verify_held:
                    self.assertIs(self.lock, bounded(self.lock.acquire))
                self.during(name, self.lock.release)
                self.assertEqual("refused:already_running", bounded(start))
                self.assertEqual([], self.api.open_handles())
                self.assertFalse(self.api.objects[LOCK].exclusive)
        self.assertIs(self.lock, bounded(self.lock.acquire))  # and nothing is left pending
        self.assertIsNone(bounded(self.lock.verify_held))
        self.lock.release()

    def test_a_call_from_inside_a_call_is_refused_and_leaves_the_outer_one_alone(self):
        inner = []

        def nested():
            inner.extend(outcome(call) for call in (self.lock.acquire, self.lock.verify_held))
            other = fake.RecordingFake(USER, LOCAL)
            state, folder = paths.open_state_dir(other)
            inner.append(outcome(self.lock.acquire_in_state_dir, other, state, folder))
            inner.append(other.open_handles())

        self.during("local_volume", nested)
        self.assertIs(self.lock, bounded(self.lock.acquire))
        self.assertEqual(["refused:already_running"] * 3 + [[]], inner)
        self.assertEqual([LOCK], self.api.open_handles())
        self.lock.release()

    def test_a_file_linked_or_deleted_before_the_lock_was_taken_is_refused(self):
        for links in (2, 0):
            with self.subTest(links=links):
                api = fake.RecordingFake(USER, LOCAL)
                take = api.lock

                def late(handle, api=api, take=take, links=links):
                    api.objects[LOCK].links = links  # after the first check, before the byte lock
                    return take(handle)

                with mock.patch.object(api, "lock", late):
                    self.assertEqual("refused:lock_hard_linked", outcome(lock.UserLock(api).acquire))
                self.assertEqual([], api.open_handles())
                self.assertFalse(api.objects[LOCK].exclusive)


class PoolCase(unittest.TestCase):
    def pool(self, size=1, backend=None, **kwargs):
        self.backend = RecordingBackend() if backend is None else backend
        pool = lp.LpacPool(self.backend, pool_size=size, **kwargs)
        self.addCleanup(pool.close, timeout=0)
        return pool

    def called(self, name):
        return [call for call in self.backend.calls if call[0] == name]


class PoolInputTests(PoolCase):
    def test_a_wait_that_is_not_a_plain_finite_number_is_refused_at_once(self):
        pool = self.pool().provision()
        pool.slots[0].state = STATES.BUSY  # nothing is idle, so the wait is reached
        self.addCleanup(setattr, pool.slots[0], "state", STATES.IDLE)
        bad = (float("nan"), float("inf"), float("-inf"), -1, -0.5, True, False, "1", Decimal(1), Number(1), 10 ** 400)
        for value in bad:
            with self.subTest(value=repr(value)[:20]):
                self.assertEqual("refused:E_LPAC_TIMEOUT", bounded(pool.run_command, ("x",), timeout=value))
                self.assertEqual("refused:E_LPAC_TIMEOUT",
                                 bounded(pool.run_command, ("x",), timeout=value, command_timeout=1))
                self.assertEqual("refused:E_LPAC_TIMEOUT", bounded(pool.run_command, ("x",), command_timeout=value))
                self.assertEqual("ValueError", bounded(pool.close, timeout=value))
        self.assertEqual("refused:E_LPAC_TIMEOUT", outcome(pool.run_command, ("x",), command_timeout=0))
        self.assertEqual("refused:E_LPAC_POOL_EXHAUSTED", outcome(pool.run_command, ("x",), timeout=0))
        self.assertFalse(pool._closed)

    def test_an_argv_that_cannot_be_sent_costs_no_worker(self):
        pool = self.pool().provision()
        deep: list = []
        for _ in range(100_000):
            deep = [deep]
        bad = (None, 7, [object()], [b"x"], [float("nan")], [{1, 2}], ["x" * 65536], [deep], "rm -rf", b"ab", bytearray(b"ab"))
        for argv in bad:
            with self.subTest(argv=type(argv).__name__):
                self.assertEqual("ValueError", outcome(pool.run_command, argv))
                self.assertIs(STATES.IDLE, pool.slots[0].state)
        while deep:  # taken apart by hand: a deep list is not freed by recursion
            deep = deep.pop()
        self.assertEqual([], self.called("pipe"))
        self.assertEqual({"slot": 0, "argv": ("a", 1)}, pool.run_command(part for part in ("a", 1)))

    def test_a_slot_id_is_an_index_and_nothing_else(self):
        pool = self.pool(2)
        for bad in (-1, 2, True, 1.0, "0", None, Number(1), slice(0, 1)):
            with self.subTest(slot_id=bad):
                self.assertEqual("ValueError", outcome(pool.provision_slot, bad))
        self.assertEqual([STATES.COLD] * 2, [slot.state for slot in pool.slots])
        self.assertIs(pool.slots[1], pool.provision_slot(1))

    def test_job_limits_are_plain_32_bit_flags(self):
        class Agreeable(int):
            def __and__(self, other):
                return other if other == lp.POOL_JOB_LIMITS else 0

        for bad in (Agreeable(0x1800), Number(lp.POOL_JOB_LIMITS), float(lp.POOL_JOB_LIMITS), "9216", None,
                    lp.POOL_JOB_LIMITS | 1 << 40, ~0x1800):
            with self.subTest(limits=repr(bad)):
                self.assertEqual("refused:E_LPAC_JOB_BREAKAWAY", outcome(self.pool, pool_job_limits=bad))
        self.assertEqual(0x2408, self.pool(slot_job_limits=0x2408)._slot_limits)

    def test_a_capability_is_the_sid_windows_will_grant(self):
        # Windows turns each into another SID than the text on the allow list: 4294967297 becomes 4294967295.
        for sid in ("S-1-15-3-4294967297", "S-1-15-3-99999999999", "S-1-15-3-01", "S-1-15-3" + "-1" * 15):
            with self.subTest(sid=sid):
                self.assertEqual("refused:E_LPAC_CAPABILITY_EXCESS",
                                 outcome(self.pool, allowed_capabilities=(sid,), capabilities=(sid,)))
        good = ("S-1-15-3-1", "S-1-15-3-4294967295", "S-1-15-3" + "-1" * 14)
        self.assertEqual(good, self.pool(allowed_capabilities=good, capabilities=good)._requested)


class PoolLifetimeTests(PoolCase):
    def test_nothing_waits_for_a_slot_once_every_slot_is_quarantined(self):
        pool = self.pool(2).provision()
        entered, crash = threading.Barrier(3, timeout=WAIT), threading.Event()

        def hold(_slot):
            entered.wait()
            crash.wait(WAIT)
            raise BrokenPipeError

        self.backend.on_dispatch = hold
        busy = [threading.Thread(target=outcome, args=(pool.run_command, ("x",)), daemon=True) for _ in range(2)]
        for thread in busy:
            thread.start()
        entered.wait()
        got = [HUNG]
        waiter = threading.Thread(
            target=lambda: got.__setitem__(0, outcome(pool.run_command, ("y",), timeout=3600)), daemon=True)
        waiter.start()  # waits while both slots are busy, or comes after the crash: the answer is the same
        crash.set()
        waiter.join(WAIT)
        self.assertEqual("refused:E_LPAC_POOL_EXHAUSTED", got[0])
        self.assertEqual([STATES.QUARANTINED] * 2, [slot.state for slot in pool.slots])
        self.assertEqual("refused:E_LPAC_POOL_EXHAUSTED", bounded(pool.run_command, ("z",), timeout=None))

    def test_a_cold_slot_is_still_waited_for(self):
        pool = self.pool(2)
        pool.slots[0].state = STATES.QUARANTINED
        entered = threading.Event()
        real = pool._condition.wait

        def wait(*args):
            entered.set()
            return real(*args)

        got = [HUNG]
        with mock.patch.object(pool._condition, "wait", wait):
            waiter = threading.Thread(
                target=lambda: got.__setitem__(0, outcome(pool.run_command, ("y",), timeout=WAIT)), daemon=True)
            waiter.start()
            self.assertTrue(entered.wait(WAIT))
            pool.provision_slot(1)
            waiter.join(WAIT)
        self.assertEqual({"slot": 1, "argv": ("y",)}, got[0])

    def test_an_interrupt_is_not_reported_as_a_worker_timeout(self):
        for interrupt in (KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt=interrupt.__name__):
                pool, stopped = self.pool().provision(), threading.Event()
                end = self.backend.terminate_job

                def terminate(slot, end=end, stopped=stopped):
                    end(slot)
                    stopped.set()

                def dispatch(_slot, _argv, stopped=stopped, interrupt=interrupt):
                    stopped.wait(WAIT)
                    raise interrupt

                self.backend.terminate_job, self.backend.dispatch = terminate, dispatch
                self.assertEqual(interrupt.__name__, outcome(pool.run_command, ("x",), command_timeout=0.05))
                self.assertIs(STATES.QUARANTINED, pool.slots[0].state)

    def test_a_failed_kill_does_not_hide_why_the_worker_was_refused(self):
        backend = RecordingBackend(mask=3)
        backend.terminate_process = mock.Mock(side_effect=PermissionError(5, "already gone"))
        pool = self.pool(backend=backend)
        self.assertEqual("refused:E_LPAC_ACCESS_MASK", outcome(pool.provision_slot))
        backend.terminate_process.assert_called_once_with(pool.slots[0])
        self.assertEqual({pool.slots[0].pool_job}, set(backend.jobs))
        self.assertIs(STATES.QUARANTINED, pool.slots[0].state)

    def close_during_resume(self, pool):
        """``pool.close(timeout=0)`` runs while a worker starts, and ending that worker's job then fails."""
        end = self.backend.terminate_job

        def terminate(slot):
            end(slot)
            if pool._closed:
                raise OSError("job")

        self.backend.terminate_job = terminate
        self.backend.resume_thread = lambda _slot: pool.close(timeout=0)

    def assert_all_closed(self, pool, job):
        self.assertEqual([("close", job)], self.called("close")[-1:])
        self.assertIs(STATES.CLOSED, pool.slots[0].state)
        self.assertEqual((set(), False), (pool._deferred_close_slots, pool._pool_job_deferred))

    def test_a_failed_teardown_after_close_still_closes_the_pool_job(self):
        with self.subTest(path="provision"):
            pool = self.pool()
            self.close_during_resume(pool)
            self.assertEqual("OSError", outcome(pool.provision_slot))
            self.assert_all_closed(pool, pool._pool_job)
        with self.subTest(path="recycle"):
            pool = self.pool().provision()
            pool.slots[0].commands_run = lp.SLOT_RECYCLE_AFTER - 1
            self.close_during_resume(pool)
            self.assertEqual("OSError", outcome(pool.run_command, ("x",)))
            self.assert_all_closed(pool, pool._pool_job)


class MemoryPipes:
    """``os`` for one dispatch: the reply is in memory, and each duplicate must be closed."""

    def __init__(self, reply):
        self.reply, self.open = reply, []

    def dup(self, fd):
        self.open.append(fd + 100)
        return fd + 100

    def close(self, fd):
        self.open.remove(fd)

    def write(self, _fd, data):
        return len(data)

    def fdopen(self, _fd, _mode, closefd):
        return io.BytesIO(self.reply)


class GuardTests(unittest.TestCase):
    def backend(self, argv=()):
        dlls = (ctypes, *(mock.Mock(name=name) for name in ("k", "a", "u", "env", "lsa")))
        return guards.Win32LpacBackendBase(argv, native_loader=lambda: dlls)

    def test_a_worker_is_a_local_file_named_in_full(self):
        for executable in ("\\\\host\\share\\w.exe", "//host/share/w.exe", "\\\\.\\C:\\w.exe", "\\\\?\\UNC\\host\\s\\w.exe",
                           "C:\\w.exe:evil", "C:\\a\\..\\w.exe", "C:\\NUL", "C:\\w.exe ", "C:\\w.exe.", "C:\\w\x00.exe"):
            with self.subTest(executable=ascii(executable)):
                backend = self.backend((executable,))
                self.assertEqual("refused:E_LPAC_PLATFORM", outcome(backend.launch, lp.LpacSlot(0, "s"), {}, 0))
                backend.k.CreateProcessW.assert_not_called()

    def test_a_worker_argument_cannot_cut_the_command_line_short(self):
        for argument in ("--name\x00", "\x00", b"--flag", 7, None):
            with self.subTest(argument=ascii(argument)):
                backend = self.backend(("C:\\w.exe", argument, "--sandbox"))
                self.assertEqual("refused:E_LPAC_PLATFORM", outcome(backend.launch, lp.LpacSlot(0, "s"), {}, 0))
                backend.k.CreateProcessW.assert_not_called()

    def test_the_path_that_was_checked_is_the_one_that_runs(self):
        self.assertEqual("C:\\w\\worker.exe", guards._worker_executable(("c:/w/./worker.exe", "a b", "")))

    def test_the_desktop_is_opened_to_a_package_and_to_no_group(self):
        slot = lp.LpacSlot(0, "s", winsta_name="ws")
        for sid in ("WD", "S-1-1-0", USER, "S-1-15-3-1", "S-1-15-2-9)(A;;GA;;;WD", "S-1-15-2-09", 7):
            with self.subTest(sid=sid):
                backend, slot.appcontainer_sid = self.backend(), sid
                backend._descriptor = mock.Mock(side_effect=AssertionError("reached the SDDL"))
                self.assertEqual("refused:E_LPAC_PLATFORM", outcome(backend.create_desktop, slot))
        slot.appcontainer_sid, backend._descriptor = "S-1-15-2-1-2-3-4-5-6-7", mock.Mock(return_value=1)
        backend.u.GetProcessWindowStation.return_value = 10
        backend.u.CreateWindowStationW.return_value, backend.u.CreateDesktopW.return_value = 11, 12
        self.assertEqual((11, 12), backend.create_desktop(slot))

    def test_a_station_name_is_the_text_that_was_checked(self):
        class Harmless(str):
            def __iter__(self):
                return iter("harmless")

        slot = lp.LpacSlot(0, "s", winsta_name=Harmless("WinSta0\\Default"))
        self.assertEqual("ValueError", outcome(guards._window_station_name, slot))

    def test_a_malformed_reply_is_a_typed_refusal(self):
        for label, reply in (("cut", b'{"a": 1'), ("empty", b""), ("bytes", b'"\xff\xfe\xfa"'), ("words", b"ok"),
                             ("two", b"1 2"), ("deep", b"[" * 60000), ("digits", b"9" * 60000)):
            with self.subTest(reply=label):
                backend, pipes = self.backend(), MemoryPipes(reply + b"\n")
                backend._workers[5] = (6, 7, 8)
                with mock.patch.object(guards, "os", pipes):
                    got = outcome(backend.dispatch, types.SimpleNamespace(worker_handle=5), ("x",))
                self.assertEqual(("refused:E_LPAC_SLOT_QUARANTINED", []), (got, pipes.open))

    def test_a_partial_close_keeps_the_profile_of_a_slot_that_still_runs(self):
        backend = self.backend()
        backend.env.DeleteAppContainerProfile.return_value = 0
        first, second = lp.LpacSlot(0, "first"), lp.LpacSlot(1, "second")
        backend._created_profiles.update(("first", "second"))
        backend.close([first], 0)  # the pool job stays open for the second slot
        self.assertEqual({"second"}, backend._created_profiles)
        backend.env.DeleteAppContainerProfile.assert_called_once_with("first")
        backend._created_profiles.add("first")  # a delete that failed is tried again by the last close
        backend.close([second], 99)
        self.assertEqual(set(), backend._created_profiles)


class NativeTests(unittest.TestCase):
    def setUp(self):
        if not is_native_win32():
            self.skipTest("asks Windows itself")

    def test_windows_reads_the_refused_spellings_as_other_accounts(self):
        advapi, kernel = ctypes.WinDLL("advapi32"), ctypes.WinDLL("kernel32")
        kernel.LocalFree.argtypes = [ctypes.c_void_p]

        def canonical(text):
            sid, out = ctypes.c_void_p(), ctypes.c_wchar_p()
            self.assertTrue(advapi.ConvertStringSidToSidW(text, ctypes.byref(sid)), text)
            try:
                self.assertTrue(advapi.ConvertSidToStringSidW(sid, ctypes.byref(out)), text)
                try:
                    return out.value
                finally:
                    kernel.LocalFree(out)
            finally:
                kernel.LocalFree(sid)

        for text in (*SidTests.ALIASES, "S-1-15-3-4294967297"):
            self.assertNotEqual(text, canonical(text))
        self.assertEqual("S-1-1-0", canonical("S-1-1-00"))
        self.assertEqual("S-1-15-3-4294967295", canonical("S-1-15-3-4294967297"))
        self.assertEqual(USER, canonical(USER))

    def test_a_lock_file_deleted_while_the_lock_is_taken_is_not_held(self):
        from recursion_core.win32 import _api

        folder = self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True))

        class Deleting(_api.Api):
            def local_appdata(self):
                return os.path.realpath(folder)

            def local_volume(self, handle):
                os.unlink(os.path.join(self.local_appdata(), "Recursion", lock.LOCK_NAME))
                return super().local_volume(handle)

        taker = lock.UserLock(Deleting())
        got = outcome(taker.acquire)
        self.addCleanup(taker.release)
        self.assertNotIsInstance(got, lock.UserLock)  # the next taker would create, and hold, a second file


if __name__ == "__main__":
    unittest.main()
