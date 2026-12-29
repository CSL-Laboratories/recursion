#!/usr/bin/env python3
"""Cross-OS unit contracts for Darwin exiting-group EPERM handling in gate cleanup."""
from __future__ import annotations

import errno
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gates_darwin", ROOT / "tools/check_eval_and_desktop_gates.py")
assert SPEC and SPEC.loader
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)


def _eperm(msg: str = "Operation not permitted") -> PermissionError:
    return PermissionError(errno.EPERM, msg)


class DarwinKillpgCleanupTests(unittest.TestCase):
    def _mock_posix(self, *, platform_name: str = "darwin", hung: bool = False):
        child = mock.Mock(pid=54321, returncode=None)
        child.poll.return_value = None
        posix = self.enterContext(mock.patch.object(gates, "os"))
        posix.name = "posix"
        posix.scandir.side_effect = FileNotFoundError("/proc")
        self.enterContext(mock.patch.object(gates, "signal", SIGTERM=15, SIGKILL=9))
        self.enterContext(mock.patch.object(gates.sys, "platform", platform_name))
        clock = self.enterContext(mock.patch.object(gates, "time"))
        clock.monotonic.return_value = 0.0
        sleeps: list[float] = []

        def sleep(seconds: float) -> None:
            self.assertTrue(0 < seconds <= 0.02)
            sleeps.append(seconds)
            clock.monotonic.return_value += seconds
            self.assertLessEqual(clock.monotonic.return_value, 5.6)

        def wait(timeout: float) -> int:
            if hung and child.wait.call_count == 1:
                clock.monotonic.return_value += timeout
                raise subprocess.TimeoutExpired("child", timeout)
            child.returncode = -9 if hung else -15
            child.poll.return_value = child.returncode
            return child.returncode

        clock.sleep.side_effect = sleep
        child.wait.side_effect = wait
        return child, posix.killpg, clock, sleeps

    def _wire_post_sigkill(self, child, killpg, sleeps, outcomes, *, sigkill_err=None):
        post = iter(outcomes)
        state = {"saw_sigkill": False, "pre_sleeps": 0}

        def signal_group(pid: int, sig: int) -> None:
            self.assertEqual(pid, child.pid)
            if sig == 9:
                state["saw_sigkill"], state["pre_sleeps"] = True, len(sleeps)
                if sigkill_err is not None:
                    raise sigkill_err
                return None
            if sig == 15 or not state["saw_sigkill"]:
                return None
            out = next(post)
            if isinstance(out, BaseException):
                raise out

        killpg.side_effect = signal_group
        return post, state

    def test_unconfigured_mocks_never_establish_parent_exit(self) -> None:
        stale_poll = mock.Mock(returncode=None)
        stale_poll.poll.return_value = 0
        for label, proc, exp_rc, exp_exit in (
            ("bare", mock.Mock(), None, False),
            ("spec", mock.Mock(spec=subprocess.Popen), None, False),
            ("bool_false", mock.Mock(returncode=False), None, False),
            ("stale_poll", stale_poll, None, False),
            ("zero", mock.Mock(returncode=0), 0, True),
            ("neg", mock.Mock(returncode=-15), -15, True),
        ):
            with self.subTest(label=label):
                self.assertEqual(gates._recorded_returncode(proc), exp_rc)
                self.assertIs(gates._proc_exited(proc), exp_exit)
                if exp_exit:
                    proc.poll.assert_not_called()

        bare = mock.Mock(pid=54321)
        _, killpg, _, _ = self._mock_posix(platform_name="darwin")
        killpg.side_effect = [_eperm(), ProcessLookupError()]
        with self.assertRaises(PermissionError):
            gates.stop_tree(bare)
        bare.poll.assert_called_once_with()
        bare.kill.assert_called_once_with()
        bare.wait.assert_called_once_with(timeout=5)

    def test_darwin_transient_eperm_after_sigkill_polls_until_esrch(self) -> None:
        child, killpg, _, sleeps = self._mock_posix(platform_name="darwin")
        post, st = self._wire_post_sigkill(child, killpg, sleeps, [_eperm(), _eperm(), ProcessLookupError()])
        gates.stop_tree(child)
        self.assertTrue(st["saw_sigkill"])
        self.assertIsNone(next(post, None))
        self.assertEqual(killpg.call_args_list[-4:],
                         [mock.call(child.pid, 9), mock.call(child.pid, 0), mock.call(child.pid, 0), mock.call(child.pid, 0)])
        post_sleeps = sleeps[st["pre_sleeps"]:]
        self.assertEqual(len(post_sleeps), 2)
        self.assertTrue(all(0 < s <= 0.02 for s in post_sleeps))
        child.kill.assert_not_called()

    def test_darwin_transient_eperm_on_sigkill_confirms_group_exit(self) -> None:
        for mode in ("already_exited", "polled_after_grace_timeout"):
            with self.subTest(mode=mode):
                hung = mode == "polled_after_grace_timeout"
                child, killpg, _, sleeps = self._mock_posix(platform_name="darwin", hung=hung)
                if hung:
                    child.poll.side_effect = lambda c=child: (setattr(c, "returncode", -15) or -15)
                post, st = self._wire_post_sigkill(child, killpg, sleeps, [_eperm(), ProcessLookupError()], sigkill_err=_eperm())
                gates.stop_tree(child)
                self.assertTrue(st["saw_sigkill"])
                self.assertIsNone(next(post, None))
                self.assertEqual(killpg.call_args_list[-3:],
                                 [mock.call(child.pid, 9), mock.call(child.pid, 0), mock.call(child.pid, 0)])
                post_sleeps = sleeps[st["pre_sleeps"]:]
                self.assertEqual(len(post_sleeps), 1)
                self.assertTrue(0 < post_sleeps[0] <= 0.02)
                if hung:
                    child.poll.assert_called_once_with()
                child.kill.assert_not_called()

    def test_darwin_transient_eperm_during_sigterm_grace_and_escalation(self) -> None:
        child, killpg, _, _ = self._mock_posix(platform_name="darwin")
        killpg.side_effect = [None, _eperm(), ProcessLookupError()]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 0), mock.call(child.pid, 0)])
        child.kill.assert_not_called()

        child2, killpg2, _, _ = self._mock_posix(platform_name="darwin")
        saw_sigkill = False

        def grace_eperm_then_kill(_pid: int, sig: int) -> None:
            nonlocal saw_sigkill
            if sig == 9:
                saw_sigkill = True
                return None
            if sig != 15:
                raise _eperm() if not saw_sigkill else ProcessLookupError()

        killpg2.side_effect = grace_eperm_then_kill
        gates.stop_tree(child2)
        self.assertTrue(saw_sigkill)
        child2.kill.assert_not_called()

    def test_darwin_eperm_on_sigterm_and_sigkill_exited_vs_live_parent(self) -> None:
        exited, killpg, _, _ = self._mock_posix(platform_name="darwin")
        exited.poll.side_effect = lambda: (setattr(exited, "returncode", 0) or 0)
        killpg.side_effect = [_eperm(), ProcessLookupError()]
        gates.stop_tree(exited)
        self.assertEqual(killpg.call_args_list, [mock.call(exited.pid, 15), mock.call(exited.pid, 0)])
        exited.kill.assert_not_called()

        live, killpg2, clock2, _ = self._mock_posix(platform_name="darwin")
        killpg2.side_effect = _eperm("real permission error")
        with self.assertRaises(PermissionError):
            gates.stop_tree(live)
        live.kill.assert_called_once_with()
        live.wait.assert_called_once_with(timeout=5)
        clock2.sleep.assert_not_called()

        live_kill, killpg3, clock3, _ = self._mock_posix(platform_name="darwin", hung=True)
        killpg3.side_effect = [None, _eperm("cannot sigkill live group")]
        with self.assertRaisesRegex(PermissionError, "cannot sigkill live group"):
            gates.stop_tree(live_kill)
        live_kill.kill.assert_called_once_with()
        self.assertEqual(live_kill.wait.call_args_list, [mock.call(timeout=0.5), mock.call(timeout=5)])
        clock3.sleep.assert_not_called()

    def test_darwin_permanent_eperm_and_live_member_still_fail_closed(self) -> None:
        child, killpg, clock, sleeps = self._mock_posix(platform_name="darwin")
        self._wire_post_sigkill(child, killpg, sleeps, iter(lambda: _eperm("persistent permission denied"), None))
        with self.assertRaisesRegex(PermissionError, "persistent permission denied"):
            gates.stop_tree(child)
        self.assertEqual(clock.monotonic.return_value, 5.5)
        child.kill.assert_not_called()

        child2, killpg2, clock2, sleeps2 = self._mock_posix(platform_name="darwin")
        self._wire_post_sigkill(child2, killpg2, sleeps2, iter(lambda: None, object()), sigkill_err=_eperm("sigkill denied"))
        with self.assertRaisesRegex(PermissionError, "sigkill denied"):
            gates.stop_tree(child2)
        self.assertEqual(clock2.monotonic.return_value, 5.5)
        child2.kill.assert_not_called()

    def test_non_darwin_and_non_eperm_errors_raise_immediately_across_phases(self) -> None:
        errors = (
            ("linux", _eperm("linux denied")),
            ("darwin", PermissionError(errno.EACCES, "not eperm")),
            ("darwin", PermissionError("no errno")),
        )
        for plat, exc in errors:
            for phase in ("sigterm", "grace", "sigkill", "post_sigkill"):
                with self.subTest(phase=phase, platform=plat, exc=repr(exc)):
                    child, killpg, clock, _ = self._mock_posix(platform_name=plat, hung=(phase == "post_sigkill"))
                    if phase == "sigterm":
                        child.returncode = 0
                        killpg.side_effect = [exc]
                    elif phase == "grace":
                        killpg.side_effect = [None, exc]
                    elif phase == "sigkill":
                        child.returncode = 0
                        killpg.side_effect = lambda _p, sig, err=exc: ((_ for _ in ()).throw(err) if sig == 9 else None)
                    else:
                        killpg.side_effect = [None, None, exc]
                    with self.assertRaises(PermissionError):
                        gates.stop_tree(child)
                    if phase == "sigkill":
                        self.assertEqual(killpg.call_args_list[-1], mock.call(child.pid, 9))
                    else:
                        clock.sleep.assert_not_called()
                    child.kill.assert_not_called()

    def test_fallback_cleanup_failure_preserves_initiating_error(self) -> None:
        for mode, fb_exc, expected_fb in (
            ("kill_eacces", PermissionError(errno.EACCES, "kill denied"), "kill denied"),
            ("wait_timeout", subprocess.TimeoutExpired("child", 5), "timed out"),
        ):
            with self.subTest(mode=mode):
                live, killpg, _, _ = self._mock_posix(platform_name="darwin")
                init_err = _eperm("sigterm denied")
                killpg.side_effect = init_err
                (live.kill if mode == "kill_eacces" else live.wait).side_effect = fb_exc
                with self.assertRaises(RuntimeError) as caught:
                    gates.stop_tree(live)
                self.assertIn("sigterm denied", str(caught.exception))
                self.assertIn(expected_fb, str(caught.exception))
                self.assertIs(caught.exception.__cause__, init_err)
                self.assertIs(caught.exception.__context__, fb_exc)


if __name__ == "__main__":
    unittest.main()
