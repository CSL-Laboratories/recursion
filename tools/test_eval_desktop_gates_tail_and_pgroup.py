#!/usr/bin/env python3
"""Standalone regression tests for verbose tail summary scanning and Darwin pgroup recovery."""
from __future__ import annotations

import errno
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gates_hardening", ROOT / "tools/check_eval_and_desktop_gates.py")
assert SPEC and SPEC.loader
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)


def _eperm(msg: str = "Operation not permitted") -> PermissionError:
    return PermissionError(errno.EPERM, msg)


class VerboseTailCollectionTests(unittest.TestCase):
    def _run_with_log(self, gate: str, log_bytes: bytes, *, returncode: int = 0) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "eval/tests/tests_verbose.py" if gate == "eval" else "desktop/tests/check_verbose.py"
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'if __name__ == "__main__":\n    pass\n')
            child = mock.Mock(pid=4242, returncode=returncode)
            child.wait.return_value = returncode

            def fake_popen(*_args, stdout, **_kwargs):
                stdout.write(log_bytes)
                stdout.flush()
                return child

            with (
                mock.patch.object(subprocess, "Popen", side_effect=fake_popen),
                mock.patch.object(gates, "windows_job", return_value=None),
            ):
                return gates.run_file(root, gate, rel, timeout=10)

    def test_verbose_passing_summary_beyond_truncation_limit_still_passes(self) -> None:
        for gate, newline in (("eval", b"\n"), ("desktop", b"\r\n")):
            with self.subTest(gate=gate, newline=newline):
                pad = (b"verbose output line" + newline) * 18_000
                self.assertGreater(len(pad), gates.MAX_OUTPUT_BYTES)
                body = pad + b"Ran 5 tests in 0.042s" + newline + newline + b"OK" + newline
                row = self._run_with_log(gate, body)
                self.assertEqual((row["status"], row["reason"], row["returncode"]), ("passed", "", 0))
                self.assertTrue(row["truncated"])
                expected_out = body[:gates.MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").replace("\r\n", "\n")
                self.assertEqual(row["output"], expected_out)

    def test_summary_split_across_read_chunk_boundary_and_after_huge_single_line(self) -> None:
        # Place the summary line directly across a 64 KiB read chunk boundary with CRLF too.
        chunk_bytes = getattr(gates, "_LOG_CHUNK_BYTES", 65_536)
        boundary = 5 * chunk_bytes
        lead = b"a" * (boundary - 8) + b"\n"
        row = self._run_with_log("eval", lead + b"Ran 7 tests in 0.010s\r\n\r\nOK\r\n")
        self.assertEqual((row["status"], row["reason"]), ("passed", ""))
        self.assertTrue(row["truncated"])

        # Split CRLF directly between \r (last byte of chunk) and \n (first byte of next chunk).
        pad_len = (5 * chunk_bytes) - len(b"Ran 3 tests in 0.005s\r") - 1
        crlf_split = (b"z" * pad_len) + b"\nRan 3 tests in 0.005s\r\nOK\n"
        row_crlf = self._run_with_log("desktop", crlf_split)
        self.assertEqual((row_crlf["status"], row_crlf["reason"]), ("passed", ""))
        self.assertTrue(row_crlf["truncated"])

        # Huge single line (>300 KiB, no newline) followed by summary still matches cleanly.
        huge_line = (b"q" * (gates.MAX_OUTPUT_BYTES + 40_000)) + b"\nRan 4 tests in 0.02s\nOK\n"
        row_huge = self._run_with_log("eval", huge_line)
        self.assertEqual((row_huge["status"], row_huge["reason"]), ("passed", ""))
        self.assertTrue(row_huge["truncated"])

    def test_zero_tests_or_mixed_zero_beyond_truncation_limit_still_fails(self) -> None:
        pad = b"log line\n" * 35_000
        self.assertGreater(len(pad), gates.MAX_OUTPUT_BYTES)
        for label, tail in (
            ("silent", b"done\n"),
            ("zero_only", b"Ran 0 tests in 0.001s\n"),
            ("positive_then_zero", b"Ran 5 tests in 0.01s\n" + b"more\n" * 5000 + b"Ran 0 tests in 0.001s\n"),
        ):
            with self.subTest(label=label):
                row = self._run_with_log("eval", pad + tail)
                self.assertEqual((row["status"], row["reason"]), ("failed", "no tests collected"))
                self.assertTrue(row["truncated"])

    def test_live_verbose_eval_subprocess_beyond_output_cap_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "eval/tests/tests_live_verbose.py"
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "import sys, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_verbose(self):\n"
                "        sys.stdout.write(('v' * 1000 + '\\n') * 320)\n"
                "        sys.stdout.flush()\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n",
                encoding="ascii",
            )
            row = gates.run_file(root, "eval", rel, timeout=20)
        self.assertEqual((row["status"], row["reason"], row["returncode"]), ("passed", "", 0))
        self.assertTrue(row["truncated"])
        self.assertLessEqual(len(row["output"].encode("utf-8")), gates.MAX_OUTPUT_BYTES)
        self.assertTrue(row["output"].startswith(("v" * 1000) + "\n"))


class DarwinInitialEpermRecoveryTests(unittest.TestCase):
    def _mock_posix(self, *, platform_name: str = "darwin"):
        child = mock.Mock(pid=55123, returncode=None)
        child.poll.return_value = None
        events: list[str] = []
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

        def wait_leader(timeout: float) -> int:
            events.append(f"wait:{timeout}")
            child.returncode = -9
            child.poll.return_value = -9
            return -9

        clock.sleep.side_effect = sleep
        child.wait.side_effect = wait_leader
        return child, posix.killpg, clock, sleeps, events

    def test_darwin_transient_sigterm_eperm_sigkills_group_before_reaping_leader(self) -> None:
        for mode, seq in (
            ("sigkill_then_esrch", [_eperm(), None, ProcessLookupError()]),
            ("sigkill_then_transient_eperm_then_esrch", [_eperm(), None, _eperm(), ProcessLookupError()]),
            ("sigkill_esrch_then_esrch", [_eperm(), ProcessLookupError(), ProcessLookupError()]),
        ):
            with self.subTest(mode=mode):
                child, killpg, _clock, _sleeps, events = self._mock_posix(platform_name="darwin")
                outcomes = iter(seq)

                def dispatch(pid: int, sig: int) -> None:
                    events.append(f"killpg:{sig}")
                    out = next(outcomes)
                    if isinstance(out, BaseException):
                        raise out

                killpg.side_effect = dispatch
                gates.stop_tree(child)
                # SIGKILL must reach the group while leader is still unreaped (PID-reuse safe).
                self.assertEqual(events[:4], ["killpg:15", "killpg:9", "wait:5", "killpg:0"])
                child.kill.assert_not_called()
                child.wait.assert_called_once_with(timeout=5)
                self.assertEqual(killpg.call_args_list[-1], mock.call(child.pid, 0))

    def test_darwin_sigterm_eperm_with_stubborn_descendant_fails_with_timeout(self) -> None:
        child, killpg, clock, _sleeps, events = self._mock_posix(platform_name="darwin")

        def stubborn(_pid: int, sig: int) -> None:
            events.append(f"killpg:{sig}")
            if sig == 15:
                raise _eperm("initial sigterm eperm")
            return None

        killpg.side_effect = stubborn
        with self.assertRaisesRegex(TimeoutError, str(child.pid)):
            gates.stop_tree(child)
        self.assertEqual(events[:3], ["killpg:15", "killpg:9", "wait:5"])
        child.kill.assert_not_called()
        child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(clock.monotonic.return_value, 5.0)

    def test_darwin_sigterm_and_sigkill_eperm_recovers_if_leader_exits_and_group_clears(self) -> None:
        child, killpg, _clock, _sleeps, _events = self._mock_posix(platform_name="darwin")
        poll_calls = 0

        def delayed_exit() -> int | None:
            nonlocal poll_calls
            poll_calls += 1
            if poll_calls >= 2:
                child.returncode = -15
                return -15
            return None

        child.poll.side_effect = delayed_exit
        killpg.side_effect = [_eperm("sigterm eperm"), _eperm("sigkill eperm"), ProcessLookupError()]
        gates.stop_tree(child)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 9), mock.call(child.pid, 0)])
        child.kill.assert_not_called()

    def test_darwin_persistent_eperm_on_sigterm_and_sigkill_raises_without_sleeping(self) -> None:
        child, killpg, _clock, sleeps, _events = self._mock_posix(platform_name="darwin")
        killpg.side_effect = [_eperm("sigterm denied"), _eperm("sigkill denied")]
        with self.assertRaisesRegex(PermissionError, "sigterm denied"):
            gates.stop_tree(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(killpg.call_args_list, [mock.call(child.pid, 15), mock.call(child.pid, 9)])
        self.assertEqual(sleeps, [])

    def test_stale_poll_mock_and_linux_sigterm_eperm_never_enter_darwin_recovery(self) -> None:
        stale = mock.Mock(pid=55123, returncode=None)
        stale.poll.return_value = 0
        _, killpg, _clock, sleeps, _events = self._mock_posix(platform_name="darwin")
        killpg.side_effect = [_eperm("stale eperm"), ProcessLookupError()]
        with self.assertRaisesRegex(PermissionError, "stale eperm"):
            gates.stop_tree(stale)
        self.assertEqual(killpg.call_args_list, [mock.call(stale.pid, 15)])
        stale.kill.assert_called_once_with()
        stale.wait.assert_called_once_with(timeout=5)
        self.assertEqual(sleeps, [])

        child, killpg2, _clock2, sleeps2, _events2 = self._mock_posix(platform_name="linux")
        killpg2.side_effect = [_eperm("linux eperm")]
        with self.assertRaisesRegex(PermissionError, "linux eperm"):
            gates.stop_tree(child)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(killpg2.call_args_list, [mock.call(child.pid, 15)])
        self.assertEqual(sleeps2, [])

    @unittest.skipIf(os.name == "nt", "POSIX process groups")
    def test_live_posix_grandchild_killed_after_injected_darwin_sigterm_eperm(self) -> None:
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(tmp)
        rel = "tools/check_c_darwin_eperm_gc.py"
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        ready_file = root / "gc.pid"
        target.write_text(
            "import os, signal, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "ready = Path('gc.pid')\n"
            "if len(sys.argv) == 1:\n"
            "    subprocess.Popen([sys.executable, __file__, 'gc'], start_new_session=False)\n"
            "    while not ready.exists():\n"
            "        time.sleep(0.01)\n"
            "else:\n"
            "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "    tmp = ready.with_suffix('.tmp')\n"
            "    tmp.write_text(f'{os.getpid()} {os.getpgrp()}', encoding='ascii')\n"
            "    tmp.replace(ready)\n"
            "time.sleep(60)\n",
            encoding="ascii",
        )
        real_killpg = os.killpg
        injected = {"done": False}
        signals_seen: list[int] = []

        def flaky_killpg(pgid: int, sig: int) -> None:
            signals_seen.append(sig)
            if sig == signal.SIGTERM and not injected["done"]:
                injected["done"] = True
                raise _eperm("transient darwin sigterm eperm")
            real_killpg(pgid, sig)

        def cleanup_gc() -> None:
            if not ready_file.exists():
                return
            pid, pgid = (int(tok) for tok in ready_file.read_text(encoding="ascii").split())
            try:
                if os.getpgid(pid) == pgid:
                    os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

        self.addCleanup(cleanup_gc)
        with (
            mock.patch.object(gates.sys, "platform", "darwin"),
            mock.patch.object(gates.os, "killpg", side_effect=flaky_killpg),
        ):
            row = gates.run_file(root, "check-c", rel, timeout=2.0)
        self.assertTrue(ready_file.exists(), row)
        gc_pid, gc_pgid = (int(tok) for tok in ready_file.read_text(encoding="ascii").split())
        self.assertEqual(row["status"], "failed")
        self.assertIn("timeout", row["reason"])
        self.assertEqual(row["cleanup_error"], "")
        self.assertEqual(signals_seen[:2], [signal.SIGTERM, signal.SIGKILL])
        # Confirm independently tracked grandchild is no longer a live group member.
        self.assertFalse(gates._group_has_live_members(gc_pgid))
        try:
            os.kill(gc_pid, 0)
        except ProcessLookupError:
            pass
        else:
            parsed = gates._proc_stat(f"/proc/{gc_pid}/stat")
            if parsed is not None and parsed[1] == gc_pgid:
                self.assertIn(parsed[0], gates._DEAD_PROC_STATES)
        ready_file.unlink()


if __name__ == "__main__":
    unittest.main()
