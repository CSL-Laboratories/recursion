"""Regression tests for async-signal-safe unbuffered SIGINT emission in evidence_standin_engine."""
from __future__ import annotations

import errno
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core.daemon import evidence_standin_engine as engine

STANDIN = Path(engine.__file__).resolve()
CHILD_FLAGS = ["-X", "gil=0", "-B"] if sys._xoptions.get("gil") == "0" else ["-X", "utf8", "-B"]


class StandinEmitAndSignalUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_state = (engine._sigint_fd, engine._in_partial_line, engine._sigint_handling)

    def tearDown(self) -> None:
        engine._sigint_fd, engine._in_partial_line, engine._sigint_handling = self._orig_state

    def test_preencoded_sigint_line_matches_contract(self) -> None:
        self.assertTrue(engine._SIGINT_LINE.endswith(b"\n"))
        parsed = json.loads(engine._SIGINT_LINE.decode("utf-8"))
        self.assertEqual(
            parsed,
            {
                "stand_in_engine": True,
                "type": "system",
                "subtype": "stand_in_sigint",
                "note": "SIGINT received: the daemon told the engine to stop",
            },
        )

    def test_non_fd_stdout_falls_back_to_stream_write_and_flush(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(engine.sys, "stdout", buf):
            engine.emit(type="system", subtype="init", ok=True)
        parsed = json.loads(buf.getvalue().strip())
        self.assertEqual(parsed, {"stand_in_engine": True, "type": "system", "subtype": "init", "ok": True})

        stream = mock.Mock()
        with mock.patch.object(engine.sys, "stdout", stream):
            engine.emit(type="system", subtype="mock_stream")
        stream.write.assert_called_once()
        stream.flush.assert_called_once_with()

    def test_write_all_fd_handles_short_writes_eintr_and_zero_write_error(self) -> None:
        chunks: list[bytes] = []
        plan = iter([InterruptedError(), 3, 5, InterruptedError(), 999])

        def fake_write(fd: int, data) -> int:
            self.assertEqual(fd, 42)
            step = next(plan)
            if isinstance(step, BaseException):
                raise step
            raw = bytes(data)
            take = min(step, len(raw))
            chunks.append(raw[:take])
            return take

        payload = b'{"stand_in_engine": true, "type": "assistant"}\n'
        with mock.patch.object(engine.os, "write", side_effect=fake_write):
            engine._write_all_fd(42, payload, track_partial=True)
        self.assertEqual(b"".join(chunks), payload)
        self.assertFalse(engine._in_partial_line)

        with mock.patch.object(engine.os, "write", return_value=0):
            with self.assertRaises(OSError) as caught:
                engine._write_all_fd(42, b"abc\n")
        self.assertEqual(caught.exception.errno, errno.EIO)

    def test_on_sigint_bypasses_buffered_stdout_handles_partial_line_reentry_and_oserror(self) -> None:
        class BrokenStdout:
            def fileno(self) -> int:
                return 7

            def write(self, _text: str) -> int:
                raise AssertionError("on_sigint must never touch sys.stdout.write")

            def flush(self) -> None:
                raise AssertionError("on_sigint must never touch sys.stdout.flush")

        # 1. Normal path: writes pre-encoded bytes to _sigint_fd and exits 130 without touching sys.stdout.
        written: list[tuple[int, bytes]] = []
        engine._sigint_fd = 7
        engine._in_partial_line = False
        engine._sigint_handling = False
        with mock.patch.object(engine.sys, "stdout", BrokenStdout()), \
                mock.patch.object(engine.os, "write", side_effect=lambda fd, buf: written.append((fd, bytes(buf))) or len(buf)), \
                mock.patch.object(engine.os, "_exit") as exit_fn:
            engine.on_sigint(signal.SIGINT, None)
        self.assertEqual(written, [(7, engine._SIGINT_LINE)])
        exit_fn.assert_called_once_with(130)

        # 2. Re-entrant second SIGINT is a no-op while _sigint_handling is set.
        written.clear()
        with mock.patch.object(engine.os, "write", side_effect=lambda fd, buf: written.append((fd, bytes(buf))) or len(buf)), \
                mock.patch.object(engine.os, "_exit") as exit_fn:
            engine.on_sigint(signal.SIGINT, None)
        self.assertEqual(written, [])
        exit_fn.assert_not_called()

        # 3. Interrupted mid-line partial write prepends a newline so stand_in_sigint stays valid JSON.
        written.clear()
        engine._in_partial_line = True
        engine._sigint_handling = False
        with mock.patch.object(engine.os, "write", side_effect=lambda fd, buf: written.append((fd, bytes(buf))) or len(buf)), \
                mock.patch.object(engine.os, "_exit") as exit_fn:
            engine.on_sigint(signal.SIGINT, None)
        self.assertEqual(written, [(7, b"\n" + engine._SIGINT_LINE)])
        exit_fn.assert_called_once_with(130)

        # 4. OSError (e.g. BrokenPipeError) inside on_sigint still exits 130 cleanly.
        engine._in_partial_line = False
        engine._sigint_handling = False
        with mock.patch.object(engine.os, "write", side_effect=BrokenPipeError("pipe closed")), \
                mock.patch.object(engine.os, "_exit") as exit_fn:
            engine.on_sigint(signal.SIGINT, None)
        exit_fn.assert_called_once_with(130)


@unittest.skipIf(os.name == "nt", "POSIX SIGINT signal-delivery stress test")
class StandinSigintStressPosixTests(unittest.TestCase):
    def test_tight_emit_loop_sigint_never_hits_bufferedwriter_reentrancy(self) -> None:
        driver = (
            "import importlib.util, signal\n"
            f"spec = importlib.util.spec_from_file_location('standin', {str(STANDIN)!r})\n"
            "e = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(e)\n"
            "e._sigint_fd = 1\n"
            "signal.signal(signal.SIGINT, e.on_sigint)\n"
            "e.emit(type='system', subtype='init')\n"
            "count = 0\n"
            "while True:\n"
            "    count += 1\n"
            "    e.emit(type='assistant', message={'content': [{'type': 'text', 'text': f'tick {count}'}]})\n"
        )
        trials = 60
        with tempfile.TemporaryDirectory(prefix="standin-sigint-tight-") as td:
            base = Path(td)
            for i in range(trials):
                outp = base / f"out_{i}.jsonl"
                errp = base / f"err_{i}.log"
                with open(outp, "wb") as out_f, open(errp, "wb") as err_f:
                    proc = subprocess.Popen(
                        [sys.executable, *CHILD_FLAGS, "-c", driver],
                        stdin=subprocess.DEVNULL,
                        stdout=out_f,
                        stderr=err_f,
                        start_new_session=True,
                    )
                try:
                    deadline = time.monotonic() + 5.0
                    while outp.stat().st_size < 200 and time.monotonic() < deadline:
                        time.sleep(0.001)
                    self.assertGreaterEqual(outp.stat().st_size, 200, f"trial {i}: child produced no output")
                    os.killpg(proc.pid, signal.SIGINT)
                    rc = proc.wait(timeout=5.0)
                finally:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait(timeout=5.0)
                stderr_text = errp.read_text(encoding="utf-8", errors="replace")
                self.assertEqual(rc, 130, f"trial {i}: rc={rc}, stderr={stderr_text!r}")
                self.assertEqual(stderr_text, "", f"trial {i}: unexpected stderr {stderr_text!r}")
                raw_lines = [ln for ln in outp.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertTrue(raw_lines, f"trial {i}: empty stdout")
                last = json.loads(raw_lines[-1])
                self.assertEqual(last.get("subtype"), "stand_in_sigint", f"trial {i}: last={last!r}")

    def test_real_standin_script_fast_loop_emits_stand_in_sigint_on_stop(self) -> None:
        """End-to-end smoke/contract check on the shipped script (tight loop above carries the race proof)."""
        prompt_msg = json.dumps({"message": {"content": [{"text": "helper=0 fast=1"}]}}) + "\n"
        with tempfile.TemporaryDirectory(prefix="standin-sigint-script-") as td:
            base = Path(td)
            for i in range(10):
                outp = base / f"script_{i}.jsonl"
                errp = base / f"script_{i}.err"
                with open(outp, "wb") as out_f, open(errp, "wb") as err_f:
                    proc = subprocess.Popen(
                        [sys.executable, *CHILD_FLAGS, str(STANDIN)],
                        stdin=subprocess.PIPE,
                        stdout=out_f,
                        stderr=err_f,
                        start_new_session=True,
                    )
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(prompt_msg.encode("utf-8"))
                    proc.stdin.close()
                    deadline = time.monotonic() + 5.0
                    seen_assistant = False
                    while time.monotonic() < deadline:
                        text = outp.read_text(encoding="utf-8", errors="replace")
                        if '"type": "assistant"' in text:
                            seen_assistant = True
                            break
                        time.sleep(0.005)
                    self.assertTrue(seen_assistant, f"script trial {i}: never emitted assistant tick")
                    os.killpg(proc.pid, signal.SIGINT)
                    rc = proc.wait(timeout=5.0)
                finally:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait(timeout=5.0)
                stderr_text = errp.read_text(encoding="utf-8", errors="replace")
                self.assertEqual(rc, 130, f"script trial {i}: rc={rc}, stderr={stderr_text!r}")
                self.assertEqual(stderr_text, "", f"script trial {i}: stderr={stderr_text!r}")
                lines = [json.loads(ln) for ln in outp.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(lines[-1].get("subtype"), "stand_in_sigint")

    def test_short_write_with_midwrite_sigint_never_corrupts_json_line(self) -> None:
        # Reproduces a 10-byte short write with SIGINT raised inside os.write before returning:
        # with pthread_sigmask, the full JSON line completes before on_sigint writes stand_in_sigint;
        # even with pthread_sigmask disabled, _in_partial_line=True before first write separates the line.
        for use_mask in (True, False):
            with self.subTest(use_mask=use_mask):
                driver = (
                    "import importlib.util, os, signal\n"
                    f"spec = importlib.util.spec_from_file_location('standin', {str(STANDIN)!r})\n"
                    "e = importlib.util.module_from_spec(spec)\n"
                    "spec.loader.exec_module(e)\n"
                    "e._sigint_fd = 1\n"
                    "signal.signal(signal.SIGINT, e.on_sigint)\n"
                    + ("" if use_mask else "e.signal = type('S', (), {'SIGINT': signal.SIGINT})()\n")
                    + "real_write = os.write\n"
                    "fired = [False]\n"
                    "def short_write(fd, data):\n"
                    "    raw = bytes(data)\n"
                    "    if not fired[0] and fd == 1 and len(raw) > 10:\n"
                    "        fired[0] = True\n"
                    "        n = real_write(fd, raw[:10])\n"
                    "        signal.raise_signal(signal.SIGINT)\n"
                    "        return n\n"
                    "    return real_write(fd, raw)\n"
                    "e.os.write = short_write\n"
                    "e.emit(type='assistant', message={'content': [{'type': 'text', 'text': 'short-write-check'}]})\n"
                )
                proc = subprocess.run(
                    [sys.executable, *CHILD_FLAGS, "-c", driver],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5.0,
                )
                self.assertEqual(proc.returncode, 130, proc.stderr)
                self.assertEqual(proc.stderr, b"")
                raw_lines = [ln for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
                self.assertTrue(raw_lines)
                if use_mask:
                    parsed = [json.loads(ln) for ln in raw_lines]
                    self.assertEqual(len(parsed), 2, parsed)
                    self.assertEqual(parsed[0].get("type"), "assistant")
                    self.assertEqual(parsed[-1].get("subtype"), "stand_in_sigint")
                else:
                    last = json.loads(raw_lines[-1])
                    self.assertEqual(last.get("subtype"), "stand_in_sigint")


if __name__ == "__main__":
    unittest.main()
