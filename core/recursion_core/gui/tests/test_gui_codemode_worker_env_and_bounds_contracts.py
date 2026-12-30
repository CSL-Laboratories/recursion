"""Contracts for the code-mode worker's parent-environment filter, its frames and its deadline."""

from __future__ import annotations

import copy
import io
import json
import os
import pathlib
import queue
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch

from recursion_core.gui import codemode_worker
from recursion_core.gui.codemode import CellBudget, run_cell
from recursion_core.gui.codemode_worker import CodeModeWorker
from recursion_core.plugin_host.polyglot_abi import HostGrant

CORE = str(pathlib.Path(codemode_worker.__file__).resolve().parents[2])
LONG_S = "SY\u017fTEMROOT"
LIGATURE = "SY\ufb06EMROOT"
COMSPEC_LONG_S = "COM\u017fPEC"
EVIL = "look-alike-value"

# Replaces the child: says ready, then does what the test asks. It ends by itself, so an
# implementation that waits on it fails instead of hanging.
_READY = ("import struct, sys, time\n"
          "def send(d):\n"
          "    sys.stdout.buffer.write(struct.pack('>I', len(d)) + d); sys.stdout.buffer.flush()\n"
          "send(b'{\"op\":\"ready\"}')\n")

# Runs in a fresh interpreter, whose os.environ is built from a block that holds the look-alikes.
_PROBE = """
import json, sys
sys.path.insert(0, sys.argv[1])
from recursion_core.gui import codemode_worker as w
seen = []
def spawn(*args, **kwargs):
    seen.append(kwargs["env"])
    raise OSError("probe")
w.subprocess.Popen = spawn
try:
    w.CodeModeWorker().__enter__()
except OSError:
    pass
print(json.dumps(seen))
"""

# The real child, except that its first reply is followed by the first bytes of a copy of itself. The
# rest of the copy goes out ahead of the second reply, so after the second request was sent.
_SPLIT = """
import io, sys
sys.path.insert(0, sys.argv[1])
from recursion_core.gui import codemode_worker as w
real, left = w._write_outcome, []
def split(stream, *args, **kwargs):
    whole = io.BytesIO()
    real(whole, *args, **kwargs)
    data = whole.getvalue()
    if left:
        stream.write(left.pop() + data)
    else:
        stream.write(data + data[:CUT])
        left.append(data[CUT:])
    stream.flush()
w._write_outcome = split
w._serve()
"""


class _Captured(Exception):
    pass


def parent_names(environ: dict) -> dict:
    """What the worker hands ``build_child_env`` when this process holds ``environ``."""
    with patch.object(codemode_worker.os, "environ", environ), \
            patch.object(codemode_worker, "build_child_env", side_effect=_Captured) as build:
        try:
            CodeModeWorker().__enter__()
        except _Captured:
            pass
    return dict(build.call_args.kwargs["parent"])


class EnvironmentTests(unittest.TestCase):
    def test_look_alike_names_never_match_the_allowlist(self):
        for name in (LONG_S, LIGATURE, COMSPEC_LONG_S, LONG_S.lower()):
            with self.subTest(name=ascii(name)):
                self.assertEqual(parent_names({name: EVIL}), {})

    def test_look_alike_beside_the_real_name_is_dropped(self):
        real = os.environ.get("SYSTEMROOT", "root")
        got = parent_names({"SystemRoot": real, LONG_S: EVIL, LIGATURE: EVIL, "OPENAI_API_KEY": EVIL})
        self.assertEqual(got, {"SystemRoot": real})

    def test_ascii_names_match_in_any_case(self):
        with patch.dict(os.environ, {"TMP": "t", "TEMP": "u"}):
            got = parent_names({"Tmp": "t", "temp": "u", "PATH": "p"})
        self.assertEqual(got, {"Tmp": "t", "temp": "u"})

    def test_look_alike_already_folded_into_os_environ_does_not_reach_the_child(self):
        env = {**os.environ, LONG_S: EVIL, LIGATURE: EVIL, COMSPEC_LONG_S: EVIL}
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", _PROBE, CORE], env=env,
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        (child,) = json.loads(done.stdout)
        self.assertNotIn(EVIL, child.values())
        self.assertTrue(all(name.isascii() for name in child))
        for name in ("SystemRoot", "ComSpec"):  # only a Windows child has them
            if name in child:
                self.assertEqual(child[name], os.environ[name.upper()])


class FrameTests(unittest.TestCase):
    def test_reader_always_posts_an_end_mark(self):
        deep = b"[" * 200_000
        cases = {"deep": struct.pack(">I", len(deep)) + deep, "short": b"\x00", "empty": struct.pack(">I", 0),
                 "over": struct.pack(">I", codemode_worker.MAX_RESPONSE_BYTES + 1)}
        for label, wire in cases.items():
            with self.subTest(label):
                frames = queue.Queue()
                CodeModeWorker._pump(io.BytesIO(wire), frames)
                self.assertIsNone(frames.get_nowait())

    def test_reader_stops_at_a_flood_of_unasked_frames(self):
        boot = _READY + "for _ in range(500): send(b'{}')\ntime.sleep(8)"
        with patch.object(codemode_worker, "_BOOT", boot), CodeModeWorker() as worker:
            worker._reader.join(timeout=5)
            self.assertFalse(worker._reader.is_alive())
            self.assertLess(worker._frames.qsize(), 10)

    def test_unasked_frame_gets_a_new_child_not_a_wrong_answer(self):
        with CodeModeWorker() as worker:
            worker._frames.put({"op": "stale"})
            self.assertEqual(worker.run("result = 7", {}, grant=HostGrant()).payload, b"7")
            self.assertEqual(worker.starts, 2)

    def test_copy_split_across_the_request_boundary_never_answers_the_next_cell(self):
        for cut in (2, 4, 60, -1):  # inside the length, after it, inside the body, before the last byte
            boot = _SPLIT.replace("CUT", str(cut))
            with self.subTest(cut=cut), patch.object(codemode_worker, "_BOOT", boot), \
                    CodeModeWorker() as worker:
                first = worker.run("result = 'first'", {}, grant=HostGrant(), day="2026-12-01")
                self.assertEqual((first.payload, first.receipt["day"]), (b'"first"', "2026-12-01"))
                second = worker.run("result = 'second'", {}, grant=HostGrant(), day="2026-12-02")
                self.assertEqual((second.refused, second.payload), ("WORKER_LOST", b""))
                self.assertEqual(second.receipt["day"], "2026-12-02")
                self.assertEqual((worker.pid, worker.kills), (None, 1))
                third = worker.run("result = 'third'", {}, grant=HostGrant(), day="2026-12-03")
                self.assertEqual((third.payload, third.receipt["day"]), (b'"third"', "2026-12-03"))
                self.assertEqual(worker.starts, 2)

    def test_reply_must_carry_the_exact_request_id(self):
        outcome = run_cell("result = 1", {}, grant=HostGrant(), tools={})
        good = codemode_worker._outcome_frame(outcome, [], "a" * 32)
        codemode_worker._validated_outcome(good, "a" * 32)
        bare = codemode_worker._outcome_frame(outcome, [])
        for frame in (bare, *(dict(good, req_id=bad) for bad in ("b" * 32, "a" * 31, "", None, 1, ["a" * 32]))):
            with self.subTest(req_id=frame.get("req_id", "missing")), self.assertRaises(ValueError):
                codemode_worker._validated_outcome(frame, "a" * 32)

    def test_every_request_has_its_own_id(self):
        sent = []
        with CodeModeWorker() as worker:
            send = worker._send
            with patch.object(worker, "_send", side_effect=lambda data, s: sent.append(data) or send(data, s)):
                for _ in range(3):
                    self.assertEqual(worker.run("result = 1", {}, grant=HostGrant()).payload, b"1")
            self.assertEqual((worker.starts, worker.kills), (1, 0))
        self.assertEqual(len({json.loads(data)["req_id"] for data in sent}), 3)

    def test_counts_from_the_child_are_bounded(self):
        good = codemode_worker._outcome_frame(run_cell("result = 1", {}, grant=HostGrant(), tools={}), [])
        codemode_worker._validated_outcome(good)
        for key in ("steps", "tool_bytes"):
            for value in (10 ** 400, 1 << 63, -1, True, 1.0, float("nan"), float("inf")):
                frame = copy.deepcopy(good)
                frame["receipt"][key] = value
                with self.subTest(key=key, kind=type(value).__name__), self.assertRaises(ValueError):
                    codemode_worker._validated_outcome(frame)

    def test_frame_bytes_stay_canonical(self):
        stream = io.BytesIO()
        value = {"b": [1, {"d": None, "c": "\u00e9"}], "a": 1.5}
        codemode_worker._write(stream, value)
        want = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(stream.getvalue(), struct.pack(">I", len(want)) + want)

    def test_widget_at_the_depth_limit_survives_the_wire(self):
        nested = "[" * 31 + "1" + "]" * 31
        source = "emit_widget({'kind': 'progress', 'v': %s})\nresult = 1" % nested
        local = run_cell(source, {}, grant=HostGrant(), tools={})
        self.assertIsNone(local.refused)
        with CodeModeWorker() as worker:
            remote = worker.run(source, {}, grant=HostGrant())
            self.assertEqual((remote.refused, remote.widget), (None, local.widget))
            self.assertEqual((worker.starts, worker.kills), (1, 0))


class RunTests(unittest.TestCase):
    def test_interrupted_wait_does_not_answer_the_next_cell(self):
        with CodeModeWorker() as worker:
            with patch.object(worker, "_next", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    worker.run("result = 'first'", {}, grant=HostGrant())
            self.assertEqual(worker.run("result = 'second'", {}, grant=HostGrant()).payload, b'"second"')

    def test_deadline_covers_a_child_that_does_not_read(self):
        grant = HostGrant(capabilities=frozenset({"kv.blob"}))
        with patch.object(codemode_worker, "_BOOT", _READY + "time.sleep(8)"), CodeModeWorker() as worker:
            began = time.monotonic()
            got = worker.run("result = 1", {"blob": "x" * (4 << 20)}, grant=grant,
                             budget=CellBudget(deadline_s=0.5))
            took = time.monotonic() - began
            self.assertEqual(got.refused, "DEADLINE_EXCEEDED")
            self.assertLess(took, 6)
            self.assertEqual(worker.kills, 1)
            self.assertIsNone(worker.pid)

    def test_day_is_checked_before_the_child_is_touched(self):
        with CodeModeWorker() as worker:
            pid = worker.pid
            for day in (5, True, float("nan"), b"2026-12-14", ["x"]):
                with self.subTest(day=repr(day)), self.assertRaises(TypeError):
                    worker.run("result = 1", {}, grant=HostGrant(), day=day)
            got = worker.run("result = 1", {}, grant=HostGrant(), day="2026-12-14")
            self.assertEqual((got.payload, got.receipt["day"]), (b"1", "2026-12-14"))
            self.assertEqual((worker.pid, worker.kills), (pid, 0))


def live_timers() -> list:
    return [t for t in threading.enumerate() if isinstance(t, threading.Timer) and t.is_alive()]


def traced(tracer, call):
    """Run ``call`` under ``tracer``; True if the KeyboardInterrupt it raises came out."""
    before = sys.gettrace()
    sys._getframe().f_trace_opcodes = True  # 3.12 reports opcodes only if a frame asked before settrace
    sys.settrace(tracer)
    try:
        call()
    except KeyboardInterrupt:
        return True
    finally:
        sys.settrace(before)
    return False


class InterruptedSendTests(unittest.TestCase):
    """An interrupt around the send watchdog's start never outlives ``close`` as a running timer."""

    START = threading.Thread.start.__code__

    def at_return(self, frame, event, arg):
        """Interrupt as ``Timer.start`` returns to the worker."""
        if frame.f_code is not self.START or not isinstance(frame.f_locals.get("self"), threading.Timer):
            return None

        def local(frame, event, arg):
            if event == "return":
                raise KeyboardInterrupt
            return local
        return local

    def at_wait(self, frame, event, arg):
        """Interrupt inside ``Timer.start``: its thread exists, but may not have run yet."""
        back = frame.f_back
        if (frame.f_code is threading.Event.wait.__code__ and back is not None and back.f_code is self.START
                and isinstance(back.f_locals.get("self"), threading.Timer)):
            raise KeyboardInterrupt
        return None

    def test_interrupt_as_the_timer_starts_leaves_no_timer(self):
        for tracer in (self.at_return, self.at_wait):
            with self.subTest(tracer.__name__), CodeModeWorker() as worker:
                self.assertTrue(traced(tracer, lambda: worker.run(
                    "result = 'first'", {}, grant=HostGrant(), budget=CellBudget(deadline_s=3600))))
                self.assertIsNone(worker.pid)
                self.assertEqual(live_timers(), [])
                self.assertEqual(worker.run("result = 'second'", {}, grant=HostGrant()).payload, b'"second"')
                worker.close()
                self.assertEqual(live_timers(), [])

    def test_interrupt_at_any_instruction_of_the_send_leaves_no_timer(self):
        codes = (CodeModeWorker._send.__code__, CodeModeWorker._stop_timer.__code__)
        point, held = 0, 0
        while True:
            seen = 0

            def local(frame, event, arg):
                nonlocal seen
                if event == "opcode":
                    seen += 1
                    if seen > point:
                        raise KeyboardInterrupt
                return local

            def tracer(frame, event, arg):
                if not any(frame.f_code is code for code in codes):
                    return None
                frame.f_trace = local  # 3.13 and later turn opcodes on only for a frame that has it
                frame.f_trace_opcodes = True
                return local

            worker = CodeModeWorker()
            worker._proc = Mock(stdin=io.BytesIO(), **{"poll.return_value": 0})
            hit = traced(tracer, lambda: worker._send(b"{}", 3600))
            held += bool(live_timers())
            worker.close()
            self.assertEqual((live_timers(), worker._timer), ([], None), f"instruction {point}")
            if not hit:
                break
            point += 1
        self.assertGreater(point, 40)  # the sweep did step through the send
        self.assertGreater(held, 0)  # and some of its interrupts did leave the stop to close


if __name__ == "__main__":
    unittest.main()
