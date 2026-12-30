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
import time
import unittest
from unittest.mock import patch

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


if __name__ == "__main__":
    unittest.main()
