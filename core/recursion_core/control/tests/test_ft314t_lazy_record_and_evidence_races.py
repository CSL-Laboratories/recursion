"""Deterministic regression tests for free-threaded lazy-record and evidence races."""

import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import evidence_e2e as evidence

N = 16
TIMEOUT = 30
GIL_FLAGS = [] if getattr(sys, "_is_gil_enabled", lambda: True)() else ["-X", "gil=0"]


def race(fn):
    start = threading.Barrier(N, timeout=TIMEOUT)

    def worker(i):
        start.wait()
        return fn(i)

    with ThreadPoolExecutor(N) as pool:
        return list(pool.map(worker, range(N)))


class EvidenceHarnessRaceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_same_second_work_directories(self):
        now = datetime.datetime.now(datetime.timezone.utc)

        def make(_):
            h = evidence.Harness(self.root, sys.executable, False, exec_dir=exec_dir)
            if exec_dir is None:
                self.assertEqual(h.exec_dir, h.work)
            else:
                self.assertEqual(h.exec_dir, exec_dir)
                self.assertNotEqual(h.work, h.exec_dir)
            h.work.mkdir(parents=True)
            return h.work

        with mock.patch.object(evidence.datetime, "datetime", wraps=datetime.datetime) as clock:
            clock.now.return_value = now
            for exec_dir in (None, self.root / "exec"):
                with self.subTest(exec_dir=exec_dir):
                    self.assertEqual(len(set(race(make))), N)

    def test_daemon_log_closed_on_failed_and_successful_launch(self):
        h = evidence.Harness(self.root, sys.executable, False)
        h.work.mkdir()
        h.env = {"XDG_RUNTIME_DIR": str(h.work)}
        with mock.patch.object(evidence.subprocess, "Popen", side_effect=OSError("launch")) as launch:
            with self.assertRaisesRegex(OSError, "launch"):
                h.start_daemon()
            self.assertTrue(launch.call_args.kwargs["stdout"].closed)
            launch.side_effect = None
            launch.return_value.poll.return_value = 1
            self.assertFalse(h.start_daemon())
            self.assertTrue(launch.call_args.kwargs["stderr"].closed)

    def test_finish_serializes_whole_report_pairs(self):
        published = []
        replace = os.replace

        def publish(source, target):
            self.assertEqual(Path(source).parent, self.root)
            replace(source, target)
            published.append((threading.get_ident(), Path(target).name))

        def finish(i):
            h = evidence.Harness(self.root, sys.executable, False)
            h.systemctl = lambda *args: ""
            h.run = lambda argv: SimpleNamespace(stdout=f"run-{i}" if "rev-parse" in argv else "")
            h.checks.append({"ok": True, "check": "example", "detail": ""})
            return h.finish()

        with mock.patch("builtins.print"), mock.patch.object(os, "replace", publish):
            self.assertEqual(race(finish), [0] * N)
        self.assertEqual(len(published), 2 * N)
        for first, second in zip(published[::2], published[1::2]):
            self.assertEqual(first[0], second[0])
            self.assertEqual({first[1], second[1]}, {"evidence.json", "evidence.md"})
        head = json.loads((self.root / "evidence.json").read_bytes())["commit"]
        self.assertIn(f"- commit: `{head}`", (self.root / "evidence.md").read_text())

        def fail_markdown(source, target):
            if Path(target).suffix == ".md":
                raise OSError("publish")
            replace(source, target)

        with mock.patch.object(os, "replace", fail_markdown):
            with self.assertRaisesRegex(OSError, "publish"):
                finish(N)
        self.assertEqual(json.loads((self.root / "evidence.json").read_bytes())["commit"], head)
        self.assertEqual(list(self.root.glob("*.tmp")), [])


# Isolate real, paused stdlib imports from the test runner's sys.modules.
_IMPORT_RACE = """
import builtins, sys, threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, sys.argv[1])
from recursion_core.control import _lazy_record as lr
target = sys.argv[2]
if target == 'typing':
    import dataclasses
sys.modules.pop(target, None)
started = threading.Event()
gate = threading.Barrier(17, timeout=15)
original = builtins.__import__
local = threading.local()

def trace(frame, event, arg):
    if event == 'call' and frame.f_code.co_name == '<module>' and frame.f_globals.get('__name__') == target:
        started.set()
        gate.wait()

def load():
    sys.settrace(trace)
    try:
        original(target)
    finally:
        sys.settrace(None)

def observe(name, *args, **kwargs):
    if name == 'typing' and getattr(local, 'reader', False):
        local.reader = False
        gate.wait()
    return original(name, *args, **kwargs)

def reader(i):
    local.reader = True
    try:
        if target == 'dataclasses':
            try:
                lr.replace_record(object())
            except TypeError as exc:
                assert str(exc) == 'replace() should be called on dataclass instances'
            else:
                raise AssertionError('replace accepted a non-record')
        else:
            @lr.lazy_dataclass(frozen=True, slots=True)
            class Row:
                value: int
            assert list(Row.__dataclass_fields__) == ['value']
            assert not local.reader, 'did not wait on the typing import lock'
    finally:
        if local.reader:
            gate.wait()

with ThreadPoolExecutor(17) as pool:
    future = pool.submit(load)
    assert started.wait(10)
    builtins.__import__ = observe
    list(pool.map(reader, range(16)))
    future.result()
"""


class LazyRecordImportRaceTests(unittest.TestCase):
    def test_half_initialized_imports(self):
        for name in ("dataclasses", "typing"):
            with self.subTest(name=name):
                proc = subprocess.run([sys.executable, "-I", "-S", "-B", *GIL_FLAGS, "-c", _IMPORT_RACE,
                                       str(Path(__file__).resolve().parents[3]), name],
                                      capture_output=True, text=True, timeout=TIMEOUT)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_typing_race_during_class_processing_retries_once(self):
        import dataclasses
        import typing
        from recursion_core.control import _lazy_record as lr

        @lr.lazy_dataclass()
        class Row:
            value: int

        decorator = dataclasses.dataclass()
        with mock.patch.object(dataclasses, "dataclass", side_effect=[AttributeError("ClassVar"), decorator]) as dc:
            self.assertEqual(list(Row.__dataclass_fields__), ["value"])
            self.assertEqual(dc.call_count, 2)


if __name__ == "__main__":
    unittest.main()
