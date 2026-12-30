"""Cold-start thread safety of the mesh hash engine, and the exact nesting ceiling of daemon effect results.

``sys.modules`` exposes a module before its body has run. A thread that reads ``_native_dispatch`` from there while
another thread is still importing it sees a partial module and fails with ``AttributeError``. The cold cases run in
fresh interpreters. One holds the import open, so the partial module is visible on every build and every run. The
others leave the timing to the scheduler. On a free-threaded build each child must start with the GIL off.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import unittest
from unittest import mock

import recursion_core
from recursion_core.daemon import ports
from recursion_core.mesh import two_store_sync as sync

CORE = str(Path(recursion_core.__file__).resolve().parents[1])
DISPATCH = "recursion_core.plugin_security._native_dispatch"
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
ABC_DIGEST = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"  # BLAKE3 of b"abc".
THREADS, COLD_PROCESSES, CHILD_TIMEOUT_S = 16, 12, 120

PRELUDE = r"""
import importlib.machinery, json, sys, threading
sys.path.insert(0, sys.argv[1])
K, THREADS = sys.argv[2], int(sys.argv[3])
gil = getattr(sys, "_is_gil_enabled", lambda: True)()
errors, digests = [], []
def hash_abc(sync):
    try: digests.append(sync._blake3_hash(b"abc").hex())
    except BaseException as exc: errors.append(type(exc).__name__ + ": " + str(exc))
def run(targets):
    threads = [threading.Thread(target=t, daemon=True) for t in targets]
    for t in threads: t.start()
    for t in threads: t.join(60)
    return sum(t.is_alive() for t in threads)
"""

# The import of the dispatch module stops after sys.modules exposes it and before its body runs. It goes on when every
# peer is about to hash and either one of them has returned or the grace period is over.
HELD_CHILD = PRELUDE + r"""
from recursion_core.mesh import two_store_sync as sync
lazy = K not in sys.modules
exposed, returned, arrived = threading.Event(), threading.Event(), threading.Semaphore(0)
partial, early = [], []
class Hold:
    def find_spec(self, name, path, target=None):
        if name != K: return None
        spec = importlib.machinery.PathFinder.find_spec(name, path)
        body = spec.loader.exec_module
        def exec_module(module):
            exposed.set()
            for _ in range(THREADS):
                if not arrived.acquire(timeout=30): raise RuntimeError("a peer never arrived")
            returned.wait(0.5)
            early.append(len(digests) + len(errors))
            body(module)
        spec.loader.exec_module = exec_module
        return spec
sys.meta_path.insert(0, Hold())
def peer():
    if not exposed.wait(30): errors.append("the import never started"); return
    partial.append(not hasattr(sys.modules[K], "_native"))
    arrived.release()
    hash_abc(sync)
    returned.set()
stuck = run([lambda: hash_abc(sync)] + [peer] * THREADS)
print(json.dumps(dict(gil=gil, lazy=lazy, partial=partial, early=early, stuck=stuck, errors=errors, digests=digests,
                      latched=sync._ND is sys.modules.get(K))))
"""

# Every thread imports two_store_sync cold. Even threads hash at once. Odd threads first spin until the dispatch
# module is exposed, which puts them inside its import on a free-threaded build.
RACE_CHILD = PRELUDE + r"""
import time
barrier = threading.Barrier(THREADS)
def racer(spin):
    barrier.wait(30)
    try: from recursion_core.mesh import two_store_sync as sync
    except BaseException as exc: errors.append("import: " + repr(exc)); return
    end = time.monotonic() + 30
    while spin and K not in sys.modules and time.monotonic() < end:
        if gil: time.sleep(0)  # With the GIL on, a busy spin would starve the import.
    hash_abc(sync)
stuck = run([lambda spin=i % 2: racer(spin) for i in range(THREADS)])
print(json.dumps(dict(gil=gil, stuck=stuck, errors=errors, digests=digests)))
"""


def _start(code: str) -> subprocess.Popen:
    drop = ("PYTHON_GIL", "PYTHONUTF8", "RECURSION_NATIVE", "RECURSION_NATIVE_SHADOW")
    env = {key: value for key, value in os.environ.items() if key.upper() not in drop}
    return subprocess.Popen(
        [sys.executable, "-X", f"utf8={sys.flags.utf8_mode}", "-B", "-c", code, CORE, DISPATCH, str(THREADS)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=CORE)


def _nested(kind: str, containers: int, leaf: bool):
    """``containers`` containers inside each other. The innermost one is empty, or holds a scalar when ``leaf``."""
    value = None
    for level in range(containers):
        empty = level == 0 and not leaf
        shape = kind if kind != "mixed" else ("list", "dict")[level % 2]
        if shape == "dict":
            value = {} if empty else {"k": value}
        else:
            value = [] if empty else [value]
            if shape == "tuple":
                value = tuple(value)
    return value


class ColdHashEngineTests(unittest.TestCase):
    def _finish(self, child: subprocess.Popen) -> dict:
        try:
            out, err = child.communicate(timeout=CHILD_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            self.fail("a cold child timed out")
        self.assertEqual(child.returncode, 0, err.decode("utf-8", "replace"))
        report = json.loads(out)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["stuck"], 0)
        self.assertEqual(set(report["digests"]), {ABC_DIGEST})
        if FREE_THREADED:
            self.assertIs(report["gil"], False)
        return report

    def test_peers_wait_while_the_dispatch_import_is_held_open(self):
        report = self._finish(_start(HELD_CHILD))
        self.assertTrue(report["lazy"], "importing two_store_sync loaded the dispatch module")
        self.assertEqual(report["partial"], [True] * THREADS)  # Every peer really saw a partial module.
        self.assertEqual(report["early"], [0])  # No peer returned before the module body ran.
        self.assertEqual(len(report["digests"]), THREADS + 1)
        self.assertTrue(report["latched"])

    def test_concurrent_cold_imports_in_fresh_processes_never_crash(self):
        # Four at a time, so that small CI machines still run the threads of one child side by side.
        for first in range(0, COLD_PROCESSES, 4):
            children = [_start(RACE_CHILD) for _ in range(first, min(first + 4, COLD_PROCESSES))]
            try:
                for number, child in enumerate(children, first):
                    with self.subTest(process=number):
                        self.assertEqual(len(self._finish(child)["digests"]), THREADS)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.communicate()

    def test_warm_engine_does_not_import_again(self):
        self.assertEqual(sync._blake3_hash(b"abc").hex(), ABC_DIGEST)
        self.assertIs(sync._ND, sys.modules[DISPATCH])
        with mock.patch("builtins.__import__", side_effect=AssertionError("imported on the warm path")):
            engine = sync._hash_engine(None, True, os.getpid())
        self.assertEqual(engine(b"abc").hex(), ABC_DIGEST)

    def test_latch_is_refreshed_when_it_is_not_the_registered_module(self):
        self.assertEqual(sync._blake3_hash(b"abc").hex(), ABC_DIGEST)
        current = sys.modules[DISPATCH]
        for stale in (None, object()):
            with self.subTest(stale=stale), mock.patch.object(sync, "_ND", stale):
                self.assertEqual(sync._blake3_hash(b"abc").hex(), ABC_DIGEST)
                self.assertIs(sync._ND, current)


class ResultDepthTests(unittest.TestCase):
    LIMIT = 100

    def test_result_copy_boundary(self):
        for kind in ("list", "tuple", "dict", "mixed"):
            for leaf in (False, True):
                for containers in (99, 100, 101):
                    value = _nested(kind, containers, leaf)
                    with self.subTest(kind=kind, leaf=leaf, containers=containers):
                        if containers <= self.LIMIT:
                            copied = ports._result_copy(value)
                            self.assertEqual(copied, value)
                            self.assertIs(type(copied), type(value))
                        else:
                            with self.assertRaises(ports.PortError) as caught:
                                ports._result_copy(value)
                            self.assertEqual(str(caught.exception), "result nesting exceeds 100 containers")

    def test_result_copy_and_json_path_agree(self):
        def accepted(call, value):
            try:
                return call(value) is not None
            except ports.PortError as exc:
                self.assertIn("nesting exceeds 100 containers", str(exc))
                return False
        for kind in ("list", "dict", "mixed"):  # JSON has no tuple.
            for leaf in (False, True):
                for containers in (99, 100, 101):
                    value = _nested(kind, containers, leaf)
                    with self.subTest(kind=kind, leaf=leaf, containers=containers):
                        expected = containers <= self.LIMIT
                        self.assertIs(accepted(ports._result_copy, value), expected)
                        self.assertIs(accepted(ports.canonical, value), expected)
                        self.assertIs(accepted(ports._bounded_json, json.dumps(value)), expected)

    def test_depth_counts_nesting_and_not_siblings(self):
        wide = [_nested("list", 99, False) for _ in range(3)]
        self.assertEqual(ports._result_copy(wide), wide)
        with self.assertRaisesRegex(ports.PortError, "nesting exceeds 100"):
            ports._result_copy([1, "x", _nested("list", 100, False)])

    def test_unsupported_leaf_keeps_its_own_refusal_at_the_ceiling(self):
        value = object()
        for _ in range(self.LIMIT):
            value = [value]
        with self.assertRaisesRegex(ports.PortError, "unsupported result type"):
            ports._result_copy(value)

    def test_sink_boundary(self):
        for containers, status in ((99, "executed"), (100, "executed"), (101, "failed")):
            with self.subTest(containers=containers):
                value = _nested("mixed", containers, False)
                durable = ports.InMemoryDurablePort()
                durable.record_approval("effect", 0, True)
                sink = ports.GuardedEffectSinkPort(durable, lambda effect_id, payload: value)
                first = sink.dispatch("effect", 0, {})
                again = sink.dispatch("effect", 0, {})
                self.assertEqual((first["status"], again["status"]), (status, "deduped"))
                expected = value if status == "executed" else {"error": "PortError"}
                self.assertEqual(first["result"], expected)
                self.assertEqual(again["result"], expected)
                self.assertIsNot(first["result"], again["result"])


if __name__ == "__main__":
    unittest.main()
